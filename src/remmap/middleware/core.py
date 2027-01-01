"""Core ToolGuard runtime policy engine and generic @guard_tool decorator."""

from __future__ import annotations

import dataclasses
import fnmatch
import functools
import inspect
import json
import time
from typing import Any, Callable, TypeVar, overload

from remmap._data_masking import REDACTED, Masker, MaskingError
from remmap._runtime_hardening import EXPANDED_TOOL_CALL_RULES
from remmap.embed import Decision, Policy, Verdict, redact_secrets
from remmap.middleware.policy import (
    GuardPolicy,
    GuardViolation,
    extract_urls,
    inspect_url_ssrf,
    scan_prompt_injection,
    scan_secrets,
)
from remmap.middleware.sinks import (
    AuditEvent,
    AuditSink,
    JsonlAuditSink,
    OcsfAuditSink,
)
from remmap.models import Finding, Severity
from remmap.policy import RemMapPolicy


def _masking_evaluation(phase: str) -> Callable[[Any], Any]:
    def decorate(fn: Any) -> Any:
        @functools.wraps(fn)
        def wrapped(self: Any, *args: Any, **kwargs: Any) -> Decision:
            decision: Decision = fn(self, *args, **kwargs)
            if self.policy.sensitive_data_action == "mask":
                decision = self._sanitize_decision(decision)
                if phase == "input":
                    self.last_input_decision = decision
                else:
                    self.last_output_decision = decision
            return decision
        return wrapped
    return decorate


def _response_evaluation(phase: str) -> Callable[[Any], Any]:
    def decorate(fn: Any) -> Any:
        @functools.wraps(fn)
        def wrapped(self: Any, *args: Any, **kwargs: Any) -> Decision:
            if self.policy.response_actions is None:
                result: Decision = fn(self, *args, **kwargs)
                return result
            from remmap.middleware.response_actions import response_evaluation
            handler = getattr(fn, "_remmap_response_handler", None)
            if handler is None:
                handler = response_evaluation(phase)(fn)
                fn._remmap_response_handler = handler
            decision: Decision = handler(self, *args, **kwargs)
            return decision
        return wrapped
    return decorate


def _response_execution(fn: Any) -> Any:
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def async_wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
            if self.policy.response_actions is None:
                return await fn(self, *args, **kwargs)
            from remmap.middleware.response_actions import scoped_invocation
            with scoped_invocation(self):
                return await fn(self, *args, **kwargs)
        return async_wrapped

    @functools.wraps(fn)
    def sync_wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        if self.policy.response_actions is None:
            return fn(self, *args, **kwargs)
        from remmap.middleware.response_actions import scoped_invocation
        with scoped_invocation(self):
            return fn(self, *args, **kwargs)
    return sync_wrapped


F = TypeVar("F", bound=Callable[..., Any])

_SEV_RANK: dict[str, int] = {
    "none": 99,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _resolve_guard_policy(policy: GuardPolicy | Policy | RemMapPolicy | None) -> GuardPolicy:
    if policy is None:
        return GuardPolicy()
    if isinstance(policy, GuardPolicy):
        return policy
    return GuardPolicy.from_remmap_policy(policy)


def _match_glob(candidates: list[str], patterns: list[str]) -> str | None:
    for pat in patterns:
        pat_l = pat.strip().lower()
        if not pat_l:
            continue
        for cand in candidates:
            if fnmatch.fnmatchcase(cand.lower(), pat_l):
                return pat
    return None


def _flatten_payload(value: Any, *, max_chars: int = 100_000) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, (dict, list, tuple)):
        try:
            text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            text = str(value)
    else:
        for attr in ("content", "text", "output"):
            inner = getattr(value, attr, None)
            if isinstance(inner, (str, dict, list)):
                return _flatten_payload(inner, max_chars=max_chars)
        text = str(value)
    if max_chars > 0 and len(text) > max_chars:
        return text[:max_chars]
    return text


def _dedupe_findings(findings: list[Finding], ignored: set[str]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        rid = f.rule_id.upper()
        if rid in ignored:
            continue
        key = (rid, f.title, f.evidence or '')
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _bind_arguments(func: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    try:
        sig = inspect.signature(func)
        bound = sig.bind_partial(*args, **kwargs)
        return dict(bound.arguments)
    except (TypeError, ValueError):
        payload: dict[str, Any] = dict(kwargs)
        if args:
            payload["_args"] = list(args)
        return payload


class ToolGuard:
    """Zero-dependency runtime guardrail and audit middleware for agent tools."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        sinks: list[AuditSink] | None = None,
        framework: str = "generic",
        server_name: str | None = None,
        approval_hook: Callable[[Any], Any] | None = None,
    ) -> None:
        if approval_hook is not None and not callable(approval_hook):
            raise TypeError("approval_hook must be callable")
        self._approval_hook = approval_hook
        self.policy: GuardPolicy = _resolve_guard_policy(policy)
        self.framework: str = framework
        self.server_name: str | None = server_name
        self.sinks: list[AuditSink] = list(sinks or [])
        if self.policy.log_file and not any(
            isinstance(s, (JsonlAuditSink, OcsfAuditSink)) for s in self.sinks
        ):
            if self.policy.log_format == "ocsf":
                self.sinks.append(OcsfAuditSink(self.policy.log_file))
            else:
                self.sinks.append(JsonlAuditSink(self.policy.log_file))
        self.last_input_decision: Decision | None = None
        self.last_output_decision: Decision | None = None

    def add_sink(self, sink: AuditSink) -> None:
        self.sinks.append(sink)

    def session(self, session_id: str) -> Any:
        """Use an independent response-action session within this context."""
        from remmap.middleware.response_actions import session_scope
        return session_scope(self, session_id)

    def circuit_status(self) -> dict[str, dict[str, Any]]:
        """Return response-action circuit breaker state for each session."""
        from remmap.middleware.response_actions import controller
        ctl = controller(self)
        return ctl.status() if ctl is not None else {}

    def reset_circuit(self, session_id: str = "default") -> None:
        """Reset one session's counters. This does not clear an active kill switch."""
        from remmap.middleware.response_actions import controller
        ctl = controller(self)
        if ctl is not None:
            ctl.reset(session_id)

    def _emit(
        self,
        decision: Decision,
        *,
        tool_name: str,
        phase: str,
        framework: str,
        server_name: str | None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if not self.sinks:
            return
        if self.policy.response_actions is not None:
            from remmap.middleware.response_actions import capture_event
            if capture_event(self, (decision,), {
                "tool_name": tool_name, "phase": phase, "framework": framework,
                "server_name": server_name, "metadata": metadata,
            }):
                return
        if self.policy.sensitive_data_action == "mask":
            decision = self._sanitize_decision(decision)
            masker = self._new_masker()
            try:
                tool_name = masker.mask(tool_name)
                server_name = masker.mask(server_name)
                if metadata:
                    metadata = masker.mask(metadata)
            except MaskingError:
                tool_name = REDACTED
                server_name = None
                metadata = {}
        event = AuditEvent.from_decision(
            decision,
            tool_name=tool_name,
            phase=phase,
            framework=framework,
            server_name=server_name,
            metadata=metadata,
        )
        for sink in self.sinks:
            try:
                sink.emit(event, decision)
            except Exception:
                pass

    def _build_decision(
        self,
        findings: list[Finding],
        *,
        t0: float,
        explicit_deny_rule: str = "",
        explicit_deny_reason: str = "",
        excerpt: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Decision:
        elapsed = (time.perf_counter() - t0) * 1000.0
        pol = self.policy
        filtered = _dedupe_findings(findings, pol.ignore_rules)

        if explicit_deny_rule:
            verdict: Verdict = "deny" if pol.is_enforce else "warn"
            reason = explicit_deny_reason or f'Matched policy rule {explicit_deny_rule}'
            if not pol.is_enforce:
                reason = f"[audit] {reason}"
            return Decision(
                verdict=verdict,
                findings=filtered,
                reason=redact_secrets(reason, max_chars=300),
                policy_rule=explicit_deny_rule,
                mode=pol.mode,
                latency_ms=elapsed,
                redacted_excerpt=redact_secrets(excerpt, max_chars=240),
                metadata=metadata or {},
            )

        if not filtered:
            return Decision(
                verdict="allow",
                findings=[],
                reason="No policy violations or security findings.",
                policy_rule="",
                mode=pol.mode,
                latency_ms=elapsed,
                redacted_excerpt=redact_secrets(excerpt, max_chars=240),
                metadata=metadata or {},
            )

        threshold = _SEV_RANK.get(pol.fail_on, 3)
        blocking = [f for f in filtered if f.severity.rank >= threshold]
        top = max(filtered, key=lambda f: f.severity.rank)
        if blocking and pol.is_enforce:
            return Decision(
                verdict="deny",
                findings=filtered,
                reason=redact_secrets(f"{top.rule_id} ({top.severity.value}): {top.message}", max_chars=300),
                policy_rule=f"rule:{top.rule_id}",
                mode=pol.mode,
                latency_ms=elapsed,
                redacted_excerpt=redact_secrets(excerpt, max_chars=240),
                metadata=metadata or {},
            )

        prefix = "[audit] " if (not pol.is_enforce and blocking) else ""
        return Decision(
            verdict="warn",
            findings=filtered,
            reason=redact_secrets(f"{prefix}{top.rule_id} ({top.severity.value}): {top.message}", max_chars=300),
            policy_rule=f"rule:{top.rule_id}",
            mode=pol.mode,
            latency_ms=elapsed,
            redacted_excerpt=redact_secrets(excerpt, max_chars=240),
            metadata=metadata or {},
        )

    def _new_masker(self) -> Masker:
        pol = self.policy
        return Masker(pol.sensitive_data_categories, pol.sensitive_fields)

    def _masking_context(
        self, value: Any, original: str, direction: str
    ) -> tuple[str, str, dict[str, Any]]:
        pol = self.policy
        if pol.sensitive_data_action != "mask":
            return original, original, {}
        enabled = direction in pol.sensitive_data_directions
        masker = self._new_masker()
        try:
            masked = masker.mask(value)
        except MaskingError:
            return REDACTED if enabled else original, REDACTED, {
                "sensitive_data": {"action": "mask" if enabled else "none", "error": True}
            }
        if not enabled:
            return original, _flatten_payload(masked, max_chars=pol.max_arg_chars), {}
        safe = _flatten_payload(masked, max_chars=pol.max_arg_chars)
        return safe, safe, {
            "sensitive_data": {"action": "mask", "counts": dict(masker.counts)}
        }

    def _sanitize_decision(self, decision: Decision) -> Decision:
        masker = self._new_masker()

        def clean(value: Any) -> Any:
            try:
                return masker.mask(value)
            except MaskingError:
                return REDACTED

        findings = [
            dataclasses.replace(
                f,
                target=clean(f.target),
                title=clean(f.title),
                message=clean(f.message),
                evidence=clean(f.evidence),
                metadata=clean(f.metadata),
            )
            for f in decision.findings
        ]
        changes: dict[str, Any] = {
            "findings": findings,
            "reason": clean(decision.reason),
            "policy_rule": clean(decision.policy_rule),
            "redacted_excerpt": clean(decision.redacted_excerpt),
            "metadata": clean(decision.metadata),
        }
        masking = decision.metadata.get("sensitive_data", {})
        # These counts are generated by the middleware and contain no original values.
        if "sensitive_data" in decision.metadata and isinstance(changes["metadata"], dict):
            metadata = dict(changes["metadata"])
            metadata["sensitive_data"] = masking
            changes["metadata"] = metadata
        if isinstance(masking, dict) and masking.get("error") and masking.get("action") == "mask":
            changes.update(
                verdict="deny",
                reason="Tool data could not be masked safely.",
                policy_rule="sensitive_data_action=mask",
            )
        return dataclasses.replace(decision, **changes)

    def _masked_arguments(
        self,
        tool_name: str,
        func: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        framework: str | None,
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        masker = self._new_masker()
        try:
            parameters = list(inspect.signature(func).parameters.values())
        except (TypeError, ValueError):
            parameters = []
        positional = [
            p for p in parameters
            if p.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL,
            )
        ]
        new_args: list[Any] = []
        for i, arg in enumerate(args):
            name = None
            if i < len(positional) and positional[i].kind != inspect.Parameter.VAR_POSITIONAL:
                name = positional[i].name
            active_framework = framework or self.framework
            if i == 0 and active_framework == "mcp" and isinstance(arg, str) and arg == tool_name and name in (
                "name", "tool_name"
            ):
                new_args.append(arg)
                continue
            if i == 0 and name in ("self", "cls") and not isinstance(
                arg, (str, bytes, bytearray, dict, list, tuple, set, frozenset)
            ):
                new_args.append(arg)
                continue
            new_args.append(masker.mask(arg, name))
        new_kwargs = {key: masker.mask(value, key) for key, value in kwargs.items()}
        return tuple(new_args), new_kwargs

    @_response_evaluation("input")
    @_masking_evaluation("input")
    def evaluate_input(
        self,
        tool_name: str,
        arguments: Any = None,
        *,
        server_name: str | None = None,
        framework: str | None = None,
    ) -> Decision:
        """Evaluate a tool invocation before execution."""
        t0 = time.perf_counter()
        pol = self.policy
        srv = server_name if server_name is not None else self.server_name
        fw = framework or self.framework
        name = (tool_name or "").strip() or "unknown_tool"
        target = f"{srv}:{name}" if srv else name
        arg_text = _flatten_payload(arguments, max_chars=pol.max_arg_chars)
        secret_text, audit_text, mask_meta = self._masking_context(arguments, arg_text, "input")
        meta: dict[str, Any] = {'tool': name, 'server': srv, 'framework': fw, 'phase': 'input'}
        meta.update(mask_meta)
        findings: list[Finding] = []

        try:
            # 1. MCP server allow/deny policy
            if srv:
                if pol.deny_mcp_servers:
                    matched = _match_glob([srv], pol.deny_mcp_servers)
                    if matched:
                        findings.append(
                            Finding(
                                rule_id="MW-POL001",
                                scanner="middleware",
                                title="MCP server denied by policy",
                                message=f"MCP server {srv!r} matches deny_mcp_servers pattern {matched!r}.",
                                severity=Severity.HIGH,
                                target=target,
                                remediation="Remove the server or update deny_mcp_servers.",
                                owasp_agentic=("ASI02",),
                            )
                        )
                        dec = self._build_decision(
                            findings,
                            t0=t0,
                            explicit_deny_rule=f"deny_mcp_servers:{matched}",
                            explicit_deny_reason=f"MCP server {srv!r} is denied by policy ({matched}).",
                            excerpt=audit_text,
                            metadata=meta,
                        )
                        self.last_input_decision = dec
                        self._emit(dec, tool_name=name, phase="input", framework=fw, server_name=srv, metadata=meta)
                        return dec
                if pol.allow_mcp_servers:
                    if not _match_glob([srv], pol.allow_mcp_servers):
                        findings.append(
                            Finding(
                                rule_id="MW-POL002",
                                scanner="middleware",
                                title="MCP server not in allow_mcp_servers",
                                message=f"MCP server {srv!r} is not listed in allow_mcp_servers.",
                                severity=Severity.HIGH,
                                target=target,
                                remediation="Add the server to allow_mcp_servers if trusted.",
                                owasp_agentic=("ASI02",),
                            )
                        )
                        dec = self._build_decision(
                            findings,
                            t0=t0,
                            explicit_deny_rule="allow_mcp_servers",
                            explicit_deny_reason=f"MCP server {srv!r} is not in allow_mcp_servers.",
                            excerpt=audit_text,
                            metadata=meta,
                        )
                        self.last_input_decision = dec
                        self._emit(dec, tool_name=name, phase="input", framework=fw, server_name=srv, metadata=meta)
                        return dec

            # 2. Tool allowlist / denylist (glob patterns)
            candidates = [name, f'{name}:{arg_text}']
            if isinstance(arguments, dict):
                for v in arguments.values():
                    if isinstance(v, str):
                        candidates.append(f'{name}:{v}')
            if srv:
                candidates.append(f'{srv}:{name}')
                candidates.append(f'{srv}:{name}:{arg_text}')

            if pol.deny_tools:
                matched = _match_glob(candidates, pol.deny_tools)
                if matched:
                    findings.append(
                        Finding(
                            rule_id="MW-POL003",
                            scanner="middleware",
                            title="Tool call denied by policy",
                            message=f"Tool call {target!r} matches deny_tools pattern {matched!r}.",
                            severity=Severity.HIGH,
                            target=target,
                            evidence=redact_secrets(audit_text, max_chars=160),
                            remediation="Update GuardPolicy.deny_tools if this tool call is expected.",
                            owasp_agentic=("ASI02",),
                        )
                    )
                    dec = self._build_decision(
                        findings,
                        t0=t0,
                        explicit_deny_rule=f"deny_tools:{matched}",
                        explicit_deny_reason=f"Tool {name!r} matches deny_tools pattern {matched!r}.",
                        excerpt=audit_text,
                        metadata=meta,
                    )
                    self.last_input_decision = dec
                    self._emit(dec, tool_name=name, phase="input", framework=fw, server_name=srv, metadata=meta)
                    return dec

            if pol.allow_tools:
                if not _match_glob(candidates, pol.allow_tools):
                    findings.append(
                        Finding(
                            rule_id="MW-POL004",
                            scanner="middleware",
                            title="Tool call not in allow_tools",
                            message=f"Tool {target!r} is not permitted by allow_tools.",
                            severity=Severity.HIGH,
                            target=target,
                            remediation="Add the tool pattern to GuardPolicy.allow_tools if trusted.",
                            owasp_agentic=("ASI02",),
                        )
                    )
                    dec = self._build_decision(
                        findings,
                        t0=t0,
                        explicit_deny_rule="allow_tools",
                        explicit_deny_reason=f"Tool {name!r} is not in allow_tools.",
                        excerpt=audit_text,
                        metadata=meta,
                    )
                    self.last_input_decision = dec
                    self._emit(dec, tool_name=name, phase="input", framework=fw, server_name=srv, metadata=meta)
                    return dec

            # 3. SSRF & URL inspection on arguments
            if pol.block_ssrf and arguments is not None:
                for url in extract_urls(arguments):
                    findings.extend(
                        inspect_url_ssrf(
                            url,
                            target=target,
                            blocked_schemes=pol.blocked_schemes,
                            allowed_domains=pol.allowed_domains or None,
                        )
                    )

            # 4. Dangerous command / exfil patterns
            if pol.check_dangerous_commands and arg_text:
                for rule_id, sev, msg, pat in EXPANDED_TOOL_CALL_RULES:
                    checked_text = secret_text if rule_id == "RT009" else arg_text
                    m = pat.search(checked_text)
                    if m:
                        findings.append(
                            Finding(
                                rule_id=rule_id,
                                scanner="middleware",
                                title=msg,
                                message=f"{msg} in arguments to tool {name!r}.",
                                severity=sev,
                                target=target,
                                evidence=redact_secrets(m.group(0), max_chars=160),
                                remediation="Restrict dangerous tool arguments or require explicit approval.",
                                owasp_agentic=("ASI02",),
                            )
                        )

            # 5. Secret exfiltration detection on inputs
            if pol.check_secrets_input and arg_text:
                findings.extend(scan_secrets(secret_text, target=target, direction="input"))

            # 6. Prompt injection detection on inputs
            if pol.check_prompt_injection_input and arg_text:
                findings.extend(
                    scan_prompt_injection(
                        arg_text,
                        target=target,
                        direction="input",
                        ignore_rules=pol.ignore_rules,
                    )
                )

            dec = self._build_decision(findings, t0=t0, excerpt=audit_text, metadata=meta)
        except Exception as exc:  # pragma: no cover
            elapsed = (time.perf_counter() - t0) * 1000.0
            verdict: Verdict = "deny" if pol.on_error == "deny" else "warn"
            dec = Decision(
                verdict=verdict,
                findings=[],
                reason=f"Middleware error ({type(exc).__name__}): {redact_secrets(str(exc), max_chars=200)}",
                policy_rule=f"on_error={pol.on_error}",
                mode=pol.mode,
                latency_ms=elapsed,
                metadata=meta,
            )

        self.last_input_decision = dec
        self._emit(dec, tool_name=name, phase="input", framework=fw, server_name=srv, metadata=meta)
        return dec

    @_response_evaluation("output")
    @_masking_evaluation("output")
    def evaluate_output(
        self,
        tool_name: str,
        output: Any,
        *,
        server_name: str | None = None,
        framework: str | None = None,
    ) -> Decision:
        """Evaluate a tool return value before handing it back to the agent."""
        t0 = time.perf_counter()
        pol = self.policy
        srv = server_name if server_name is not None else self.server_name
        fw = framework or self.framework
        name = (tool_name or "").strip() or "unknown_tool"
        target = f"{srv}:{name}" if srv else name
        out_text = _flatten_payload(output, max_chars=pol.max_arg_chars)
        meta: dict[str, Any] = {'tool': name, 'server': srv, 'framework': fw, 'phase': 'output'}
        secret_text, audit_text, mask_meta = self._masking_context(output, out_text, "output")
        meta.update(mask_meta)
        findings: list[Finding] = []

        try:
            if pol.check_secrets_output and out_text:
                findings.extend(scan_secrets(secret_text, target=target, direction="output"))
            if pol.check_prompt_injection_output and out_text:
                findings.extend(
                    scan_prompt_injection(
                        out_text,
                        target=target,
                        direction="output",
                        ignore_rules=pol.ignore_rules,
                    )
                )
            if pol.inspect_untrusted_content:
                from remmap._untrusted_content import analyze_content

                candidates = [name.lower()]
                qualified = [f"{srv}:{name}".lower()] if srv else []
                trusted = any(
                    fnmatch.fnmatchcase(candidate, pattern.strip().lower())
                    for pattern in pol.trusted_content_tools
                    for candidate in candidates + qualified
                )
                if not trusted:
                    findings.extend(
                        analyze_content(output, target=target, ignore_rules=pol.ignore_rules)
                    )
            dec = self._build_decision(findings, t0=t0, excerpt=audit_text, metadata=meta)
        except Exception as exc:  # pragma: no cover
            elapsed = (time.perf_counter() - t0) * 1000.0
            verdict: Verdict = "deny" if pol.on_error == "deny" else "warn"
            dec = Decision(
                verdict=verdict,
                findings=[],
                reason=f"Middleware error ({type(exc).__name__}): {redact_secrets(str(exc), max_chars=200)}",
                policy_rule=f"on_error={pol.on_error}",
                mode=pol.mode,
                latency_ms=elapsed,
                metadata=meta,
            )

        self.last_output_decision = dec
        self._emit(dec, tool_name=name, phase="output", framework=fw, server_name=srv, metadata=meta)
        return dec

    def evaluate_retrieved(self, content: Any, *, source: str = "retrieved") -> Decision:
        """Inspect retrieved documents, always applying the untrusted-content rules."""
        from remmap._untrusted_content import analyze_content

        t0 = time.perf_counter()
        name = (source or "").strip() or "retrieved"
        srv = self.server_name
        target = f"{srv}:{name}" if srv else name
        meta: dict[str, Any] = {
            "tool": name, "server": srv, "framework": self.framework,
            "phase": "output", "source_kind": "retrieved_content",
        }
        try:
            findings = analyze_content(
                content, target=target, source_kind="retrieved_content",
                ignore_rules=self.policy.ignore_rules,
            )
            dec = self._build_decision(findings, t0=t0, excerpt="", metadata=meta)
        except Exception as exc:  # noqa: BLE001 - convert inspection failures into policy decisions
            dec = Decision(
                verdict="deny" if self.policy.is_enforce and self.policy.on_error == "deny" else "warn",
                findings=[],
                reason=f"Middleware error ({type(exc).__name__})",
                policy_rule=f"on_error={self.policy.on_error}",
                mode=self.policy.mode,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                metadata=meta,
            )
        if self.policy.sensitive_data_action == "mask":
            dec = self._sanitize_decision(dec)
        self.last_output_decision = dec
        self._emit(dec, tool_name=name, phase="output", framework=self.framework,
                   server_name=srv, metadata=meta)
        return dec

    @_response_execution
    def call(
        self,
        tool_name: str,
        func: Callable[..., Any],
        *args: Any,
        arguments: Any = None,
        server_name: str | None = None,
        framework: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Synchronously guard and execute a tool callable."""
        inspect_args = arguments if arguments is not None else _bind_arguments(func, args, kwargs)
        in_dec = self.evaluate_input(
            tool_name,
            inspect_args,
            server_name=server_name,
            framework=framework,
        )
        if in_dec.verdict == "deny":
            raise GuardViolation(in_dec, tool_name=tool_name, phase="input")

        if self.policy.sensitive_data_action == "mask" and "input" in self.policy.sensitive_data_directions:
            args, kwargs = self._masked_arguments(tool_name, func, args, kwargs, framework)
        if self.policy.response_actions is None:
            result = func(*args, **kwargs)
        else:
            from remmap.middleware.response_actions import controller
            ctl = controller(self)
            assert ctl is not None
            ctl.before_execution(tool_name, server_name, framework)
            try:
                result = func(*args, **kwargs)
            except Exception:
                ctl.execution_failure()
                raise
            if (framework or self.framework) == "mcp" and isinstance(result, dict) and result.get("isError") is True:
                ctl.execution_failure()

        out_dec = self.evaluate_output(
            tool_name,
            result,
            server_name=server_name,
            framework=framework,
        )
        if out_dec.verdict == "deny":
            raise GuardViolation(out_dec, tool_name=tool_name, phase="output")
        if self.policy.sensitive_data_action == "mask" and "output" in self.policy.sensitive_data_directions:
            return self._new_masker().mask(result)
        return result

    @_response_execution
    async def acall(
        self,
        tool_name: str,
        func: Callable[..., Any],
        *args: Any,
        arguments: Any = None,
        server_name: str | None = None,
        framework: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Asynchronously guard and execute an async or sync tool callable."""
        inspect_args = arguments if arguments is not None else _bind_arguments(func, args, kwargs)
        if self.policy.response_actions is not None and self._approval_hook is not None:
            from remmap.middleware.response_actions import evaluate_input_async
            in_dec = await evaluate_input_async(
                self, tool_name, inspect_args, server_name=server_name, framework=framework,
            )
        else:
            in_dec = self.evaluate_input(
                tool_name,
                inspect_args,
                server_name=server_name,
                framework=framework,
            )
        if in_dec.verdict == "deny":
            raise GuardViolation(in_dec, tool_name=tool_name, phase="input")

        if self.policy.sensitive_data_action == "mask" and "input" in self.policy.sensitive_data_directions:
            args, kwargs = self._masked_arguments(tool_name, func, args, kwargs, framework)
        if self.policy.response_actions is None:
            result = func(*args, **kwargs)
        else:
            from remmap.middleware.response_actions import controller
            ctl = controller(self)
            assert ctl is not None
            ctl.before_execution(tool_name, server_name, framework)
            try:
                result = func(*args, **kwargs)
            except Exception:
                ctl.execution_failure()
                raise
            if (framework or self.framework) == "mcp" and isinstance(result, dict) and result.get("isError") is True:
                ctl.execution_failure()
        if inspect.isawaitable(result):
            if self.policy.response_actions is None:
                result = await result
            else:
                from remmap.middleware.response_actions import controller
                ctl = controller(self)
                assert ctl is not None
                try:
                    result = await result
                except Exception:
                    ctl.execution_failure()
                    raise
                if (framework or self.framework) == "mcp" and isinstance(result, dict) and result.get("isError") is True:
                    ctl.execution_failure()

        out_dec = self.evaluate_output(
            tool_name,
            result,
            server_name=server_name,
            framework=framework,
        )
        if out_dec.verdict == "deny":
            raise GuardViolation(out_dec, tool_name=tool_name, phase="output")
        if self.policy.sensitive_data_action == "mask" and "output" in self.policy.sensitive_data_directions:
            return self._new_masker().mask(result)
        return result

    def wrap(
        self,
        func: F,
        *,
        name: str | None = None,
        server_name: str | None = None,
        framework: str | None = None,
    ) -> F:
        """Wrap a sync or async callable with input/output guardrails."""
        tool_name = name or getattr(func, "__name__", "tool")
        is_async = inspect.iscoroutinefunction(func) or (
            not inspect.isfunction(func) and inspect.iscoroutinefunction(getattr(func, '__call__', None))
        )

        if is_async:
            @functools.wraps(func)
            async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                return await self.acall(
                    tool_name,
                    func,
                    *args,
                    server_name=server_name,
                    framework=framework,
                    **kwargs,
                )

            setattr(_async_wrapper, '__remmap_guard__', self)
            return _async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            return self.call(
                tool_name,
                func,
                *args,
                server_name=server_name,
                framework=framework,
                **kwargs,
            )

        setattr(_sync_wrapper, '__remmap_guard__', self)
        return _sync_wrapper  # type: ignore[return-value]


@overload
def guard_tool(func: F) -> F: ...


@overload
def guard_tool(
    func: None = None,
    *,
    guard: ToolGuard | None = None,
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    name: str | None = None,
    server_name: str | None = None,
    sinks: list[AuditSink] | None = None,
    **policy_kwargs: Any,
) -> Callable[[F], F]: ...


def guard_tool(
    func: F | None = None,
    *,
    guard: ToolGuard | None = None,
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    name: str | None = None,
    server_name: str | None = None,
    sinks: list[AuditSink] | None = None,
    **policy_kwargs: Any,
) -> Any:
    """Generic sync + async decorator that wraps any Python tool with RemMap guardrails.

    Usage:
        @guard_tool
        def fetch(url: str) -> str: ...

        @guard_tool(mode='enforce', deny_tools=['shell_*'])
        async def run_query(sql: str) -> str: ...
    """
    active_guard = guard
    if active_guard is None:
        if policy is not None:
            resolved = _resolve_guard_policy(policy)
        elif policy_kwargs:
            resolved = GuardPolicy(**policy_kwargs)
        else:
            resolved = GuardPolicy()
        active_guard = ToolGuard(resolved, sinks=sinks, server_name=server_name)

    def _decorator(fn: F) -> F:
        return active_guard.wrap(fn, name=name, server_name=server_name)

    if func is not None:
        return _decorator(func)
    return _decorator
