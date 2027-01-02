"""Shared offline analysis of per-agent tool usage and recorded tool grants."""

from __future__ import annotations

import fnmatch
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.trace_intent import (
    _attrs,
    _calls,
    _declaration,
    _ids,
    _intent,
    _lower,
    _parse,
    _safe_name,
)

RULE = "TRC031"
_UNTRUSTED = {"assistant", "tool", "function"}
_MIDDLEWARE = "remmap.middleware.audit.v1"


def matches(tool: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(tool.strip().lower(), pattern.strip().lower())


def valid_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and len(value) <= 256
        and value.isprintable()
    )


def literal_tool(value: Any) -> bool:
    return valid_name(value) and not any(c in value for c in "*?[]:")


def _grant_list(value: Any) -> bool:
    return isinstance(value, list) and all(valid_name(item) for item in value)


def _agent(event: dict[str, Any], strict: bool) -> str | None:
    attrs = _attrs(event)
    values: list[Any] = [
        event.get("agent"),
        event.get("agent_name"),
        event.get("agent_id"),
        attrs.get("gen_ai.agent.name"),
        attrs.get("agent.name"),
        attrs.get("gen_ai.agent.id"),
        attrs.get("agent.id"),
    ]
    if event.get("schema") == _MIDDLEWARE and isinstance(event.get("metadata"), dict):
        meta = event["metadata"]
        values.extend([meta.get("agent"), meta.get("agent_name"), meta.get("agent_id")])
    found: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, dict):
            value = value.get("name", value.get("id"))
        if not valid_name(value):
            if strict:
                raise ValueError("invalid agent identifier")
            # Do not attribute an invalid identity to a parent or default agent.
            return ""
        if value not in found:
            found.append(value)
    if len(found) > 1:
        if strict:
            raise ValueError("conflicting agent identifiers")
        return ""
    return found[0] if found else None


def _grant(event: dict[str, Any], strict: bool) -> list[str] | None:
    dedicated = (
        event.get("type") == "tool_grants" or event.get("event") == "tool_grants"
    )
    declared, intent = _declaration(event)
    if not dedicated and "granted_tools" not in event and not declared:
        return None
    if _lower(event.get("role")) in _UNTRUSTED:
        return None
    if dedicated or "granted_tools" in event:
        value = event.get("tools") if dedicated else event.get("granted_tools")
        if not _grant_list(value):
            if strict:
                raise ValueError("tool grants must be a list of tool names or patterns")
            return None
        return list(value)
    parsed = _intent(intent)
    if parsed is not None and parsed.allowed_tools is not None:
        return sorted(parsed.allowed_tools)
    return None


def dedicated_grant(event: Any) -> bool:
    if not isinstance(event, dict):
        return False
    return (
        (event.get("type") == "tool_grants" or event.get("event") == "tool_grants")
        and _lower(event.get("role")) not in _UNTRUSTED
        and _grant_list(event.get("tools"))
    )


def has_tool_grants(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if dedicated_grant(obj):
        return True
    if (
        _lower(obj.get("role")) not in _UNTRUSTED
        and _grant_list(obj.get("granted_tools"))
        and any(isinstance(obj.get(key), list) for key in ("events", "spans", "resourceSpans"))
    ):
        return True
    for key in ("events", "spans"):
        items = obj.get(key)
        if isinstance(items, list) and any(
            dedicated_grant(item) for item in items[:50] if isinstance(item, dict)
        ):
            return True
    resources = obj.get("resourceSpans")
    if isinstance(resources, list):
        for resource in resources[:50]:
            if not isinstance(resource, dict):
                continue
            scopes = resource.get("scopeSpans")
            if isinstance(scopes, list):
                for scope in scopes[:50]:
                    if isinstance(scope, dict) and has_tool_grants(
                        {"spans": scope.get("spans")}
                    ):
                        return True
    return False


@dataclass
class Usage:
    calls: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    grants: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    unattributed: int = 0

    def add(self, other: Usage) -> None:
        for agent, calls in other.calls.items():
            self.calls[agent].update(calls)
        for agent, grants in other.grants.items():
            for pattern, line in grants.items():
                self.grants[agent].setdefault(pattern, line)
        self.unattributed += other.unattributed


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("invalid JSON constant")


def strict_json(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, json.JSONDecodeError):
            raise ValueError(f"invalid JSON at line {exc.lineno}") from None  # noqa: TRY004 - consistent input error
        if isinstance(exc, RecursionError):
            raise ValueError("JSON nesting is too deep") from None  # noqa: TRY004 - consistent input error
        raise


def validate_document(text: str, ext: str) -> None:
    if ext in (".jsonl", ".ndjson"):
        for line, raw in enumerate(text.splitlines(), 1):
            if raw.strip():
                try:
                    obj = strict_json(raw)
                except ValueError as exc:
                    raise ValueError(f"line {line}: {exc}") from None
                if not isinstance(obj, dict):
                    raise ValueError(f"line {line}: expected a JSON object")
        return
    obj = strict_json(text)

    def items(value: Any) -> list[dict[str, Any]]:
        if not isinstance(value, list) or not all(isinstance(i, dict) for i in value):
            raise ValueError("expected an array of event objects")
        return value

    if isinstance(obj, list):
        items(obj)
    elif isinstance(obj, dict):
        keys = [k for k in ("resourceSpans", "spans", "events") if k in obj]
        if len(keys) > 1:
            raise ValueError("ambiguous trace document contains multiple event arrays")
        if "resourceSpans" in obj:
            for resource in items(obj["resourceSpans"]):
                for scope in items(resource.get("scopeSpans")):
                    items(scope.get("spans"))
        elif keys:
            items(obj[keys[0]])
    else:
        raise ValueError("expected a JSON trace object or array")  # noqa: TRY004 - consistent input error


def _event_calls(event: dict[str, Any], strict: bool) -> list[Any]:
    if event.get("type") in ("tool_grants", "session_intent") or event.get("event") in (
        "tool_grants",
        "session_intent",
    ):
        return []
    if event.get("schema") == _MIDDLEWARE:
        phase = event.get("phase")
        if phase == "output":
            return []
        verdict = event.get("verdict")
        if verdict == "deny":
            return []
        # Audit-mode warnings record a policy violation or security finding.
        if verdict == "warn" and (event.get("policy_rule") or event.get("findings")):
            return []
        if strict and (
            phase != "input"
            or verdict not in ("allow", "warn")
            or not isinstance(event.get("tool_name"), str)
        ):
            raise ValueError("invalid middleware audit record")
    elif strict:
        from remmap.scanners.trace_intent import _skipped

        if not _skipped(event):
            nested = event.get("tool_calls")
            if nested is not None:
                if not isinstance(nested, list):
                    raise ValueError("tool_calls must be an array")
                for call in nested:
                    if not isinstance(call, dict):
                        raise ValueError("invalid nested tool call")  # noqa: TRY004 - consistent input error
                    if _skipped(call):
                        continue
                    fn = call.get("function") if "function" in call else call
                    if (
                        not isinstance(fn, dict)
                        or not isinstance(fn.get("name"), str)
                        or not fn.get("name")
                    ):
                        raise ValueError("invalid nested tool call name")

    calls = _calls(event)
    if strict and not calls:
        from remmap.scanners.trace_intent import _skipped

        if (
            (event.get("type") == "tool_call" or event.get("event") == "tool_call")
            and not _skipped(event)
            and not event.get("tool_calls")
        ):
            raise ValueError("tool call has no recognizable tool name")
    return calls


def analyze(
    text: str,
    ext: str,
    *,
    strict: bool = False,
    default_agent: str | None = None,
) -> Usage:
    if strict:
        validate_document(text, ext)
    container, events = _parse(text, ext)
    usage = Usage()
    root_agent = _agent(container, strict) if container is not None else None

    def span_key(event: dict[str, Any], value: Any) -> tuple[str, str] | None:
        if not isinstance(value, str) or not value:
            return None
        _, trace = _ids(event)
        return (trace or "", value)

    spans: dict[tuple[str, str], dict[str, Any] | None] = {}
    for _, event in events:
        key = span_key(event, event.get("spanId", event.get("span_id")))
        if key is not None:
            spans[key] = None if key in spans else event

    def resolve(event: dict[str, Any]) -> str | None:
        current: dict[str, Any] | None = event
        seen: set[int] = set()
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            agent = _agent(current, strict)
            if agent is not None:
                return agent
            parent = current.get("parentSpanId", current.get("parent_span_id"))
            key = span_key(current, parent)
            if key is None:
                break
            current = spans.get(key)
        else:
            if current is not None and strict:
                raise ValueError("cyclic span hierarchy")
        if root_agent is not None:
            return root_agent
        return default_agent

    if container is not None:
        grant = _grant(container, strict)
        if grant is not None:
            agent = resolve(container)
            if agent:
                usage.calls.setdefault(agent, Counter())
                usage.grants.setdefault(agent, {})
                for pattern in grant:
                    usage.grants[agent].setdefault(pattern, 1)
            elif strict and ("granted_tools" in container):
                raise ValueError("tool grant has no agent identifier")

    for line, event in events:
        try:
            relevant_grant = _grant(event, strict)
            calls = _event_calls(event, strict)
            if relevant_grant is None and not calls:
                continue
            agent = resolve(event)
            if relevant_grant is not None:
                if agent:
                    usage.calls.setdefault(agent, Counter())
                    usage.grants.setdefault(agent, {})
                    for pattern in relevant_grant:
                        usage.grants[agent].setdefault(pattern, line)
                elif strict and (
                    "granted_tools" in event
                    or event.get("type") == "tool_grants"
                    or event.get("event") == "tool_grants"
                ):
                    raise ValueError("tool grant has no agent identifier")

            for name, _args, _action, _extra in calls:
                if not agent:
                    usage.unattributed += 1
                    if strict:
                        raise ValueError(
                            "tool call has no agent identifier; record an agent or use --default-agent"
                        )
                    continue
                if strict and not literal_tool(name):
                    raise ValueError(
                        "tool name cannot be represented as an exact GuardPolicy entry"
                    )
                usage.calls[agent][name.lower()] += 1

        except ValueError as exc:
            if not strict:
                raise
            raise ValueError(f"line {line}: {exc}") from None

    return usage


def unused(grants: list[str] | dict[str, int], calls: Counter) -> list[str]:
    return [
        pattern
        for pattern in grants
        if not any(matches(tool, pattern) for tool, count in calls.items() if count)
    ]


def findings_for(
    usage: Usage,
    target: str,
    grants: dict[str, list[str]] | None = None,
) -> list[Finding]:
    out: list[Finding] = []
    source: dict[str, Any]
    if grants is None:
        source = usage.grants
    else:
        source = {
            agent: {pattern: 1 for pattern in patterns}
            for agent, patterns in grants.items()
        }
    for agent in sorted(source):
        missing = unused(source[agent], usage.calls.get(agent, Counter()))
        if not missing:
            continue
        line = min(source[agent][pattern] for pattern in missing)
        shown = ", ".join(_safe_name(pattern) for pattern in missing[:10])
        if len(missing) > 10:
            shown += f", and {len(missing) - 10} more"
        out.append(
            make_finding(
                RULE,
                target,
                f"Agent '{_safe_name(agent)}' is granted {len(missing)} tool "
                f"{'entry' if len(missing) == 1 else 'entries'} not used in the recorded traces: {shown}.",
                line=line,
                evidence=_safe_name(", ".join(missing)),
                metadata={
                    "agent": _safe_name(agent),
                    "unused_tools": [_safe_name(pattern) for pattern in missing],
                },
            )
        )
    return out


def tool_usage_findings(text: str, ext: str, target: str) -> list[Finding]:
    if not any(
        marker in text
        for marker in ("tool_grants", "granted_tools", "session_intent", "\\u")
    ):
        return []
    return findings_for(analyze(text, ext), target)
