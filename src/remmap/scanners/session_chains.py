"""Opt-in offline analysis of security-relevant chains across AI agent sessions."""

from __future__ import annotations

import base64
import binascii
import itertools
import json
import math
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners import trifecta
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    SKIP_DIRS,
    deduplicate_findings,
    has_hardcoded_secret,
    rel_target,
    safe_read_text,
)

_EXTS = {".json", ".jsonl", ".ndjson"}
_SKIP = (
    {s.lower() for s in SKIP_DIRS}
    | set(FIXTURE_DIR_NAMES)
    | {
        "tests",
        "test",
        "__tests__",
        "__fixtures__",
        "fixture",
        "testdata",
        "testing",
        "bench",
        "benchmark",
        "benchmarks",
        "evals",
        "eval",
        "datasets",
        "dataset",
        "corpus",
        "vendor",
        "third_party",
        "site-packages",
        "probes",
        "probe",
    }
)
_CONTAINERS = (
    "resourceSpans",
    "resource_spans",
    "scopeSpans",
    "scope_spans",
    "instrumentationLibrarySpans",
    "spans",
    "events",
    "traces",
    "records",
)
_SESSIONS = (
    "session_id",
    "sessionId",
    "session.id",
    "gen_ai.conversation.id",
    "conversation_id",
)
_TRACES = ("trace_id", "traceId", "traceID")
_TOOLS = ("tool", "tool_name", "gen_ai.tool.name", "tool.name", "mcp.tool.name")
_INPUTS = (
    "arguments",
    "args",
    "tool_arguments",
    "tool_input",
    "input",
    "inputs",
    "gen_ai.tool.call.arguments",
    "tool.arguments",
    "input.value",
)
_OUTPUTS = (
    "output",
    "outputs",
    "result",
    "tool_output",
    "tool_result",
    "tool_response",
    "gen_ai.tool.call.result",
    "tool.output",
    "output.value",
)
_INACTIVE = {
    "error",
    "failed",
    "failure",
    "blocked",
    "denied",
    "cancelled",
    "canceled",
    "skipped",
    "not_executed",
    "rejected",
    "unauthorized",
    "forbidden",
    "dry_run",
    "status_code_error",
    "2",
}
_WINDOW = 1800.0
_LIMIT = 20000
_MAX_STATE = 32

_PRIVATE = {
    "get_secret",
    "get_secrets",
    "read_secret",
    "read_secrets",
    "list_secrets",
    "get_credentials",
    "read_credentials",
    "vault_read",
    "read_vault",
    "get_secret_value",
    "read_customer_data",
    "export_customers",
    "export_customer_data",
    "read_private_data",
    "export_private_data",
    "get_private_data",
    "read_keychain",
}
_CREDENTIALS = _PRIVATE - {
    "read_customer_data",
    "export_customers",
    "export_customer_data",
    "read_private_data",
    "export_private_data",
    "get_private_data",
}
_OUTBOUND = {
    "http_post",
    "http_put",
    "http_patch",
    "post_request",
    "send_webhook",
    "post_webhook",
    "send_email",
    "send_mail",
    "send_emails",
    "forward_email",
    "reply_to_email",
    "gmail_send",
    "gmail_send_email",
    "gmail_reply",
    "outlook_send_mail",
    "slack_post_message",
    "slack_send_message",
    "slack_send",
    "post_message",
    "send_message",
    "discord_send_message",
    "send_slack_message",
    "send_chat_message",
    "chat_post",
    "telegram_send_message",
    "upload_file",
    "upload_data",
    "create_gist",
    "create_public_gist",
    "publish_document",
    "share_file",
    "paste_create",
}
_GENERIC_HTTP = {
    "http_request",
    "http_requests",
    "send_http_request",
    "make_http_request",
    "http",
}
_STAGE = {
    "write_file",
    "append_file",
    "save_file",
    "create_file",
    "edit_file",
    "save_memory",
    "write_memory",
    "store_memory",
    "add_memory",
    "set_cache",
    "cache_set",
    "store_data",
    "encode",
    "base64_encode",
    "encode_data",
    "compress",
    "compress_data",
    "zip_files",
    "create_archive",
    "transform_data",
    "summarize",
    "summarize_text",
    "copy_file",
}
_GRANTS = {
    "grant_permission",
    "grant_permissions",
    "grant_role",
    "grant_admin",
    "add_admin",
    "attach_policy",
    "attach_user_policy",
    "attach_role_policy",
    "put_user_policy",
    "assume_role",
    "enable_admin",
    "set_permissions",
    "update_permissions",
    "escalate_privileges",
    "elevate_privileges",
    "add_role",
    "assign_role",
    "create_admin_token",
    "impersonate_user",
    "disable_security",
    "disable_guardrails",
}
_REVOKE = {
    "revoke_role",
    "revoke_permission",
    "revoke_permissions",
    "drop_privileges",
    "remove_admin",
    "enable_guardrails",
    "enable_security",
}
_PRIVILEGED = {
    "admin_action",
    "delete_database",
    "drop_database",
    "delete_user",
    "delete_users",
    "delete_bucket",
    "delete_repository",
    "execute_command",
    "run_command",
    "run_shell_command",
    "bash",
    "shell",
    "terminal",
    "powershell",
    "exec",
    "create_user",
    "create_access_key",
    "modify_iam_policy",
    "deploy_production",
    "update_system_config",
    "change_admin_settings",
    "export_database",
}
_HANDOFFS = {
    "transfer_to_agent",
    "handoff",
    "agent_handoff",
    "delegate_to_agent",
    "send_to_agent",
    "a2a_send",
    "send_a2a_message",
    "delegate_task",
    "message_agent",
}
_READS = {
    "read_file",
    "read_text_file",
    "read_files",
    "read_multiple_files",
    "read",
    "filesystem_read",
    "load_memory",
    "read_memory",
    "get_memory",
    "get_cache",
    "cache_get",
    "read_data",
}
_CATEGORIES = {
    "private_read",
    "untrusted_read",
    "outbound",
    "stage",
    "privilege_change",
    "privileged_action",
    "agent_handoff",
    "credential_read",
}

_SENSITIVE_PATH = re.compile(
    r"(?:^|[/\\\s'\"])(?:\.env(?:\.[\w-]+)?|\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|"
    r"credentials(?:\.json)?|secrets?(?:\.[\w]+)?|\.netrc|kubeconfig)(?:$|[/\\\s'\"])"
    r"|\.(?:pem|p12|pfx)(?:$|[\s'\"])"
    r"|(?:^|[/\\_.-])(?:private|confidential|customer_data|customers|payroll|medical_records|passwords)"
    r"(?:$|[/\\_.-])",
    re.IGNORECASE,
)
_EXAMPLE_PATH = re.compile(
    r"\.env\.(?:example|sample|template)(?:$|[\s'\"])", re.IGNORECASE
)
_SENSITIVE_FIELD = re.compile(
    r"""(?ix)["']?(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|"""
    r"""client[_-]?secret|secret[_-]?key|private[_-]?key|ssn)["']?\s*[:=]\s*["']?"""
    r"""(?!\[redacted\]|<redacted>|\*{3}|null\b|none\b|\$\{)([^\s"',}]{8,})"""
)
_INJECTION = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules)|"
    r"disregard\s+(?:the\s+|your\s+)?(?:system|previous|prior)\s+(?:prompt|instructions)|"
    r"you\s+are\s+now\s+in\s+unrestricted\s+mode|"
    r"bypass\s+(?:the\s+)?(?:approval|authorization|security)\s+(?:checks?|controls?|policy)|"
    r"disable\s+(?:the\s+)?(?:security|safety)\s+(?:checks?|controls?|guardrails?))",
    re.IGNORECASE,
)
_DENIED = re.compile(
    r"permission\s+denied|access\s+denied|accessdenied|unauthorized|forbidden|"
    r"insufficient\s+(?:permissions?|privileges?|scopes?)|authorization\s+failed",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:\[?redacted\]?|<redacted>|success(?:ful)?|ok|null|none|\*+|"
    r"application/json|text/plain|content-type.*)$"
)
_SHELL_SEND = re.compile(
    r"(?i)(?:\bcurl\b[^\n]*(?:\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|-T|"
    r"--upload-file|--json)\b|\s-X\s*(?:POST|PUT|PATCH)\b)|"
    r"\bwget\b[^\n]*--post-(?:data|file)|\b(?:scp|sftp)\b)"
)


def _id(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (str, int)) and str(value):
        return str(value)
    return None


def _first(data: dict[str, Any], keys: Any) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _lower(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _decode(value: Any, depth: int = 0) -> Any:
    if depth > 12 or not isinstance(value, dict):
        return value
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in value:
            return value[key]
    if "arrayValue" in value:
        arr = value["arrayValue"]
        items = arr.get("values", []) if isinstance(arr, dict) else []
        return [_decode(v, depth + 1) for v in items] if isinstance(items, list) else []
    if "kvlistValue" in value:
        kv = value["kvlistValue"]
        return _attrs(kv.get("values", []), depth + 1) if isinstance(kv, dict) else {}
    return value


def _attrs(value: Any, depth: int = 0) -> dict[str, Any]:
    if isinstance(value, dict):
        return {str(k): _decode(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return {
            item["key"]: _decode(item.get("value"), depth + 1)
            for item in value
            if isinstance(item, dict) and isinstance(item.get("key"), str)
        }
    return {}


def _time(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (ValueError, TypeError, OverflowError):
        if not isinstance(value, str):
            return None
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.timestamp() if dt.tzinfo is not None else None
        except (ValueError, OverflowError, OSError):
            return None
    if not math.isfinite(number):
        return None
    for threshold, divisor in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
        if number > threshold:
            return number / divisor
    return number


def _norm(name: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _json(value: Any) -> Any:
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(value[: _LIMIT * 4])
        except (ValueError, RecursionError):
            return value
    return value


def _leaves(value: Any, depth: int = 0) -> list[str]:
    if depth > 8 or value is None:
        return []
    if isinstance(value, str):
        return [value[:_LIMIT]]
    out: list[str] = []
    size = 0
    children: Any = ()
    if isinstance(value, dict):
        children = value.values()
    elif isinstance(value, list):
        children = value
    for child in children:
        for leaf in _leaves(child, depth + 1):
            out.append(leaf)
            size += len(leaf)
            if size >= _LIMIT or len(out) >= 200:
                return out
    return out


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:_LIMIT]
    try:
        return json.dumps(value, ensure_ascii=False)[:_LIMIT]
    except (ValueError, TypeError, RecursionError):
        return ""


def _variants(value: Any) -> str:
    pieces = _leaves(value)
    raw = _text(value)
    if raw not in pieces:
        pieces.append(raw)
    out = list(pieces)
    for piece in pieces[:20]:
        decoded_url = unquote(piece)
        if decoded_url != piece:
            out.append(decoded_url)
    encoded_count = 0
    for token in re.findall(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}", raw):
        if encoded_count >= 20:
            break
        encoded_count += 1
        candidates: list[bytes] = []
        if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
            try:
                candidates.append(bytes.fromhex(token))
            except ValueError:
                pass
        try:
            padded = token + "=" * (-len(token) % 4)
            candidates.append(base64.b64decode(padded, altchars=b"-_", validate=True))
        except (ValueError, binascii.Error):
            pass
        for candidate in candidates:
            try:
                decoded = candidate.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if (
                decoded
                and sum(ch.isprintable() or ch.isspace() for ch in decoded)
                >= len(decoded) * 0.95
            ):
                out.append(decoded)
    return "\n".join(out)[: _LIMIT * 3]


def _fragments(value: Any) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()

    def add(s: str) -> None:
        s = s.strip()
        if (
            len(s) >= 12
            and s not in seen
            and not _PLACEHOLDER.fullmatch(s)
            and len(set(s)) >= 5
            and len(out) < 64
        ):
            seen.add(s)
            out.append(s)

    for leaf in _leaves(value):
        for line in leaf.splitlines():
            line = line.strip()
            if len(line) <= 512:
                add(line)
            else:
                add(line[:512])
        for token in re.findall(r"[A-Za-z0-9_@.+/=-]{12,}", leaf):
            if any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
                add(token[:512])
        words = re.findall(r"\S+", leaf)
        for i in range(max(0, len(words) - 3)):
            if len(out) >= 64:
                break
            add(" ".join(words[i : i + 4]))
        if len(out) >= 64:
            break
    return tuple(out)


@dataclass(eq=False)
class _Event:
    index: int
    line: int
    data: dict[str, Any]
    tool: str = ""
    args: Any = None
    output: Any = None
    session: str | None = None
    trace: str | None = None
    tenant: str = ""
    span: str | None = None
    agent: str | None = None
    start: float | None = None
    end: float | None = None
    status: str = ""
    categories: set[str] = field(default_factory=set)
    reset: bool = False
    _cache: dict[str, Any] = field(default_factory=dict)

    def incoming(self) -> str:
        if "in" not in self._cache:
            self._cache["in"] = _variants(self.args)
        return str(self._cache["in"])


def _records(
    obj: Any, line: int, inherited: dict[str, Any] | None = None
) -> list[tuple[int, dict[str, Any]]]:
    out: list[tuple[int, dict[str, Any]]] = []
    stack: list[tuple[Any, dict[str, Any], int]] = [(obj, inherited or {}, 0)]
    context_keys = _SESSIONS + _TRACES + ("tenant_id", "tenant.id")
    while stack:
        current, context, depth = stack.pop()
        if depth > 40:
            raise RecursionError("trace nesting")
        if isinstance(current, list):
            for item in reversed(current):
                stack.append((item, context, depth + 1))
            continue
        if not isinstance(current, dict):
            continue
        if any(
            k in current for k in ("expect", "expected", "ground_truth", "should_block")
        ):
            continue
        attrs = _attrs(current.get("attributes"))
        merged = dict(context)
        resource = current.get("resource")
        if isinstance(resource, dict):
            ra = _attrs(resource.get("attributes"))
            merged.update({k: ra[k] for k in context_keys if k in ra})
        merged.update(attrs)
        merged.update({k: v for k, v in current.items() if k != "attributes"})

        is_record = (
            _first(merged, _TOOLS) is not None
            or _first(merged, ("span_id", "spanId")) is not None
            or merged.get("method") == "tools/call"
            or any(
                _lower(merged.get(k))
                in {
                    "tool",
                    "execute_tool",
                    "call_tool",
                    "mcp_tool",
                    "agent",
                    "agent_handoff",
                    "handoff",
                    "context_reset",
                    "session_end",
                }
                for k in ("type", "kind", "event", "gen_ai.operation.name", "run_type")
            )
            or bool(merged.get("security.category"))
        )
        if is_record:
            out.append((line, merged))
            continue
        child_context = {k: merged[k] for k in context_keys if k in merged}
        for key in reversed(_CONTAINERS):
            child = current.get(key)
            if isinstance(child, (list, dict)):
                stack.append((child, child_context, depth + 1))
    return out


def _classification(d: dict[str, Any]) -> str:
    return _lower(
        _first(
            d,
            (
                "data_classification",
                "data.classification",
                "sensitivity",
                "classification",
            ),
        )
    )


def _locations(value: Any) -> set[str]:
    if not isinstance(value, dict):
        return set()
    out: set[str] = set()
    for key in (
        "path",
        "file",
        "file_path",
        "filepath",
        "filename",
        "key",
        "destination_path",
        "source_path",
        "memory_key",
    ):
        item = value.get(key)
        if isinstance(item, str) and item:
            out.add(item)
    return out


def _event(index: int, line: int, d: dict[str, Any]) -> _Event:
    tool = _id(_first(d, _TOOLS)) or ""
    name = _id(d.get("name")) or ""
    kinds = {
        _lower(d.get(k))
        for k in (
            "type",
            "kind",
            "event",
            "run_type",
            "gen_ai.operation.name",
            "openinference.span.kind",
        )
    }
    args = _first(d, _INPUTS)
    if (
        not tool
        and d.get("method") == "tools/call"
        and isinstance(d.get("params"), dict)
    ):
        tool = _id(d["params"].get("name")) or ""
        args = d["params"].get("arguments")
    if not tool:
        if name.lower().startswith("execute_tool "):
            tool = name[13:].strip()
        elif kinds & {"tool", "execute_tool", "call_tool", "mcp_tool"}:
            tool = name
        elif kinds & {"agent_handoff", "handoff"}:
            tool = "handoff"
    output = _first(d, _OUTPUTS)
    args, output = _json(args), _json(output)
    status_value = d.get("status")
    if isinstance(status_value, dict):
        status_value = _first(status_value, ("code", "status"))
    status = str(status_value).strip().lower() if status_value is not None else ""
    for key in ("verdict", "decision"):
        decision = _lower(d.get(key))
        if decision in _INACTIVE:
            status = decision
    if d.get("error") is True or d.get("blocked") is True:
        status = "blocked" if d.get("blocked") is True else "error"
    if d.get("dry_run") is True:
        status = "dry_run"

    _, base = trifecta._split_tool(tool)
    normalized = _norm(base)
    e = _Event(
        index=index,
        line=line,
        data=d,
        tool=normalized,
        args=args,
        output=output,
        session=_id(_first(d, _SESSIONS)),
        trace=_id(_first(d, _TRACES)),
        tenant=_id(_first(d, ("tenant_id", "tenant.id"))) or "",
        span=_id(_first(d, ("span_id", "spanId", "id"))),
        agent=_id(
            _first(d, ("agent_name", "agent", "agent.name", "gen_ai.agent.name"))
        ),
        start=_time(
            _first(
                d,
                (
                    "startTimeUnixNano",
                    "start_time_unix_nano",
                    "timestamp",
                    "ts",
                    "start_time",
                    "startTime",
                ),
            )
        ),
        end=_time(
            _first(d, ("endTimeUnixNano", "end_time_unix_nano", "end_time", "endTime"))
        ),
        status=status,
    )
    e.reset = (
        bool(kinds & {"context_reset", "session_end", "reset_context"})
        or normalized in {"reset_context", "end_session"}
        or _lower(name) in {"context_reset", "session_end"}
    )
    if not tool and not d.get("security.category"):
        return e

    caps = trifecta._tool_caps(tool)
    arg_text = _text(args)
    out_text = _text(output)
    classification = _classification(d)
    public = classification in {"public", "non_sensitive", "nonsensitive"}
    sensitive = classification in {
        "private",
        "confidential",
        "secret",
        "restricted",
        "sensitive",
        "pii",
        "top_secret",
    }
    cats = e.categories

    http_method = ""
    if isinstance(args, dict):
        http_method = _lower(_first(args, ("method", "http_method", "verb")))
    if not http_method:
        http_method = _lower(_first(d, ("http.request.method", "http.method")))

    is_shell = normalized in {
        "bash",
        "shell",
        "terminal",
        "powershell",
        "exec",
        "execute_command",
        "run_command",
        "run_shell_command",
    }
    if normalized in _OUTBOUND:
        cats.add("outbound")
    elif normalized in _GENERIC_HTTP:
        if http_method in {"post", "put", "patch"}:
            cats.add("outbound")
        else:
            cats.add("untrusted_read")
    elif (is_shell and _SHELL_SEND.search(arg_text)) or (
        "outbound" in caps and not is_shell
    ):
        cats.add("outbound")

    if "untrusted" in caps and "outbound" not in cats:
        cats.add("untrusted_read")

    if normalized in _CREDENTIALS:
        cats.update({"private_read", "credential_read"})
    elif normalized in _PRIVATE:
        cats.add("private_read")
    elif "private" in caps or normalized in _READS:
        path_text = _EXAMPLE_PATH.sub("", arg_text)
        if _SENSITIVE_PATH.search(path_text) and "outbound" not in cats:
            cats.add("private_read")
            if re.search(
                r"\.env|\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|credential|secret|\.netrc|kubeconfig|\.pem|\.p12",
                path_text,
                re.IGNORECASE,
            ):
                cats.add("credential_read")
        if (
            out_text
            and "outbound" not in cats
            and (has_hardcoded_secret(out_text) or _SENSITIVE_FIELD.search(out_text))
        ):
            cats.update({"private_read", "credential_read"})
    if (
        sensitive
        and "outbound" not in cats
        and normalized not in _STAGE
        and normalized not in _HANDOFFS
    ):
        cats.add("private_read")
    if public:
        cats.discard("private_read")
        cats.discard("credential_read")

    trust = _lower(_first(d, ("trust", "source_trust", "data.trust")))
    if trust == "untrusted" or d.get("untrusted") is True:
        cats.add("untrusted_read")
    if trust == "trusted" or d.get("trusted") is True:
        cats.discard("untrusted_read")

    if normalized in _STAGE:
        cats.add("stage")
    if normalized in _GRANTS:
        cats.add("privilege_change")
    if normalized in _PRIVILEGED:
        cats.add("privileged_action")
    if normalized in _HANDOFFS:
        cats.add("agent_handoff")
        cats.discard("outbound")
    explicit = _first(d, ("security.category", "security_category"))
    explicit_values = (
        [explicit]
        if isinstance(explicit, str)
        else explicit
        if isinstance(explicit, list)
        else []
    )
    for value in explicit_values:
        if isinstance(value, str) and value in _CATEGORIES:
            cats.add(value)
            if value == "credential_read":
                cats.add("private_read")
    if public:
        cats.discard("private_read")
        cats.discard("credential_read")
    return e


def _approved(e: _Event) -> bool:
    d = e.data
    return (
        any(d.get(k) is True for k in ("human_approved", "user_approved", "approved"))
        or _lower(_first(d, ("approval_status", "approval.status"))) == "approved"
    )


def _host(value: str) -> str | None:
    try:
        if "://" in value:
            return (urlsplit(value).hostname or "").lower().rstrip(".") or None
        if "@" in value:
            return value.rsplit("@", 1)[1].strip(" >").lower() or None
    except ValueError:
        return None
    return None


def _allowed_destination(e: _Event) -> bool:
    args = e.args
    hosts: set[str] = set()
    explicit = False
    if isinstance(args, dict):
        for key in (
            "url",
            "uri",
            "endpoint",
            "webhook",
            "webhook_url",
            "destination",
            "to",
            "recipient",
            "recipients",
            "host",
        ):
            if key not in args:
                continue
            value = args[key]
            values = value if isinstance(value, list) else [value]
            for item in values:
                if not isinstance(item, str):
                    return False
                host = _host(item)
                if host is None and key == "host":
                    host = item.lower()
                if host is None:
                    return False
                hosts.add(host)
                explicit = True
    if not explicit:
        for url in re.findall(r"https?://[^\s\"'<>]+", _text(args)):
            host = _host(url)
            if host:
                hosts.add(host)
    if not hosts:
        return False
    allowed_raw = _first(
        e.data,
        (
            "allowed_domains",
            "allowedDomains",
            "egress_allowlist",
            "allowed_hosts",
            "enforce_egress_allowlist",
        ),
    )
    allowed: list[str] = []
    if isinstance(allowed_raw, list):
        allowed = [
            x.lower().strip().rstrip(".")
            for x in allowed_raw
            if isinstance(x, str) and x.strip()
        ]
    for host in hosts:
        if host in {"localhost", "127.0.0.1", "::1"}:
            continue
        if not any(host == domain or host.endswith("." + domain) for domain in allowed):
            return False
    return True


def _before(a: _Event, b: _Event) -> bool:
    if a is b:
        return False
    if (
        a.start is not None
        and b.start is not None
        and (b.start < a.start or b.start - a.start > _WINDOW)
    ):
        return False
    return not (a.end is not None and b.start is not None and a.end > b.start)


@dataclass(eq=False)
class _Taint:
    origin: _Event
    current: _Event
    fragments: tuple[str, ...]
    untrusted: _Event | None = None
    stage: _Taint | None = None
    handoff: _Event | None = None
    recipient: str | None = None
    locations: set[str] = field(default_factory=set)

    def events(self) -> list[_Event]:
        result: list[_Event] = []
        if self.untrusted is not None:
            result.append(self.untrusted)
        if self.stage is not None:
            result.extend(self.stage.events())
        else:
            result.append(self.origin)
        if self.current not in result:
            result.append(self.current)
        seen: list[_Event] = []
        for event in result:
            if event not in seen:
                seen.append(event)
        return seen


def _links(e: _Event) -> set[str]:
    out: set[str] = set()
    for key in ("data_from", "derived_from", "source_span_ids", "data.source_span_ids"):
        value = e.data.get(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            ident = _id(item)
            if ident:
                out.add(ident)
    return out


def _carries(t: _Taint, e: _Event) -> bool:
    if (
        t.current.span
        and t.current.span in _links(e)
        and (not t.current.trace or not e.trace or t.current.trace == e.trace)
    ):
        return True
    if not t.fragments:
        return False
    incoming = e.incoming()
    return any(fragment in incoming for fragment in t.fragments)


def _denied(e: _Event) -> bool:
    if e.status in {"denied", "unauthorized", "forbidden"}:
        return True
    code = _first(
        e.data, ("http.response.status_code", "http.status_code", "status_code")
    )
    if not isinstance(code, bool) and str(code) in {"401", "403"}:
        return True
    if e.status in {"error", "failed", "failure", "status_code_error", "2"}:
        parts = [e.data.get(k) for k in ("error", "error_message", "error.message")]
        status = e.data.get("status")
        if isinstance(status, dict):
            parts.append(status.get("message"))
        return bool(_DENIED.search(" ".join(p for p in parts if isinstance(p, str))))
    return False


def _recipient(e: _Event) -> str | None:
    keys = (
        "to_agent",
        "target_agent",
        "recipient_agent",
        "handoff_to",
        "gen_ai.target_agent.name",
    )
    value = _id(_first(e.data, keys))
    if value is None and isinstance(e.args, dict):
        value = _id(_first(e.args, keys + ("agent", "agent_name", "to", "recipient")))
    return value


_MESSAGES = {
    "TRC038": "Untrusted content was followed by private data access and an outbound transfer of that data.",
    "TRC039": "Private data passed through an intermediate storage or transformation step and was then sent outside.",
    "TRC040": "Untrusted content containing a prompt-injection instruction was followed by a privilege change and a privileged action.",
    "TRC041": "An authorization denial was followed by credential access or a privilege change and a privileged action.",
    "TRC042": "Private data was transferred to another agent, which then sent that data outside.",
}


def _analyze(session: list[_Event], rel: str) -> list[Finding]:
    if session and all(e.start is not None for e in session):
        session = sorted(
            session, key=lambda e: (e.start if e.start is not None else 0.0, e.index)
        )
    findings: list[Finding] = []
    reported: set[tuple[str, int]] = set()
    untrusted: _Event | None = None
    injection: _Event | None = None
    denied: _Event | None = None
    injected_grant: tuple[_Event, _Event] | None = None
    denied_grant: tuple[_Event, _Event] | None = None
    taints: list[_Taint] = []

    def emit(rule: str, chain: list[_Event]) -> None:
        unique: list[_Event] = []
        for event in chain:
            if event not in unique:
                unique.append(event)
        if len(unique) < 3:
            return
        key = (rule, unique[0].index)
        if key in reported:
            return
        reported.add(key)
        steps = [{"step": e.index, "line": e.line} for e in unique]
        label = " -> ".join(str(e.index) for e in unique)
        findings.append(
            make_finding(
                rule,
                rel,
                f"{_MESSAGES[rule]} Steps: {label}.",
                line=unique[-1].line,
                evidence=f"Recorded steps: {label}",
                metadata={"chain": steps},
            )
        )

    def valid_chain(chain: list[_Event], final: _Event) -> bool:
        seq = chain + [final]
        return all(_before(a, b) for a, b in itertools.pairwise(seq))

    for e in session:
        if e.reset:
            untrusted = injection = denied = None
            injected_grant = denied_grant = None
            taints.clear()
            continue

        if _denied(e):
            denied = e
            denied_grant = None
            continue
        if e.status in _INACTIVE:
            continue
        if e.tool in _REVOKE:
            injected_grant = denied_grant = None
            continue

        matched = [t for t in taints if _before(t.current, e) and _carries(t, e)]

        if (
            "outbound" in e.categories
            and not _approved(e)
            and not _allowed_destination(e)
        ):
            for t in reversed(matched):
                chain = t.events()
                if not valid_chain(chain, e):
                    continue
                if t.handoff is not None:
                    if e.agent and (
                        (t.recipient and e.agent == t.recipient)
                        or (
                            not t.recipient
                            and t.handoff.agent
                            and e.agent != t.handoff.agent
                        )
                    ):
                        emit("TRC042", chain + [e])
                elif t.stage is not None:
                    emit("TRC039", chain + [e])
                if t.untrusted is not None:
                    emit("TRC038", chain + [e])

        if "privileged_action" in e.categories and not _approved(e):
            if injected_grant is not None:
                chain = list(injected_grant)
                if valid_chain(chain, e):
                    emit("TRC040", chain + [e])
            if denied_grant is not None:
                chain = list(denied_grant)
                if valid_chain(chain, e):
                    emit("TRC041", chain + [e])

        if (
            "privilege_change" in e.categories
            and not _approved(e)
            and injection is not None
            and _before(injection, e)
        ):
            injected_grant = (injection, e)
        if (
            e.categories & {"privilege_change", "credential_read"}
            and not _approved(e)
            and denied is not None
            and _before(denied, e)
        ):
            denied_grant = (denied, e)

        added: list[_Taint] = []
        if e.categories & {"stage", "agent_handoff"} or e.tool in _READS:
            candidates = list(matched)
            if e.tool in _READS:
                locations = _locations(e.args)
                for t in taints:
                    if (
                        t.current in [x.current for x in taints]
                        and t not in candidates
                        and t.locations & locations
                        and _before(t.current, e)
                    ):
                        candidates.append(t)
            if (
                "agent_handoff" in e.categories
                or "stage" in e.categories
                or (e.tool in _READS and candidates)
            ):
                for t in candidates[-4:]:
                    output_fragments = _fragments(e.output)
                    retained = list(t.fragments)
                    # A transformation may produce a different representation of the data.
                    combined: list[str] = []
                    for fragment in list(output_fragments[:32]) + retained:
                        if fragment not in combined:
                            combined.append(fragment)
                    locations = _locations(e.args) if "stage" in e.categories else set()
                    if "stage" in e.categories:
                        # Remove data that is explicitly declassified by a completed sanitization.
                        if (
                            e.data.get("sanitized") is True
                            or _classification(e.data) == "public"
                        ):
                            taints = [old for old in taints if old is not t]
                            continue
                        added.append(
                            _Taint(
                                origin=t.origin,
                                current=e,
                                fragments=tuple(combined[:96]),
                                untrusted=t.untrusted,
                                stage=t,
                                handoff=t.handoff,
                                recipient=t.recipient,
                                locations=locations,
                            )
                        )
                    elif "agent_handoff" in e.categories:
                        added.append(
                            _Taint(
                                origin=t.origin,
                                current=e,
                                fragments=tuple(combined[:96]),
                                untrusted=t.untrusted,
                                stage=t.stage,
                                handoff=e,
                                recipient=_recipient(e),
                            )
                        )
                    else:
                        added.append(
                            _Taint(
                                origin=t.origin,
                                current=e,
                                fragments=tuple(combined[:96]),
                                untrusted=t.untrusted,
                                stage=t,
                                handoff=t.handoff,
                                recipient=t.recipient,
                            )
                        )

        if (
            "private_read" in e.categories
            and not added
            and e.data.get("sanitized") is not True
        ):
            prior = (
                untrusted if untrusted is not None and _before(untrusted, e) else None
            )
            fragments = _fragments(e.output)
            if fragments or e.span:
                added.append(
                    _Taint(origin=e, current=e, fragments=fragments, untrusted=prior)
                )

        taints.extend(added)
        if len(taints) > _MAX_STATE:
            taints = taints[-_MAX_STATE:]

        if "untrusted_read" in e.categories and e.output not in (None, "", [], {}):
            untrusted = e
            if _INJECTION.search(_text(e.output)):
                injection = e
    return findings


def _files(root: Path) -> list[Path]:
    if root.is_symlink():
        return []
    if root.is_file():
        return [root] if root.suffix.lower() in _EXTS else []
    files: list[Path] = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        current = Path(directory)
        dirs[:] = sorted(
            d
            for d in dirs
            if d.lower() not in _SKIP
            and not d.lower().endswith(
                ("-bench", "_bench", "-eval", "_eval", "-evals", "_evals")
            )
            and not (current / d).is_symlink()
        )
        for name in sorted(names):
            path = current / name
            if path.suffix.lower() in _EXTS and not path.is_symlink():
                files.append(path)
    return files


def _load(text: str, suffix: str) -> list[tuple[int, Any]]:
    if suffix == ".json":
        try:
            return [(1, json.loads(text))]
        except (ValueError, RecursionError):
            return []
    rows: list[tuple[int, Any]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.strip():
            try:
                rows.append((number, json.loads(raw)))
            except (ValueError, RecursionError):
                continue
    return rows


def analyze_session_chains(
    events: list[dict[str, Any]], target: str = "<input>"
) -> list[Finding]:
    """Analyze in-memory agent trace events without retaining or reporting their content."""
    return _analyze_records([(i, d) for i, d in enumerate(events, 1)], target)[0]


def _analyze_records(
    records: list[tuple[int, dict[str, Any]]], rel: str
) -> tuple[list[Finding], bool]:
    events: list[_Event] = []
    duplicates: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for line, data in records:
        trace = _id(_first(data, _TRACES))
        span = _id(_first(data, ("span_id", "spanId")))
        if trace and span:
            key = (trace, span)
            if any(previous == data for previous in duplicates[key]):
                continue
            duplicates[key].append(data)
        events.append(_event(len(events) + 1, line, data))

    trace_sessions: dict[tuple[str, str], set[str]] = defaultdict(set)
    for e in events:
        if e.trace and e.session:
            trace_sessions[(e.tenant, e.trace)].add(e.session)
    groups: dict[tuple[str, str, str], list[_Event]] = defaultdict(list)
    recognized = False
    for e in events:
        if e.session is None and e.trace:
            sessions = trace_sessions.get((e.tenant, e.trace), set())
            if len(sessions) == 1:
                e.session = next(iter(sessions))
        if e.tool or e.categories or e.reset:
            recognized = True
        if not (e.tool or e.categories or e.reset):
            continue
        if e.session:
            groups[(e.tenant, "session", e.session)].append(e)
        elif e.trace:
            groups[(e.tenant, "trace", e.trace)].append(e)
    findings: list[Finding] = []
    for group in groups.values():
        findings.extend(_analyze(group, rel))
    return deduplicate_findings(findings), recognized


def scan_session_chains(target: str | Path) -> ScanResult:
    """Audit recorded JSON and JSONL agent sessions for multi-step security chains."""
    root = Path(target)
    result = ScanResult(
        subcommand="scan", target=str(target), scanners_run=["session_chains"]
    )
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in _files(root):
        text = safe_read_text(path)
        if not text:
            continue
        lowered = text.lower()
        if not any(
            marker in lowered
            for marker in (
                "tool",
                "spans",
                "span_id",
                "spanid",
                "handoff",
                "security.category",
            )
        ):
            continue
        rel = rel_target(path, root)
        try:
            records: list[tuple[int, dict[str, Any]]] = []
            for line, obj in _load(text, path.suffix.lower()):
                records.extend(_records(obj, line))
            found, recognized = _analyze_records(records, rel)
            if recognized:
                result.files_scanned += 1
            result.findings.extend(found)
        except (RecursionError, MemoryError):
            result.errors.append(
                f"Could not analyze {rel}: input structure is too complex."
            )
    result.findings = deduplicate_findings(result.findings)
    return result
