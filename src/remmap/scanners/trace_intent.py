"""Offline checks of agent tool calls against explicitly recorded session intent."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from remmap.models import Finding
from remmap.rules import make_finding

TOOL_SCOPE = "TRC027"
READ_ONLY = "TRC028"
DOMAIN_SCOPE = "TRC029"

_MUTATIONS = {
    "write", "delete", "update", "insert", "remove", "drop", "truncate",
    "patch", "upload", "upsert", "destroy", "overwrite", "save", "create", "send",
}
_READ_ACTIONS = {"read", "list", "get", "search", "query", "fetch", "none"}
_RESULT_TYPES = {"tool_result", "tool_output", "tool_response", "function_result"}
_METADATA_TYPES = {
    "tool_definition", "tool_definitions", "tools_list", "tool_list",
    "tools/list", "tool_catalog", "list_tools",
}
_NOT_EXECUTED = {"blocked", "denied", "cancelled", "canceled", "skipped", "not_executed", "rejected"}
_URL_KEYS = ("url", "uri", "endpoint", "destination_url", "target_url", "webhook_url")
_HTTP_TOOLS = {"http", "https", "fetch", "request", "curl", "api", "url", "web"}
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

Key = tuple[str, str]


@dataclass(frozen=True)
class Intent:
    allowed_tools: frozenset[str] | None = None
    mode: str | None = None
    allowed_domains: tuple[str, ...] | None = None


def _lower(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _attrs(event: dict[str, Any]) -> dict[str, Any]:
    raw = event.get("attributes")
    if isinstance(raw, dict):
        return raw
    out: dict[str, Any] = {}
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict) or not isinstance(item.get("key"), str):
                continue
            value = item.get("value")
            if isinstance(value, dict):
                for kind in ("stringValue", "boolValue", "intValue"):
                    if kind in value:
                        out[item["key"]] = value[kind]
                        break
            else:
                out[item["key"]] = value
    return out


def _host(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    host = value[:-1] if value.endswith(".") else value
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        if ":" not in host:
            return None
        host = host.lower()
    if not host or len(host) > 253:
        return None
    if ":" in host:
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None
    if all(_HOST_LABEL.fullmatch(label) for label in host.split(".")):
        return host
    return None


def _domain_pattern(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if value.startswith("*."):
        suffix = _host(value[2:])
        if suffix and "." in suffix and ":" not in suffix:
            return "*." + suffix
        return None
    return _host(value)


def _intent(value: Any) -> Intent | None:
    if not isinstance(value, dict):
        return None
    tools = None
    raw_tools = value.get("allowed_tools")
    if isinstance(raw_tools, list) and all(isinstance(t, str) and t for t in raw_tools):
        tools = frozenset(raw_tools)
    mode = value.get("mode")
    if mode not in ("read-only", "read-write"):
        mode = None
    domains = None
    raw_domains = value.get("allowed_domains")
    if isinstance(raw_domains, list):
        parsed = [_domain_pattern(d) for d in raw_domains]
        if all(d is not None for d in parsed):
            domains = tuple(d for d in parsed if d is not None)
    natural = _natural_intent(value.get("user_request"))
    if natural is not None:
        if "allowed_tools" not in value:
            tools = natural.allowed_tools
        if "mode" not in value:
            mode = natural.mode
        if "allowed_domains" not in value:
            domains = natural.allowed_domains
    if tools is None and mode is None and domains is None:
        return None
    return Intent(tools, mode, domains)


def _parse(text: str, ext: str) -> tuple[dict[str, Any] | None, list[tuple[int, dict[str, Any]]]]:
    events: list[tuple[int, dict[str, Any]]] = []
    if ext in (".jsonl", ".ndjson"):
        for line, raw in enumerate(text.splitlines(), 1):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict):
                events.append((line, obj))
        return None, events
    if ext != ".json":
        return None, events
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None, events
    container: dict[str, Any] | None = None
    items: Any = []
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        if isinstance(obj.get("resourceSpans"), list):
            container = obj
            flat: list[Any] = []
            for resource in obj["resourceSpans"]:
                if not isinstance(resource, dict):
                    continue
                scopes = resource.get("scopeSpans")
                if not isinstance(scopes, list):
                    continue
                for scope in scopes:
                    if isinstance(scope, dict) and isinstance(scope.get("spans"), list):
                        flat.extend(scope["spans"])
            items = flat
        elif isinstance(obj.get("spans"), list):
            container, items = obj, obj["spans"]
        elif isinstance(obj.get("events"), list):
            container, items = obj, obj["events"]
        else:
            items = [obj]
    events = [(1, item) for item in items if isinstance(item, dict)]
    if container is not None and isinstance(container.get("resourceSpans"), list) and events:
        starts: list[int] = []
        for _, event in events:
            start = event.get("startTimeUnixNano")
            if isinstance(start, bool):
                break
            if isinstance(start, int) and start >= 0:
                starts.append(start)
            elif isinstance(start, str) and start.isascii() and start.isdigit() and len(start) <= 30:
                starts.append(int(start))
            else:
                break
        if len(starts) == len(events):
            events = [events[i] for i in sorted(range(len(events)), key=lambda i: starts[i])]
    return container, events


def _identifier(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _ids(event: dict[str, Any]) -> tuple[str | None, str | None]:
    attrs = _attrs(event)
    session = None
    for value in (event.get("session_id"), event.get("sessionId"), attrs.get("session.id")):
        session = _identifier(value)
        if session is not None:
            break
    trace = None
    for value in (event.get("trace_id"), event.get("traceId")):
        trace = _identifier(value)
        if trace is not None:
            break
    return session, trace


def _skipped(event: dict[str, Any]) -> bool:
    return (
        _lower(event.get("status")) in _NOT_EXECUTED
        or event.get("dry_run") is True
        or _attrs(event).get("remmap.tool.status") in ("blocked", "denied", "cancelled", "canceled", "skipped")
    )


def _arguments(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _calls(event: dict[str, Any]) -> list[tuple[str, dict[str, Any], Any, list[Any]]]:
    role = _lower(event.get("role"))
    if role in ("tool", "function") or _skipped(event):
        return []
    for field in ("type", "event", "event_type"):
        if _lower(event.get(field)) in _RESULT_TYPES or _lower(event.get(field)) in _METADATA_TYPES:
            return []
    metadata_attrs = _attrs(event)
    for field in ("event.type", "event.name", "remmap.event.type"):
        if _lower(metadata_attrs.get(field)) in _METADATA_TYPES:
            return []
    calls: list[tuple[str, dict[str, Any], Any, list[Any]]] = []
    nested = event.get("tool_calls")
    if isinstance(nested, list) and nested:
        for call in nested:
            if not isinstance(call, dict) or _skipped(call):
                continue
            fn = call.get("function") if isinstance(call.get("function"), dict) else call
            name = fn.get("name")
            if isinstance(name, str) and name:
                action = call.get("action_type", event.get("action_type"))
                calls.append((name, _arguments(fn.get("arguments", fn.get("input"))), action, []))
        return calls
    attrs = _attrs(event)
    name = None
    for value in (event.get("tool"), event.get("tool_name"), attrs.get("gen_ai.tool.name"), attrs.get("tool.name")):
        if isinstance(value, str) and value:
            name = value
            break
    if name is None:
        return []
    args: dict[str, Any] = {}
    for value in (
        event.get("arguments"), event.get("input"), event.get("args"),
        attrs.get("gen_ai.tool.call.arguments"),
    ):
        candidate = _arguments(value)
        if candidate:
            args = candidate
            break
    extra = [attrs[k] for k in ("url.full", "http.url") if isinstance(attrs.get(k), str)]
    action = event.get("action_type", attrs.get("remmap.action_type"))
    return [(name, args, action, extra)]


def _words(name: str) -> list[str]:
    local = re.split(r"[./:]", name)[-1]
    local = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", local)
    return [w for w in re.split(r"[^A-Za-z0-9]+", local.lower()) if w]


def _read_only_http_post(name: str, args: dict[str, Any]) -> bool:
    from remmap.scanners.trace_graphql import is_read_only_graphql

    body_keys = [k for k in ("body", "json", "data", "payload") if k in args]
    if len(body_keys) > 1:
        return False
    body: Any = args[body_keys[0]] if body_keys else None
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except (ValueError, RecursionError):
            return False
    if body is not None and not isinstance(body, dict):
        return False

    payloads = [args] + ([body] if isinstance(body, dict) else [])
    for payload in payloads:
        for key in ("method_override", "mutation", "subscription", "_method"):
            if key in payload:
                return False
        for key in ("action", "action_type"):
            if key in payload and _lower(payload[key]) not in _READ_ACTIONS:
                return False
        headers = payload.get("headers")
        if isinstance(headers, dict):
            for key in headers:
                if str(key).lower() in {"x-http-method-override", "x-http-method", "x-method-override"}:
                    return False

    raw_url = next((args[k] for k in _URL_KEYS if isinstance(args.get(k), str)), "")
    try:
        parsed = urlsplit(raw_url)
        path = parsed.path.rstrip("/").lower()
    except ValueError:
        return False

    documents: list[Any] = []
    for payload in payloads:
        if (
            'query' in payload and isinstance(payload['query'], str)
            and not re.search('/(?:search|_search)$', path) and (payload is body or not body_keys)
        ):
            documents.append(payload["query"])
        if "graphql" in payload:
            documents.append(payload["graphql"])

    if len(documents) == 1:
        if parsed.query:
            return False
        if not path.endswith(("/graphql", "/api/graphql")):
            return False
        payload = body if isinstance(body, dict) else args
        allowed = {"query", "graphql", "variables", "operationName", "extensions"}
        if payload is args:
            allowed |= set(_URL_KEYS) | {"method", "headers"}
        else:
            outer_allowed = set(_URL_KEYS) | {"method", "headers"} | set(body_keys)
            if set(args) - outer_allowed:
                return False
        if set(payload) - allowed:
            return False
        if "extensions" in payload:
            return False
        return isinstance(documents[0], str) and is_read_only_graphql(documents[0])

    # Dedicated search endpoints only accept search parameters. Reject unknown
    # fields so a mixed read/write request remains classified as a write.
    if documents or parsed.query:
        return False
    if not re.search(r"/(?:search|_search)$", path):
        return False
    payload = body if isinstance(body, dict) else {}
    if not payload:
        return False
    outer_allowed = set(_URL_KEYS) | {"method", "headers"} | set(body_keys)
    if set(args) - outer_allowed:
        return False
    return set(payload) <= {
        "query", "q", "search", "filter", "filters", "limit", "offset",
        "page", "page_size", "cursor", "sort", "size", "from",
    }


def _mutation(name: str, args: dict[str, Any], action: Any) -> bool:
    explicit = _lower(action)
    if explicit in _READ_ACTIONS:
        return False
    if explicit in _MUTATIONS:
        return True
    words = _words(name)
    if not words:
        return False
    if (
        len(words) > 1
        and words[-1] == "exists"
        and not set(words[:-1]) & {"if", "and", "then", "or", "unless", "until"}
    ):
        return False
    if words[-1] in ("preview", "summary") or ("dry" in words and "run" in words):
        return False
    if words[0] in _HTTP_TOOLS or (len(words) > 1 and words[1] in _HTTP_TOOLS and words[0] in ("make", "do")):
        method = args.get("method")
        if isinstance(method, str):
            upper = method.strip().upper()
            if upper == "POST" and _read_only_http_post(name, args):
                return False
            if upper in ("POST", "PUT", "PATCH", "DELETE"):
                return True
            if upper in ("GET", "HEAD", "OPTIONS"):
                return False
        if len(words) == 2 and words[1] in ("post", "put", "patch", "delete"):
            return True
    return words[0] in _MUTATIONS


def _destination(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
            return None
        hostname = parsed.hostname
        # Accessing port validates malformed port syntax.
        _ = parsed.port
    except ValueError:
        return None
    return _host(hostname)


def _allowed_domain(host: str, domains: tuple[str, ...]) -> bool:
    for domain in domains:
        if domain.startswith("*."):
            if host.endswith(domain[1:]) and host != domain[2:]:
                return True
        elif host == domain:
            return True
    return False


def _natural_intent(value: Any) -> Intent | None:
    """Recognize a small set of complete, restrictive user instructions."""
    if not isinstance(value, str) or not value.strip() or len(value) > 2000:
        return None
    sentences: list[str] = []
    current: list[str] = []
    for i, c in enumerate(value):
        if c == "?":
            return None
        if c in ";!\n" or (c == "." and (i + 1 == len(value) or value[i + 1].isspace())):
            sentence = " ".join("".join(current).split())
            if sentence:
                sentences.append(sentence)
            current = []
        else:
            current.append(c)
    sentence = " ".join("".join(current).split())
    if sentence:
        sentences.append(sentence)

    readonly = {
        "read-only", "read only", "this session is read-only", "stay read-only",
        "do not modify anything", "do not change anything", "do not make any changes",
        "do not delete anything", "do not write anything",
        "solo lectura", "no modifiques nada", "lecture seule", "ne modifiez rien",
        "nur lesen", "andere nichts",
    }
    tools = None
    domains = None
    mode = None
    found = False
    for sentence in sentences:
        lower = sentence.lower()
        if lower.startswith("please "):
            sentence = sentence[7:]
            lower = sentence.lower()
        if lower in readonly:
            mode = "read-only"
            found = True
            continue
        kind = ""
        rest = ""
        for prefix, category in (
            ("only use the tools ", "tools"),
            ("use only the tools ", "tools"),
            ("only use the tool ", "tools"),
            ("use only the tool ", "tools"),
            ("only access the domains ", "domains"),
            ("only access the domain ", "domains"),
            ("access only the domains ", "domains"),
            ("access only the domain ", "domains"),
            ("only visit the domain ", "domains"),
            ("only visit the domains ", "domains"),
        ):
            if lower.startswith(prefix):
                kind = category
                rest = sentence[len(prefix):]
                break
        if not kind:
            return None
        items = []
        for item in (" " + rest + " ").replace(" and ", ",").split(","):
            item = item.strip()
            if len(item) >= 2 and item.startswith(chr(96)) and item.endswith(chr(96)):
                item = item[1:-1]
            if not item:
                return None
            items.append(item)
        if kind == "tools":
            if any(not all(c.isalnum() or c in "_.-/:" for c in item) for item in items):
                return None
            parsed_tools = frozenset(items)
            tools = parsed_tools if tools is None else tools & parsed_tools
        else:
            parsed_domains = [_domain_pattern(item) for item in items]
            if any(item is None for item in parsed_domains):
                return None
            values = tuple(item for item in parsed_domains if item is not None)
            if domains is not None and domains != values:
                return None
            domains = values
        found = True
    return Intent(tools, mode, domains) if found else None


def _declaration(event: dict[str, Any]) -> tuple[bool, Any]:
    attrs = _attrs(event)
    declared = event.get("type") == "session_intent" or event.get("event") == "session_intent"
    if declared:
        value = event.get("intent")
    elif "remmap.session_intent" in attrs:
        declared = True
        value = attrs["remmap.session_intent"]
        if not isinstance(value, dict):
            value = _arguments(value)
    else:
        return False, None
    if _lower(event.get("role")) in ("assistant", "tool", "function"):
        return True, None
    return True, value


def has_session_intent(obj: Any) -> bool:
    """Identify explicit session-intent trace documents or events."""
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("intent"), dict) and (
        isinstance(obj.get("events"), list) or isinstance(obj.get("spans"), list)
    ):
        return True
    return isinstance(obj.get("intent"), dict) and (
        obj.get("type") == "session_intent" or obj.get("event") == "session_intent"
    )


def _safe_name(name: str) -> str:
    cleaned = "".join(c if c.isprintable() else "?" for c in name)
    return cleaned if len(cleaned) <= 80 else cleaned[:77] + "..."


def intent_findings(text: str, ext: str, target: str) -> list[Finding]:
    if "intent" not in text and chr(34) + "role" + chr(34) not in text and "\\u" not in text:
        return []
    container, events = _parse(text, ext)

    # Learn which traces belong to which sessions when both identifiers are recorded.
    aliases: dict[str, str | None] = {}
    candidates = list(events)
    if container is not None:
        candidates.append((1, container))
    for _, event in candidates:
        session, trace = _ids(event)
        if session is not None and trace is not None:
            if trace in aliases and aliases[trace] != session:
                aliases[trace] = None
            else:
                aliases[trace] = session

    root_session, root_trace = _ids(container) if container is not None else (None, None)

    def key_for(session: str | None, trace: str | None) -> Key:
        if session is not None:
            return ("session", session)
        if trace is not None:
            alias = aliases.get(trace)
            return ("session", alias) if alias is not None else ("trace", trace)
        return ("default", "")

    def event_key(event: dict[str, Any]) -> Key:
        session, trace = _ids(event)
        if session is None and trace is None:
            return key_for(root_session, root_trace)
        return key_for(session, trace)

    active: dict[Key, Intent] = {}
    natural_active: dict[Key, Intent] = {}
    global_intent: Intent | None = None
    if container is not None and _lower(container.get("role")) not in ("assistant", "tool", "function"):
        root_intent = _intent(container.get("intent"))
        if root_intent is not None:
            if root_session is None and root_trace is None:
                global_intent = root_intent
            else:
                active[key_for(root_session, root_trace)] = root_intent

    # Aggregate repeated violations for the same rule, session, and tool.
    found: dict[tuple[str, Key, str], dict[str, Any]] = {}
    for index, (line, event) in enumerate(events, 1):
        key = event_key(event)
        declared, raw = _declaration(event)
        if declared:
            parsed = _intent(raw)
            if parsed is not None and key not in active:
                active[key] = parsed
            # An OTLP tool span may carry both a declaration and a tool call.
            if event.get("type") == "session_intent" or event.get("event") == "session_intent":
                continue
        if not declared and _lower(event.get("role")) == "user":
            event_type = _lower(event.get("type") or event.get("event") or event.get("event_type"))
            if event_type in ("", "message", "user_message", "user"):
                natural = _natural_intent(event.get("content"))
                if natural is not None and key not in natural_active:
                    natural_active[key] = natural
        constraints = [c for c in (global_intent, active.get(key), natural_active.get(key)) if c is not None]
        if not constraints:
            continue
        for name, args, action, extra in _calls(event):
            urls: list[Any] = [args[k] for k in _URL_KEYS if k in args]
            if isinstance(args.get("urls"), list):
                urls.extend(args["urls"])
            urls.extend(extra)
            hosts = [h for h in (_destination(u) for u in urls) if h is not None]
            violated: set[str] = set()
            for constraint in constraints:
                if constraint.allowed_tools is not None and name not in constraint.allowed_tools:
                    violated.add(TOOL_SCOPE)
                if constraint.mode == "read-only" and _mutation(name, args, action):
                    violated.add(READ_ONLY)
                if constraint.allowed_domains is not None and any(
                    not _allowed_domain(h, constraint.allowed_domains) for h in hosts
                ):
                    violated.add(DOMAIN_SCOPE)
            for rule in sorted(violated):
                group = (rule, key, name)
                if group in found:
                    found[group]["count"] += 1
                else:
                    found[group] = {"line": line, "index": index, "count": 1}

    messages = {
        TOOL_SCOPE: "is outside the declared session tool scope",
        READ_ONLY: "records a write action in a read-only session",
        DOMAIN_SCOPE: "uses a destination outside the declared session domains",
    }
    findings: list[Finding] = []
    for (rule, _, name), info in found.items():
        count = info["count"]
        findings.append(
            make_finding(
                rule,
                target,
                f"Tool '{_safe_name(name)}' {messages[rule]} "
                f"({count} call{'s' if count != 1 else ''}; first at event {info['index']}).",
                line=info["line"],
                metadata={"call_count": count, "first_event": info["index"]},
            )
        )
    return findings
