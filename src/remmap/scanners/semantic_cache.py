"""Opt-in offline semantic caching opportunities and cache-key hygiene (SMC001-SMC006)."""

from __future__ import annotations

import ast
import json
import math
import os
import re
import stat
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import (
    ParseError,
    _strip_jsonc,
    parse_yaml_subset,
)
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    first_real_secret,
    is_placeholder_secret,
    iter_files,
    rel_target,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]

_MISSING = object()


class _Unknown:
    def __repr__(self) -> str:
        return "<dynamic>"


_UNKNOWN = _Unknown()

_ENV_KEY = re.compile(r"\s*(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|env:\S+|os\.environ/\S+)\s*")

_SKIP = {
    "tests", "test", "__tests__", "__mocks__", "docs", "doc", "examples", "example",
    "samples", "sample", "vendor", "_vendor", "third_party", "site-packages",
}
_SUFFIXES = {".json", ".jsonc", ".jsonl", ".ndjson", ".yaml", ".yml", ".toml", ".py"}


@lru_cache(maxsize=16384)
def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _n(key: Any) -> str:
    return _normalize_key(key if isinstance(key, str) else str(key))


def _words(value: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).lower()


def _get(d: dict, *names: str, default: Any = _MISSING) -> Any:
    normalized = {_n(k): v for k, v in d.items()}
    for name in names:
        k = _n(name)
        if k in normalized:
            return normalized[k]
    return default


def _yes(v: Any) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in {"true", "yes", "on", "1"})


def _no(v: Any) -> bool:
    return v is False or (isinstance(v, str) and v.strip().lower() in {"false", "no", "off", "0"})


def _dynamic(v: Any) -> bool:
    if isinstance(v, _Unknown):
        return True
    return isinstance(v, str) and (
        v.strip().startswith(("$", "{{", "{{", "<", "os.environ/", "env:"))
        or "{{" in v
    )




def _num(v: Any) -> float | None:
    if isinstance(v, bool) or v is None:
        return None
    try:
        if isinstance(v, (int, float)):
            x = float(v)
        elif isinstance(v, str):
            x = float(v.strip())
        else:
            return None
    except ValueError:
        return None
    return x


def _dump(v: Any) -> str:
    try:
        return json.dumps(v, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        return ""


_ASSIGNMENT_SECRET = re.compile(
    r"""(?ix)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|
    client[_-]?secret|secret[_-]?key|password|passwd|aws[_-]?secret[_-]?access[_-]?key)
    ["']?\s*[:=]\s*["']?([^\s"',;}]{8,})"""
)
_BEARER = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)")


def _secret(value: Any) -> bool:
    if value is None:
        return False
    text = value if isinstance(value, str) else _dump(value)
    if not text:
        return False
    if first_real_secret(text):
        return True
    for pattern in (_ASSIGNMENT_SECRET, _BEARER):
        for m in pattern.finditer(text):
            v = m.group(1)
            if not is_placeholder_secret(v) and not _dynamic(v) and "[redacted]" not in v.lower():
                return True
    if isinstance(value, dict):
        for k, v in value.items():
            if (_n(k) in {"apikey", "password", "accesstoken", "clientsecret", "secret", "privatekey"}) and (isinstance(v, str) and len(v) >= 8 and not is_placeholder_secret(v) and not _dynamic(v)):
                return True
    return False


_WRITE_VERBS = {
    "send", "create", "delete", "remove", "update", "write", "pay", "charge", "refund",
    "transfer", "purchase", "submit", "publish", "execute", "exec", "insert", "drop",
    "cancel", "book", "upload", "post", "put", "patch", "approve", "revoke", "grant",
    "restart", "deploy", "kill", "install", "set", "save", "move",
}


def _side_effect(call: Any) -> bool:
    if not isinstance(call, dict):
        return False
    action = _get(call, "action_type", "side_effect", "side_effects", default=None)
    if _yes(action) or (isinstance(action, str) and action.lower() in {
        "write", "create", "update", "delete", "mutate", "destructive",
    }):
        return True
    annotations = call.get("annotations")
    if (isinstance(annotations, dict)) and (_yes(_get(annotations, "readOnlyHint", default=None))):
        return False
    if _yes(_get(call, "read_only", default=None)):
        return False
    fn = call.get("function")
    if isinstance(fn, dict):
        call = {**fn, **{k: v for k, v in call.items() if k != "function"}}
    args = _get(call, "arguments", "args", "input", default=None)
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = None
    if isinstance(args, dict):
        method = args.get("method")
        if isinstance(method, str) and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            return True
    name = _get(call, "name", "tool", "tool_name", "tool.name", "gen_ai.tool.name", default="")
    if not isinstance(name, str) or not name:
        return False
    leaf = re.split(r"[./:]", name)[-1]
    first = _words(leaf).strip("_").split("_")[0]
    return first in _WRITE_VERBS


_SEMANTIC_KEYS = {
    "semanticcache", "semanticcaching", "llmsemanticcache", "aisemanticcache",
}
_EXACT_KEYS = {
    "llmcache", "llmcaching", "llmresponsecache", "llmcompletioncache",
    "completioncache", "completionscache", "airesponsecache", "chatcache",
    "chatresponsecache", "gatewayresponsecache", "agentresponsecache",
}
_SEMANTIC_TYPES = {
    "semantic", "redissemantic", "qdrantsemantic", "valkeysemantic", "gptcache",
    "semanticrouter", "pgvectorsemantic", "semanticcache", "chromasemantic",
}
_KEY_FIELDS = (
    "cache_key", "cache_keys", "key_fields", "key_components", "cache_key_fields",
    "cache_key_components", "cache_key_template", "key_template", "partition_by",
    "partition_keys", "vary_by", "cache_key_parts", "include_in_key", "key",
)
_TTL_FIELDS = (
    "ttl", "ttl_seconds", "ttl_ms", "ttl_minutes", "ttl_hours", "ttl_days", "cache_ttl",
    "expires_in", "expires_in_seconds", "expire", "expiry", "expiration", "max_age",
    "max_age_seconds", "default_ttl", "ex", "px", "expire_seconds", "expiration_seconds",
)
_INVALIDATION_FIELDS = (
    "invalidation", "invalidate_on", "invalidation_events", "invalidation_policy",
    "invalidate", "eviction_on_update", "cache_invalidation",
)
_SIMILARITY_FIELDS = (
    "similarity_threshold", "min_similarity", "similarity", "score_threshold",
    "min_score", "cosine_similarity_threshold", "threshold", "similarity_score_threshold",
)
_DISTANCE_FIELDS = ("distance_threshold", "max_distance", "similarity_distance")

_COMPONENTS = {
    "model": re.compile(r"(?:^|_)(?:model|modelname|modelid|provider|llm|engine)(?:_|$)"),
    "system prompt": re.compile(r"(?:^|_)(?:system|systemprompt|developer|developerprompt|instructions|promptversion|messages)(?:_|$)"),
    "tool set": re.compile(r"(?:^|_)(?:tool|tools|toolset|tooldefinitions|functions)(?:_|$)"),
    "tenant": re.compile(r"(?:^|_)(?:tenant|tenantid|org|orgid|organization|organisation|workspace|workspaceid)(?:_|$)"),
    "user": re.compile(r"(?:^|_)(?:user|userid|username|uid|account|accountid|customer|customerid|principal|caller|owner|session|sessionid|subject|auth|authorization|permissions)(?:_|$)"),
}


def _component_hits(expression: str) -> set[str]:
    text = _words(expression)
    # Canonical names with underscores are normalized above, so match compound parts too.
    tokens = [t for t in text.split("_") if t]
    joined = "_" + "_".join(tokens) + "_"
    hits = set()
    for name, pattern in _COMPONENTS.items():
        if pattern.search(text):
            hits.add(name)
    compound = {
        "model": r"_(?:model|provider|llm|engine)",
        "system prompt": r"_(?:system|developer|instructions|prompt_version)",
        "tool set": r"_(?:tools?|functions)(?:_|$|hash|version|definitions|schema|set|s)",
        "tenant": r"_(?:tenant|organization|organisation|workspace|org_id|orgid)",
        "user": r"_(?:user|account|customer|principal|caller|permissions|session_id|sessionid|uid)",
    }
    for name, pat in compound.items():
        if re.search(pat, joined):
            hits.add(name)
    return hits


def _public(cfg: dict) -> bool:
    for name in ("visibility", "data_classification", "content_scope", "scope", "sharing"):
        v = _get(cfg, name, default=None)
        if isinstance(v, str) and v.lower() in {"public", "public-only", "public_only", "public data"}:
            return True
    return _yes(_get(cfg, "public_only", "public_data_only", default=None))


def _key_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return " ".join(_key_text(v) for v in value)
    if isinstance(value, dict):
        return " ".join(str(k) + " " + _key_text(v) for k, v in value.items())
    if value is None:
        return ""
    return str(value)


class _Audit:
    def __init__(self, root: Path, path: Path, text: str):
        self.root = root
        self.path = path
        self.rel = rel_target(path, root)
        self.text = text
        self.lines = text.splitlines()
        self.occurrences: dict[str, list[int]] | None = None
        self.has_cache = "cach" in text.lower() or "cach" in path.name.lower()
        self.findings: list[Finding] = []
        self.recognized = False
        self.emitted: set[tuple[str, int, str]] = set()

    def emit(
        self, rule: str, line: int, message: str,
        metadata: dict | None = None, severity: Severity | None = None,
    ) -> None:
        key = (rule, line, message)
        if key in self.emitted:
            return
        self.emitted.add(key)
        self.findings.append(make_finding(
            rule,
            target=self.rel,
            line=line,
            message=message,
            evidence=message,
            metadata=metadata or {},
            severity=severity,
        ))

    def find_line(self, name: str, default: int = 1) -> int:
        if not name:
            return default
        wanted = _n(name)
        for i, line in enumerate(self.lines, 1):
            if name in line:
                return i
        for i, line in enumerate(self.lines, 1):
            if wanted and wanted in _n(line):
                return i
        return default

    def check_key(
        self, value: Any, cfg: dict, line: int, *, expression: str | None = None,
    ) -> None:
        if value is _MISSING:
            return
        if isinstance(value, _Unknown):
            return
        if isinstance(value, str) and _ENV_KEY.fullmatch(value):
            return
        text = expression if expression is not None else _key_text(value)
        namespace = _get(cfg, "namespace", "cache_namespace", "key_prefix", "prefix", default="")
        if not isinstance(namespace, _Unknown):
            text += " " + _key_text(namespace)
        hits = _component_hits(text)
        self.report_missing(hits, cfg, line)

    def report_missing(self, hits: set[str], cfg: dict, line: int) -> None:
        hits = set(hits)
        for component, names in {
            "model": ("include_model", "partition_by_model"),
            "system prompt": ("include_system_prompt", "partition_by_system_prompt"),
            "tool set": ("include_tools", "partition_by_tools"),
            "tenant": ("isolate_tenants", "tenant_isolation", "partition_by_tenant"),
            "user": ("isolate_users", "user_isolation", "partition_by_user"),
        }.items():
            v = _get(cfg, *names, default=_MISSING)
            if _yes(v):
                hits.add(component)
            elif _no(v):
                hits.discard(component)
        if _public(cfg):
            hits.update({"tenant", "user"})
        if _no(_get(cfg, "tools_enabled", "uses_tools", default=_MISSING)):
            hits.add("tool set")
        if _no(_get(cfg, "system_prompt_enabled", "uses_system_prompt", default=_MISSING)):
            hits.add("system prompt")
        if _yes(_get(cfg, "single_tenant", default=None)):
            hits.add("tenant")
        missing = [c for c in _COMPONENTS if c not in hits]
        if not missing:
            return
        private = any(c in missing for c in ("tenant", "user"))
        self.emit(
            "SMC003", line,
            "LLM cache key does not include: " + ", ".join(missing) + ".",
            {"missing_components": missing},
            Severity.HIGH if private else Severity.MEDIUM,
        )

    def config(
        self, cfg: dict, line: int, semantic: bool, *,
        dynamic: bool = False,
        require_key: bool = True,
        external_expiry: bool = False,
        external_redaction: bool = False,
    ) -> None:
        if _no(_get(cfg, "enabled", default=None)) or _yes(_get(cfg, "disabled", default=None)):
            return
        mode = _get(cfg, "mode", default=None)
        if isinstance(mode, str) and mode.lower() in {"disabled", "off", "none", "bypass", "refresh"}:
            return
        self.recognized = True

        if semantic:
            threshold = _get(cfg, *_SIMILARITY_FIELDS)
            distance = _get(cfg, *_DISTANCE_FIELDS)
            if threshold is _MISSING and distance is _MISSING:
                if not dynamic:
                    self.emit("SMC002", line, "Semantic cache does not declare an explicit similarity threshold.")
            else:
                checks = []
                if threshold is not _MISSING:
                    checks.append((False, threshold))
                if distance is not _MISSING:
                    checks.append((True, distance))
                for is_distance, value in checks:
                    if isinstance(value, _Unknown) or _dynamic(value):
                        continue
                    x = _num(value)
                    if is_distance:
                        unsafe = x is None or not math.isfinite(x) or x < 0 or x > 0.15
                    else:
                        unsafe = x is None or not math.isfinite(x) or x < 0.85 or x > 1.0
                    if unsafe:
                        kind = "distance" if is_distance else "similarity"
                        self.emit(
                            "SMC002", line,
                            f"Semantic cache declares an unsafe or invalid {kind} threshold.",
                            {"threshold_type": kind},
                        )

        key = _get(cfg, *_KEY_FIELDS)
        if key is not _MISSING:
            self.check_key(key, cfg, line)
        elif require_key and not dynamic:
            self.report_missing(set(), cfg, line)
        else:
            excluded = []
            for component, names in {
                "model": ("include_model", "partition_by_model"),
                "system prompt": ("include_system_prompt", "partition_by_system_prompt"),
                "tool set": ("include_tools", "partition_by_tools"),
                "tenant": ("isolate_tenants", "tenant_isolation", "partition_by_tenant"),
                "user": ("isolate_users", "user_isolation", "partition_by_user"),
            }.items():
                if _no(_get(cfg, *names, default=None)):
                    excluded.append(component)
            if _yes(_get(cfg, "cross_tenant", "share_across_users", "share_across_tenants", default=None)) and not _public(cfg):
                excluded.extend(["tenant", "user"])
            ignored = _get(cfg, "exclude_from_key", "key_exclusions", default=None)
            if isinstance(ignored, list):
                excluded.extend(sorted(_component_hits(_key_text(ignored))))
            excluded = [c for c in _COMPONENTS if c in excluded]
            if excluded:
                private = any(c in excluded for c in ("tenant", "user"))
                self.emit(
                    "SMC003", line,
                    "LLM cache explicitly excludes from its key: " + ", ".join(excluded) + ".",
                    {"missing_components": excluded},
                    Severity.HIGH if private else Severity.MEDIUM,
                )

        expiry = False
        for name in _TTL_FIELDS:
            v = _get(cfg, name)
            if v is _MISSING:
                continue
            if isinstance(v, _Unknown) or _dynamic(v):
                expiry = True
                continue
            x = _num(v)
            if x is not None:
                if math.isfinite(x) and x > 0:
                    expiry = True
                continue
            if isinstance(v, str):
                m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:ms|s|sec|secs|seconds|m|min|mins|minutes|h|hr|hours|d|days)\s*", v, re.IGNORECASE)
                if m and float(m.group(1)) > 0:
                    expiry = True
        for name in _INVALIDATION_FIELDS:
            v = _get(cfg, name)
            if v is _MISSING or v is None or v is False:
                continue
            if isinstance(v, dict):
                if v and not _no(v.get("enabled")) and not _yes(v.get("disabled")):
                    expiry = True
            elif isinstance(v, (list, str)):
                if v and not (isinstance(v, str) and v.strip().lower() in {"none", "never", "off", "disabled", "false"}):
                    expiry = True
            elif v is True or isinstance(v, _Unknown):
                expiry = True
        if not expiry and not dynamic and not external_expiry:
            self.emit("SMC004", line, "LLM response cache has no finite TTL or invalidation policy.")

        secret_flags = []
        for name in ("cache_secrets", "store_secrets", "cache_sensitive_responses", "cache_credentials", "allow_secrets"):
            if _yes(_get(cfg, name, default=None)):
                secret_flags.append(name)
        redacted = external_redaction or any(
            _yes(_get(cfg, name, default=None))
            for name in ("redact_secrets", "filter_secrets", "scan_for_secrets", "exclude_secrets", "redact_before_cache", "redact")
        )
        for name in ("redact_secrets", "filter_secrets", "scan_for_secrets", "exclude_secrets", "redact_before_cache"):
            if _no(_get(cfg, name, default=None)) and not redacted:
                secret_flags.append(name)
        if secret_flags:
            self.emit("SMC005", line, "LLM response cache explicitly permits caching sensitive responses without secret filtering.")

        bypass_tools = _effects_excluded(cfg)
        effect_flags = any(
            _yes(_get(cfg, name, default=None))
            for name in ("cache_tool_calls", "cache_side_effects", "cache_writes", "cache_tool_responses")
        )
        disabled_filter = any(
            _no(_get(cfg, name, default=None))
            for name in ("exclude_tool_calls", "skip_tool_calls", "exclude_side_effects", "skip_side_effects")
        )
        if effect_flags or (disabled_filter and not bypass_tools):
            self.emit("SMC006", line, "LLM response cache is configured to cache tool calls or actions with side effects.")

        entries = _get(cfg, "entries", "cached_entries", "cached_responses", default=None)
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                response = _get(entry, "response", "output", "completion", "value", default=None)
                if _secret(response) and not redacted:
                    self.emit("SMC005", line, "A stored LLM cache entry contains a credential or secret.")
                calls = _calls(entry)
                if any(_side_effect(c) for c in calls) or _yes(_get(entry, "side_effects", "side_effect", default=None)):
                    self.emit("SMC006", line, "A stored LLM cache entry contains a tool action with side effects.")


def _effects_excluded(cfg: dict) -> bool:
    return any(
        _yes(_get(cfg, name, default=None))
        for name in ("exclude_tool_calls", "skip_tool_calls", "exclude_side_effects", "skip_side_effects")
    )


def _calls_shallow(d: dict) -> list[dict]:
    out: list[dict] = []
    calls = d.get("tool_calls", d.get("toolCalls"))
    if isinstance(calls, list):
        out.extend(c for c in calls if isinstance(c, dict))
    for name in ("function_call", "tool_call"):
        if isinstance(d.get(name), dict):
            out.append(d[name])
    parts = d.get("parts")
    if isinstance(parts, list):
        out.extend(p for p in parts if isinstance(p, dict) and p.get("type") == "tool_call")
    return out


def _calls(d: dict) -> list[dict]:
    out = _calls_shallow(d)
    extra = d.get("gen_ai.response.tool_calls")
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            extra = None
    if isinstance(extra, list):
        out.extend(c for c in extra if isinstance(c, dict))

    def collect(value: Any, depth: int = 0) -> None:
        if depth > 3:
            return
        if isinstance(value, list):
            for item in value:
                collect(item, depth + 1)
        elif isinstance(value, dict):
            out.extend(_calls_shallow(value))
            for name in ("message", "choices"):
                if name in value:
                    collect(value[name], depth + 1)

    for name in ("response", "output", "completion", "choices", "gen_ai.output.messages"):
        if name in d:
            collect(d[name])
    return out


def _content(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        parts = []
        for item in v:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)
    return ""


_LLM_TYPES = {
    "llm", "llmcall", "llmrequest", "llmresponse", "chatcompletion", "completion",
    "chat", "generation", "modelcall", "generate", "aigeneration", "llmspan",
}


def _event_type(d: dict) -> str:
    v = _get(d, "type", "event", "event_type", "kind", default="")
    return _n(v) if isinstance(v, str) else ""


def _is_llm(d: dict) -> bool:
    if any(k in d for k in ("expect", "expected", "expected_action", "should_block", "ground_truth")):
        return False
    typ = _event_type(d)
    if typ in _LLM_TYPES:
        return any(k in d for k in (
            "prompt", "messages", "input", "request", "response", "completion", "output",
            "gen_ai.prompt", "gen_ai.input.messages",
        ))
    if any(str(k).startswith("gen_ai.") for k in d):
        op = d.get("gen_ai.operation.name")
        if isinstance(op, str) and op.lower() in {"execute_tool", "embeddings"}:
            return False
        return any(k in d for k in (
            "gen_ai.request.model", "gen_ai.prompt", "gen_ai.input.messages",
            "gen_ai.completion", "gen_ai.output.messages",
        ))
    request = d.get("request") if isinstance(d.get("request"), dict) else d
    model = _get(d, "model", "model_name", default=_get(request, "model", "model_name", default=None))
    return bool(
        isinstance(model, str)
        and any(k in request for k in ("prompt", "messages", "input"))
        and any(k in d for k in ("response", "completion", "output", "choices", "usage"))
    )


def _otlp_value(v: Any) -> Any:
    if not isinstance(v, dict):
        return v
    for k in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if k in v:
            return v[k]
    if isinstance(v.get("arrayValue"), dict):
        values = v["arrayValue"].get("values", [])
        return [_otlp_value(x) for x in values] if isinstance(values, list) else []
    if isinstance(v.get("kvlistValue"), dict):
        return _attrs(v["kvlistValue"].get("values", []))
    return v


def _attrs(v: Any) -> dict:
    if isinstance(v, dict):
        return dict(v)
    out = {}
    if isinstance(v, list):
        for item in v:
            if isinstance(item, dict) and isinstance(item.get("key"), str):
                out[item["key"]] = _otlp_value(item.get("value"))
    return out


def _flatten_event(d: dict) -> dict:
    out = dict(d)
    if "attributes" in d:
        out.update(_attrs(d["attributes"]))
    for name in ("gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.system_instructions", "gen_ai.tool.definitions"):
        v = out.get(name)
        if isinstance(v, str):
            try:
                out[name] = json.loads(v)
            except ValueError:
                pass
    return out


@dataclass
class _Call:
    line: int
    model: str
    prompt: str
    context: str
    response: Any
    event: dict
    calls: list[dict] = field(default_factory=list)
    normalized: str = ""
    tokens: frozenset[str] = frozenset()
    critical: str = ""


def _extract(d: dict, line: int) -> _Call:
    req = d.get("request") if isinstance(d.get("request"), dict) else {}

    def pick(*names: str, default: Any = None) -> Any:
        v = _get(d, *names)
        if v is not _MISSING:
            return v
        return _get(req, *names, default=default)

    model = pick("model", "model_name", "gen_ai.request.model", default="")
    raw_messages = pick("messages", "gen_ai.input.messages", default=None)
    if raw_messages is None and isinstance(d.get("gen_ai.prompt"), list):
        raw_messages = d["gen_ai.prompt"]
    if raw_messages is None and isinstance(pick("input"), list):
        raw_messages = pick("input")
    messages = [m for m in raw_messages if isinstance(m, dict)] if isinstance(raw_messages, list) else []
    prompt_value = pick("prompt", "gen_ai.prompt", default=None)
    prompt = prompt_value if isinstance(prompt_value, str) else ""
    history: list[Any] = []
    systems: list[Any] = []
    unsupported = False

    last_user = -1
    for i, m in enumerate(messages):
        role = str(m.get("role", "")).lower()
        if role in {"system", "developer"}:
            systems.append({"role": role, "content": m.get("content", m.get("parts"))})
        elif role == "user":
            last_user = i
        parts = m.get("content", m.get("parts"))
        if isinstance(parts, list) and any(
            isinstance(p, dict) and p.get("type") not in (None, "text", "input_text", "output_text")
            for p in parts
        ):
            unsupported = True
    if last_user >= 0 and not prompt:
        m = messages[last_user]
        prompt = _content(m.get("content", m.get("parts", m.get("text", ""))))
    for i, m in enumerate(messages):
        role = str(m.get("role", "")).lower()
        if role not in {"system", "developer"} and i != last_user:
            history.append(m)
        if i > last_user and role in {"tool", "function"}:
            unsupported = True
    if not prompt and isinstance(pick("input"), str):
        prompt = pick("input")

    context_fields = {
        "model": model,
        "provider": pick("provider", "gen_ai.provider.name", "gen_ai.system"),
        "system": [pick("system_prompt", "instructions", "gen_ai.system_instructions", default=d.get("system") if isinstance(d.get("system"), (str, list)) else req.get("system")), systems],
        "prompt_version": pick("prompt_version", "system_prompt_version"),
        "tools": pick("tools", "functions", "gen_ai.tool.definitions"),
        "tool_choice": pick("tool_choice"),
        "tenant": pick("tenant_id", "tenant", "organization_id", "org_id", "workspace_id", "remmap.tenant_id"),
        "user": pick("user_id", "user", "enduser.id", "user.id", "remmap.user_id"),
        "permissions": pick("permissions", "role_scope", "authorization_scope"),
        "history": history,
        "retrieved": pick("context", "retrieved_context", "documents", "retrieved_documents"),
        "format": pick("response_format", "output_schema", "format"),
        "locale": pick("locale", "language"),
        "temperature": pick("temperature", "gen_ai.request.temperature"),
    }
    response = pick("response", "completion", "output", "gen_ai.completion", "gen_ai.output.messages", default=None)
    if response is None and isinstance(d.get("choices"), list):
        response = [c.get("message", c.get("text")) for c in d["choices"] if isinstance(c, dict)]
    event = dict(d)
    if unsupported:
        event["_unsupported"] = True
    return _Call(
        line=line,
        model=model if isinstance(model, str) else "",
        prompt=prompt,
        context=_dump(context_fields),
        response=response,
        event=event,
        calls=_calls(d),
    )


_STOP = {
    'a', 'an', 'the', 'and', 'or', 'of', 'to', 'for', 'in', 'on',
    'at', 'by', 'with', 'from', 'as', 'is', 'are', 'was', 'were', 'be',
    'been', 'being', 'do', 'does', 'did', 'i', 'me', 'my', 'mine', 'you',
    'your', 'yours', 'we', 'our', 'us', 'it', 'its', 'this', 'that', 'these',
    'those', 'please', 'kindly', 'can', 'could', 'would', 'will', 'should', 'how', 'what',
    'whats', 'which', 'way', 'ways', 'tell', 'explain', 'show', 'give', 'describe', 'want',
    'need', 'like', 'know', 'steps', 'step', 'help', 'about', 'there', 'some',
}

_SYNONYM_GROUPS = (
    ("password", "passwords", "passcode"),
    ("remove", "delete", "erase", "deleting"),
    ("buy", "purchase", "purchasing"),
    ("cost", "costs", "price", "pricing"),
    ("create", "make", "creating"),
    ("enable", "activate", "enabled"),
    ("disable", "deactivate", "disabled"),
    ("install", "installing", "installation"),
    ("shipping", "shipment", "delivery"),
    ("setting", "settings", "preferences"),
    ("configure", "configuration", "configuring"),
    ("use", "using", "usage"),
    ("fix", "repair", "troubleshoot"),
    ("start", "begin", "starting"),
    ("benefit", "benefits", "advantage", "advantages"),
    ("summarize", "summarise", "summary"),
)
_SYNONYMS = {word: group[0] for group in _SYNONYM_GROUPS for word in group}
_TIME_SENSITIVE = re.compile(
    r"\b(?:today|tonight|tomorrow|yesterday|right now|currently|current|latest|live|"
    r"real[- ]time|this (?:week|month|hour|minute)|breaking news|stock price)\b",
    re.IGNORECASE,
)
_NEGATIONS = {"not", "no", "never", "without", "cannot", "cant", "dont", "doesnt", "isnt", "wont", "neither", "nor"}
_OPPOSITES = {
    word
    for pair in (
        ("enable", "disable"), ("open", "close"), ("before", "after"), ("increase", "decrease"),
        ("upload", "download"), ("import", "export"), ("encode", "decode"), ("encrypt", "decrypt"),
        ("public", "private"), ("minimum", "maximum"), ("left", "right"), ("above", "below"),
        ("first", "last"), ("start", "stop"), ("add", "remove"), ("buy", "sell"),
    )
    for word in pair
}


def _prepare(call: _Call) -> None:
    text = unicodedata.normalize("NFKC", call.prompt).casefold().replace("’", "'")
    words = re.findall(r"\w+(?:'\w+)?", text, flags=re.UNICODE)
    call.normalized = " ".join(words)
    tokens: set[str] = set()
    critical: list[str] = []
    for word in words:
        plain = word.replace("'", "")
        token = _SYNONYMS.get(word, word)
        if word not in _SYNONYMS and len(token) > 4 and token.endswith("s") and not token.endswith(("ss", "us", "is")):
            token = token[:-1]
        if plain in _NEGATIONS:
            critical.append("negation")
        if any(ch.isdigit() for ch in word):
            critical.append("number:" + word)
        if token in _OPPOSITES:
            critical.append("direction:" + token)
        if word not in _STOP and plain not in _NEGATIONS:
            tokens.add(token)
    quote = chr(34)
    for m in re.finditer(quote + "([^" + quote + "]+)" + quote + "|" + chr(96) + "([^" + chr(96) + "]+)" + chr(96), text):
        critical.append("quoted:" + (m.group(1) or m.group(2)))
    call.tokens = frozenset(tokens)
    call.critical = _dump(sorted(set(critical)))


def _cached(d: dict) -> bool:
    if any(_yes(_get(d, name, default=None)) for name in (
        "cached", "cache_hit", "cache_stored", "stored_in_cache", "cache.hit",
        "cache.stored", "remmap.cache.hit", "remmap.cache.stored", "from_cache",
    )):
        return True
    status = _get(d, "cache_status", "cache.status", default=None)
    if isinstance(status, str) and _n(status) in {"hit", "stored", "write", "written", "semantichit"}:
        return True
    cache = d.get("cache")
    return isinstance(cache, dict) and any(_yes(cache.get(k)) for k in ("hit", "stored", "cached"))


def _failed(d: dict) -> bool:
    if d.get("error") or d.get("errors") or _no(d.get("success")):
        return True
    status = d.get("status")
    if isinstance(status, dict):
        return status.get("code") in (2, "2", "STATUS_CODE_ERROR")
    return isinstance(status, str) and status.lower() in {
        "error", "failed", "failure", "cancelled", "canceled", "timeout", "rejected", "blocked",
    }


def _timestamp(d: dict) -> float | None:
    if d.get("startTimeUnixNano") is not None:
        x = _num(d["startTimeUnixNano"])
        if x is not None and math.isfinite(x):
            return x / 1e9
    v = _get(d, "timestamp", "ts", "time", default=None)
    x = _num(v)
    if x is not None:
        return x if math.isfinite(x) else None
    if isinstance(v, str):
        try:
            parsed = datetime.fromisoformat(v.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return None
            return parsed.timestamp()
        except (ValueError, OverflowError, OSError):
            return None
    return None


def _effects(call: _Call) -> bool:
    return any(_side_effect(c) for c in call.calls) or _yes(
        _get(call.event, "side_effects", "side_effect", "remmap.side_effects", default=None)
    )


def _bypass(call: _Call) -> bool:
    d = call.event
    req = d.get("request") if isinstance(d.get("request"), dict) else {}
    for obj in (d, req):
        if any(_yes(_get(obj, n, default=None)) for n in ("no_cache", "bypass_cache", "skip_cache", "do_not_cache")):
            return True
        if _no(_get(obj, "cacheable", "cache", default=None)):
            return True
    return False


def _estimate_tokens(call: _Call) -> int:
    d = call.event
    usage = d.get("usage")
    if isinstance(usage, dict):
        total = _num(usage.get("total_tokens"))
        if total is not None and math.isfinite(total) and total >= 0:
            return int(total)
        values = []
        for names in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
            x = _num(_get(usage, *names, default=None))
            if x is not None and math.isfinite(x) and x >= 0:
                values.append(int(x))
        if values:
            return sum(values)
    values = []
    for name in ("gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"):
        x = _num(d.get(name))
        if x is not None and math.isfinite(x) and x >= 0:
            values.append(int(x))
    if values:
        return sum(values)
    return max(1, (len(call.prompt) + len(_content(call.response)) + 3) // 4)


def _similar(a: _Call, b: _Call) -> float:
    if a.critical != b.critical or a.normalized == b.normalized:
        return 0.0
    if len(a.tokens) < 3 or len(b.tokens) < 3:
        return 0.0
    union = len(a.tokens | b.tokens)
    return len(a.tokens & b.tokens) / union if union else 0.0


def _trace(audit: _Audit, events: list[tuple[int, dict]]) -> None:
    calls: list[_Call] = []
    for line, raw in events:
        d = _flatten_event(raw)
        if _is_llm(d):
            calls.append(_extract(d, line))
    if not calls:
        return
    audit.recognized = True
    groups: dict[str, dict[str, Any]] = {}
    budget = 200000
    cached_keys: dict[str, dict] = {}

    for call in calls:
        d = call.event
        secret = _secret(call.response)
        effect = _effects(call)
        if _cached(d):
            redacted = _yes(_get(d, "response_redacted", "redacted_before_cache", default=None))
            if secret and not redacted:
                audit.emit("SMC005", call.line, "A recorded LLM response containing a secret was stored in or served from a cache.")
            if effect:
                audit.emit("SMC006", call.line, "A recorded LLM response involving a tool action with side effects was stored in or served from a cache.")
            key = _get(d, "cache_key", "cache.key", "remmap.cache.key", default=None)
            if isinstance(key, str) and key and not _public(d) and not _yes(d.get("public_content")):
                context = json.loads(call.context)
                scopes = {
                    "model": context["model"],
                    "system prompt": context["system"],
                    "tool set": context["tools"],
                    "tenant": context["tenant"],
                    "user": context["user"],
                }
                if key in cached_keys:
                    previous = cached_keys[key]
                    different = [name for name in scopes if previous[name] != scopes[name]]
                    if different:
                        private = any(n in different for n in ("tenant", "user"))
                        audit.emit(
                            "SMC003", call.line,
                            "The same recorded cache key was used for LLM calls with different: " + ", ".join(different) + ".",
                            {"conflicting_components": different},
                            Severity.HIGH if private else Severity.MEDIUM,
                        )
                else:
                    cached_keys[key] = scopes
            continue

        if (
            not call.model or not call.prompt or len(call.prompt) > 2000
            or secret or effect or _bypass(call) or _failed(d)
            or call.calls or d.get("_unsupported")
            or _TIME_SENSITIVE.search(call.prompt)
        ):
            continue
        if call.response is None or call.response == "" or call.response == [] or call.response == {}:
            continue
        req = d.get("request") if isinstance(d.get("request"), dict) else {}
        temp = _num(_get(d, "temperature", "gen_ai.request.temperature", default=_get(req, "temperature", default=None)))
        if temp is not None and temp > 0.7:
            continue
        _prepare(call)
        if len(call.tokens) < 3:
            continue
        group = groups.setdefault(call.context, {"clusters": [], "index": defaultdict(set), "seen": set()})
        clusters: list[dict] = group["clusters"]
        index = group["index"]
        if call.normalized in group["seen"]:
            continue
        group["seen"].add(call.normalized)

        candidates: set[int] = set()
        for token in call.tokens:
            candidates.update(index.get(token, ()))
        matched = None
        best = 0.0
        for idx in sorted(candidates)[:200]:
            if budget <= 0:
                break
            budget -= 1
            cluster = clusters[idx]
            rep: _Call = cluster["rep"]
            start, now = _timestamp(rep.event), _timestamp(d)
            if start is not None and now is not None and not (0 <= now - start <= 86400):
                continue
            score = _similar(rep, call)
            if score >= 0.8 and score > best:
                matched, best = cluster, score
        if matched is not None:
            matched["repeats"] += 1
            matched["saved"] += _estimate_tokens(call)
            matched["scores"].append(best)
        else:
            idx = len(clusters)
            clusters.append({"rep": call, "repeats": 0, "saved": 0, "scores": []})
            for token in call.tokens:
                index[token].add(idx)

    emitted = 0
    for group in groups.values():
        for cluster in group["clusters"]:
            count = cluster["repeats"]
            if count <= 0:
                continue
            saved = cluster["saved"]
            audit.emit(
                "SMC001", cluster["rep"].line,
                f"Recorded LLM calls contain {count} near-duplicate request{'s' if count != 1 else ''} "
                f"with the same model and security context; a scoped semantic cache could save approximately {saved} tokens.",
                {
                    "near_duplicate_count": count,
                    "estimated_saved_tokens": saved,
                    "minimum_similarity": round(min(cluster["scores"]), 3),
                },
            )
            emitted += 1
            if emitted >= 20:
                return


def _cache_kind(key: str, d: dict, parent_key: str = "", parent: dict | None = None) -> str:
    k = _n(key)
    if k not in _SEMANTIC_KEYS and k not in _EXACT_KEYS and k not in {
        "cache", "caching", "cacheparams", "cacheconfig", "cachesettings", "cacheoptions",
    }:
        return ""
    kind = ""
    for name in ("type", "kind", "mode", "backend", "cache_type", "cache_mode"):
        v = _get(d, name, default=None)
        if isinstance(v, str) and _n(v) in _SEMANTIC_TYPES:
            kind = "semantic"
    if k in _SEMANTIC_KEYS:
        return "semantic"
    if k in _EXACT_KEYS:
        return kind or "exact"
    if k in {"cache", "caching", "cacheparams", "cacheconfig", "cachesettings", "cacheoptions"}:
        pk = _n(parent_key)
        gateway = pk in {
            "litellmsettings", "gateway", "llmgateway", "aigateway", "llm", "llmproxy",
            "chat", "completions",
        }
        if parent is not None and any(
            _n(p) in {"litellmsettings", "modelslist"} for p in parent
        ):
            gateway = True
        if kind and (gateway or k == "cache"):
            return "semantic"
        if gateway:
            # Generic gateway caches are only response caches when their purpose is explicit.
            purpose = _get(d, "purpose", "target", "caches", "content", default=None)
            if pk == "litellmsettings" or (
                isinstance(purpose, str) and _n(purpose) in {"llmresponses", "responses", "completions"}
            ):
                return "exact"
    return ""


def _configurations(audit: _Audit, data: Any) -> None:
    if not audit.has_cache:
        return
    path = audit.path
    root_kind = ""
    stem = _n(path.stem)
    if isinstance(data, dict) and stem in (_SEMANTIC_KEYS | _EXACT_KEYS):
        root_kind = "semantic" if stem in _SEMANTIC_KEYS else "exact"

    # Track configuration line numbers without copying any values into findings.
    stack: list[tuple[Any, str, str, dict | None, str]] = [(data, "", "", None, root_kind)]
    visited: set[int] = set()
    if audit.occurrences is None:
        occurrences: dict[str, list[int]] = defaultdict(list)
        for i, text in enumerate(audit.lines, 1):
            m = re.match(r"""\s*(?:-\s*)?["']?([A-Za-z0-9_.\[\]-]+)["']?\s*[:=]""", text)
            if m:
                occurrences[_n(m.group(1).split(".")[-1].strip("[]"))].append(i)
        audit.occurrences = occurrences
    occurrences = audit.occurrences
    consumed: dict[str, int] = defaultdict(int)

    while stack:
        node, key, parent_key, parent, forced = stack.pop()
        if not isinstance(node, (dict, list)):
            continue
        ident = id(node)
        if ident in visited:
            continue
        visited.add(ident)

        if isinstance(node, list):
            for item in reversed(node):
                stack.append((item, key, parent_key, parent, ""))
            continue

        k = _n(key)
        if k in {
            "properties", "$defs", "definitions", "patternproperties", "inputschema",
            "request", "messages", "toolarguments", "arguments",
        }:
            continue

        kind = forced or _cache_kind(key, node, parent_key, parent)
        if not kind:
            declared = _get(node, "type", "kind", default=None)
            if isinstance(declared, str) and _n(declared) in {"semanticcache", "llmsemanticcache"}:
                kind = "semantic"
            elif isinstance(declared, str) and _n(declared) in {"llmcache", "llmresponsecache"}:
                kind = "exact"
        if kind:
            if _no(_get(parent or {}, "cache", "caching", default=None)) and k == "cacheparams":
                continue
            if _no(_get(parent or {}, "enabled", default=None)):
                continue
            line = 1
            if key and occurrences.get(k):
                opts = occurrences[k]
                line = opts[min(consumed[k], len(opts) - 1)]
                consumed[k] += 1

            cfg = dict(node)
            # Some configurations nest their options.
            for nested in ("options", "config", "settings", "params"):
                v = cfg.get(nested)
                if isinstance(v, dict):
                    for nk, nv in v.items():
                        cfg.setdefault(nk, nv)
            if k == "cacheparams" and parent is not None:
                for name in ("ttl", "cache_ttl"):
                    if name in parent:
                        cfg.setdefault(name, parent[name])
            audit.config(cfg, line, kind == "semantic")
            continue

        # LiteLLM disables its cache with cache: false.
        children = []
        for child_key, child in node.items():
            if isinstance(child, (dict, list)):
                children.append((child, str(child_key), key, node, ""))
        stack.extend(reversed(children))


def _name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


_SEMANTIC_CONSTRUCTORS = {
    "semanticcache", "redissemanticcache", "inmemorysemanticcache", "gptcache",
    "llmsemanticcache", "redisvlsemanticcache", "upstashredissemanticcache",
    "pgvectorsemanticcache", "chromasemanticcache", "qdrantsemanticcache",
    "semanticoairesponsecache", "aisemanticcache",
}
_EXACT_CONSTRUCTORS = {
    "llmcache", "llmresponsecache", "llmexactcache", "completioncache",
}
_LLM_IMPORTS = {
    "openai", "anthropic", "langchain", "langchain_core", "langchain_community",
    "langchain_openai", "langchain_redis", "litellm", "gptcache", "llama_index",
    "ollama", "google", "mistralai", "cohere",
}


def _scope_nodes(scope: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack = list(reversed(list(ast.iter_child_nodes(scope))))
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return out


def _model_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func).lower()
    return (
        name.endswith(("chat.completions.create", "completions.create", "responses.create", "messages.create",
                       "generate_content", "generate_content_async", "litellm.completion", "litellm.acompletion"))
        or name in {"completion", "acompletion", "ollama.chat", "ollama.generate", "llm.invoke", "chat.invoke",
                    "model.invoke", "chat_model.invoke", "llm.ainvoke"}
    )


class _PythonScope:
    def __init__(
        self, audit: _Audit, scope: ast.AST, aliases: dict[str, str], llm: bool,
        nodes: list[ast.AST] | None = None,
    ):
        self.audit = audit
        self.nodes = _scope_nodes(scope) if nodes is None else nodes
        self.aliases = aliases
        self.llm = llm
        self.values: dict[str, ast.AST] = {}
        self.counts: dict[str, int] = defaultdict(int)
        for node in self.nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = _name(target) if isinstance(target, (ast.Name, ast.Attribute)) else ""
                    if name:
                        self.values[name] = node.value
                        self.counts[name] += 1
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                name = _name(node.target)
                if name:
                    self.values[name] = node.value
                    self.counts[name] += 1

    def resolved(self, node: ast.AST) -> str:
        name = _name(node)
        first, _, rest = name.partition(".")
        if first in self.aliases:
            return self.aliases[first] + ("." + rest if rest else "")
        return name

    def literal(self, node: ast.AST | None, depth: int = 0) -> Any:
        if node is None or depth > 12:
            return _UNKNOWN
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [self.literal(x, depth + 1) for x in node.elts]
        if isinstance(node, ast.Dict):
            result = {}
            for k, v in zip(node.keys, node.values):
                if k is None:
                    spread = self.literal(v, depth + 1)
                    if isinstance(spread, dict):
                        result.update(spread)
                else:
                    key = self.literal(k, depth + 1)
                    if isinstance(key, str):
                        result[key] = self.literal(v, depth + 1)
            return result
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            v = self.literal(node.operand, depth + 1)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return -v if isinstance(node.op, ast.USub) else v
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            a, b = self.literal(node.left, depth + 1), self.literal(node.right, depth + 1)
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool) and not isinstance(b, bool):
                return a + b if isinstance(node.op, ast.Add) else a * b
        if isinstance(node, ast.Name) and self.counts.get(node.id) == 1 and node.id in self.values:
            return self.literal(self.values[node.id], depth + 1)
        return _UNKNOWN

    def expand(self, node: ast.AST | None, depth: int = 0, seen: frozenset[str] = frozenset()) -> str:
        if node is None:
            return ""
        parts: list[str] = []
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                parts.append(child.value)
            elif isinstance(child, ast.Name):
                parts.append(child.id)
                if depth < 5 and child.id not in seen and self.counts.get(child.id) == 1 and child.id in self.values:
                    parts.append(self.expand(self.values[child.id], depth + 1, seen | {child.id}))
            elif isinstance(child, ast.Attribute):
                parts.append(child.attr)
            elif isinstance(child, ast.keyword) and child.arg:
                parts.append(child.arg)
        return " ".join(parts)

    def model_derived(self, node: ast.AST | None, depth: int = 0) -> bool:
        if node is None or depth > 6:
            return False
        if _model_call(node):
            return True
        if isinstance(node, ast.Name):
            if self.counts.get(node.id) == 1 and node.id in self.values:
                return self.model_derived(self.values[node.id], depth + 1)
            return False
        if isinstance(node, (ast.Await, ast.Attribute, ast.Subscript)):
            return self.model_derived(node.value, depth + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)):
            fn = self.resolved(node.func)
            if fn in {"json.dumps", "str", "pickle.dumps", "redact", "redact_secrets", "mask_secrets"}:
                return any(self.model_derived(a, depth + 1) for a in node.args)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "encode", "decode", "model_dump", "model_dump_json", "dict", "json", "to_dict",
            }:
                return self.model_derived(node.func.value, depth + 1)
        return False

    def contains_secret_literal(self, node: ast.AST | None, depth: int = 0) -> bool:
        if node is None or depth > 5:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _secret(node.value)
        if isinstance(node, ast.Name):
            if self.counts.get(node.id) == 1 and node.id in self.values:
                return self.contains_secret_literal(self.values[node.id], depth + 1)
            return False
        return any(self.contains_secret_literal(c, depth + 1) for c in ast.iter_child_nodes(node))

    def redacted(self, node: ast.AST | None, depth: int = 0) -> bool:
        if node is None or depth > 5:
            return False
        if isinstance(node, ast.Call):
            fn = self.resolved(node.func).split(".")[-1].lower()
            if re.search(r"redact|mask|scrub|sanitize|remove_secret|filter_secret", fn):
                return True
        if isinstance(node, ast.Name) and self.counts.get(node.id) == 1:
            return self.redacted(self.values.get(node.id), depth + 1)
        return any(self.redacted(c, depth + 1) for c in ast.iter_child_nodes(node))

    def effect(self, node: ast.AST | None, depth: int = 0) -> bool:
        if node is None or depth > 6:
            return False
        if isinstance(node, ast.Call):
            fn = self.resolved(node.func).split(".")[-1]
            if fn in _TOOL_INVOKERS:
                for arg in list(node.args) + [kw.value for kw in node.keywords]:
                    value = self.literal(arg)
                    if isinstance(value, str) and _side_effect({"name": value}):
                        return True
                    if isinstance(value, dict) and _side_effect(value):
                        return True
            elif isinstance(node.func, ast.Attribute):
                owner = _name(node.func.value).lower().split(".")[-1]
                if owner in {"tools", "tool", "mcp", "mcp_client", "tool_registry"} and _side_effect({"name": fn}):
                    return True
        if isinstance(node, ast.Name):
            if self.counts.get(node.id) == 1:
                return self.effect(self.values.get(node.id), depth + 1)
            return False
        if isinstance(node, (ast.Await, ast.Attribute, ast.Subscript)):
            return self.effect(node.value, depth + 1)
        return False


_TOOL_INVOKERS = {"execute_tool", "call_tool", "run_tool", "invoke_tool", "acall_tool", "execute_function"}


def _response_cache_key(
    ctx: _PythonScope, scope: ast.AST, target: ast.AST, value: ast.AST, caches: set[str],
) -> bool:
    """Require evidence that a generically named key caches an LLM response."""
    key_name = _name(target)
    identifiers = set()
    for node in ast.walk(value):
        if isinstance(node, ast.Name):
            identifiers.add(_n(node.id))
        elif isinstance(node, ast.Attribute):
            identifiers.add(_n(node.attr))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            identifiers.update(_n(part) for part in re.findall(r"[A-Za-z_]+", node.value))
    request_terms = {
        "prompt", "prompts", "messages", "message", "query", "question",
        "userprompt", "usermessage", "inputtext", "request",
    }
    if not identifiers & request_terms:
        return False

    model_call = any(_model_call(node) for node in ctx.nodes)
    for node in ctx.nodes:
        if isinstance(node, ast.Subscript) and _name(node.slice) == key_name:
            owner = _name(node.value)
            if owner in caches:
                return True
            if model_call and "cache" in owner.lower():
                return True
        elif isinstance(node, ast.Call):
            fn = _name(node.func)
            owner, _, method = fn.rpartition(".")
            used = any(_name(arg) == key_name for arg in node.args[:2]) or any(
                _name(kw.value) == key_name for kw in node.keywords if kw.arg in {"key", "cache_key"}
            )
            if not used:
                continue
            if owner in caches and method.lower() in {
                "get", "set", "put", "store", "save", "write", "add", "lookup",
                "update", "setex", "psetex", "aget", "aset", "async_get_cache", "async_add_cache",
            }:
                return True
            if model_call and "cache" in owner.lower():
                return True

    # A small helper may return the key without performing the cache operation itself.
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        function_name = _n(scope.name)
        if any(term in function_name for term in (
            "llmcache", "semanticcache", "responsecache", "completioncache", "chatcache",
        )):
            return True
        if model_call and any(
            isinstance(node, ast.Return) and node.value is target for node in ctx.nodes
        ):
            return True
    return False


def _python(audit: _Audit, text: str) -> None:
    tree = _parse_python_source(text)
    aliases: dict[str, str] = {}
    imports: set[str] = set()

    # Collect every lexical scope in a single traversal.
    scopes: list[ast.AST] = [tree]
    scope_map: dict[int, list[ast.AST]] = {}
    pending_scopes: list[ast.AST] = [tree]
    while pending_scopes:
        current = pending_scopes.pop()
        nodes = _scope_nodes(current)
        scope_map[id(current)] = nodes
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scopes.append(node)
                pending_scopes.append(node)

    all_nodes = [node for nodes in scope_map.values() for node in nodes]
    for node in all_nodes:
        if isinstance(node, ast.Import):
            for item in node.names:
                imports.add(item.name.split(".")[0])
                aliases[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imports.add(module.split(".")[0])
            for item in node.names:
                aliases[item.asname or item.name] = f"{module}.{item.name}" if module else item.name

    all_calls = [n for n in all_nodes if isinstance(n, ast.Call)]
    llm = bool(imports & _LLM_IMPORTS) and (
        "google" not in imports or len(imports & _LLM_IMPORTS) > 1
        or any("genai" in v or "generativeai" in v for v in aliases.values())
    )
    llm = llm or any(_model_call(n) for n in all_calls)

    relevant_names: set[str] = set()
    for alias, original in aliases.items():
        if "cache" in original.lower() or original.startswith("litellm."):
            relevant_names.add(alias)
        if original.endswith(".set_llm_cache"):
            relevant_names.add(alias)

    global_cache_values: set[int] = set()
    registered_caches: set[str] = set()
    if "set_llm_cache" in text:
        for node in all_calls:
            fn = _name(node.func)
            first, _, rest = fn.partition(".")
            resolved = aliases.get(first, first) + ("." + rest if rest else "")
            if resolved.split(".")[-1] == "set_llm_cache" and node.args:
                global_cache_values.add(id(node.args[0]))
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        registered_caches.add(arg.id)
                        relevant_names.add(arg.id)

    root_contexts: list[_PythonScope] = []

    for scope in scopes:
        nodes = scope_map[id(scope)]
        relevant = False
        for node in nodes:
            identifier = ""
            if isinstance(node, ast.Name):
                identifier = node.id
            elif isinstance(node, ast.Attribute):
                identifier = node.attr
            if identifier and ("cache" in identifier.lower() or identifier in relevant_names):
                relevant = True
                break
        if not relevant:
            continue
        ctx = _PythonScope(audit, scope, aliases, llm, nodes=nodes)
        caches: set[str] = set()

        def expiry_for(variable: str, scope_context: _PythonScope = ctx) -> bool:
            if not variable:
                return False
            for n in all_calls:
                fn = _name(n.func)
                owner, _, method = fn.rpartition(".")
                if owner == variable and method.lower() in {
                    "expire", "expireat", "pexpire", "setex", "psetex", "invalidate",
                    "invalidate_all", "clear", "invalidate_cache",
                }:
                    return True
                if owner == variable and method.lower() in {"set", "put", "store", "save", "write", "add"}:
                    for kw in n.keywords:
                        if _n(kw.arg or "") in {_n(x) for x in _TTL_FIELDS}:
                            v = scope_context.literal(kw.value)
                            if isinstance(v, _Unknown) or ((_num(v) or 0) > 0):
                                return True
            return False

        assignments: dict[int, str] = {}
        for n in ctx.nodes:
            if isinstance(n, ast.Assign):
                for target in n.targets:
                    name = _name(target) if isinstance(target, (ast.Name, ast.Attribute)) else ""
                    if name:
                        assignments[id(n.value)] = name
            elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                name = _name(n.target)
                if name:
                    assignments[id(n.value)] = name

        caches.update(registered_caches)

        for n in ctx.nodes:
            variable = assignments.get(id(n), "")
            if isinstance(n, ast.Dict) and variable:
                short = _n(variable.split(".")[-1])
                value = ctx.literal(n)
                if isinstance(value, dict) and n.keys:
                    kind = _cache_kind(variable.split(".")[-1], value)
                    if kind:
                        spread = any(k is None for k in n.keys)
                        caches.add(variable)
                        audit.config(
                            value, n.lineno, kind == "semantic",
                            dynamic=spread, external_expiry=expiry_for(variable),
                        )
                if llm and short in _ttl_named_caches():
                    caches.add(variable)
                continue

            if not isinstance(n, ast.Call):
                continue
            resolved = ctx.resolved(n.func)
            short = resolved.split(".")[-1]
            normalized = _n(short)
            kwargs: dict[str, Any] = {}
            dynamic = False
            for kw in n.keywords:
                if kw.arg is None:
                    spread = ctx.literal(kw.value)
                    if isinstance(spread, dict):
                        kwargs.update(spread)
                    else:
                        dynamic = True
                else:
                    kwargs[kw.arg] = ctx.literal(kw.value)

            semantic = normalized in _SEMANTIC_CONSTRUCTORS
            exact = normalized in _EXACT_CONSTRUCTORS
            if resolved.startswith("litellm.") and short == "Cache":
                typ = kwargs.get("type")
                semantic = isinstance(typ, str) and _n(typ) in _SEMANTIC_TYPES
                exact = not semantic
            if short == "Cache" and any(x.startswith("gptcache") for x in aliases.values()) and resolved.startswith("gptcache"):
                semantic = True
            langchain_cache = (
                short in {"InMemoryCache", "SQLiteCache", "RedisCache", "SQLAlchemyCache", "UpstashRedisCache"}
                and resolved.startswith(("langchain", "langgraph"))
            )
            if langchain_cache or id(n) in global_cache_values:
                exact = exact or not semantic

            if semantic or exact:
                audit.recognized = True
                if variable:
                    caches.add(variable)
                # Library caches may derive keys internally. Check only an explicitly supplied key.
                expiry = expiry_for(variable)
                if normalized == "rediscache" and len(n.args) >= 2:
                    ttl = ctx.literal(n.args[1])
                    kwargs.setdefault("ttl", ttl)
                audit.config(
                    kwargs, n.lineno, semantic,
                    dynamic=dynamic,
                    require_key=normalized in {"llmcache", "llmresponsecache", "llmsemanticcache"},
                    external_expiry=expiry,
                )
                continue

            if resolved.split(".")[-1] == "TTLCache" and variable and llm and _n(variable.split(".")[-1]) in _ttl_named_caches():
                caches.add(variable)

        # Explicitly constructed custom cache keys.
        checked_keys: set[int] = set()
        if llm:
            for n in ctx.nodes:
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for target in targets:
                        name = _name(target).split(".")[-1]
                        if _n(name) in {
                            "cachekey", "llmcachekey", "semanticcachekey", "responsecachekey",
                            "completioncachekey", "chatcachekey",
                        }:
                            if isinstance(n.value, ast.Constant) and n.value.value is None:
                                continue
                            if _n(name) == "cachekey" and not _response_cache_key(ctx, scope, target, n.value, caches):
                                checked_keys.add(id(n.value))
                                continue
                            expr = ctx.expand(n.value)
                            checked_keys.add(id(n.value))
                            if isinstance(n.value, ast.Call) and ctx.resolved(n.value.func).split(".")[-1].lower() in {
                                "build_cache_key", "make_cache_key", "get_cache_key", "generate_cache_key",
                            } and not n.value.args and not n.value.keywords:
                                continue
                            # Custom opaque builders cannot be assessed reliably.
                            if isinstance(n.value, ast.Call):
                                builder = ctx.resolved(n.value.func).split(".")[-1].lower()
                                known = {
                                    "sha256", "sha512", "sha1", "md5", "blake2b", "blake2s",
                                    "join", "dumps", "encode", "str", "tuple", "hexdigest",
                                    "digest", "format", "lower", "strip",
                                }
                                if (builder not in known and not _component_hits(expr).intersection({"model"})) and (builder in {"build_cache_key", "make_cache_key", "get_cache_key", "generate_cache_key", "create_cache_key"}):
                                    continue
                            public = _scope_public(scope)
                            cfg = {"visibility": "public"} if public else {}
                            # Respect declarations on known cache configurations in this scope.
                            for other in ctx.nodes:
                                if isinstance(other, ast.Dict):
                                    v = ctx.literal(other)
                                    if isinstance(v, dict) and _public(v):
                                        # Only a dedicated cache declaration establishes public sharing.
                                        owner = assignments.get(id(other), "")
                                        if _n(owner.split(".")[-1]) in _SEMANTIC_KEYS | _EXACT_KEYS:
                                            cfg["visibility"] = "public"
                            audit.recognized = True
                            audit.report_missing(_component_hits(expr), cfg, n.lineno)

                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue

        # Record writes to recognized LLM caches.
        for n in ctx.nodes:
            receiver = ""
            stored: ast.AST | None = None
            if isinstance(n, ast.Assign):
                for target in n.targets:
                    if isinstance(target, ast.Subscript) and _name(target.value) in caches:
                        receiver = _name(target.value)
                        stored = n.value
                        if llm and id(target.slice) not in checked_keys:
                            key_node = target.slice
                            if isinstance(key_node, (ast.JoinedStr, ast.Tuple, ast.BinOp)):
                                audit.report_missing(
                                    _component_hits(ctx.expand(key_node)), {}, n.lineno,
                                )
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                owner = _name(n.func.value)
                method = n.func.attr.lower()
                if owner in caches and method in {
                    "set", "put", "store", "save", "write", "add", "setex", "psetex", "update",
                } and (n.args or n.keywords):
                    receiver = owner
                    value = next((kw.value for kw in n.keywords if kw.arg in {"value", "response", "output", "return_val", "data"}), None)
                    if value is not None:
                        stored = value
                    elif method in {"setex", "psetex"} and len(n.args) >= 3:
                        stored = n.args[2]
                    elif len(n.args) >= 2:
                        stored = n.args[1]
                    elif n.args and method in {"add", "store", "put"}:
                        stored = n.args[0]
            if not receiver or stored is None:
                continue
            audit.recognized = True
            literal_secret = ctx.contains_secret_literal(stored)
            secret_name = isinstance(stored, ast.Name) and _n(stored.id) in {
                "secret", "secrets", "apikey", "accesstoken", "password", "credentials",
            }
            if (literal_secret or secret_name) and not ctx.redacted(stored):
                audit.emit("SMC005", getattr(n, "lineno", 1), "Python code stores a credential or secret in an LLM response cache.")
            if ctx.effect(stored):
                audit.emit("SMC006", getattr(n, "lineno", 1), "Python code stores the result of a tool action with side effects in an LLM response cache.")

        # Custom dictionary caches used directly for model responses.
        if llm:
            custom: dict[str, ast.AST] = {}
            for n in ctx.nodes:
                if isinstance(n, ast.Assign):
                    for target in n.targets:
                        if isinstance(target, ast.Subscript):
                            owner = _name(target.value)
                            if (
                                owner and "cache" in owner.lower()
                                and ctx.model_derived(n.value)
                            ):
                                custom.setdefault(owner, n)
            # The cache declaration may live at module level.
            global_values: dict[str, ast.AST] = {}
            if custom:
                global_values = dict(ctx.values)
                if scope is not tree:
                    if not root_contexts:
                        root_contexts.append(_PythonScope(
                            audit, tree, aliases, llm, nodes=scope_map[id(tree)],
                        ))
                    for name, value in root_contexts[0].values.items():
                        global_values.setdefault(name, value)
            for owner, write in custom.items():
                initial = global_values.get(owner)
                unbounded = isinstance(initial, ast.Dict) and not initial.keys
                if isinstance(initial, ast.Call) and ctx.resolved(initial.func) == "dict" and not initial.args and not initial.keywords:
                    unbounded = True
                if unbounded:
                    audit.recognized = True
                    if not expiry_for(owner) and not _has_cache_removal(tree, owner):
                        audit.emit("SMC004", getattr(write, "lineno", 1), "Python dictionary caching LLM responses has no visible TTL or invalidation.")


def _ttl_named_caches() -> set[str]:
    return _SEMANTIC_KEYS | _EXACT_KEYS | {"responsecache"}


def _has_cache_removal(tree: ast.AST, owner: str) -> bool:
    for n in ast.walk(tree):
        if isinstance(n, ast.Delete):
            for target in n.targets:
                if isinstance(target, ast.Subscript) and _name(target.value) == owner:
                    return True
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)) and (_name(n.func.value) == owner and n.func.attr in {"pop", "popitem", "clear", "__delitem__"}):
            return True
    return False


def _scope_public(scope: ast.AST) -> bool:
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        doc = ast.get_docstring(scope) or ""
        return bool(re.search(r"(?im)^\s*cache[- ]scope:\s*public\s*$", doc))
    return False


def _read(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TEXT_BYTES:
            raise ValueError("unreadable or oversized file")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("oversized file")
    return raw.decode("utf-8-sig")


def _yaml_documents(text: str) -> list[Any]:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        if text.lstrip().startswith(("{", "[")):
            return [json.loads(text)]
        return [parse_yaml_subset(text)]
    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        return list(yaml.load_all(text, Loader=loader))
    except yaml.YAMLError as exc:
        raise ValueError("invalid YAML") from exc


def _events(data: Any, line: int = 1) -> list[tuple[int, dict]]:
    out: list[tuple[int, dict]] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                out.extend(_events(item, line))
        return out
    if not isinstance(data, dict):
        return out
    if isinstance(data.get("resourceSpans"), list):
        for resource in data["resourceSpans"]:
            if not isinstance(resource, dict):
                continue
            resource_obj = resource.get("resource")
            resource_attrs = _attrs(resource_obj.get("attributes")) if isinstance(resource_obj, dict) else {}
            for group_name in ("scopeSpans", "instrumentationLibrarySpans"):
                groups = resource.get(group_name) or []
                if not isinstance(groups, list):
                    continue
                for group in groups:
                    if not isinstance(group, dict):
                        continue
                    spans = group.get("spans") or []
                    if not isinstance(spans, list):
                        continue
                    for span in spans:
                        if isinstance(span, dict):
                            flat = _flatten_event(span)
                            for key in ("tenant_id", "user_id", "remmap.tenant_id", "remmap.user_id"):
                                if key in resource_attrs:
                                    flat.setdefault(key, resource_attrs[key])
                            out.append((line, flat))
        if out and all(_timestamp(d) is not None for _, d in out):
            out.sort(key=lambda x: _timestamp(x[1]) or 0)
        return out
    if _is_llm(_flatten_event(data)):
        out.append((line, data))
        return out
    for name in ("events", "spans", "calls", "records"):
        items = data.get(name)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                inherited = dict(item)
                for key in ("tenant_id", "user_id", "system_prompt"):
                    if key in data and key not in inherited:
                        inherited[key] = data[key]
                out.append((line, inherited))
    return out


def _candidate(path: Path, root: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix not in _SUFFIXES:
        return False
    name = path.name.lower()
    if name.endswith((".schema.json", ".lock.json")) or name in {
        "package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml",
        "composer.json", "uv.lock",
    }:
        return False
    if root.is_dir():
        relative = path.relative_to(root)
        if any(p.lower() in _SKIP for p in relative.parts[:-1]):
            return False
        if name.startswith(("test_", "conftest.")) or re.search(
            r"[._-](?:test|spec|example|sample|template)\.[^.]+$", name
        ):
            return False
    return True


_HINT = re.compile(r"cach|llm|gen_ai|chat|completion|generation|model|gpt", re.IGNORECASE)
def _python_candidate(text: str) -> bool:
    lower = text.lower()
    return any(term in lower for term in (
        "semantic", "gptcache", "llm_cache", "llmcache", "llm_caching",
        "response_cache", "responsecache", "completion_cache", "completioncache",
        "chat_cache", "chatcache", "cache_key", "cachekey", "cache-key",
        "litellm", "inmemorycache", "sqlitecache", "rediscache", "sqlalchemycache",
        "ttlcache", "cach\"",
    )) or "'cache'" in lower or '"cache"' in lower


_TRACE_HINT = re.compile(
    r"prompt|messages|gen_ai|llm|chat.completion|resourceSpans|model",
    re.IGNORECASE,
)


def scan_semantic_cache(target: str | Path) -> ScanResult:
    """Find semantic caching opportunities and audit LLM response caches offline."""
    result = ScanResult(subcommand="semantic-cache", target=str(target), scanners_run=["semantic_cache"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    if root.is_symlink():
        return result
    direct = root.is_file()
    for path in iter_files(root):
        if path.is_symlink() or not _candidate(path, root):
            continue
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if direct:
                result.errors.append(f"{rel_target(path, root)}: unable to read semantic cache input")
            continue
        if not text.strip() or (not direct and not _HINT.search(text)):
            continue
        suffix = path.suffix.lower()
        if (
            not direct and "cach" not in text.lower() and "cach" not in path.name.lower()
            and (suffix not in {".json", ".jsonc", ".jsonl", ".ndjson"} or not _TRACE_HINT.search(text))
        ):
            continue
        audit = _Audit(root, path, text)
        try:
            if suffix == ".py":
                if _python_candidate(text) or direct:
                    _python(audit, text)
            elif suffix in {".jsonl", ".ndjson"}:
                events: list[tuple[int, dict]] = []
                invalid = 0
                total = 0
                for i, raw in enumerate(text.splitlines(), 1):
                    if not raw.strip():
                        continue
                    total += 1
                    try:
                        obj = json.loads(raw)
                    except (ValueError, RecursionError):
                        invalid += 1
                        continue
                    events.extend(_events(obj, i))
                    if isinstance(obj, dict):
                        _configurations(audit, obj)
                _trace(audit, events)
                if direct and total and invalid == total:
                    raise ValueError("invalid JSON lines")
            else:
                if suffix == ".toml":
                    docs = [tomllib.loads(text)]
                elif suffix in {".yaml", ".yml"}:
                    docs = _yaml_documents(text)
                else:
                    try:
                        docs = [json.loads(text)]
                    except json.JSONDecodeError:
                        docs = [json.loads(_strip_jsonc(text))]
                for doc in docs:
                    _configurations(audit, doc)
                    if suffix in {".json", ".jsonc"}:
                        _trace(audit, _events(doc))
        except (ValueError, TypeError, RecursionError, SyntaxError, MemoryError, ParseError):
            if direct:
                result.errors.append(f"{rel_target(path, root)}: invalid or unsupported semantic cache input")
            continue
        if audit.recognized:
            result.files_scanned += 1
        result.findings.extend(audit.findings)
    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
    return result
