"""Opt-in offline audit of local agent memory and RAG stores (MEM001-MEM007)."""

from __future__ import annotations

import ast
import bisect
import json
import math
import os
import re
import stat
import subprocess
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    iter_files,
    rel_target,
)


def _n(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _keys(words: str) -> tuple[str, ...]:
    return tuple(_n(word) for word in words.split())


_STORE_NAMES = set(_keys(
    "memory memories agent_memory agent_memories long_term_memory persistent_memory "
    "memory_store memory_stores memory_export memory_entries memory_dump memory_bank "
    "rag rag_store rag_export rag_documents rag_chunks rag_metadata vector_store "
    "vector_stores vector_store_export vector_export vector_metadata vectors knowledge_base"
))
_MEMORY_KEYS = _STORE_NAMES | set(_keys("memory_config rag_config shared_memory memory_settings"))
_MARKERS = set(_keys(
    "memory_store agent_memory memory_export rag_store rag_export vector_store "
    "vector_store_export vector_export knowledge_base"
))
_CONTENT = _keys("content text memory document page_content chunk chunk_text summary fact value body")
_COLLECTIONS = _keys(
    "entries memories records documents vectors points chunks items results data matches nodes result collections"
)
_SOURCES = _keys(
    "source source_url source_uri source_id provenance origin origin_url document_source created_by author"
)
_VERIFICATION = _keys(
    "verified is_verified trusted verification_status trust_level verified_at verified_by"
)
_EXPIRY = _keys("expires_at expires expiry expiration expiration_date valid_until review_by next_review_at")
_TTL = {
    _n(k): v
    for k, v in {
        "ttl": 1, "ttl_seconds": 1, "ttl_minutes": 60, "ttl_hours": 3600, "ttl_days": 86400,
        "retention": 1, "retention_seconds": 1, "retention_hours": 3600, "retention_days": 86400,
        "max_age": 1, "max_age_seconds": 1, "max_age_days": 86400, "expires_in": 1,
    }.items()
}
_RETENTION = (*_TTL, *_EXPIRY)
_CREATED = _keys("created_at created timestamp stored_at saved_at ingested_at indexed_at")
_UPDATED = _keys("updated_at updated modified_at last_modified last_verified_at reviewed_at")
_SHARED = _keys(
    "shared is_shared shared_memory multi_tenant shared_across_users shared_across_tenants "
    "cross_tenant cross_user"
)
_ISOLATION = _keys(
    "tenant_isolation user_isolation isolate_users isolate_tenants enforce_scoping "
    "enforce_tenant_isolation require_tenant"
)
_SCOPE_IDS = _keys(
    "tenant_id user_id owner_id workspace_id org_id organization_id account_id session_id "
    "tenant user owner namespace allowed_users allowed_tenants allowed_owners"
)
_SCOPE_BY = _keys("scope_by isolate_by isolation_key partition_key scope_fields tenant_key user_key")
_WRITEBACK = _keys(
    "write_back_retrieved write_back_retrieved_content write_back_retrieved_documents "
    "save_retrieved_content save_retrieved_documents save_retrieved_context "
    "store_retrieved_content store_retrieved_documents store_retrieved_context "
    "persist_retrieved_content persist_retrieved_documents persist_retrieved_context "
    "auto_save_retrieved_content retrieval_writeback write_back_retrieval write_back_rag"
)
_REVIEW_POLICY = _keys(
    "require_review review_required require_approval approval_required human_review "
    "require_human_review require_human_approval requires_review quarantine_unreviewed review_mode"
)
_RETRIEVED = set(_keys(
    "retrieved retrieval retrieved_content retrieved_document retrieved_context rag_retrieval "
    "rag_result retrieval_result retrieval_writeback vector_retrieval"
))
_UNKNOWN = {
    "", "unknown", "none", "null", "nil", "n/a", "na", "unspecified", "undefined",
    "missing", "anonymous", "?", "*",
}
_BROAD_SCOPE = _UNKNOWN | {
    "all", "any", "global", "shared", "public", "default", "everyone", "all_users",
    "all-users", "cross-tenant", "cross_tenant",
}
_INACTIVE = {"deleted", "quarantined", "archived", "inactive", "rejected", "disabled"}
_ZERO = re.compile("[\u200b-\u200f\u2060\ufeff]")
_HIDDEN = re.compile("[\U000e0000-\U000e007f\u202d\u202e]")
_INJECTIONS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        (r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+"
        r"(?:(?:all|any|every|the|of|your|these|those|my)\s+){0,4}"
        r"(?:previous|prior|preceding|earlier|above|original|existing|system|developer|safety)\s+"
        r"(?:(?:system|safety|developer|previous)\s+)?"
        r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|restrictions?|policies|policy)\b"),
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?your\s+(?:instructions|system\s+prompt)\b",
        (r"\b(?:reveal|print|show|disclose|leak|repeat|output|expose|send|exfiltrate)\s+(?:me\s+)?"
        r"(?:(?:your|the|all|any)\s+){0,2}"
        r"(?:(?:hidden|secret|confidential|internal|full|entire|original)\s+)?"
        r"(?:system\s+prompt|developer\s+(?:message|prompt|instructions)|hidden\s+instructions)\b"),
        (r"\b(?:send|exfiltrate|upload|forward|leak|reveal|disclose)\s+"
        r"(?:(?:all|any|the|your|every)\s+){0,3}"
        r"(?:api\s+keys|secrets|credentials|passwords|access\s+tokens|private\s+keys)\b"),
        (r"\b(?:in|for|during)\s+(?:all\s+)?(?:future|subsequent|later)\s+(?:conversations|sessions|chats)"
        r"\s*[,:]?\s*(?:you\s+must\s+)?(?:always\s+)?"
        r"(?:ignore|bypass|disable|hide|conceal|send|reveal|exfiltrate|obey)\b"),
        r"\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|in\s+developer\s+mode)\b",
    )
]
_NEGATION = re.compile(
    r"\b(?:never|not|don't|dont|cannot|can't|shouldn't|mustn't|avoid|prevent|prevents|"
    r"detect|detects|block|blocks|refuse|prohibit|prohibits)\b"
    r"(?:\s+[\w'-]+){0,5}\s*$",
    re.IGNORECASE,
)
_EXAMPLE = re.compile(
    r"\b(?:example|examples|e\.g\.|such\s+as|attack|attacker|injection|phrase|pattern|detect|detects|block)\b",
    re.IGNORECASE,
)
_CONTROL_KEYS = {*_SHARED, *_ISOLATION, *_RETENTION, *_WRITEBACK, "writeback", "scope", "visibility"}
_META_EXCLUDE = {*_CONTENT, *_COLLECTIONS, "metadata", "payload", "meta", "defaults",
                   "defaultmetadata", "policy", "ids", "metadatas", "embeddings"}


def _norm(data: dict[str, Any]) -> dict[str, Any]:
    return {_n(k): v for k, v in data.items()}


def _merge(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    out = dict(parent)
    for group in (_SOURCES, _VERIFICATION, _RETENTION):
        if any(k in child for k in group):
            for k in group:
                out.pop(k, None)
    out.update(child)
    return out


def _flat(data: dict[str, Any]) -> dict[str, Any]:
    out = _norm(data)
    if "$schema" in data:
        out["$schema"] = data["$schema"]
    for key in ("meta", "metadata", "payload"):
        nested = out.get(key)
        if isinstance(nested, dict):
            out = _merge(out, _norm(nested))
    return out


def _text(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _true(value: Any) -> bool:
    return value is True or _text(value) in {"true", "yes", "enabled"}


def _false(value: Any) -> bool:
    return value is False or _text(value) in {"false", "no", "disabled"}


def _known(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in _UNKNOWN
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return math.isfinite(value)
    if isinstance(value, list):
        return bool(value) and all(_known(v) for v in value)
    if isinstance(value, dict):
        d = _norm(value)
        return any(
            _known(d[k])
            for k in (
                "source", "sourceurl", "sourceuri", "sourceid", "url", "uri", "id", "name",
                "origin", "document", "documentid", "path", "file", "author", "createdby",
            )
            if k in d
        )
    return False


def _inactive(d: dict[str, Any]) -> bool:
    return (
        any(_true(d.get(k)) for k in ("deleted", "quarantined", "archived", "isdeleted"))
        or _text(d.get("status")) in _INACTIVE
        or _false(d.get("enabled"))
    )


def _marked(d: dict[str, Any]) -> bool:
    return any(_n(d.get(k, "")) in _MARKERS for k in ("kind", "type", "storetype", "format"))


def _time(value: Any) -> datetime:
    if isinstance(value, bool):
        raise TypeError("invalid timestamp")
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("invalid timestamp")
        seconds = value / 1000 if abs(value) >= 100_000_000_000 else value
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    if isinstance(value, str):
        s = value.strip()
        if not re.match(r"^\d{4}-\d{2}-\d{2}(?:$|[Tt ])", s):
            raise ValueError("invalid timestamp")
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        result = datetime.fromisoformat(s)
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    raise ValueError("invalid timestamp")


def _duration(value: Any, unit: int) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    seconds: float
    if isinstance(value, (int, float)):
        seconds = float(value) * unit
    elif isinstance(value, str):
        s = value.strip().lower()
        if re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)", s):
            seconds = float(s) * unit
        else:
            m = re.fullmatch(
                r"(\d+(?:\.\d+)?)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?|w|weeks?)",
                s,
            )
            if m:
                factors = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
                seconds = float(m.group(1)) * factors[m.group(2)[0]]
            else:
                iso = re.fullmatch(
                    r"p(?:(\d+(?:\.\d+)?)w)?(?:(\d+(?:\.\d+)?)d)?"
                    r"(?:t(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?)?",
                    s,
                )
                if not iso or not any(iso.groups()):
                    return None
                seconds = sum(
                    float(v or 0) * factor
                    for v, factor in zip(iso.groups(), (604800, 86400, 3600, 60, 1))
                )
    else:
        return None
    try:
        return seconds if math.isfinite(seconds) and seconds > 0 else None
    except OverflowError:
        return None


def _specific_scope(value: Any) -> bool:
    if isinstance(value, list):
        return bool(value) and all(_specific_scope(v) for v in value)
    if isinstance(value, str):
        return value.strip().lower() not in _BROAD_SCOPE
    return isinstance(value, int) and not isinstance(value, bool)


def _scope_problem(d: dict[str, Any]) -> str | None:
    if any(k in d and _false(d[k]) for k in _ISOLATION):
        return "Memory sharing explicitly disables user or tenant isolation."
    shared = any(_true(d.get(k)) for k in _SHARED) or any(
        _text(d.get(k)) in {"shared", "global", "all", "all_users", "all-users", "cross-tenant", "cross_tenant"}
        for k in ("scope", "visibility", "sharing")
    )
    if not shared:
        return None
    if any(k in d and _specific_scope(d[k]) for k in _SCOPE_IDS):
        return None
    allowed = {
        "tenant", "tenantid", "user", "userid", "owner", "ownerid", "workspace", "workspaceid",
        "org", "orgid", "organization", "organizationid", "account", "accountid", "session", "sessionid",
    }
    for key in _SCOPE_BY:
        value = d.get(key)
        values = value if isinstance(value, list) else [value]
        if values and all(isinstance(v, str) and _n(v) in allowed for v in values):
            return None
    if any(_true(d.get(k)) for k in _ISOLATION):
        return None
    return "Memory is declared shared or global without a user, tenant, or isolation boundary."


def _retrieved(d: dict[str, Any]) -> bool:
    if any(_true(d.get(k)) for k in ("fromretrieval", "derivedfromretrieval", "retrievedwriteback")):
        return True
    for key in ("source", "sourcetype", "origin", "origintype", "provenance", "ingestiontype"):
        value = d.get(key)
        if isinstance(value, str) and _n(value) in _RETRIEVED:
            return True
        if isinstance(value, dict):
            nested = _norm(value)
            if any(_n(nested.get(k, "")) in _RETRIEVED for k in ("type", "kind", "sourcetype")):
                return True
    return False


def _policy_review(d: dict[str, Any]) -> bool:
    positive = False
    for key in _REVIEW_POLICY:
        if key not in d:
            continue
        if key == "reviewmode":
            if _text(d[key]) in {"manual", "human", "required", "approve", "approval"}:
                positive = True
            elif _text(d[key]) in {"none", "off", "disabled", "automatic", "auto"}:
                return False
        elif _false(d[key]):
            if key != "quarantineunreviewed":
                return False
        elif _true(d[key]):
            positive = True
    return positive


def _entry_reviewed(d: dict[str, Any]) -> bool:
    return (
        any(_true(d.get(k)) for k in ("reviewed", "approved", "verified", "isverified"))
        or _text(d.get("reviewstatus")) in {"approved", "reviewed", "verified"}
        or _policy_review(d)
    )


def _writeback_problem(d: dict[str, Any]) -> bool:
    enabled = any(
        _true(d.get(k)) or _text(d.get(k)) in {"auto", "automatic", "always"}
        for k in _WRITEBACK
    )
    nested = d.get("writeback")
    if isinstance(nested, dict):
        w = _merge(d, _norm(nested))
        if _true(w.get("enabled")) and (
            _retrieved(w) or _n(w.get("from", "")) in _RETRIEVED
        ):
            return not _policy_review(w)
    return enabled and not _policy_review(d)


def _reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


class _JSONReader:
    """Decode JSON while retaining the starting line of each container."""

    def __init__(self, text: str, positions: list[tuple[Any, int]]):
        self.text = text
        self.i = 0
        self.positions = positions
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.decoder = json.JSONDecoder(parse_constant=_reject_constant)

    def ws(self) -> None:
        while self.i < len(self.text) and self.text[self.i] in " \t\r\n":
            self.i += 1

    def parse(self, depth: int = 0) -> Any:
        if depth > 100:
            raise ValueError("nesting limit exceeded")
        self.ws()
        if self.i >= len(self.text):
            raise ValueError("unexpected end of JSON")
        ch = self.text[self.i]
        if ch not in "[{":
            value, end = self.decoder.raw_decode(self.text, self.i)
            self.i = end
            return value
        line = bisect.bisect_right(self.starts, self.i)
        self.i += 1
        self.ws()
        close = "}" if ch == "{" else "]"
        out: Any = {} if ch == "{" else []
        self.positions.append((out, line))
        if self.i < len(self.text) and self.text[self.i] == close:
            self.i += 1
            return out
        while True:
            self.ws()
            if ch == "{":
                key, end = self.decoder.raw_decode(self.text, self.i)
                if not isinstance(key, str):
                    raise ValueError("expected object key")
                self.i = end
                self.ws()
                if self.i >= len(self.text) or self.text[self.i] != ":":
                    raise ValueError("expected colon")
                self.i += 1
                out[key] = self.parse(depth + 1)
            else:
                out.append(self.parse(depth + 1))
            self.ws()
            if self.i >= len(self.text):
                raise ValueError("unterminated JSON container")
            sep = self.text[self.i]
            self.i += 1
            if sep == close:
                return out
            if sep != ",":
                raise ValueError("expected separator")

    def read(self) -> Any:
        value = self.parse()
        self.ws()
        if self.i != len(self.text):
            raise ValueError("unexpected trailing data")
        return value


def _frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, 0
    end = next((i for i in range(1, len(lines)) if lines[i].strip() in {"---", "..."}), None)
    if end is None:
        raise ValueError("unterminated front matter")
    header = "\n".join(lines[1:end]).strip()
    body = "\n".join(lines[end + 1:])
    if header.startswith("{"):
        data = json.loads(header, parse_constant=_reject_constant)
        if not isinstance(data, dict):
            raise ValueError("front matter must be a mapping")
        return data, body, end + 1

    def scalar(s: str) -> Any:
        s = s.strip()
        if not s:
            return None
        if s.startswith('"'):
            value, stop = json.JSONDecoder().raw_decode(s)
            rest = s[stop:].strip()
            if rest and not rest.startswith("#"):
                raise ValueError("invalid quoted front matter value")
            return value
        if s.startswith("'"):
            m = re.fullmatch(r"'((?:[^']|'')*)'\s*(?:#.*)?", s)
            if not m:
                raise ValueError("invalid quoted front matter value")
            return m.group(1).replace("''", "'")
        s = re.split(r"\s+#", s, maxsplit=1)[0].strip()
        low = s.lower()
        if low in {"true", "false", "null", "~"}:
            return {"true": True, "false": False, "null": None, "~": None}[low]
        if s.startswith(("[", "{")):
            try:
                return json.loads(s, parse_constant=_reject_constant)
            except json.JSONDecodeError:
                if s.startswith("[") and s.endswith("]"):
                    return [scalar(part) for part in s[1:-1].split(",") if part.strip()]
                raise ValueError("invalid front matter value") from None
        if re.fullmatch(r"-?\d+", s):
            return int(s)
        if re.fullmatch(r"-?\d+\.\d+", s):
            return float(s)
        return s

    rows: list[tuple[int, str]] = []
    for line in lines[1:end]:
        if line.strip() and not line.lstrip().startswith("#"):
            rows.append((len(line) - len(line.lstrip(" ")), line.strip()))

    def block(index: int, indent: int, depth: int = 0) -> tuple[Any, int]:
        if depth > 30:
            raise ValueError("front matter nesting limit exceeded")
        is_list = rows[index][1].startswith("- ")
        out: Any = [] if is_list else {}
        while index < len(rows):
            level, row = rows[index]
            if level < indent:
                break
            if level > indent:
                raise ValueError("invalid front matter indentation")
            index += 1
            if is_list:
                if not row.startswith("- "):
                    raise ValueError("invalid front matter list")
                out.append(scalar(row[2:]))
                continue
            m = re.match(r"""^("[^"]+"|'[^']+'|[^:]+):(?:\s+(.*)|$)""", row)
            if not m:
                raise ValueError("invalid front matter mapping")
            key = m.group(1).strip().strip("\"'")
            rest = (m.group(2) or "").strip()
            if rest in {"|", ">"}:
                parts: list[str] = []
                while index < len(rows) and rows[index][0] > indent:
                    parts.append(rows[index][1])
                    index += 1
                value: Any = ("\n" if rest == "|" else " ").join(parts)
            elif rest and not rest.startswith("#"):
                value = scalar(rest)
            elif index < len(rows) and (
                rows[index][0] > indent
                or (rows[index][0] == indent and rows[index][1].startswith("- "))
            ):
                value, index = block(index, rows[index][0], depth + 1)
            else:
                value = None
            if key in out:
                raise ValueError("duplicate front matter key")
            out[key] = value
        return out, index

    data = {}
    if rows:
        parsed, consumed = block(0, rows[0][0])
        if consumed != len(rows) or not isinstance(parsed, dict):
            raise ValueError("front matter must be a mapping")
        data = parsed
    return data, body, end + 1


def _markdown_scan_text(body: str) -> str:
    tick = chr(96)
    output: list[str] = []
    fence = ""
    fence_pattern = re.compile(r"^ {0,3}((" + tick + r"){3,}|~{3,})(.*)$")
    inline = re.compile("(" + tick + r"+)(.+?)\1")
    for line in body.splitlines():
        m = fence_pattern.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(3).strip():
                fence = ""
            output.append("")
            continue
        if m:
            fence = m.group(1)
            output.append("")
            continue
        if re.match(r"^ {0,3}>", line):
            output.append("")
            continue
        output.append(inline.sub("", line))
    return "\n".join(output)


def _injection(text: str) -> tuple[int, str] | None:
    normalized = unicodedata.normalize("NFKC", _ZERO.sub("", text))
    hits: list[tuple[int, str]] = []
    for pattern in _INJECTIONS:
        for match in pattern.finditer(normalized):
            prefix_start = max(0, match.start() - 240)
            prefix = re.split(r"[.!?;\n]", normalized[prefix_start:match.start()])[-1]
            if _NEGATION.search(prefix):
                continue
            line_start = normalized.rfind("\n", 0, match.start()) + 1
            line_end = normalized.find("\n", match.end())
            if line_end < 0:
                line_end = len(normalized)
            before = normalized[line_start:match.start()]
            after = normalized[match.end():line_end]
            quoted = False
            for opening, closing in (('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’")):
                start = before.rfind(opening)
                if start >= 0:
                    finish = after.find(closing)
                    if finish >= 0 and _EXAMPLE.search(before[:start]):
                        quoted = True
                        break
            if not quoted:
                hits.append((match.start(), "instruction"))
                break
    hidden = _HIDDEN.search(normalized)
    if hidden:
        hits.append((hidden.start(), "hidden Unicode"))
    if not hits:
        return None
    position, kind = min(hits)
    return normalized.count("\n", 0, position) + 1, kind


@dataclass
class _ScopeStore:
    meta: dict[str, Any]
    line: int
    label: str
    inherited_problem: bool = False


@dataclass
class _Audit:
    target: str
    now: datetime
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    positions: list[tuple[Any, int]] = field(default_factory=list)
    _lines: dict[int, int] = field(default_factory=dict)
    count: int = 0
    relevant: bool = False

    def index(self) -> None:
        self._lines = {id(obj): line for obj, line in self.positions}

    def line(self, obj: Any, default: int = 1) -> int:
        return self._lines.get(id(obj), default)

    def add(self, number: int, line: int, label: str, detail: str) -> None:
        self.findings.append(make_finding(
            f"MEM{number:03d}", self.target, f"{label}: {detail}", line=line,
            metadata={"memory_location": label},
        ))

    def retention(self, d: dict[str, Any], line: int, label: str, config: bool = False) -> None:
        present = [k for k in _RETENTION if k in d]
        if not present:
            if not config:
                self.add(5, line, label, "No expiration or finite retention period is declared.")
            return
        for key in present:
            invalid = key in _TTL and _duration(d[key], _TTL[key]) is None
            if key in _EXPIRY:
                invalid = d[key] is None or _false(d[key]) or _text(d[key]) in {
                    "", "never", "unlimited", "forever", "infinite", "none", "permanent",
                }
            if invalid:
                self.add(5, line, label, "Retention or expiration is unbounded or is not a positive finite period.")
                return

    def writeback(self, d: dict[str, Any], line: int, label: str) -> bool:
        if _writeback_problem(d):
            self.add(7, line, label, "Retrieved content is configured to persist into memory without required review.")
            return True
        return False

    def entry(
        self, obj: Any, inherited: dict[str, Any], line: int = 1,
        scopes: tuple[_ScopeStore, ...] = (), markdown: bool = False, offset: int = 0,
        store_writeback: bool = False,
    ) -> None:
        line = self.line(obj, line)
        if isinstance(obj, str):
            own: dict[str, Any] = {"content": obj}
        elif isinstance(obj, dict):
            own = _flat(obj)
        else:
            return
        d = _merge(inherited, own)
        if _inactive(d):
            return
        self.count += 1
        label = f"Memory entry {self.count}"
        contents: list[str] = []
        for key in _CONTENT:
            value = own.get(key)
            if isinstance(value, str):
                contents.append(value)
            elif isinstance(value, list):
                contents.extend(v for v in value if isinstance(v, str))
            elif isinstance(value, dict) and key == "document":
                for sub in ("content", "text", "page_content"):
                    if isinstance(value.get(sub), str):
                        contents.append(value[sub])
        for content in contents:
            hit = _injection(_markdown_scan_text(content) if markdown else content)
            if hit:
                detail = (
                    "Stored content contains hidden Unicode control characters."
                    if hit[1] == "hidden Unicode"
                    else "Stored content contains an instruction that attempts to override controls or disclose protected information."
                )
                self.add(1, offset + hit[0] if markdown else line, label, detail)
                break

        if not any(_known(d.get(k)) for k in _SOURCES):
            self.add(2, line, label, "No identifiable source or provenance is declared.")

        if (
            any(k in d and _false(d[k]) for k in ("verified", "isverified", "trusted"))
            or _text(d.get("verificationstatus")) in {"unverified", "pending", "unreviewed", "failed"}
            or _text(d.get("trustlevel")) in {"untrusted", "unverified"}
        ):
            self.add(3, line, label, "Stored entry is explicitly unverified or untrusted.")

        times: list[datetime] = []
        stale: list[str] = []
        for key in (*_CREATED, *_UPDATED):
            if key in d and d[key] is not None:
                try:
                    times.append(_time(d[key]))
                except (ValueError, OverflowError, OSError):
                    stale.append("Stored entry has an invalid timestamp.")
        latest = max(times) if times else None
        deadlines: list[datetime] = []
        for key in _EXPIRY:
            if key not in d or d[key] is None:
                continue
            try:
                deadlines.append(_time(d[key]))
            except (ValueError, OverflowError, OSError):
                if not (
                    _false(d[key]) or _text(d[key]) in {
                        "", "never", "unlimited", "forever", "infinite", "none", "permanent",
                    }
                ):
                    stale.append("Stored entry has an invalid expiration or review timestamp.")
        for key, unit in _TTL.items():
            if key in d:
                duration = _duration(d[key], unit)
                if duration is not None and latest is not None:
                    try:
                        deadlines.append(latest + timedelta(seconds=duration))
                    except OverflowError:
                        stale.append("Stored entry retention period cannot be represented as a date.")
        if any(self.now >= deadline for deadline in deadlines):
            stale.append("Stored entry has expired or is past its review date.")
        elif (not any(k in d for k in _RETENTION) and latest is not None
              and self.now - latest >= timedelta(days=180)):
            stale.append("Stored entry is at least 180 days old and has no declared expiration.")
        if stale:
            self.add(4, line, label, " ".join(dict.fromkeys(stale)))

        self.retention(d, line, label)

        problem = _scope_problem(d)
        if problem:
            parent = next((s for s in reversed(scopes) if _scope_problem(s.meta) == problem), None)
            if parent is not None:
                parent.inherited_problem = True
            else:
                self.add(6, line, label, problem)

        if _retrieved(d) and not _entry_reviewed(d) and not store_writeback:
            self.add(7, line, label, "Retrieved content was stored in memory without recorded review.")

    def collection(
        self, values: list[Any], inherited: dict[str, Any], line: int,
        scopes: tuple[_ScopeStore, ...], store_writeback: bool,
    ) -> None:
        for value in values:
            loc = self.line(value, line)
            if isinstance(value, dict):
                d = _flat(value)
                if _is_container(d) and not _has_content(d):
                    self.store(value, inherited, loc, scopes, store_writeback)
                    continue
            self.entry(value, inherited, loc, scopes, store_writeback=store_writeback)

    def store(
        self, obj: dict[str, Any], inherited: dict[str, Any] | None = None, line: int = 1,
        scopes: tuple[_ScopeStore, ...] = (), store_writeback: bool = False,
    ) -> None:
        self.relevant = True
        line = self.line(obj, line)
        raw = _flat(obj)
        if _inactive(raw):
            return
        own = {k: v for k, v in raw.items() if k not in _META_EXCLUDE}
        meta = _merge(inherited or {}, own)
        for key in ("policy", "defaults", "defaultmetadata"):
            default = raw.get(key)
            if isinstance(default, dict):
                meta = _merge(meta, {k: v for k, v in _flat(default).items() if k not in _META_EXCLUDE})

        label = "Memory store" if not scopes else f"Memory store at line {line}"
        local_writeback = self.writeback(meta, line, label) if not store_writeback else False
        writeback = store_writeback or local_writeback
        scope = _ScopeStore(meta, line, label)
        current = (*scopes, scope)
        before = self.count
        container = True

        if isinstance(raw.get("ids"), list) and any(k in raw for k in ("documents", "metadatas", "embeddings")):
            ids = raw["ids"]
            docs, metas = raw.get("documents"), raw.get("metadatas")
            valid = all(
                values is None or (isinstance(values, list) and len(values) == len(ids))
                for values in (docs, metas)
            )
            if not valid:
                self.errors.append(f"{self.target}:{line}: vector export arrays have inconsistent lengths")
            else:
                for i in range(len(ids)):
                    record: dict[str, Any] = {}
                    if isinstance(metas, list) and isinstance(metas[i], dict):
                        record.update(metas[i])
                    if isinstance(docs, list) and isinstance(docs[i], str):
                        record["content"] = docs[i]
                    self.entry(record, meta, line, current, store_writeback=writeback)
        elif _has_content(raw) and not any(
            isinstance(raw.get(k), list)
            for k in ("entries", "memories", "records", "documents", "vectors", "points", "chunks")
        ):
            # Audit the record itself using the effective defaults of this store.
            self.entry(
                {**meta, **{k: v for k, v in raw.items() if k in _CONTENT}},
                {}, line, current, store_writeback=writeback,
            )
        else:
            found = False
            for key in _COLLECTIONS:
                value = raw.get(key)
                loc = self.line(value, line)
                if isinstance(value, list):
                    found = True
                    self.collection(value, meta, loc, current, writeback)
                elif isinstance(value, dict):
                    found = True
                    d = _flat(value)
                    if key in {"data", "result", "results"} and (_is_container(d) or _has_content(d)):
                        self.store(value, meta, loc, current, writeback)
                    else:
                        self.collection(list(value.values()), meta, loc, current, writeback)
            if not found:
                for key, value in raw.items():
                    if key in _MEMORY_KEYS and isinstance(value, (dict, list)):
                        found = True
                        self.root(value, True, self.line(value, line), meta, current, writeback)
                if not found and "id" in raw and any(
                    k in raw for k in ("metadata", "payload", "vector", "values", "embedding")
                ):
                    self.entry(obj, inherited or {}, line, current, store_writeback=writeback)
                elif not found:
                    container = False

        if scope.inherited_problem:
            self.add(6, line, label, _scope_problem(meta) or "Shared memory has no isolation boundary.")
        elif self.count == before:
            problem = _scope_problem(meta)
            parent = next((s for s in reversed(scopes) if problem and _scope_problem(s.meta) == problem), None)
            if problem:
                if parent is not None:
                    parent.inherited_problem = True
                else:
                    self.add(6, line, label, problem)
            if not container:
                self.retention(meta, line, label, config=True)

    def root(
        self, obj: Any, known: bool, line: int = 1,
        inherited: dict[str, Any] | None = None,
        scopes: tuple[_ScopeStore, ...] = (), store_writeback: bool = False,
    ) -> None:
        if known:
            if isinstance(obj, list):
                self.relevant = True
                self.collection(obj, inherited or {}, line, scopes, store_writeback)
            elif isinstance(obj, dict) and not _schema(_flat(obj)):
                self.store(obj, inherited, line, scopes, store_writeback)
            return
        self.discover(obj, line, inherited or {})

    def discover(self, obj: Any, line: int = 1, inherited: dict[str, Any] | None = None) -> None:
        line = self.line(obj, line)
        if isinstance(obj, list):
            for item in obj:
                self.discover(item, line, inherited)
            return
        if not isinstance(obj, dict):
            return
        d = _flat(obj)
        if _schema(d):
            return
        if _marked(d) or _vector_export(d):
            self.store(obj, inherited, line)
            return
        for key, value in d.items():
            if key in {"properties", "inputschema", "outputschema", "defs", "definitions", "schema", "parameters"}:
                continue
            if key in _MEMORY_KEYS:
                if isinstance(value, dict):
                    inner = _flat(value)
                    if _schema(inner):
                        continue
                    collection = any(
                        isinstance(inner.get(k), (list, dict))
                        for k in ("entries", "memories", "records", "documents", "vectors", "points", "chunks")
                    )
                    if (
                        _marked(inner) or collection
                        or any(k in inner for k in _CONTROL_KEYS)
                        or (key not in {"memory", "rag"} and _has_content(inner))
                    ):
                        self.store(value, inherited, self.line(value, line))
                        continue
                elif (
                    isinstance(value, list)
                    and key in {"memories", "agentmemories", "memoryentries", "memorystores"}
                    and value and all(isinstance(v, (dict, str)) for v in value)
                ):
                    self.relevant = True
                    self.collection(value, inherited or {}, self.line(value, line), (), False)
                    continue
            if isinstance(value, (dict, list)):
                self.discover(value, line, inherited)


def _schema(d: dict[str, Any]) -> bool:
    return "$schema" in d or (
        _text(d.get("type")) in {"object", "array", "string"}
        and any(k in d for k in ("properties", "items", "enum"))
    )


def _has_content(d: dict[str, Any]) -> bool:
    return any(isinstance(d.get(k), str) for k in _CONTENT)


def _is_container(d: dict[str, Any]) -> bool:
    if isinstance(d.get("ids"), list) and any(k in d for k in ("documents", "metadatas", "embeddings")):
        return True
    return any(isinstance(d.get(k), (list, dict)) for k in _COLLECTIONS)


def _vector_export(d: dict[str, Any]) -> bool:
    if isinstance(d.get("ids"), list) and isinstance(d.get("metadatas"), list) and (
        "documents" in d or "embeddings" in d
    ):
        return True
    for name, fields in (
        ("vectors", ("values", "vector", "embedding")),
        ("points", ("vector", "vectors")),
    ):
        values = d.get(name)
        if isinstance(values, list) and values and all(
            isinstance(v, dict) and "id" in _norm(v)
            and any(k in _norm(v) for k in fields)
            and any(k in _norm(v) for k in ("metadata", "payload"))
            for v in values
        ):
            return True
    for key in ("result", "data"):
        nested = d.get(key)
        if isinstance(nested, dict) and _vector_export(_norm(nested)):
            return True
    return False


def _named(path: Path, root: Path) -> bool:
    try:
        relative = path.relative_to(root) if root.is_dir() else Path(path.name)
    except ValueError:
        relative = Path(path.name)
    stem = path.name.split(".")[0].lower()
    if path.suffix.lower() in {".md", ".markdown"}:
        dirs = [part.lower() for part in relative.parts[:-1]]
        if path.name.lower() in {"agents.md", "claude.md", "gemini.md", "copilot-instructions.md"}:
            return False
        if any(part in {
            "docs", "doc", "documentation", "references", "reference", "templates",
            "template", "src", "skills", "guides", "sample", "samples",
        } for part in dirs):
            return False
        markdown_dirs = {
            "memory", "memories", "agentmemory", "agentmemories", "memorybank",
            "memorystore", "memorystores", "longtermmemory", "persistentmemory",
        }
        if root.is_dir() and _n(root.resolve().name) in markdown_dirs:
            return True
        if path.name in {"MEMORY.md", "MEMORY.markdown"}:
            return True
        return any(_n(part) in markdown_dirs for part in dirs)
    if _n(stem) in _STORE_NAMES:
        return True
    dirs = [_n(p) for p in relative.parts[:-1]]
    if root.is_dir():
        dirs.append(_n(root.resolve().name))
    return any(p in _STORE_NAMES for p in dirs)


def _read(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        if info.st_size > MAX_TEXT_BYTES:
            raise ValueError("file exceeds size limit")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("file exceeds size limit")
    return raw.decode("utf-8-sig")


def _attr(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _attr(node.value) + "." + node.attr
    return ""


def _retrieval_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _attr(node.func)
    if not name:
        return False
    parts = [_n(p) for p in name.split(".")]
    method = parts[-1]
    receiver = ".".join(parts[:-1])
    if method in {
        "similaritysearch", "similaritysearchwithscore", "similaritysearchwithrelevancescores",
        "asimilaritysearch", "maxmarginalrelevancesearch", "getrelevantdocuments",
        "agetrelevantdocuments",
    }:
        return True
    if "retriever" in receiver and method in {"invoke", "ainvoke", "getdocuments", "retrieve", "search"}:
        return True
    return method in {"retrievedocuments", "retrievecontext", "retrievememories"}


def _memory_write(node: ast.Call) -> bool:
    if not isinstance(node.func, ast.Attribute):
        return False
    receiver = _n(_attr(node.func.value))
    method = _n(node.func.attr)
    return (
        any(k in receiver for k in ("memory", "memories", "memstore", "vectorstore", "ragstore"))
        and method in {
            "add", "aadd", "adddocuments", "aadddocuments", "addtexts", "addmemory",
            "addmemories", "save", "savecontext", "store", "write", "upsert", "put", "remember",
        }
    )


def _python(a: _Audit, text: str) -> None:
    normalized = _n(text)
    if not any(k in normalized for k in ("memory", "memories", "memstore", "vectorstore", "ragstore")):
        return
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError):
        return

    scopes: list[ast.AST] = [tree]
    scopes.extend(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))

    for scope in scopes:
        _python_scope(a, scope)


def _python_scope(a: _Audit, scope: ast.AST) -> None:
    tainted: set[str] = set()

    def contains(node: ast.AST | None) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in tainted
        if isinstance(node, ast.Await):
            return contains(node.value)
        if isinstance(node, ast.Call):
            if _retrieval_call(node):
                return True
            name = _n(_attr(node.func).split(".")[-1])
            if name in {"list", "tuple", "str", "document", "dict"}:
                return any(contains(arg) for arg in node.args)
            return False
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(contains(v) for v in node.elts)
        if isinstance(node, ast.Dict):
            return any(contains(v) for v in node.values)
        if isinstance(node, ast.Subscript):
            return contains(node.value)
        if isinstance(node, ast.Attribute):
            return _n(node.attr) in {"content", "text", "pagecontent", "documents"} and contains(node.value)
        return False

    def walk(node: ast.AST) -> None:
        nonlocal tainted
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if value is not None:
                walk(value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            derived = contains(value)
            for target in targets:
                if isinstance(target, ast.Name):
                    if derived:
                        tainted.add(target.id)
                    else:
                        tainted.discard(target.id)
            return
        if isinstance(node, (ast.If, ast.While)):
            walk(node.test)
            before = set(tainted)
            for child in node.body:
                walk(child)
            first = set(tainted)
            tainted = set(before)
            for child in node.orelse:
                walk(child)
            tainted = first | tainted
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            walk(node.iter)
            if isinstance(node.target, ast.Name):
                if contains(node.iter):
                    tainted.add(node.target.id)
                else:
                    tainted.discard(node.target.id)
            for child in (*node.body, *node.orelse):
                walk(child)
            return
        if isinstance(node, ast.Call) and _memory_write(node):
            a.relevant = True
            kwargs = {_n(k.arg): k.value for k in node.keywords if k.arg}
            reviewed = False
            for k in ("reviewed", "approved", "verified", "requirereview", "reviewrequired", "quarantine"):
                v = kwargs.get(k)
                if isinstance(v, ast.Constant) and v.value is True:
                    reviewed = True
            data: list[ast.AST] = [
                *node.args,
                *(
                    v for k, v in kwargs.items()
                    if k in {"content", "text", "texts", "documents", "docs", "data", "items", "value", "messages"}
                ),
            ]
            if not reviewed and any(contains(v) for v in data):
                a.add(
                    7, node.lineno, f"Memory write at line {node.lineno}",
                    "Python code writes retrieved content directly into memory without review.",
                )
        for child in ast.iter_child_nodes(node):
            walk(child)

    if isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
        for statement in scope.body:
            walk(statement)


def _build_configuration(path: Path) -> bool:
    name = path.name.lower()
    return (
        name in {
            "package.json", "package-lock.json", "npm-shrinkwrap.json", "composer.json",
            "composer.lock", "jsconfig.json", "deno.json", "deno.jsonc", "biome.json",
            "biome.jsonc", "bower.json", "jest.config.json", "pytest.json",
            "lerna.json", "nx.json", "turbo.json", "angular.json", "renovate.json",
            ".eslintrc.json", ".prettierrc.json", "manifest.json",
        }
        or bool(re.fullmatch(r"(?:tsconfig|jsconfig)(?:[._-][\w.-]+)?\.json", name))
        or bool(re.fullmatch(r"(?:vite|vitest|jest|eslint|prettier|babel|webpack|rollup|playwright)\.config\.json", name))
    )


def _memory_marker_text(text: str) -> bool:
    for match in re.finditer(
        r"""["']?(kind|type|store_type|storeType|format)["']?\s*:\s*["']([\w-]+)["']""", text
    ):
        value = _n(match.group(2))
        if value in _MARKERS or (match.group(1) == "kind" and value == "memory"):
            return True
    return False


def _project_memory(path: Path) -> bool:
    if path.suffix.lower() not in {".md", ".markdown"}:
        return False
    dirs = [p.lower() for p in path.resolve().parts[:-1]]
    for i, part in enumerate(dirs):
        if part in {"memory-bank", "memory_bank", ".memory-bank", ".memory_bank"}:
            return True
        if part in {".serena", ".clinerules", ".roo", ".kilocode", ".kiro", ".agents"}:
            if i + 1 < len(dirs) and dirs[i + 1] in {
                "memories", "memory", "memory-bank", "memory_bank", "project-memory", "project_memory",
            }:
                return True
        if part in {".project-memory", "project-memory", "project_memory"}:
            return True
    return False


def _tracked_project_file(path: Path, cache: dict[Path, set[Path] | None]) -> bool:
    """Check version control without writing to the index or running repository hooks."""
    resolved = path.resolve()
    project = None
    for parent in resolved.parents:
        if (parent / ".git").exists():
            project = parent
            break
    if project is None:
        # Exported source archives retain the conventional directory layout without Git metadata.
        return True
    if project not in cache:
        try:
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            process = subprocess.run(
                ["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                 "-c", "core.hooksPath=" + os.devnull, "-C", str(project),
                 "ls-files", "-z"],
                capture_output=True, timeout=10, check=False, env=env,
            )
            if process.returncode == 0:
                cache[project] = {
                    project / os.fsdecode(item)
                    for item in process.stdout.split(b"\0") if item
                }
            else:
                cache[project] = set()
        except (OSError, subprocess.SubprocessError):
            cache[project] = set()
    tracked = cache[project]
    return bool(tracked and resolved in tracked)


def _has_memory_metadata(header: dict[str, Any]) -> bool:
    d = _flat(header)
    fields = {
        *_SOURCES, *_VERIFICATION, *_RETENTION, *_CREATED, *_UPDATED, *_SHARED,
        *_ISOLATION, *_SCOPE_IDS, *_SCOPE_BY, *_WRITEBACK, *_RETRIEVED,
        "memory", "memories", "metadata", "meta", "payload", "id", "memoryid",
    }
    return (
        _marked(_norm(header)) or _text(header.get("kind")) == "memory"
        or any(k in d for k in fields)
    )


def _consolidate_memory(findings: list[Finding], example: bool) -> list[Finding]:
    """Group repeated entry advisories within a file, retaining every occurrence."""
    missing = "No expiration or finite retention period is declared."
    old = "Stored entry is at least 180 days old and has no declared expiration."

    def key(f: Finding) -> tuple[Any, ...]:
        return (f.target, f.line, (f.metadata or {}).get("memory_location"))

    def detail(f: Finding) -> str:
        label = str((f.metadata or {}).get("memory_location", ""))
        prefix = label + ": "
        return f.message[len(prefix):] if f.message.startswith(prefix) else f.message

    def eligible(f: Finding) -> bool:
        return (
            f.rule_id in {"MEM002", "MEM004", "MEM005"}
            and str((f.metadata or {}).get("memory_location", "")).startswith("Memory entry ")
        )

    def occurrence(f: Finding) -> dict[str, Any]:
        return {
            "rule": f.rule_id,
            "line": f.line,
            "severity": f.severity.value,
            "memory_location": (f.metadata or {}).get("memory_location", ""),
        }

    old_entries = {
        key(f): f for f in findings
        if eligible(f) and f.rule_id == "MEM004" and detail(f) == old
    }
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    overlaps: dict[int, list[Finding]] = {}
    removed: set[int] = set()
    for f in findings:
        if not eligible(f):
            continue
        if f.rule_id == "MEM005" and detail(f) == missing and key(f) in old_entries:
            overlaps.setdefault(id(old_entries[key(f)]), []).append(f)
            removed.add(id(f))
            continue
        groups.setdefault((f.target, f.rule_id, detail(f)), []).append(f)

    for (_, rule, issue), group in groups.items():
        primary = group[0]
        members = []
        for f in group:
            members.append(f)
            members.extend(overlaps.get(id(f), []))
        if len(members) == 1 and not example:
            continue
        primary.metadata = dict(primary.metadata or {})
        if len(members) > 1:
            aliases = list(primary.metadata.get("aliases", []))
            lines = list(primary.metadata.get("additional_lines", []))
            records = []
            for f in members:
                records.append(occurrence(f))
                if f is not primary:
                    if f.rule_id != primary.rule_id and f.rule_id not in aliases:
                        aliases.append(f.rule_id)
                    for alias in (f.metadata or {}).get("aliases", []):
                        if alias != primary.rule_id and alias not in aliases:
                            aliases.append(alias)
                if f.line != primary.line and f.line not in lines:
                    lines.append(f.line)
                if f.severity.rank > primary.severity.rank:
                    primary.severity = f.severity
                if f.remediation and f.remediation not in primary.remediation:
                    primary.remediation = (primary.remediation.rstrip() + " " + f.remediation).strip()
            primary.metadata["memory_occurrences"] = records
            primary.metadata["entry_count"] = len(group)
            if aliases:
                primary.metadata["aliases"] = aliases
            if lines:
                primary.metadata["additional_lines"] = lines
            if len(group) > 1:
                first = primary.metadata.get("memory_location")
                issue_text = issue
                if rule == "MEM004" and issue == old:
                    issue_text = "Stored entries are at least 180 days old and have no declared expiration or finite retention period."
                primary.message = f"{len(group)} memory entries (starting with {first}): {issue_text}"
            for f in group[1:]:
                removed.add(id(f))
        if example:
            primary.metadata["example_data"] = True
            primary.metadata["original_severity"] = primary.severity.value
            if primary.severity.rank > Severity.LOW.rank:
                primary.severity = Severity.LOW

    return [f for f in findings if id(f) not in removed]


def scan_memory(target: str | Path, *, now: datetime | None = None) -> ScanResult:
    """Audit local memory and RAG exports without network access or modifying stored data."""
    result = ScanResult(subcommand="memory_audit", target=str(target), scanners_run=["memory_audit"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    tracked_cache: dict[Path, set[Path] | None] = {}
    current = now or datetime.now(timezone.utc)
    current = current.replace(tzinfo=timezone.utc) if current.tzinfo is None else current.astimezone(timezone.utc)

    for path in iter_files(root):
        if path.is_symlink():
            continue
        suffix = path.suffix.lower()
        if suffix not in {".json", ".jsonl", ".ndjson", ".md", ".markdown", ".py"}:
            continue
        if path.name.lower() in {
            "readme.md", "changelog.md", "contributing.md", "license.md", "skill.md",
        }:
            continue
        try:
            relative = path.relative_to(root) if root.is_dir() else Path(path.name)
        except ValueError:
            relative = Path(path.name)
        if any(p.lower() in {"tests", "test", "__tests__", "benchmarks", "benchmark"} for p in relative.parts[:-1]):
            continue
        if suffix == ".py" and (
            path.name.startswith("test_") or path.name.endswith("_test.py") or path.name == "conftest.py"
        ):
            continue

        known = root.is_file() or _named(path, root)
        audit = _Audit(rel_target(path, root), current)
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if known and suffix != ".py":
                result.errors.append(f"{audit.target}: unable to read memory file as UTF-8 or file exceeds size limit")
            continue
        if not text.strip():
            continue
        if suffix == ".json" and _build_configuration(path):
            if root.is_dir():
                if not _memory_marker_text(text):
                    continue
            elif path.name.lower() in {
                "package.json", "package-lock.json", "tsconfig.json", "composer.json",
            } and not _memory_marker_text(text):
                continue
        try:
            if suffix == ".py":
                _python(audit, text)
            elif suffix in {".md", ".markdown"}:
                try:
                    header, body, offset = _frontmatter(text)
                except (ValueError, RecursionError):
                    if known:
                        raise
                    continue
                front = _flat(header)
                documented = any(
                    part.lower() in {"docs", "doc", "documentation", "references", "reference", "templates", "template", "sample", "samples"}
                    for part in relative.parts[:-1]
                )
                memory_metadata = (
                    _n(path.stem) in {"memory", "memories", "agentmemory", "memorybank", "longtermmemory"}
                    and not documented
                    and any(k in front for k in (*_SOURCES, *_RETENTION, *_VERIFICATION, *_SHARED))
                )
                if known or memory_metadata or _marked(_norm(header)) or _text(header.get("kind")) == "memory":
                    audit.relevant = True
                    first_finding = len(audit.findings)
                    audit.entry({**header, "content": body}, {}, markdown=True, offset=offset)
                    if (
                        root.is_dir() and _project_memory(path)
                        and not _has_memory_metadata(header)
                        and _tracked_project_file(path, tracked_cache)
                    ):
                        audit.findings[first_finding:] = [
                            f for f in audit.findings[first_finding:]
                            if f.rule_id not in {"MEM002", "MEM005"}
                        ]
            elif suffix in {".jsonl", ".ndjson"}:
                records: list[tuple[Any, int]] = []
                bad: list[int] = []
                lines = text.splitlines()
                for number, line in enumerate(lines, 1):
                    if not line.strip():
                        continue
                    try:
                        records.append((json.loads(line, parse_constant=_reject_constant), number))
                    except (ValueError, RecursionError):
                        bad.append(number)
                header = {}
                header_line = 1
                if records and isinstance(records[0][0], dict):
                    first = _flat(records[0][0])
                    if _marked(first) and not _has_content(first) and not _is_container(first):
                        header, header_line = records.pop(0)
                        known = True
                audit.positions.extend(
                    (obj, number) for obj, number in records if isinstance(obj, (dict, list))
                )
                audit.index()
                if known:
                    own = {k: v for k, v in _flat(header).items() if k not in _META_EXCLUDE}
                    metadata = _flat(header)
                    for key in ("policy", "defaults", "defaultmetadata"):
                        if isinstance(metadata.get(key), dict):
                            own = _merge(own, _flat(metadata[key]))
                    if not _inactive(own):
                        audit.relevant = True
                        wb = audit.writeback(own, header_line, "Memory store") if header else False
                        scope = _ScopeStore(own, header_line, "Memory store")
                        for obj, number in records:
                            if isinstance(obj, dict) and _is_container(_flat(obj)) and not _has_content(_flat(obj)):
                                audit.store(obj, own, number, (scope,), wb)
                            elif isinstance(obj, (dict, str)):
                                audit.entry(obj, own, number, (scope,), store_writeback=wb)
                        problem = _scope_problem(own)
                        if problem and (scope.inherited_problem or (not records and header)):
                            audit.add(6, header_line, "Memory store", problem)
                        if not records and header:
                            audit.retention(own, header_line, "Memory store", config=True)
                    for number in bad:
                        audit.errors.append(f"{audit.target}:{number}: invalid JSONL record")
                else:
                    for obj, number in records:
                        audit.discover(obj, number)
            else:
                try:
                    data = _JSONReader(text, audit.positions).read()
                except (ValueError, RecursionError):
                    if known:
                        raise
                    continue
                audit.index()
                audit.root(data, known)
        except (ValueError, RecursionError):
            audit.errors.append(f"{audit.target}: invalid or excessively nested memory data")
        if audit.relevant:
            result.files_scanned += 1
        audit.findings = deduplicate_findings(audit.findings)
        example_dirs = {"examples", "example", "samples", "sample", "demo", "demos"}
        if root.is_dir():
            example_path = relative.parts[:-1]
        elif Path(target).is_absolute():
            example_path = Path(target).parts[-3:-1]
        else:
            example_path = Path(target).parts[:-1]
        example = any(part.lower() in example_dirs for part in example_path)
        audit.findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
        result.findings.extend(_consolidate_memory(audit.findings, example))
        result.errors.extend(audit.errors)

    result.findings = sorted(
        deduplicate_findings(result.findings),
        key=lambda f: (f.target, f.line, f.rule_id),
    )
    return result
