"""Opt-in offline checks for signed agent handoffs and tamper-evident records (HND001-HND005)."""

from __future__ import annotations

import ast
import json
import os
import re
import stat
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import (
    ParseError,
    _strip_jsonc,
    parse_yaml_subset,
)
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    iter_files,
    rel_target,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]


class _Dynamic:
    def __repr__(self) -> str:
        return "<dynamic>"


_DYNAMIC = _Dynamic()

_SKIP = {
    "tests", "test", "__tests__", "__mocks__", "docs", "doc", "examples", "example",
    "samples", "sample", "vendor", "_vendor", "third_party", "site-packages",
}
_SUFFIXES = {".json", ".jsonc", ".jsonl", ".ndjson", ".yaml", ".yml", ".toml", ".py"}
_STRONG_HINT = re.compile(
    r"hand[_-]?off|delegat|shared|blackboard|"
    r"(?:agent|a2a)[_-]?(?:audit|ledger|event|memor|task)|"
    r"(?:from|sender|source|delegating|origin)[_-]?agent",
    re.IGNORECASE,
)
_NESTED_HINT = re.compile(
    r"audit[_-]?log|audit[_-]?trail|ledger|event[_-]?log|memory[_-]?(?:store)?|task[_-]?store",
    re.IGNORECASE,
)


def _may_match(text: str) -> bool:
    if _STRONG_HINT.search(text):
        return True
    if _NESTED_HINT.search(text):
        lower = text.lower()
        return "agent" in lower or "a2a" in lower
    return False


@lru_cache(maxsize=16384)
def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _n(value: Any) -> str:
    return _norm(value) if isinstance(value, str) else ""


def _set(words: str) -> frozenset[str]:
    return frozenset(_norm(w) for w in words.split())


_PREFIXES = ("agent", "a2a", "interagent", "multiagent", "agenttoagent")


def _prefixed(words: str) -> frozenset[str]:
    result: set[str] = set()
    for prefix in _PREFIXES:
        for word in words.split():
            base = _norm(prefix + word)
            result.update({base, base + "s", base + "config", base + "policy", base + "security", base + "settings"})
    return frozenset(result)


_MESSAGES = _prefixed("handoff handoffs delegation delegations")
_TASKS = _set(
    "shared_agent_task shared_agent_tasks shared_agent_task_record shared_agent_task_records "
    "agent_shared_task agent_shared_tasks agent_shared_task_record agent_shared_task_records "
    "shared_task_record shared_task_records multi_agent_shared_task multi_agent_shared_tasks "
    "a2a_shared_task a2a_shared_tasks signed_handoffs signed_handoff"
) | _MESSAGES
_GENERIC = _set(
    "handoff handoffs delegation delegations message messages agent_message agent_messages "
    "a2a_message a2a_messages task tasks shared_task shared_tasks task_record task_records "
    "agent_task agent_tasks a2a_task a2a_tasks"
)
_LOGS = _prefixed("audit_log audit_logs audit_trail audit_trails ledger ledgers event_log event_logs") | _set(
    "handoff_log handoff_logs handoff_ledger agent_handoff_log agent_handoff_logs "
    "agent_ledger_entry agent_ledger_entries agent_audit_entry agent_audit_entries "
    "agent_audit_event agent_audit_events shared_agent_ledger"
)
_STORES = _set(
    "agent_memory agent_memories shared_agent_memory shared_agent_memories agent_shared_memory "
    "multi_agent_memory multiagent_shared_memory a2a_memory agent_memory_store agent_memory_stores "
    "shared_agent_memory_store agent_handoff_store agent_handoff_stores handoff_store "
    "a2a_task_store a2a_task_stores agent_task_store agent_task_stores shared_agent_store "
    "shared_agent_stores agent_blackboard shared_agent_blackboard multi_agent_blackboard"
)
_AGENT_PARENTS = _set("agent agents a2a multi_agent multiagent agent_to_agent")

_SECRET_PREFIXES = (
    "agenthandoff", "a2ahandoff", "a2adelegation", "agentdelegation", "handoff", "delegation",
)
_SECRET_SUFFIXES = tuple(_norm(x) for x in (
    "shared_secret", "hmac_secret", "hmac_key", "signing_key",
    "signing_secret", "signature_secret", "handoff_secret", "delegation_secret",
))
_GENERIC_SECRETS = _set("shared_secret hmac_secret hmac_key signing_key signing_secret signature_secret")

_ALL_NAMES = _TASKS | _LOGS | _STORES

_SENDERS = _set("from_agent sender_agent source_agent delegating_agent origin_agent")
_RECEIVERS = _set("to_agent receiver_agent recipient_agent target_agent delegated_agent destination_agent")

_SIGNATURES = _set(
    "signature signatures sig hmac hmac_sha256 hmac_sha512 mac jws jwt signed_payload "
    "signed_message signed_envelope signed_token proof proofs attestation jws_token "
    "message_signature delegation_signature handoff_signature sender_signature"
)
_REPLAY = _set(
    "nonce message_nonce request_nonce timestamp ts issued_at iat created_at sent_at "
    "expires_at expires expiry expiration exp expires_in ttl ttl_seconds max_age max_age_seconds "
    "sequence seq sequence_number counter jti replay_protection anti_replay "
    "valid_until not_after deadline"
)
_PREVIOUS = _set("prev_hash previous_hash parent_hash prev_digest previous_digest prev")
_HASHES = _set("hash entry_hash record_hash event_hash current_hash block_hash digest")

_CONTENT = _set(
    "payload task task_id content data message instructions instruction context summary "
    "permissions scopes scope state status action actions result artifacts parts text body "
    "from_agent to_agent sender_agent receiver_agent recipient_agent target_agent source_agent "
    "delegating_agent delegated_agent sender recipient"
)
_REQUIRE_SIG = _set(
    "require_signature require_signatures require_signed require_signed_messages "
    "require_hmac require_integrity signature_required signatures_required signing_required "
    "sign_messages sign_handoffs sign_tasks signing_enabled enable_signing signed require_attestation"
)
_VERIFY = _set(
    "verify verify_signature verify_signatures verify_hmac verify_mac verify_integrity "
    "verify_proof verify_delegation verify_handoff check_signature check_signatures "
    "signature_verification validate_signature validate_signatures jwt_verify verify_jwt"
)
_BYPASS = _set(
    "skip_verification skip_signature_verification skip_signature_check skip_verify "
    "allow_unsigned allow_unsigned_messages allow_unsigned_handoffs accept_unsigned "
    "accept_unsigned_messages accept_unverified allow_unverified trust_unverified "
    "ignore_signature ignore_signatures disable_signature_verification disable_verification"
)
_ALGORITHMS = _set(
    "alg algorithm algorithms signature_algorithm signature_algorithms signing_algorithm "
    "signing_algorithms allowed_algorithms allowed_algs jwt_algorithm jwt_algorithms hmac_algorithm"
)
_SECRETS = _set(
    "shared_secret hmac_secret hmac_key signing_key signing_secret signature_key signature_secret "
    "secret_key jwt_secret secret private_key handoff_secret delegation_secret"
)
_KEY_REFS = _set(
    "shared_secret shared_secret_env hmac_secret hmac_secret_env hmac_key hmac_key_env "
    "signing_key signing_key_env signing_key_ref signing_secret signing_secret_env "
    "signature_key public_key public_keys trusted_public_keys trusted_keys verification_key "
    "verification_keys verification_key_env jwks jwks_url key_id secret_ref signing"
)
_POLICY = (
    _REQUIRE_SIG | _VERIFY | _BYPASS | _ALGORITHMS | _SECRETS | _KEY_REFS
    | _set("replay_protection anti_replay require_nonce nonce_required require_timestamp transport authentication")
)
_REPLAY_POLICY = _REPLAY | _set(
    "require_nonce nonce_required require_timestamp require_expiry require_expiration "
    "require_freshness check_replay check_replays reject_replays prevent_replay prevent_replays "
    "nonce_store nonce_cache seen_nonces deduplicate dedup max_message_age max_message_age_seconds "
    "clock_skew max_clock_skew allowed_clock_skew replay_window replay_window_seconds "
    "idempotency replay_protection_enabled"
)
_NESTED = _set(
    "security signing signature signature_config verification integrity options config settings "
    "replay replay_protection policy authentication auth"
)
_SCHEMAS = _set(
    "properties $defs defs definitions patternproperties inputschema input_schema jsonschema "
    "parameters parameterschema dependent_schemas $defs"
)


def _false(v: Any) -> bool:
    if v is False:
        return True
    return isinstance(v, str) and v.strip().lower() in {"false", "no", "off", "disabled", "disable", "none"}


def _true(v: Any) -> bool:
    if v is True:
        return True
    return isinstance(v, str) and v.strip().lower() in {"true", "yes", "on", "enabled"}


def _present(v: Any) -> bool:
    if v is None or v is False:
        return False
    if isinstance(v, (str, list, tuple, dict)):
        return bool(v)
    return True


def _reference(v: str) -> bool:
    s = v.strip()
    return bool(
        re.match(r"^(?:\$|<|\{\{|env:|env\.|vault:|secret:|secrets:|file:|keyring:|op://)", s, re.IGNORECASE)
        or re.fullmatch(r"\{\{.*\}\}|%[A-Z_][A-Z0-9_]*%", s)
    )


def _literal_secret(v: Any) -> bool:
    if isinstance(v, bytes):
        return bool(v)
    if not isinstance(v, str) or not v.strip():
        return False
    s = v.strip()
    if _reference(s):
        return False
    # Public verification keys are not shared secrets.
    return not re.search(r"BEGIN [A-Z ]*PUBLIC KEY", s)


def _mapping(d: dict) -> dict[str, Any]:
    return {_n(k): v for k, v in d.items() if isinstance(k, str)}


_TRANSFER = _set(
    "payload task task_id content data message messages instructions instruction context summary "
    "permissions scopes scope state status action actions result artifacts parts text body "
    "delegation delegated_permissions capabilities"
)


def _agent_pair(d: dict[str, Any]) -> bool:
    if _TRANSFER.isdisjoint(d):
        return False
    if any(k in d for k in _SENDERS) and any(k in d for k in _RECEIVERS):
        return True
    role = _n(d.get("type")) or _n(d.get("kind"))
    return (
        role in {"handoff", "delegation", "sharedtask", "agentmessage", "a2amessage"}
        and any(k in d for k in ("from", "sender"))
        and any(k in d for k in ("to", "recipient", "receiver"))
    )


def _kind(key: str, d: dict[str, Any], parent: str = "") -> str:
    declared = ""
    for field in ("type", "kind", "record_type", "event_type"):
        value = d.get(field)
        if isinstance(value, str) and (_n(value) in _TASKS or _n(value) in _LOGS or _n(value) in _STORES):
            declared = _n(value)
            break
    k = _n(key)
    for name in (declared, k):
        if name in _LOGS:
            return "log"
        if name in _STORES:
            return "store"
    if parent in _AGENT_PARENTS:
        if k in {"auditlog", "auditlogs", "audittrail", "ledger", "eventlog"}:
            return "log"
        if k in {"memory", "sharedmemory", "memorystore", "blackboard", "taskstore"}:
            return "store"
    if k in _TASKS or declared in _TASKS or declared in _MESSAGES:
        return "message"
    if (k in _GENERIC or not k) and _agent_pair(d):
        return "message"
    if _agent_pair(d) and k in {"events", "records", "entries", "envelope", "envelopes"}:
        return "message"
    return ""


def _open_access(v: Any) -> bool:
    if isinstance(v, str):
        return _n(v) in {
            "all", "any", "anyone", "anybody", "everyone", "public", "anyagent", "allagents",
            "everyagent", "anonymous", "unrestricted", "agentall", "agentsall",
        } or v.strip() in {"*", "agent:*", "agents:*", "*:"}
    if isinstance(v, list):
        return any(_open_access(item) for item in v if isinstance(item, str))
    return False


class _Audit:
    def __init__(self, root: Path, path: Path, text: str):
        self.root = root
        self.path = path
        self.rel = rel_target(path, root)
        self.text = text
        self.findings: list[Finding] = []
        self.recognized = False
        self.observational = False
        self.emitted: set[tuple[str, int]] = set()
        self.index: dict[str, list[int]] | None = None
        self.used: dict[str, int] = defaultdict(int)

    def emit(self, rule: str, line: int, message: str) -> None:
        key = (rule, max(1, line))
        if key in self.emitted:
            return
        self.emitted.add(key)
        self.findings.append(make_finding(rule, target=self.rel, line=max(1, line), message=message, evidence=message))

    def line_for(self, key: str, default: int) -> int:
        if self.index is None:
            self.index = defaultdict(list)
            for i, text in enumerate(self.text.splitlines(), 1):
                m = re.match(r"""\s*(?:-\s*)?["']?([^"':=\s]+)["']?\s*[:=]""", text)
                if m:
                    self.index[_n(m.group(1).strip("[]").split(".")[-1])].append(i)
        options = self.index.get(_n(key), [])
        if not options:
            return default
        # Prefer a subsequent occurrence while handling nested sibling objects.
        for option in options:
            if option >= default:
                return option
        return options[0]

    def check(self, kind: str, original: dict, line: int, *, policy_hint: bool = False) -> None:
        d = _mapping(original)
        if not d or _false(d.get("enabled")):
            if d:
                self.recognized = True
            return
        flat = dict(d)
        for key in _NESTED:
            value = d.get(key)
            if isinstance(value, dict):
                for nk, nv in _mapping(value).items():
                    flat.setdefault(nk, nv)

        if kind == "message":
            if self.observational and not (set(flat) & (_POLICY - {"transport"})):
                return
            record = bool(set(d) & _CONTENT)
            policy = not record and (policy_hint or bool(set(flat) & _POLICY))
            if not record and not policy:
                return
            self.recognized = True
            self.message(d, flat, line, policy)
        elif kind == "log":
            self.recognized = True
            self.log(d, flat, line)
        elif kind == "store":
            self.recognized = True
            self.store(d, flat, line)

    def message(self, d: dict[str, Any], flat: dict[str, Any], line: int, policy: bool) -> None:
        evidence = dict(flat)
        if not policy:
            for container in ("metadata", "headers", "integrity_metadata", "envelope_metadata"):
                value = d.get(container)
                if isinstance(value, dict):
                    for k, v in _mapping(value).items():
                        evidence.setdefault(k, v)

        signed = any(_present(evidence.get(k)) for k in _SIGNATURES)
        disabled_signature = any(k in flat and _false(flat[k]) for k in _REQUIRE_SIG)
        if policy:
            signed = any(_present(flat.get(k)) and not _false(flat.get(k)) for k in _REQUIRE_SIG | _KEY_REFS)
            signed = signed or any(_true(flat.get(k)) for k in _VERIFY)
            signed = signed or any(
                isinstance(flat.get(k), str) and _n(flat[k]) in {"mtls", "mutualtls"}
                for k in ("authentication", "auth", "transport")
            )
        # An integrity object is accepted only when it contains an authenticating field.
        if not signed and isinstance(d.get("integrity"), dict):
            signed = any(_present(v) for k, v in _mapping(d["integrity"]).items() if k in _SIGNATURES)
        if disabled_signature or not signed:
            self.emit(
                "HND001", line,
                "Agent handoff, delegation, or shared task record has no signature or keyed integrity field.",
            )

        insecure = any(k in flat and _false(flat[k]) for k in _VERIFY)
        insecure = insecure or any(k in flat and _true(flat[k]) for k in _BYPASS)
        objects = [d, flat]
        for key in ("header", "headers", "protected", "jose_header", "signature", "proof", "options"):
            value = d.get(key)
            if isinstance(value, dict):
                objects.append(_mapping(value))
        for obj in objects:
            if any(k in obj and _false(obj[k]) for k in _VERIFY):
                insecure = True
            for key in _ALGORITHMS:
                value = obj.get(key)
                values = value if isinstance(value, list) else [value]
                if any(isinstance(v, str) and v.strip().lower() in {"none", "unsigned", "md5", "sha1"} for v in values):
                    insecure = True
        if insecure:
            self.emit("HND002", line, "Agent handoff configuration or record disables signature verification or permits an insecure algorithm.")

        for obj in objects:
            if any(k in obj and _literal_secret(obj[k]) for k in _SECRETS):
                self.emit("HND002", line, "Agent handoff signing or verification uses a hardcoded shared secret.")
                break

        replay_keys = _REPLAY_POLICY if policy else _REPLAY | _set("replay_protection")
        replay = False
        replay_disabled = False
        for key in replay_keys:
            if key not in evidence:
                continue
            value = evidence[key]
            bad = (
                not _present(value)
                or _false(value)
                or (isinstance(value, (int, float)) and not isinstance(value, bool)
                    and value <= 0 and key in {"ttl", "ttlseconds", "expiresin", "maxage", "maxageseconds", "maxmessageage", "maxmessageageseconds"})
            )
            if bad:
                if key in {"replayprotection", "antireplay", "requirenonce", "noncerequired", "requiretimestamp",
                           "requireexpiry", "requireexpiration", "checkreplay", "checkreplays", "rejectreplays",
                           "preventreplay", "preventreplays", "requirefreshness", "replayprotectionenabled"}:
                    replay_disabled = True
            else:
                replay = True
        if replay_disabled or not replay:
            self.emit("HND003", line, "Agent handoff, delegation, or shared task record lacks enabled replay protection.")

    def log(self, d: dict[str, Any], flat: dict[str, Any], line: int) -> None:
        chain_keys = _set(
            "hash_chain hash_chaining hash_chained enable_hash_chain use_hash_chain "
            "hash_chain_enabled chained chain_hashes merkle_tree merkle"
        )
        disabled = any(k in flat and _false(flat[k]) for k in chain_keys)
        chained = any(_present(flat.get(k)) and not _false(flat.get(k)) for k in chain_keys)
        for key in ("integrity", "integrity_mode", "mode", "storage", "tamper_evidence"):
            value = flat.get(key)
            if isinstance(value, str) and _n(value) in {
                "hashchain", "hashchained", "sha256chain", "sha512chain", "hmacchain",
                "merkle", "merkletree", "worm", "immutable",
            }:
                chained = True
        if any(k in flat for k in _PREVIOUS) and any(_present(flat.get(k)) for k in _HASHES):
            chained = True

        entries: list[dict] = []
        for key in ("entries", "records", "events", "items"):
            value = d.get(key)
            if isinstance(value, list):
                entries.extend(_mapping(e) for e in value if isinstance(e, dict))
        incomplete_entries = bool(entries) and any(
            not (any(k in e and e[k] is not False for k in _PREVIOUS)
                 and any(_present(e.get(k)) for k in _HASHES))
            for e in entries
        )
        if entries and not incomplete_entries:
            chained = True
        mutable = any(
            (k in flat and _false(flat[k]))
            for k in _set("append_only immutable")
        ) or any(
            _true(flat.get(k)) for k in _set("mutable allow_updates allow_delete allow_deletion allow_rewrite")
        )
        if disabled or (not chained and (not entries or incomplete_entries)):
            self.emit("HND004", line, "Agent audit log or ledger does not link its records with a hash chain.")
        elif incomplete_entries:
            self.emit("HND004", line, "Agent audit log or ledger contains records without hash-chain fields.")
        elif mutable and not any(k in flat for k in _PREVIOUS) and not chained:
            self.emit("HND004", line, "Agent audit log or ledger allows records to be changed without a hash chain.")

    def store(self, d: dict[str, Any], flat: dict[str, Any], line: int) -> None:
        if _true(d.get("read_only")) or _true(d.get("readonly")):
            return
        writers = _set(
            "writers writable_by write_access allowed_writers write_permissions write_acl "
            "write_agents agents_can_write who_can_write write_principals allow_writes"
        )
        opened = any(k in flat and _open_access(flat[k]) for k in writers)
        opened = opened or any(
            _true(flat.get(k))
            for k in _set(
                "allow_any_writer allow_any_write allow_any_agent_write allow_all_writers "
                "allow_all_writes public_write public_writes anonymous_write allow_anonymous_writes "
                "world_writable writable_by_all unrestricted_writes"
            )
        )
        for key in ("permissions", "acl", "access", "access_control", "grants"):
            value = flat.get(key)
            if isinstance(value, dict):
                for principal, grant in value.items():
                    if _n(principal) == "write" and _open_access(grant):
                        opened = True
                    if isinstance(principal, str) and _open_access(principal):
                        grants = grant if isinstance(grant, list) else [grant]
                        if any(isinstance(g, str) and _n(g) in {"write", "admin", "all", "owner", "readwrite", "rw"} or g == "*" for g in grants):
                            opened = True
            elif isinstance(value, list):
                for entry in value:
                    if isinstance(entry, dict):
                        e = _mapping(entry)
                        principal = next((e[k] for k in ("principal", "agent", "subject", "role") if k in e), None)
                        grant = next((e[k] for k in ("permissions", "permission", "access", "actions", "role")
                                      if k in e and not (k == "role" and e.get("principal") is None and e.get("agent") is None)), None)
                        grants = grant if isinstance(grant, list) else [grant]
                        if _open_access(principal) and any(
                            isinstance(g, str) and (_n(g) in {"write", "admin", "all", "owner", "readwrite", "rw"} or g == "*")
                            for g in grants
                        ):
                            opened = True
        for key in ("mode", "permissions", "file_mode", "file_permissions"):
            value = flat.get(key)
            if isinstance(value, str) and re.fullmatch(r"0?o?[0-7]{3,4}", value.strip()):
                digits = value.strip().replace("o", "")
                if int(digits, 8) & 0o002:
                    opened = True
        if opened:
            self.emit("HND005", line, "Agent memory or handoff store explicitly allows unrestricted writes.")


def _documents(audit: _Audit, data: Any, fixed_line: int = 0, root_context: bool = True) -> None:
    stem = audit.path.stem
    root_key = stem if root_context else ""
    stack: list[tuple[Any, str, str, int]] = [(data, root_key, "", fixed_line or 1)]
    visited: set[int] = set()
    while stack:
        node, key, parent, line = stack.pop()
        if not isinstance(node, (dict, list)):
            continue
        ident = id(node)
        if ident in visited:
            continue
        visited.add(ident)
        if isinstance(node, list):
            for item in reversed(node):
                stack.append((item, key, parent, line))
            continue
        d = _mapping(node)
        if "$schema" in d or (isinstance(d.get("type"), str) and d.get("type") == "object" and "properties" in d):
            continue
        # Leave A2A agent cards to the dedicated agent-card rules.
        if "skills" in d and ("protocolVersion" in node or "supportedInterfaces" in node):
            continue
        kind = _kind(key, d, parent)
        relevant = bool(
            kind == "log" or kind == "store"
            or (kind == "message" and (set(d) & (_CONTENT | _POLICY)))
        )
        if kind == "message" and not relevant:
            relevant = any(
                isinstance(d.get(k), dict) and bool(set(_mapping(d[k])) & _POLICY)
                for k in _NESTED
            )
        if relevant:
            audit.check(kind, node, line)
            if kind == "message":
                # Nested payloads may contain another explicit handoff or store.
                for child_key, value in node.items():
                    if isinstance(value, (dict, list)) and _n(child_key) not in _NESTED:
                        ck = str(child_key)
                        if isinstance(value, dict) and (_kind(ck, _mapping(value), _n(key)) or ck in {"payload", "data", "context"}) or isinstance(value, list) and (_n(ck) in _TASKS or _n(ck) in _LOGS or _n(ck) in _STORES):
                            stack.append((value, ck, _n(key), fixed_line or audit.line_for(ck, line)))
            continue
        for child_key, value in reversed(list(node.items())):
            ck = str(child_key)
            nk = _n(ck)
            if nk in _SCHEMAS or ck in {"$defs", "properties"}:
                continue
            if isinstance(value, (dict, list)):
                # Preserve collection type for mappings indexed by identifier.
                collection_parent = _n(key) if _n(key) in _TASKS | _LOGS | _STORES else ""
                if collection_parent and isinstance(value, dict) and not _kind(ck, _mapping(value), _n(key)):
                    child = key
                else:
                    child = ck
                stack.append((value, child, _n(key) if child == ck else parent, fixed_line or audit.line_for(ck, line)))


def _name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _leaf(node: ast.AST | None) -> str:
    return _name(node).split(".")[-1]


def _snake(value: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).lower().strip("_")


_SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _scope_nodes(scope: ast.AST) -> list[ast.AST]:
    result: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, _SCOPES):
            continue
        result.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return result


_FUNC = re.compile(
    r"^(send|create|build|make|emit|produce|receive|accept|handle|process|consume|on|verify)_"
    r"(?:the_|incoming_|outgoing_)?"
    r"((?:agent|a2a|inter_agent|multi_agent|agent_to_agent)_(?:handoffs?|delegations?|messages?)"
    r"|shared_agent_tasks?|agent_shared_tasks?|shared_task_records?)$"
)


def _function_role(scope: ast.AST) -> tuple[str, str]:
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return "", ""
    m = _FUNC.match(_snake(scope.name))
    if not m:
        return "", ""
    verb, subject = m.groups()
    role = "send" if verb in {"send", "create", "build", "make", "emit", "produce"} else "receive"
    return role, _norm(subject)


def _observational(scope: ast.AST, parents: dict[ast.AST, ast.AST], path: Path, root: Path) -> bool:
    relative = path.relative_to(root) if root.is_dir() else Path(path.name)
    if any(part.lower() in {"tracing", "telemetry", "observability"} for part in relative.parts[:-1]):
        return True
    current: ast.AST | None = scope
    while current is not None:
        if isinstance(current, ast.ClassDef):
            name = _snake(current.name)
            if name.endswith(("_event", "_span", "_span_data", "_trace", "_telemetry")):
                return True
        current = parents.get(current)
    return False


def _stub(scope: ast.AST) -> bool:
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    body = list(scope.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if not body:
        return True
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value in (None, Ellipsis):
            return True
        if isinstance(stmt, ast.Raise) and "NotImplementedError" in ast.unparse(stmt):
            return True
    return False


_VERIFY_CALL = re.compile(
    r"verify|validate.*(?:sig|hmac|proof|integr|token|handoff|deleg|message)|"
    r"check.*(?:sig|hmac|proof|integr|auth)|compare_digest|authenticat|jwt\.decode|"
    r"decode.*(?:signed|jwt|jws)|\.decode$|checksig",
    re.IGNORECASE,
)
_REPLAY_NAME = re.compile(
    r"nonce|replay|expires|expiry|expiration|expired|issued_at|timestamp|freshness|"
    r"seen_messages|seen_ids|processed_ids|sequence|dedup|max_age|valid_until|\bexp\b|\biat\b|\bjti\b",
    re.IGNORECASE,
)
_CHAIN_NAME = re.compile(
    r"prev_hash|previous_hash|parent_hash|prev_digest|previous_digest|hash_chain|"
    r"chain_hash|hashchain|merkle|last_hash|chain_record|append_chained",
    re.IGNORECASE,
)


def _python(audit: _Audit, text: str) -> None:
    tree = _parse_python_source(text)
    scopes = [n for n in ast.walk(tree) if isinstance(n, _SCOPES)]
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    def literals(node: ast.AST | None, env: dict[str, ast.AST], depth: int = 0) -> Any:
        if node is None or depth > 12:
            return _DYNAMIC
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Dict):
            out = {}
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    out[k.value] = literals(v, env, depth + 1)
                elif k is None:
                    extra = literals(v, env, depth + 1)
                    if isinstance(extra, dict):
                        out.update(extra)
                    else:
                        # Unknown spread contents could supply any required field.
                        out["__dynamic_spread__"] = True
            return out
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [literals(v, env, depth + 1) for v in node.elts]
        if isinstance(node, ast.Name) and node.id in env:
            return literals(env[node.id], env, depth + 1)
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name == "dict":
                out = literals(ast.Dict(keys=[], values=[]), env, depth + 1)
                if node.args:
                    base = literals(node.args[0], env, depth + 1)
                    if isinstance(base, dict):
                        out.update(base)
                    else:
                        out["__dynamic_spread__"] = True
                for kw in node.keywords:
                    if kw.arg is not None:
                        out[kw.arg] = literals(kw.value, env, depth + 1)
                    else:
                        out["__dynamic_spread__"] = True
                return out
            if name.endswith(".encode") and isinstance(node.func, ast.Attribute) and not node.args:
                value = literals(node.func.value, env, depth + 1)
                if isinstance(value, str):
                    return value.encode("utf-8")
            if name in {"os.getenv", "os.environ.get", "getenv", "environ.get"}:
                default = node.args[1] if len(node.args) > 1 else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                value = literals(default, env, depth + 1) if default is not None else _DYNAMIC
                return _Fallback(value) if isinstance(value, (str, bytes)) and value else _DYNAMIC
        return _DYNAMIC

    module_env: dict[str, ast.AST] = {}

    def assignments(nodes: list[ast.AST]) -> dict[str, ast.AST]:
        env: dict[str, ast.AST] = {}
        counts: dict[str, int] = defaultdict(int)
        for node in nodes:
            targets: list[ast.AST] = []
            value = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            for target in targets:
                if isinstance(target, ast.Name) and value is not None:
                    counts[target.id] += 1
                    env[target.id] = value
        return {k: v if counts[k] == 1 else ast.Name(id="__unknown__", ctx=ast.Load()) for k, v in env.items()}

    module_nodes = _scope_nodes(tree)
    module_env.update(assignments(module_nodes))
    file_chain = bool(_CHAIN_NAME.search(text))

    for scope in scopes:
        nodes = module_nodes if scope is tree else _scope_nodes(scope)
        nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
        env = dict(module_env)
        if scope is not tree:
            env.update(assignments(nodes))
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = scope.args
                for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
                    if arg.arg in env and arg.arg in module_env and env[arg.arg] is module_env[arg.arg]:
                        env.pop(arg.arg, None)
        audit.observational = _observational(scope, parents, audit.path, audit.root)
        role, subject = _function_role(scope)
        scope_kind = ""
        if isinstance(scope, ast.ClassDef):
            scope_kind = _kind(scope.name, {})
        elif isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sn = _norm(scope.name)
            if role:
                scope_kind = "message"
            else:
                for verb in ("append", "write", "record", "add", "create", "store", "update", "clear", "delete", "rewrite"):
                    if sn.startswith(verb):
                        candidate = sn[len(verb):].removeprefix("to")
                        if candidate in _LOGS:
                            scope_kind = "log"
        context = bool(role) or scope_kind in {"message", "log"} or (
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and bool(re.search(r"(?:agent|a2a|interagent|multiagent).*(?:handoff|delegat)|(?:handoff|delegat).*(?:agent|a2a)", _norm(scope.name)))
        )

        additions: dict[str, dict[str, Any]] = defaultdict(dict)
        signed_vars: set[str] = set()
        dynamic_updates: set[str] = set()
        calls: list[ast.Call] = [n for n in nodes if isinstance(n, ast.Call)]
        for node in nodes:
            targets = node.targets if isinstance(node, ast.Assign) else []
            for target in targets:
                if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                    additions[_name(target.value)][target.slice.value] = literals(node.value, env)  # type: ignore[attr-defined]
        for call in calls:
            cname = _name(call.func)
            leaf = cname.split(".")[-1]
            if isinstance(call.func, ast.Attribute) and leaf in {"update", "setdefault"}:
                owner = _name(call.func.value)
                if leaf == "setdefault" and len(call.args) >= 2:
                    key = literals(call.args[0], env)
                    if isinstance(key, str):
                        additions[owner][key] = literals(call.args[1], env)
                elif leaf == "update":
                    for arg in call.args:
                        update = literals(arg, env)
                        if isinstance(update, dict):
                            additions[owner].update(update)
                        else:
                            dynamic_updates.add(owner)
                    for kw in call.keywords:
                        if kw.arg:
                            additions[owner][kw.arg] = literals(kw.value, env)
            if re.search(r"(?:^|[._])(?:sign|hmac|seal|attest)|_sign(?:ed)?$|signed_", cname, re.IGNORECASE):
                for arg in [*call.args, *(kw.value for kw in call.keywords)]:
                    if isinstance(arg, (ast.Name, ast.Attribute)):
                        signed_vars.add(_name(arg))

        checked: set[int] = set()

        def inspect(
            node: ast.AST, key: str, binding: str = "", force: str = "",
            *, _scope=scope, _env=env, _checked=checked, _additions=additions,
            _updates=dynamic_updates, _signed=signed_vars,
        ) -> None:
            nk = _norm(key)
            named = nk in _ALL_NAMES
            if not force and not named and not (
                isinstance(node, ast.Call) and _norm(_leaf(node.func)) in _ALL_NAMES
            ):
                if isinstance(node, ast.Dict):
                    literal_keys = {
                        _n(k.value) for k in node.keys
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    }
                    if not (literal_keys & (_SENDERS | {"sender", "type", "kind", "record_type", "event_type"})):
                        return
                elif isinstance(node, ast.Name):
                    target = _env.get(node.id)
                    if not isinstance(target, ast.Dict):
                        return
                elif not isinstance(node, ast.Call):
                    return
            line = getattr(node, "lineno", getattr(_scope, "lineno", 1))
            value = literals(node, _env)
            if not isinstance(value, dict):
                if isinstance(node, ast.Call):
                    constructor = _leaf(node.func)
                    value = {kw.arg: literals(kw.value, _env) for kw in node.keywords if kw.arg}
                    if not value:
                        return
                    if any(kw.arg is None for kw in node.keywords):
                        value["__dynamic_spread__"] = True
                    if not key:
                        key = constructor
                elif isinstance(node, (ast.List, ast.Tuple)):
                    for item in node.elts:
                        inspect(item, key, "", force)
                    return
                else:
                    return
            d = _mapping(value)
            kind = force or _kind(key, d)
            if not kind and isinstance(node, ast.Call):
                kind = _kind(_leaf(node.func), d)
            if not kind:
                return
            if id(node) in _checked:
                return
            _checked.add(id(node))
            if binding:
                value = dict(value)
                value.update(_additions.get(binding, {}))
                if binding in _updates:
                    value["__dynamic_spread__"] = True
            parent = parents.get(node)
            externally_signed = bool(binding and binding in _signed)
            if isinstance(parent, ast.Call) or (isinstance(parent, ast.keyword) and isinstance(parents.get(parent), ast.Call)):
                call = parent if isinstance(parent, ast.Call) else parents[parent]
                if isinstance(call, ast.Call) and re.search(r"sign|hmac|seal|attest", _name(call.func), re.IGNORECASE):
                    externally_signed = True
            if externally_signed:
                value = dict(value)
                value.setdefault("signature", _DYNAMIC)
            if value.get("__dynamic_spread__"):
                value = dict(value)
                value.setdefault("signature", _DYNAMIC)
                if not any(_n(k) in _REPLAY for k in value):
                    value["nonce"] = _DYNAMIC

            value = _convert_fallbacks(value)
            for mk, mv in list(value.items()):
                if _n(mk) in {"mode", "file_mode", "file_permissions"} and isinstance(mv, int) and not isinstance(mv, bool):
                    value[mk] = format(mv, "o")
            audit.check(kind, value, line, policy_hint=False)

        for node in nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if node.value is None:
                    continue
                for target in targets:
                    key = _leaf(target)
                    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                        key = target.slice.value
                    binding = _name(target)
                    forced = ""
                    if role == "send" and isinstance(node.value, ast.Dict) and (
                        _n(key) in _GENERIC or _n(key) in {"payload", "data", "envelope"}
                    ):
                        forced = "message"
                    inspect(node.value, key, binding, forced)

                    nk = _norm(key)
                    if (context or nk.startswith(_SECRET_PREFIXES)) and nk.endswith(_SECRET_SUFFIXES) and (
                        context or nk not in _GENERIC_SECRETS
                    ):
                            secret = literals(node.value, env)
                            if isinstance(secret, _Fallback):
                                secret = secret.value
                            if _literal_secret(secret):
                                audit.recognized = True
                                audit.emit("HND002", node.lineno, "Agent handoff signing or verification uses a hardcoded shared secret.")
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str) and (
                        isinstance(v, (ast.Dict, ast.List, ast.Tuple))
                        or (isinstance(v, ast.Call) and (_name(v.func) == "dict" or v.keywords))
                    ):
                        inspect(v, k.value)
                parent_node = parents.get(node)
                if not isinstance(parent_node, (ast.Assign, ast.AnnAssign)) and id(node) not in checked:
                    keys = {_n(k.value) for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                    if keys & (_SENDERS | {"sender", "from", "type", "kind", "record_type", "event_type"}):
                        dval = literals(node, env)
                        if isinstance(dval, dict) and _kind("", _mapping(dval)):
                            inspect(node, "")
            elif isinstance(node, ast.Return) and role == "send" and node.value is not None:
                if isinstance(node.value, ast.Dict) or (
                    isinstance(node.value, ast.Call) and _name(node.value.func) == "dict"
                ):
                    subject_name = subject
                    force = "message" if subject_name not in {"agentmessage", "agentmessages", "a2amessage", "a2amessages"} else ""
                    value = literals(node.value, env)
                    if isinstance(value, dict) and not force and _agent_pair(_mapping(value)):
                        force = "message"
                    if force:
                        inspect(node.value, subject, "", force)
            elif isinstance(node, ast.Call):
                constructor = _leaf(node.func)
                if _kind(constructor, {}):
                    inspect(node, constructor)
                for kw in node.keywords:
                    if kw.arg and isinstance(kw.value, (ast.Dict, ast.Call)):
                        inspect(kw.value, kw.arg)

        # Receiver functions with explicit agent-to-agent names.
        if role == "receive" and not _stub(scope):
            audit.recognized = True
            verified = False
            replay = False
            delegated = False
            for call in calls:
                cname = _name(call.func)
                if cname.startswith(("print", "logging.", "logger.", "log.")):
                    continue
                if _VERIFY_CALL.search(cname):
                    # Generic dictionary or JSON decoding is not signature verification.
                    generic_decode = cname.endswith(".decode") and not re.search(r"jwt|jws|jose", cname, re.IGNORECASE)
                    if not generic_decode:
                        verified = True
                if _REPLAY_NAME.search(cname):
                    replay = True
            for node in nodes:
                token = ""
                if isinstance(node, ast.Name):
                    token = node.id
                elif isinstance(node, ast.Attribute):
                    token = node.attr
                elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 80:
                    token = node.value
                if token and _REPLAY_NAME.search(token):
                    replay = True
            # A single forwarding call may delegate verification to another component.
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = [s for s in scope.body if not (
                    isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str)
                )]
                if len(body) == 1 and isinstance(body[0], (ast.Return, ast.Expr)):
                    expr = body[0].value
                    if isinstance(expr, ast.Await):
                        expr = expr.value
                    if isinstance(expr, ast.Call) and re.search(
                        r"forward|relay|dispatch|handle|process|receive|handoff|delegat",
                        _name(expr.func), re.IGNORECASE,
                    ):
                        delegated = True
            line = getattr(scope, "lineno", 1)
            if not delegated:
                if not verified:
                    audit.emit("HND002", line, "Agent handoff receiver has no visible signature verification.")
                if not replay:
                    audit.emit("HND003", line, "Agent handoff receiver has no visible replay check.")

        # Cryptographic operations and file permissions within the recognized context.
        for call in calls:
            cname = _name(call.func)
            leaf = cname.split(".")[-1]
            local_context = context
            if not local_context:
                for arg in [*call.args[:2], *(kw.value for kw in call.keywords)]:
                    argname = _norm(_name(arg))
                    if argname and (argname in _TASKS or argname in _LOGS):
                        local_context = True
            if local_context:
                key_node = None
                if cname in {"hmac.new", "hmac.digest", "hmac.HMAC"} and call.args:
                    key_node = call.args[0]
                elif re.search(r"(?:^|\.)(?:jwt|jose\.jwt|jws)\.(?:encode|decode)$", cname):
                    if len(call.args) > 1:
                        key_node = call.args[1]
                    for kw in call.keywords:
                        if kw.arg in {"algorithm", "algorithms"}:
                            alg = literals(kw.value, env)
                            algs = alg if isinstance(alg, list) else [alg]
                            if any(isinstance(a, str) and a.lower() in {"none", "md5", "sha1"} for a in algs):
                                audit.recognized = True
                                audit.emit("HND002", call.lineno, "Agent handoff uses an insecure signature algorithm.")
                        elif kw.arg == "options":
                            opts = literals(kw.value, env)
                            if isinstance(opts, dict):
                                o = _mapping(opts)
                                if any(_false(o.get(k)) for k in ("verifysignature", "verifyhmac")):
                                    audit.recognized = True
                                    audit.emit("HND002", call.lineno, "Agent handoff decoding disables signature verification.")
                                if any(_false(o.get(k)) for k in _set("verify_exp verify_iat verify_nbf")):
                                    audit.recognized = True
                                    audit.emit("HND003", line=call.lineno, message="Agent handoff decoding disables timestamp or expiration verification.")
                        elif kw.arg == "verify" and _false(literals(kw.value, env)):
                            audit.recognized = True
                            audit.emit("HND002", call.lineno, "Agent handoff decoding disables signature verification.")
                if key_node is None and cname.startswith(("hmac.", "jwt.")):
                    key_node = next((kw.value for kw in call.keywords if kw.arg == "key"), None)
                if key_node is not None:
                    secret = literals(key_node, env)
                    if isinstance(secret, _Fallback):
                        secret = secret.value
                    if _literal_secret(secret):
                        audit.recognized = True
                        audit.emit("HND002", call.lineno, "Agent handoff signing or verification uses a hardcoded shared secret.")

            # Explicit mutations of named agent logs.
            if isinstance(call.func, ast.Attribute):
                owner = _leaf(call.func.value)
                owner_n = _norm(owner)
                if owner_n in _LOGS and not file_chain:
                    if leaf in {"clear", "pop", "remove", "insert", "truncate", "delete"}:
                        audit.recognized = True
                        audit.emit("HND004", call.lineno, "Agent audit log or ledger is modified without visible hash chaining.")
                    elif leaf == "append":
                        audit.recognized = True
                        audit.emit("HND004", call.lineno, "Agent audit log or ledger appends records without visible hash chaining.")

            if leaf in {"chmod", "fchmod"} or (isinstance(call.func, ast.Attribute) and leaf == "chmod"):
                target_node = None
                mode_node = None
                if cname in {"os.chmod", "chmod", "os.fchmod"} and len(call.args) >= 2:
                    target_node, mode_node = call.args[0], call.args[1]
                elif isinstance(call.func, ast.Attribute) and call.args:
                    target_node, mode_node = call.func.value, call.args[0]
                if target_node is not None and mode_node is not None:
                    target_text = _name(target_node) + " " + (
                        target_node.value if isinstance(target_node, ast.Constant) and isinstance(target_node.value, str) else ""
                    )
                    if isinstance(target_node, ast.Call):
                        for arg in target_node.args:
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                target_text += " " + arg.value
                    mode = literals(mode_node, env)
                    if isinstance(mode, int) and not isinstance(mode, bool) and mode & 0o002 and re.search(
                        r"agent[_-]?(?:memory|handoff)|shared[_-]?agent|a2a[_-]?(?:task|handoff)|handoff[_-]?store",
                        target_text, re.IGNORECASE,
                    ):
                        audit.recognized = True
                        audit.emit("HND005", call.lineno, "Agent memory or handoff store is made writable by everyone.")

            if cname in {"open", "io.open"} and len(call.args) >= 1:
                target_node = call.args[0]
                target_text = ast.unparse(target_node)
                mode_node = call.args[1] if len(call.args) > 1 else next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
                mode = literals(mode_node, env) if mode_node is not None else "r"
                if isinstance(mode, str) and ("w" in mode or "+" in mode) and re.search(
                    r"agent[_-]?(?:audit[_-]?log|ledger)|a2a[_-]?ledger|handoff[_-]?log",
                    target_text, re.IGNORECASE,
                ) and not file_chain:
                    audit.recognized = True
                    audit.emit("HND004", call.lineno, "Agent audit log or ledger is opened for rewriting without visible hash chaining.")

        for node in nodes:
            targets: list[ast.AST] = []
            if isinstance(node, ast.Assign):
                targets = [t for t in node.targets if isinstance(t, ast.Subscript)]
            elif isinstance(node, ast.Delete):
                targets = list(node.targets)
            for target in targets:
                owner = ""
                if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, int) or isinstance(node, ast.Delete) and isinstance(target, ast.Subscript):
                    owner = _leaf(target.value)
                elif isinstance(node, ast.Delete):
                    continue
                if _norm(owner) in _LOGS and not file_chain:
                    audit.recognized = True
                    audit.emit("HND004", getattr(node, "lineno", 1), "Agent audit log or ledger entries are changed or removed without visible hash chaining.")

        if scope_kind == "log" and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _stub(scope) and not file_chain:
            # File-based append operations in an explicitly named audit-log function.
            for call in calls:
                if _name(call.func) in {"open", "io.open"}:
                    mode_node = call.args[1] if len(call.args) > 1 else next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
                    mode = literals(mode_node, env) if mode_node is not None else "r"
                    if isinstance(mode, str) and any(c in mode for c in "awx+"):
                        audit.recognized = True
                        audit.emit("HND004", call.lineno, "Agent audit log or ledger writes records without visible hash chaining.")


class _Fallback:
    def __init__(self, value: Any):
        self.value = value


def _convert_fallbacks(v: Any) -> Any:
    if isinstance(v, _Fallback):
        return v.value
    if isinstance(v, dict):
        return {k: _convert_fallbacks(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_convert_fallbacks(x) for x in v]
    return v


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
        return [parse_yaml_subset(text)]
    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        return list(yaml.load_all(text, Loader=loader))
    except yaml.YAMLError as exc:
        raise ValueError("invalid YAML") from exc


def _candidate(path: Path, root: Path) -> bool:
    if path.suffix.lower() not in _SUFFIXES:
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


def scan_signed_handoffs(target: str | Path) -> ScanResult:
    """Audit agent handoffs, shared task records, logs, and stores offline."""
    result = ScanResult(subcommand="signed-handoffs", target=str(target), scanners_run=["signed_handoffs"])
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
                result.errors.append(f"{rel_target(path, root)}: unable to read signed handoff input")
            continue
        if not text.strip() or (not direct and not _may_match(text) and not _may_match(path.name)):
            continue
        audit = _Audit(root, path, text)
        suffix = path.suffix.lower()
        try:
            if suffix == ".py":
                _python(audit, text)
            elif suffix in {".jsonl", ".ndjson"}:
                invalid = total = 0
                for i, raw in enumerate(text.splitlines(), 1):
                    if not raw.strip():
                        continue
                    total += 1
                    try:
                        obj = json.loads(raw)
                    except (ValueError, RecursionError):
                        invalid += 1
                        continue
                    # Records created by remmap handoff create wrap the original record.
                    if isinstance(obj, dict) and {"record", "seq", "prev_hash", "hash"} <= set(obj) and isinstance(obj["record"], dict):
                        inner = obj["record"]
                        if _n(inner.get("type")) in _LOGS or _norm(path.stem) in _LOGS:
                            enriched = dict(inner)
                            enriched.setdefault("prev_hash", obj["prev_hash"])
                            enriched.setdefault("hash", obj["hash"])
                            _documents(audit, enriched, i, root_context=_norm(path.stem) in _LOGS)
                            audit.recognized = True
                            continue
                        obj = inner
                    _documents(audit, obj, i, root_context=True)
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
                    _documents(audit, doc)
        except (ValueError, TypeError, RecursionError, SyntaxError, MemoryError, ParseError):
            if direct:
                result.errors.append(f"{rel_target(path, root)}: invalid or unsupported signed handoff input")
            continue
        if audit.recognized:
            result.files_scanned += 1
        result.findings.extend(audit.findings)
    result.findings = deduplicate_findings(result.findings)
    result.findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
    return result
