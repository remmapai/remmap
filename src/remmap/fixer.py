"""Safe, deterministic auto-fixer ('remmap fix').

Dry-run by default. Requires explicit '--apply' to write changes, creates atomic
'.remmap.bak' backups by default (configurable via '--no-backup'), supports
'--rule <ID>' filtering, '--diff' / '--json' output, and '--verify' re-scan
confirmation, and only performs genuinely safe, reversible deterministic fixes.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.scanners.common import iter_files
from remmap.scanners.optimize.prompt_eff import is_prompt_instruction_file
from remmap.tokens import estimate_tokens

_OLLAMA_BIND_RE = re.compile(
    r"(OLLAMA_HOST\s*[:=]\s*['\"]?)(0\.0\.0\.0)(?::(\d+))?(['\"]?)"
)
_HTTP_NON_LOCAL_RE = re.compile(
    r"^http://(?!(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|\[::\])(?::|/|$))",
    re.IGNORECASE,
)
_FILLER_PREFIX_RE = re.compile(
    r"^(?:This tool (?:allows you to|lets you|is used to|enables you to)\s+|Use this tool to\s+)",
    re.IGNORECASE,
)
_CODE_FENCE = chr(96) * 3

_MCP_CONFIG_TOKENS = ("mcp", "claude_desktop_config", "cline_mcp_settings")
_MCP_SECRET_KEY_RE = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|auth|bearer|credential|private[_-]?key)",
    re.IGNORECASE,
)
_MCP_SECRET_VAL_RE = re.compile(
    r"^(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{20,})$"
)

_GATEWAY_MARKERS = ("litellm_params", "litellm_settings", "router_settings", "general_settings")
_GATEWAY_NAME_RE = re.compile(r"(?:litellm|llm[-_]?gateway|ai[-_]?gateway|llm[-_]?router|portkey)", re.IGNORECASE)
_MCP_BIND_SOURCE_SUFFIXES = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py"}


@dataclass(frozen=True)
class FixRuleSpec:
    """Metadata mapping a deterministic auto-fixer to RemMap scanner rule IDs."""

    fix_id: str
    rule_ids: tuple[str, ...]
    description: str
    targets: str
    opt_in: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fix_id": self.fix_id,
            "rule_ids": list(self.rule_ids),
            "description": self.description,
            "targets": self.targets,
            "opt_in": self.opt_in,
        }


FIX_REGISTRY: tuple[FixRuleSpec, ...] = (
    FixRuleSpec("FIX-MCP-HTTPS", ("MCP002",), "Upgrade remote MCP server URLs from http:// to https://", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-CONFIG-BIND", ("MCP003",), "Replace wildcard 0.0.0.0 / :: bind host in MCP server configs with 127.0.0.1", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-OAUTH-PKCE", ("MCP004",), "Enable PKCE S256 in MCP OAuth configurations", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-AUTO-APPROVE", ("MCP009",), "Remove wildcard '*' or blanket true from MCP autoApprove / alwaysAllow", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-TLS-VERIFY", ("MCP012",), "Re-enable TLS certificate verification in MCP server configs", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-SECRET-TEMPLATE", ("MCP001",), "Template hardcoded MCP env secrets as ${VAR_NAME}", "MCP JSON configs"),
    FixRuleSpec("FIX-MCP-SCHEMA-STRICT", ("MCP023",), "Set additionalProperties: false on permissive MCP tool inputSchemas", "MCP / tool JSON schemas"),
    FixRuleSpec("FIX-MCP-BIND-LOCALHOST", ("MCP029",), "Bind unauthenticated HTTP/SSE MCP server listeners to 127.0.0.1 instead of 0.0.0.0 / ::", "Python / JS / TS MCP server source"),
    FixRuleSpec("FIX-A2A-HTTPS", ("A2A001",), "Upgrade remote A2A Agent Card URL from http:// to https://", "A2A Agent Card JSON"),
    FixRuleSpec("FIX-GHA-WRITE-ALL", ("CI004", "INF003"), "Replace 'permissions: write-all' with least-privilege 'permissions: contents: read'", "GitHub Actions workflows"),
    FixRuleSpec("FIX-GHA-PERMISSIONS", ("CI005",), "Add top-level 'permissions: contents: read' to GitHub Actions workflows", "GitHub Actions workflows"),
    FixRuleSpec("FIX-DOCKER-USER", ("CTR001", "INF008"), "Replace final 'USER root' or missing USER instruction with non-root 'USER nobody'", "Dockerfiles"),
    FixRuleSpec("FIX-DOCKER-COMPOSE-BIND", ("CTR019",), "Bind Docker Compose 0.0.0.0 port mappings to 127.0.0.1", "Docker Compose YAML"),
    FixRuleSpec("FIX-GATEWAY-TLS-VERIFY", ("GWY002",), "Re-enable TLS certificate verification in LLM gateway configs", "LLM gateway YAML configs"),
    FixRuleSpec("FIX-GATEWAY-LOG-PROMPTS", ("GWY006",), "Disable raw prompt logging (log_prompts: false) in LLM gateway configs", "LLM gateway YAML configs"),
    FixRuleSpec("FIX-K8S-PRIVILEGED", ("K8S001", "INF004"), "Set Kubernetes container securityContext privileged: false", "Kubernetes YAML manifests"),
    FixRuleSpec("FIX-K8S-PRIV-ESC", ("K8S002",), "Set Kubernetes securityContext allowPrivilegeEscalation: false", "Kubernetes YAML manifests"),
    FixRuleSpec("FIX-K8S-NONROOT", ("K8S003", "INF004"), "Set Kubernetes securityContext runAsNonRoot: true", "Kubernetes YAML manifests"),
    FixRuleSpec("FIX-K8S-RO-ROOTFS", ("K8S004",), "Set Kubernetes securityContext readOnlyRootFilesystem: true", "Kubernetes YAML manifests"),
    FixRuleSpec("FIX-TF-S3-ACL", ("IAC001",), "Set Terraform S3 bucket ACL from public to 'private'", "Terraform .tf files"),
    FixRuleSpec("FIX-TF-SG-OPEN", ("INF006",), "Restrict Terraform security group 0.0.0.0/0 on admin/DB ports to RFC1918 placeholder", "Terraform .tf files"),
    FixRuleSpec("FIX-HELM-SECCTX", ("HLM001", "HLM002"), "Harden Helm values.yaml securityContext booleans", "Helm values.yaml"),
    FixRuleSpec("FIX-OLLAMA-BIND", ("RNT001",), "Bind OLLAMA_HOST=0.0.0.0 to 127.0.0.1:11434", "Env / config / compose files"),
    FixRuleSpec("FIX-MCP-DESC-TRIM", (), "Normalize whitespace and filler phrases in verbose MCP tool descriptions", "MCP / tool JSON schemas"),
    FixRuleSpec("FIX-PROMPT-DEDUP", (), "Remove exact duplicate instruction paragraphs in prompt files", "Prompt / instruction markdown"),
    FixRuleSpec("FIX-PROMPT-WHITESPACE", (), "Normalize trailing whitespace and excessive blank lines in prompt files", "Prompt / instruction markdown"),
    FixRuleSpec("FIX-OPT-MDC-ALWAYS-APPLY", ("OPT005",), "Flip overbroad alwaysApply: true to alwaysApply: false in glob-scoped Cursor .mdc rules", "Cursor .mdc rules"),
    FixRuleSpec("FIX-OPT-MAX-TOKENS", ("OPT009",), "Insert max_tokens / max_completion_tokens / max_output_tokens cap into uncapped Python LLM API calls (AST-verified)", "Python LLM source"),
    FixRuleSpec("FIX-OPT-AGENT-LOOP-CAP", ("OPT010",), "Insert max_iter / max_iterations / max_turns cap into unbounded Python agent framework calls (AST-verified)", "Python agent source"),
    FixRuleSpec("FIX-MCP-MINIFY", (), "Minify verbose MCP/agent tool JSON schemas to reclaim context tokens (--optimize-mcp)", "MCP / tool JSON schemas", opt_in=True),
)

_FIX_SPEC_BY_ID: dict[str, FixRuleSpec] = {spec.fix_id: spec for spec in FIX_REGISTRY}


def list_fixable_rules() -> list[dict[str, Any]]:
    """Return metadata for all deterministic auto-fix rules."""
    return [spec.to_dict() for spec in FIX_REGISTRY]


def resolve_rule_filter(rules: Sequence[str] | None) -> tuple[set[str] | None, list[str]]:
    """Resolve user-supplied rule IDs (e.g. MCP002, MCP029, FIX-MCP-HTTPS) to FIX-* IDs."""
    if not rules:
        return None, []
    tokens: list[str] = []
    for item in rules:
        for part in str(item).split(","):
            tok = part.strip().upper()
            if tok:
                tokens.append(tok)
    if not tokens:
        return None, []

    allowed: set[str] = set()
    unknown: list[str] = []
    for tok in tokens:
        matched = False
        for spec in FIX_REGISTRY:
            if tok == spec.fix_id.upper() or tok in {r.upper() for r in spec.rule_ids}:
                allowed.add(spec.fix_id)
                matched = True
        if not matched:
            unknown.append(tok)
    return allowed, unknown


def _is_enabled(fix_id: str, allowed: set[str] | None) -> bool:
    return allowed is None or fix_id in allowed


def _rule_ids_for_fix_ids(fix_ids: Sequence[str]) -> list[str]:
    seen: list[str] = []
    for fid in fix_ids:
        spec = _FIX_SPEC_BY_ID.get(fid)
        if spec:
            for rid in spec.rule_ids:
                if rid not in seen:
                    seen.append(rid)
    return seen


@dataclass
class FixChange:
    """A single proposed or applied deterministic file change."""

    fix_id: str
    path: str
    description: str
    diff: str
    estimated_tokens_saved: int = 0
    applied: bool = False
    backup_path: str | None = None
    rule_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fix_id": self.fix_id,
            "rule_ids": list(self.rule_ids),
            "path": self.path,
            "description": self.description,
            "estimated_tokens_saved": self.estimated_tokens_saved,
            "token_estimate_method": "heuristic",
            "applied": self.applied,
            "backup_path": self.backup_path,
            "diff": self.diff,
        }


@dataclass
class FixReport:
    """Summary of a 'remmap fix' run."""

    target: str
    apply: bool
    files_inspected: int = 0
    changes: list[FixChange] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    rules_filter: list[str] = field(default_factory=list)
    verified: bool = False
    findings_before: int | None = None
    findings_after: int | None = None
    cleared_rule_ids: list[str] = field(default_factory=list)
    remaining_rule_ids: list[str] = field(default_factory=list)

    @property
    def total_estimated_tokens_saved(self) -> int:
        return sum(c.estimated_tokens_saved for c in self.changes)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "target": self.target,
            "mode": "apply" if self.apply else "dry-run",
            "files_inspected": self.files_inspected,
            "changes_count": len(self.changes),
            "estimated_tokens_saved": self.total_estimated_tokens_saved,
            "token_estimate_method": "heuristic",
            "changes": [c.to_dict() for c in self.changes],
            "errors": list(self.errors),
        }
        if self.rules_filter:
            out["rules_filter"] = list(self.rules_filter)
        if self.verified:
            out["verification"] = {
                "findings_before": self.findings_before,
                "findings_after": self.findings_after,
                "cleared_rule_ids": list(self.cleared_rule_ids),
                "remaining_rule_ids": list(self.remaining_rule_ids),
            }
        return out


def _atomic_write(path: Path, new_text: str, *, backup: bool = True) -> str | None:
    """Atomically replace path with new_text, preserving permissions and optionally writing .remmap.bak."""
    backup_path: str | None = None
    try:
        orig_mode = path.stat().st_mode
    except OSError:
        orig_mode = None

    if backup:
        bak = path.with_name(path.name + ".remmap.bak")
        if not bak.exists():
            bak.write_bytes(path.read_bytes())
        backup_path = str(bak)

    fd, tmp_name = tempfile.mkstemp(prefix=".remmap-fix-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(new_text)
        if orig_mode is not None:
            try:
                os.chmod(tmp_name, orig_mode)
            except OSError:
                pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return backup_path


def _atomic_write_with_backup(path: Path, new_text: str) -> str:
    backup_path = _atomic_write(path, new_text, backup=True)
    assert backup_path is not None
    return backup_path


def _fix_ollama_bind(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    if not _is_enabled("FIX-OLLAMA-BIND", allowed) or "OLLAMA_HOST" not in text:
        return text, []
    fixes: list[tuple[str, str]] = []

    def _repl(m: re.Match[str]) -> str:
        port = m.group(3) or "11434"
        return f"{m.group(1)}127.0.0.1:{port}{m.group(4)}"

    new_text, count = _OLLAMA_BIND_RE.subn(_repl, text)
    if count > 0 and new_text != text:
        fixes.append(("FIX-OLLAMA-BIND", f"Bind OLLAMA_HOST to 127.0.0.1 ({count} occurrence(s))"))
    return new_text, fixes


def _json_indent(text: str) -> int:
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if stripped and stripped != line:
            return len(line) - len(stripped)
    return 2


def _dump_json_preserving(original: str, data: Any) -> str:
    dumped = json.dumps(data, indent=_json_indent(original), ensure_ascii=False)
    if original.endswith("\n"):
        dumped += "\n"
    return dumped


def _replace_json_string_value(text: str, old: str, new: str) -> str:
    encoded_old = json.dumps(old, ensure_ascii=False)
    encoded_new = json.dumps(new, ensure_ascii=False)
    if encoded_old in text:
        return text.replace(encoded_old, encoded_new, 1)
    return text


def _is_mcp_config_json(path: Path) -> bool:
    return path.suffix.lower() == ".json" and any(tok in path.name.lower() for tok in _MCP_CONFIG_TOKENS)


def _fix_mcp_and_a2a_json(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    if path.suffix.lower() != ".json":
        return text, []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text, []
    if not isinstance(data, dict):
        return text, []

    fixes: list[tuple[str, str]] = []
    changed = False
    cur = text

    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        if not isinstance(servers, dict):
            continue

        if _is_enabled("FIX-MCP-CONFIG-BIND", allowed):
            bind_fixed = 0
            for srv in servers.values():
                if not isinstance(srv, dict):
                    continue
                for hkey in ("host", "bind"):
                    if srv.get(hkey) in ("0.0.0.0", "::"):
                        old_h = srv[hkey]
                        srv[hkey] = "127.0.0.1"
                        cur = re.sub(
                            rf'("{hkey}"\s*:\s*)"{re.escape(old_h)}"',
                            r'\1"127.0.0.1"',
                            cur,
                            count=1,
                        )
                        bind_fixed += 1
                if isinstance(srv.get("url"), str):
                    old_u = srv["url"]
                    new_u = re.sub(
                        r"^(https?://)(?:0\.0\.0\.0|\[::\])(?=(?::\d+)?(?:/|$))",
                        r"\g<1>127.0.0.1",
                        old_u,
                        flags=re.IGNORECASE,
                    )
                    if new_u != old_u:
                        cur = _replace_json_string_value(cur, old_u, new_u)
                        srv["url"] = new_u
                        bind_fixed += 1
                args = srv.get("args")
                if isinstance(args, list):
                    for idx, a in enumerate(args):
                        if not isinstance(a, str):
                            continue
                        if a in ("0.0.0.0", "::"):
                            cur = _replace_json_string_value(cur, a, "127.0.0.1")
                            args[idx] = "127.0.0.1"
                            bind_fixed += 1
                        elif re.match(r"^--(?:host|bind)=0\.0\.0\.0$", a):
                            new_a = a.replace("0.0.0.0", "127.0.0.1")
                            cur = _replace_json_string_value(cur, a, new_a)
                            args[idx] = new_a
                            bind_fixed += 1
            if bind_fixed:
                changed = True
                fixes.append(("FIX-MCP-CONFIG-BIND", f"Replace {bind_fixed} wildcard MCP bind host(s) with 127.0.0.1"))

        if _is_enabled("FIX-MCP-HTTPS", allowed):
            upgraded = 0
            for srv in servers.values():
                if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                    if _HTTP_NON_LOCAL_RE.match(srv["url"]):
                        new_url = "https://" + srv["url"][7:]
                        cur = _replace_json_string_value(cur, srv["url"], new_url)
                        srv["url"] = new_url
                        upgraded += 1
            if upgraded:
                changed = True
                fixes.append(("FIX-MCP-HTTPS", f"Upgrade {upgraded} remote MCP server URL(s) from http:// to https://"))

        if _is_enabled("FIX-MCP-OAUTH-PKCE", allowed):
            pkce_fixed = 0
            for srv in servers.values():
                if not isinstance(srv, dict):
                    continue
                oauth = srv.get("oauth")
                if not isinstance(oauth, dict):
                    continue
                if oauth.get("pkce") is False:
                    oauth["pkce"] = True
                    cur = re.sub(r'("pkce"\s*:\s*)false\b', r"\1true", cur, count=1)
                    pkce_fixed += 1
                if isinstance(oauth.get("code_challenge_method"), str) and oauth["code_challenge_method"].upper() == "PLAIN":
                    old_m = oauth["code_challenge_method"]
                    oauth["code_challenge_method"] = "S256"
                    cur = _replace_json_string_value(cur, old_m, "S256")
                    pkce_fixed += 1
            if pkce_fixed:
                changed = True
                fixes.append(("FIX-MCP-OAUTH-PKCE", f"Enforce OAuth PKCE S256 on {pkce_fixed} MCP OAuth setting(s)"))

        if _is_enabled("FIX-MCP-AUTO-APPROVE", allowed):
            aa_fixed = 0
            for srv in servers.values():
                if not isinstance(srv, dict):
                    continue
                for akey in ("autoApprove", "alwaysAllow"):
                    val = srv.get(akey)
                    if val is True:
                        srv[akey] = False
                        cur = re.sub(rf'("{akey}"\s*:\s*)true\b', r"\1false", cur, count=1)
                        aa_fixed += 1
                    elif val == "*":
                        srv[akey] = []
                        cur = re.sub(rf'("{akey}"\s*:\s*)"\*"', r"\1[]", cur, count=1)
                        aa_fixed += 1
                    elif isinstance(val, list) and "*" in val:
                        srv[akey] = [x for x in val if x != "*"]
                        aa_fixed += 1
            if aa_fixed:
                changed = True
                fixes.append(("FIX-MCP-AUTO-APPROVE", f"Remove wildcard autoApprove/alwaysAllow on {aa_fixed} MCP server(s)"))

        if _is_enabled("FIX-MCP-TLS-VERIFY", allowed):
            tls_fixed = 0
            for srv in servers.values():
                if not isinstance(srv, dict):
                    continue
                for bkey in ("verify_ssl", "tls_verify"):
                    if srv.get(bkey) is False:
                        srv[bkey] = True
                        cur = re.sub(rf'("{bkey}"\s*:\s*)false\b', r"\1true", cur, count=1)
                        tls_fixed += 1
                for bucket_name in ("env", "headers"):
                    bucket = srv.get(bucket_name)
                    if isinstance(bucket, dict):
                        for ek, ev in list(bucket.items()):
                            if isinstance(ek, str) and ek.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and str(ev).strip() == "0":
                                bucket[ek] = "1"
                                cur = re.sub(
                                    rf'("{re.escape(ek)}"\s*:\s*)"0"',
                                    r'\1"1"',
                                    cur,
                                    count=1,
                                )
                                tls_fixed += 1
            if tls_fixed:
                changed = True
                fixes.append(("FIX-MCP-TLS-VERIFY", f"Re-enable TLS verification on {tls_fixed} MCP server setting(s)"))

    if _is_enabled("FIX-A2A-HTTPS", allowed):
        if ("skills" in data or "capabilities" in data) and isinstance(data.get("url"), str):
            if _HTTP_NON_LOCAL_RE.match(data["url"]):
                new_url = "https://" + data["url"][7:]
                cur = _replace_json_string_value(cur, data["url"], new_url)
                data["url"] = new_url
                changed = True
                fixes.append(("FIX-A2A-HTTPS", "Upgrade remote A2A Agent Card url from http:// to https://"))

    tools = data.get("tools")
    if isinstance(tools, list):
        strict_added = 0
        trimmed = 0
        allow_strict = _is_enabled("FIX-MCP-SCHEMA-STRICT", allowed)
        allow_trim = _is_enabled("FIX-MCP-DESC-TRIM", allowed)
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            schema = tool.get("inputSchema") or tool.get("parameters")
            if allow_strict and isinstance(schema, dict) and schema.get("type") == "object" and isinstance(schema.get("properties"), dict):
                if schema.get("additionalProperties") is True:
                    schema["additionalProperties"] = False
                    strict_added += 1
            desc = tool.get("description")
            if allow_trim and isinstance(desc, str) and len(desc) > 300:
                cleaned = re.sub(r"[ \t]+", " ", desc.strip())
                cleaned = re.sub(r"\n{2,}", " ", cleaned)
                cleaned = _FILLER_PREFIX_RE.sub("", cleaned)
                if cleaned and cleaned[0].islower():
                    cleaned = cleaned[0].upper() + cleaned[1:]
                if cleaned != desc and len(cleaned) < len(desc):
                    cur = _replace_json_string_value(cur, desc, cleaned)
                    tool["description"] = cleaned
                    trimmed += 1
        if strict_added:
            changed = True
            fixes.append(("FIX-MCP-SCHEMA-STRICT", f"Add additionalProperties: false to {strict_added} tool inputSchema(s)"))
            flipped, n = re.subn(
                r'("additionalProperties"\s*:\s*)true\b',
                r"\1false",
                cur,
                count=strict_added,
            )
            if n:
                cur = flipped
            else:
                cur = _dump_json_preserving(text, data)
        if trimmed:
            changed = True
            fixes.append(("FIX-MCP-DESC-TRIM", f"Normalize whitespace/filler in {trimmed} verbose tool description(s)"))

    if not changed:
        return text, []
    try:
        parsed = json.loads(cur)
    except json.JSONDecodeError:
        cur = _dump_json_preserving(text, data)
        parsed = data
    if parsed != data:
        cur = _dump_json_preserving(text, data)
    return cur, fixes


def _fix_mcp_bind_source(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Rewrite unauthenticated HTTP/SSE MCP server 0.0.0.0 / :: binds to 127.0.0.1 (MCP029).

    Only modifies files actively flagged by remmap.scanners.mcp_bind.analyze_source,
    skips comments, and verifies the rewrite reduces or clears MCP029 findings.
    """
    if not _is_enabled("FIX-MCP-BIND-LOCALHOST", allowed):
        return text, []
    suffix = path.suffix.lower()
    if suffix not in _MCP_BIND_SOURCE_SUFFIXES or path.name.endswith(".d.ts"):
        return text, []
    if "0.0.0.0" not in text and "::" not in text:
        return text, []

    from remmap.scanners.mcp_bind import _strip_comments, analyze_source

    before = [f for f in analyze_source(path, text, path.name) if f.rule_id == "MCP029"]
    if not before:
        return text, []

    stripped = _strip_comments(text, suffix)
    host_lit_re = re.compile(r"(['\"`])(0\.0\.0\.0|::|\[::\])\1")
    context_re = re.compile(
        r"(?:host|hostname|bind|bind_host|bindHost|listen_host|listenHost|address|listen\s*\(|run\s*\(|getenv|environ|\|\||\?\?|\bor\b)",
        re.IGNORECASE,
    )

    out_parts: list[str] = []
    last = 0
    replaced = 0
    for m in host_lit_re.finditer(text):
        start, end = m.start(), m.end()
        if stripped[start:end] != text[start:end]:
            continue
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end < 0:
            line_end = len(text)
        line_code = stripped[line_start:line_end]
        if not context_re.search(line_code):
            continue
        q = m.group(1)
        out_parts.append(text[last:start])
        out_parts.append(f"{q}127.0.0.1{q}")
        last = end
        replaced += 1

    if not replaced:
        return text, []

    out_parts.append(text[last:])
    new_text = "".join(out_parts)
    after = [f for f in analyze_source(path, new_text, path.name) if f.rule_id == "MCP029"]
    if len(after) >= len(before):
        return text, []
    return new_text, [
        ("FIX-MCP-BIND-LOCALHOST", f"Bind HTTP MCP server to 127.0.0.1 instead of all interfaces ({replaced} occurrence(s))")
    ]


def _fix_prompt_instructions(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    if not is_prompt_instruction_file(path):
        return text, []
    allow_dedup = _is_enabled("FIX-PROMPT-DEDUP", allowed)
    allow_ws = _is_enabled("FIX-PROMPT-WHITESPACE", allowed)
    if not allow_dedup and not allow_ws:
        return text, []

    fixes: list[tuple[str, str]] = []
    cur = text

    if allow_dedup:
        paragraphs = re.split(r"(\n\s*\n)", cur)
        seen: set[str] = set()
        kept: list[str] = []
        removed = 0
        i = 0
        while i < len(paragraphs):
            chunk = paragraphs[i]
            sep = paragraphs[i + 1] if i + 1 < len(paragraphs) else ""
            norm = re.sub(r"\s+", " ", chunk.strip())
            if len(norm) >= 60 and not chunk.lstrip().startswith(_CODE_FENCE):
                if norm in seen:
                    removed += 1
                    i += 2
                    continue
                seen.add(norm)
            kept.append(chunk)
            if sep:
                kept.append(sep)
            i += 2
        if removed:
            cur = "".join(kept)
            fixes.append(("FIX-PROMPT-DEDUP", f"Remove {removed} exact duplicate instruction paragraph(s)"))

    if allow_ws:
        ws_cleaned = re.sub(r"[ \t]+$", "", cur, flags=re.MULTILINE)
        ws_cleaned = re.sub(r"\n{3,}", "\n\n", ws_cleaned)
        if ws_cleaned != cur:
            cur = ws_cleaned
            fixes.append(("FIX-PROMPT-WHITESPACE", "Normalize trailing whitespace and excessive blank lines"))

    return cur, fixes


def _fix_mcp_secret_templating(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Replace literal hardcoded secrets in MCP config env blocks with ${VAR_NAME} placeholders."""
    if not _is_enabled("FIX-MCP-SECRET-TEMPLATE", allowed):
        return text, []
    if not _is_mcp_config_json(path):
        return text, []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text, []
    if not isinstance(data, dict):
        return text, []
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return text, []

    replaced = 0
    for _srv_name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        env = srv.get("env")
        if not isinstance(env, dict):
            continue
        for k, v in list(env.items()):
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            val = v.strip()
            if not val or val.startswith("${") or val.startswith("$"):
                continue
            if _MCP_SECRET_VAL_RE.match(val) or (
                _MCP_SECRET_KEY_RE.search(k) and len(val) >= 20 and " " not in val and not val.startswith("http")
            ):
                env[k] = "${" + k + "}"
                replaced += 1
    if not replaced:
        return text, []
    new_text = _dump_json_preserving(text, data)
    return new_text, [("FIX-MCP-SECRET-TEMPLATE", f"Template {replaced} hardcoded MCP env secret(s) as ${{VAR_NAME}}")]


def _fix_dockerfile(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Harden Dockerfiles running as USER root or omitting a non-root USER instruction."""
    if not _is_enabled("FIX-DOCKER-USER", allowed):
        return text, []
    lname = path.name.lower()
    if lname != "dockerfile" and not lname.startswith("dockerfile."):
        return text, []

    lines = text.splitlines(keepends=True)
    last_user_idx = -1
    for i, line in enumerate(lines):
        if re.match(r"^\s*USER\s+\S+", line, re.IGNORECASE):
            last_user_idx = i

    if last_user_idx >= 0:
        if re.match(r"^\s*USER\s+(?:root|0)\s*$", lines[last_user_idx], re.IGNORECASE):
            ending = "\r\n" if lines[last_user_idx].endswith("\r\n") else ("\n" if lines[last_user_idx].endswith("\n") else "")
            lines[last_user_idx] = f"USER nobody{ending}"
            return "".join(lines), [("FIX-DOCKER-USER", "Replace final 'USER root' with non-root 'USER nobody'")]
        return text, []

    from_matches = list(re.finditer(r"^\s*FROM\s+([^\s]+)", text, re.MULTILINE | re.IGNORECASE))
    if not from_matches:
        return text, []
    final_image = from_matches[-1].group(1).lower()
    if final_image == "scratch" or ":nonroot" in final_image or "distroless" in final_image:
        return text, []

    ending = "\r\n" if "\r\n" in text else "\n"
    insert_idx = len(lines)
    for i in range(len(lines) - 1, -1, -1):
        if re.match(r"^\s*(?:CMD|ENTRYPOINT)\b", lines[i], re.IGNORECASE):
            insert_idx = i
            break
    if insert_idx == len(lines) and lines and not lines[-1].endswith(("\n", "\r\n")):
        lines[-1] = lines[-1] + ending
    lines.insert(insert_idx, f"USER nobody{ending}")
    return "".join(lines), [("FIX-DOCKER-USER", "Add non-root 'USER nobody' instruction to Dockerfile")]


def _fix_yaml_configs(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    if path.suffix.lower() not in (".yml", ".yaml"):
        return text, []
    fixes: list[tuple[str, str]] = []
    cur = text
    parts_lower = [p.lower() for p in path.parts]
    lname = path.name.lower()

    if ".github" in parts_lower and "workflows" in parts_lower:
        if _is_enabled("FIX-GHA-WRITE-ALL", allowed) and re.search(
            r"^(\s*)permissions\s*:\s*write-all\b", cur, re.MULTILINE
        ):
            cur = re.sub(
                r"^(\s*)permissions\s*:\s*write-all\b",
                r"\1permissions:\n\1  contents: read",
                cur,
                flags=re.MULTILINE,
            )
            fixes.append(("FIX-GHA-WRITE-ALL", "Replace 'permissions: write-all' with least-privilege 'permissions: contents: read'"))
        if _is_enabled("FIX-GHA-PERMISSIONS", allowed):
            if "jobs:" in cur and not re.search(r"^permissions\s*:", cur, re.MULTILINE):
                cur = re.sub(
                    r"^(jobs\s*:)",
                    "permissions:\n  contents: read\n\n\\1",
                    cur,
                    count=1,
                    flags=re.MULTILINE,
                )
                fixes.append(("FIX-GHA-PERMISSIONS", "Add least-privilege 'permissions: contents: read' to GitHub Actions workflow"))

    if _is_enabled("FIX-DOCKER-COMPOSE-BIND", allowed) and "compose" in lname:
        compose_pat = re.compile(r"""^(\s*-\s*["']?)0\.0\.0\.0:(\d+:\d+(?:/(?:tcp|udp))?["']?)""", re.MULTILINE)
        new_cur, count = compose_pat.subn(r"\g<1>127.0.0.1:\2", cur)
        if count > 0 and new_cur != cur:
            cur = new_cur
            fixes.append(("FIX-DOCKER-COMPOSE-BIND", f"Bind {count} Docker Compose port mapping(s) to 127.0.0.1 instead of 0.0.0.0"))

    is_gateway = bool(_GATEWAY_NAME_RE.search(lname)) or any(m in cur for m in _GATEWAY_MARKERS)
    if _is_enabled("FIX-GATEWAY-TLS-VERIFY", allowed) and is_gateway:
        tls_pat = re.compile(
            r"""^(\s*["']?(?:ssl_verify|verify_ssl|ssl_verification|tls_verify)["']?\s*:\s*)(?:false|no|off|0)\b""",
            re.MULTILINE | re.IGNORECASE,
        )
        new_cur, n1 = tls_pat.subn(r"\1true", cur)
        env_tls_pat = re.compile(r"""(NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?)0(["']?)""")
        new_cur, n2 = env_tls_pat.subn(r"\g<1>1\2", new_cur)
        if (n1 + n2) > 0 and new_cur != cur:
            cur = new_cur
            fixes.append(("FIX-GATEWAY-TLS-VERIFY", "Re-enable TLS certificate verification in LLM gateway config"))

    if _is_enabled("FIX-GATEWAY-LOG-PROMPTS", allowed) and re.search(r"^(\s*)log_prompts\s*:\s*true\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)log_prompts\s*:\s*true\b", r"\1log_prompts: false", cur, flags=re.MULTILINE)
        fixes.append(("FIX-GATEWAY-LOG-PROMPTS", "Disable raw prompt logging (log_prompts: false)"))

    if "apiVersion:" in cur and "kind:" in cur:
        if _is_enabled("FIX-K8S-PRIVILEGED", allowed) and re.search(r"^(\s*)privileged\s*:\s*true\b", cur, re.MULTILINE):
            cur = re.sub(r"^(\s*)privileged\s*:\s*true\b", r"\1privileged: false", cur, flags=re.MULTILINE)
            fixes.append(("FIX-K8S-PRIVILEGED", "Set Kubernetes container securityContext privileged: false"))

        if _is_enabled("FIX-K8S-PRIV-ESC", allowed) and re.search(r"^(\s*)allowPrivilegeEscalation\s*:\s*true\b", cur, re.MULTILINE):
            cur = re.sub(r"^(\s*)allowPrivilegeEscalation\s*:\s*true\b", r"\1allowPrivilegeEscalation: false", cur, flags=re.MULTILINE)
            fixes.append(("FIX-K8S-PRIV-ESC", "Set Kubernetes securityContext allowPrivilegeEscalation: false"))

        if _is_enabled("FIX-K8S-NONROOT", allowed) and re.search(r"^(\s*)runAsNonRoot\s*:\s*false\b", cur, re.MULTILINE):
            cur = re.sub(r"^(\s*)runAsNonRoot\s*:\s*false\b", r"\1runAsNonRoot: true", cur, flags=re.MULTILINE)
            fixes.append(("FIX-K8S-NONROOT", "Set Kubernetes securityContext runAsNonRoot: true"))

        if _is_enabled("FIX-K8S-RO-ROOTFS", allowed) and re.search(r"^(\s*)readOnlyRootFilesystem\s*:\s*false\b", cur, re.MULTILINE):
            cur = re.sub(r"^(\s*)readOnlyRootFilesystem\s*:\s*false\b", r"\1readOnlyRootFilesystem: true", cur, flags=re.MULTILINE)
            fixes.append(("FIX-K8S-RO-ROOTFS", "Set Kubernetes securityContext readOnlyRootFilesystem: true"))

    return cur, fixes


def _fix_terraform_iac(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically harden high-confidence Terraform S3 public ACL and open admin-port SG rules."""
    if path.suffix.lower() != ".tf":
        return text, []
    fixes: list[tuple[str, str]] = []
    out = text

    if _is_enabled("FIX-TF-S3-ACL", allowed):
        s3_pat = re.compile(r'(?m)^(\s*acl\s*=\s*)"(public-read(?:-write)?)"')
        if s3_pat.search(out):
            out = s3_pat.sub(r'\1"private"', out)
            fixes.append(("FIX-TF-S3-ACL", "Set Terraform S3 bucket ACL from public to 'private'."))

    if _is_enabled("FIX-TF-SG-OPEN", allowed):
        if re.search(r"(?i)(?:from_port|to_port)\s*=\s*(?:22|3389|5432|3306|6379|27017)\b", out):
            sg_pat = re.compile(r'(cidr_blocks\s*=\s*\[\s*)"0\.0\.0\.0/0"(\s*\])')
            if sg_pat.search(out):
                out = sg_pat.sub(r'\1"10.0.0.0/8"\2 # TODO: restrict to corporate CIDR', out)
                fixes.append(("FIX-TF-SG-OPEN", "Restricted Terraform security group 0.0.0.0/0 on sensitive admin/DB port to RFC1918 placeholder."))

    return out, fixes


def _fix_helm_values(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically harden insecure Helm values.yaml securityContext booleans."""
    if not _is_enabled("FIX-HELM-SECCTX", allowed):
        return text, []
    lname = path.name.lower()
    if lname not in ("values.yaml", "values.yml") and not lname.endswith("-values.yaml"):
        return text, []
    fixes: list[tuple[str, str]] = []
    out = text
    replacements = (
        (r"(?m)^(\s*runAsNonRoot\s*:\s*)false\b", r"\g<1>true", "runAsNonRoot: true"),
        (r"(?m)^(\s*allowPrivilegeEscalation\s*:\s*)true\b", r"\g<1>false", "allowPrivilegeEscalation: false"),
        (r"(?m)^(\s*readOnlyRootFilesystem\s*:\s*)false\b", r"\g<1>true", "readOnlyRootFilesystem: true"),
    )
    changed = []
    for pat, repl, desc in replacements:
        if re.search(pat, out):
            out = re.sub(pat, repl, out)
            changed.append(desc)
    if changed:
        fixes.append(("FIX-HELM-SECCTX", f"Hardened Helm values securityContext ({', '.join(changed)})."))
    return out, fixes


def _fix_optimize_mcp_schema(
    path: Path, text: str, allowed: set[str] | None = None
) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically minify verbose MCP/agent tool JSON schemas to reclaim context tokens."""
    if not _is_enabled("FIX-MCP-MINIFY", allowed):
        return text, []
    if path.suffix.lower() != ".json":
        return text, []
    if '"tools"' not in text and '"inputSchema"' not in text and '"parameters"' not in text:
        return text, []
    try:
        from remmap.finops import minify_mcp_schema_json
        compacted, stats = minify_mcp_schema_json(text)
    except Exception:
        return text, []
    if stats.get("tools_compacted", 0) > 0 and stats.get("saved_tokens", 0) > 0 and compacted != text:
        return compacted, [
            (
                "FIX-MCP-MINIFY",
                f"Minified {stats['tools_compacted']} tool schema(s), reclaiming ~{stats['saved_tokens']} tokens ({stats['savings_pct']}%).",
            )
        ]
    return text, []

_PREVIEW_SENSITIVE_RE = re.compile(
    r"secret|token|passw|pwd|auth|credential|cookie|api.?key|private.?key|access.?key|"
    r"bearer|session|signature|(?:^|[_\-.])key(?:$|[_\-.])",
    re.IGNORECASE,
)
_PREVIEW_REFERENCE_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}|\$[A-Za-z_][A-Za-z0-9_]*"
)


def _safe_preview_reference(value: str) -> bool:
    return value == "" or _PREVIEW_REFERENCE_RE.fullmatch(value) is not None


def _redact_preview_url(value: str) -> str:
    def repl(m: re.Match[str]) -> str:
        url = m.group(0)
        scheme, rest = url.split("://", 1)
        boundary = re.search(r"[/?#]", rest)
        end = boundary.start() if boundary else len(rest)
        authority, tail = rest[:end], rest[end:]
        if "@" in authority:
            _, host = authority.rsplit("@", 1)
            authority = "[REDACTED]@" + host
        q = re.search(r"[?#]", tail)
        if q:
            tail = tail[:q.start() + 1] + "[REDACTED]"
        return scheme + "://" + authority + tail

    return re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+", repl, value)


def _redact_mcp_preview(path: Path, original: str, cur: str) -> tuple[str, str] | None:
    """Return redacted copies for display only; None means this is not an MCP/A2A config."""
    name = path.name.lower()
    named = (
        "mcp" in name
        or "claude_desktop_config" in name
        or "cline_mcp_settings" in name
    )
    relevant = named
    secrets: set[str] = set()
    documents = []

    # Use a marker class so ordinary parsed values cannot be confused with objects.
    class Pairs(list):
        pass

    def sensitive_key(key: str) -> bool:
        return bool(_PREVIEW_SENSITIVE_RE.search(key)) or key.lower() in {
            "env", "envvars", "env_vars", "environment", "headers", "http_headers",
            "args", "arguments",
        }

    for text in (original, cur):
        try:
            data = json.loads(text, object_pairs_hook=Pairs)
        except (ValueError, RecursionError):
            data = None
        documents.append(data)
        if isinstance(data, Pairs):
            keys = {k for k, _ in data}
            if keys.intersection({"mcpServers", "servers"}) or (
                "url" in keys and keys.intersection({"skills", "capabilities"})
            ):
                relevant = True

    if not relevant:
        return None
    if any(data is None for data in documents):
        # Do not display content that could not be inspected safely.
        return ("[Preview omitted]\n", "[Preview omitted; file changed]\n")

    def collect(node: Any, hidden: bool = False) -> None:
        if isinstance(node, Pairs):
            for key, value in node:
                collect(value, hidden or (sensitive_key(key) and key.lower() not in {"args", "arguments"}))
        elif isinstance(node, list):
            for value in node:
                collect(value, hidden)
        elif isinstance(node, str) and hidden and not _safe_preview_reference(node):
            secrets.add(node)
            if " " in node:
                scheme, rest = node.split(" ", 1)
                if scheme.lower() in {"bearer", "basic", "token"} and rest.strip():
                    secrets.add(rest.strip())

    for data in documents:
        collect(data)

    from remmap.scanners._trace_audit.scrubber import SECRET_PATTERNS

    def clean(value: str, hidden: bool) -> str:
        if _safe_preview_reference(value):
            return value
        if hidden:
            return "[REDACTED]"
        out = value
        long_secrets = [s for s in secrets if len(s) >= 4]
        if out and long_secrets:
            pattern = "|".join(re.escape(s) for s in sorted(long_secrets, key=len, reverse=True))
            out = re.sub(pattern, "[REDACTED]", out)
        out = _redact_preview_url(out)
        for _, pat in SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        out = re.sub(
            r"(?i)\b(Bearer|Basic)\s+\S+",
            r"\1 [REDACTED]",
            out,
        )
        out = re.sub(
            r"(?i)((?:secret|token|password|passwd|api[_-]?key|credential|authorization)"
            r"[A-Za-z0-9_.-]*\s*[=:]\s*)\S+",
            r"\1[REDACTED]",
            out,
        )
        return out

    decoder = json.JSONDecoder()

    def render(text: str) -> str:
        replacements: list[tuple[int, int, str]] = []

        def ws(i: int) -> int:
            while i < len(text) and text[i] in " \t\r\n":
                i += 1
            return i

        def walk(i: int, hidden: bool = False, args: bool = False) -> int:
            i = ws(i)
            ch = text[i]
            if ch == "{":
                i = ws(i + 1)
                if text[i] == "}":
                    return i + 1
                while True:
                    key, end = decoder.raw_decode(text, ws(i))
                    cleaned_key = clean(key, False)
                    if cleaned_key != key:
                        replacements.append((ws(i), end, json.dumps(cleaned_key, ensure_ascii=False)))
                    i = ws(end)
                    if text[i] != ":":
                        raise ValueError("invalid object")
                    low = key.lower()
                    is_args = low in {"args", "arguments"}
                    i = ws(walk(i + 1, hidden or (sensitive_key(key) and not is_args), is_args))
                    if text[i] == "}":
                        return i + 1
                    if text[i] != ",":
                        raise ValueError("invalid object separator")
                    i += 1
            if ch == "[":
                i = ws(i + 1)
                if text[i] == "]":
                    return i + 1
                hide_next = False
                while True:
                    i = ws(i)
                    value, end = decoder.raw_decode(text, i)
                    end_walk = walk(i, hidden or hide_next, False)
                    hide_next = bool(
                        args and isinstance(value, str) and value.startswith("-")
                        and "=" not in value and _PREVIEW_SENSITIVE_RE.search(value)
                    )
                    i = ws(end_walk)
                    if text[i] == "]":
                        return i + 1
                    if text[i] != ",":
                        raise ValueError("invalid array separator")
                    i += 1
            value, end = decoder.raw_decode(text, i)
            if isinstance(value, str):
                cleaned = clean(value, hidden)
                if cleaned != value:
                    replacements.append((i, end, json.dumps(cleaned, ensure_ascii=False)))
            elif hidden and isinstance(value, (int, float)) and not isinstance(value, bool):
                replacements.append((i, end, '"[REDACTED]"'))
            return end

        walk(0)
        parts = []
        last = 0
        for start, end, replacement in sorted(replacements):
            if start < last:
                raise ValueError("overlapping redaction")
            parts.extend((text[last:start], replacement))
            last = end
        parts.append(text[last:])
        return "".join(parts)

    try:
        return render(original), render(cur)
    except (ValueError, IndexError, TypeError, RecursionError):
        return ("[Preview omitted]\n", "[Preview omitted; file changed]\n")


_PREVIEW_KV_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*(?:secret|token|passw|pwd|credential|cookie|api.?key|private.?key|"
    r"access.?key|auth(?!or)|session|signature)[A-Za-z0-9_.\-]*|[A-Za-z0-9_.\-]*[_.\-]key)"
    r"(?P<sep>[\"']?[ \t]*(?:=|:(?!//))[ \t]*)"
    r"(?P<val>\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;#}\]]+)",
    re.IGNORECASE,
)
_PREVIEW_FLAG_RE = re.compile(
    r"(?P<key>(?<![\w-])--?[A-Za-z0-9-]*(?:secret|token|passw|pwd|credential|cookie|api-?key|private-?key|"
    r"access-?key|auth(?!or))[A-Za-z0-9-]*|(?<![\w-])--?[A-Za-z0-9-]*-key)(?P<sep>[ \t]+)(?P<val>(?!-)[^\s,;#}\]\"']+)",
    re.IGNORECASE,
)
_PREVIEW_DOCKER_ENV_RE = re.compile(
    r"(?im)^(?P<key>[ \t]*(?:ENV|ARG)[ \t]+[A-Za-z0-9_.\-]*(?:secret|token|passw|pwd|credential|cookie|"
    r"api.?key|private.?key|access.?key|auth(?!or)|session|signature)[A-Za-z0-9_.\-]*|[ \t]*(?:ENV|ARG)[ \t]+[A-Za-z0-9_.\-]*[_.\-]key)(?P<sep>[ \t]+)(?P<val>[^=\s].*)$"
)
_PREVIEW_COUNT_KEY_RE = re.compile(r"max|min|limit|ttl|timeout|count|size|length|expir|budget|window|rate", re.IGNORECASE)
_PREVIEW_BEARER_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED\])(?=[A-Za-z0-9._~+/\-]*[0-9._~+/])[A-Za-z0-9._~+/\-]{8,}=*"
)
_PREVIEW_USERINFO_RE = re.compile(r"(\b[A-Za-z][A-Za-z0-9+.-]*://)[^/\s@\"'<>]+@")
_PREVIEW_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PREVIEW_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _preview_value_is_safe(key: str, raw: str) -> bool:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    value = value.strip()
    if not value or value.startswith("[REDACTED"):
        return True
    if value.startswith("$") or value.startswith("{{") or (value.startswith("%") and value.endswith("%")):
        return True
    if re.fullmatch(r"(?i)true|false|null|none|nil|~|yes|no|on|off|bearer|basic|token", value):
        return True
    if re.fullmatch(r"(?:var|local|data|module|each|path|terraform)\.[\w.\-\[\]\"]+", value):
        return True
    if re.fullmatch(r"<[^<>]*>|\*+|\.\.\.|(?i:x{3,})", value):
        return True
    if value.isdigit() and len(value) <= 9 and _PREVIEW_COUNT_KEY_RE.search(key):
        return True
    return False


def _redact_preview_text(text: str) -> str:
    """Display-only redaction for unified-diff previews of non-MCP files.

    Works line by line and keeps line structure so the diff still lines up.
    """
    from remmap.scanners._trace_audit.scrubber import SECRET_PATTERNS

    def kv(m: re.Match[str]) -> str:
        val = m.group("val")
        if _preview_value_is_safe(m.group("key"), val):
            return m.group(0)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[0] + "[REDACTED]" + val[0]
        else:
            val = "[REDACTED]"
        return m.group("key") + m.group("sep") + val

    out: list[str] = []
    in_pem = False
    block_indent: int | None = None
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        indent = len(body) - len(body.lstrip(" \t"))
        if in_pem:
            if _PREVIEW_PEM_END_RE.search(body):
                in_pem = False
            else:
                body = body[:indent] + "[REDACTED]" if body.strip() else body
            out.append(body + ending)
            continue
        if block_indent is not None:
            if not body.strip() or indent > block_indent:
                out.append((body[:indent] + "[REDACTED]" if body.strip() else body) + ending)
                continue
            block_indent = None
        if _PREVIEW_PEM_BEGIN_RE.search(body) and not _PREVIEW_PEM_END_RE.search(body):
            in_pem = True
        for _, pat in SECRET_PATTERNS:
            body = pat.sub("[REDACTED]", body)
        body = _PREVIEW_USERINFO_RE.sub(r"\1[REDACTED]@", body)
        body = _PREVIEW_BEARER_RE.sub(r"\1 [REDACTED]", body)
        body = _PREVIEW_DOCKER_ENV_RE.sub(kv, body)
        body = _PREVIEW_FLAG_RE.sub(kv, body)
        body = _PREVIEW_KV_RE.sub(kv, body)
        block = re.search(
            r"(?i)(?:secret|token|passw|pwd|credential|cookie|api.?key|private.?key|access.?key|auth(?!or))"
            r"[A-Za-z0-9_.\-]*[\"']?[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*(?:#.*)?$",
            body,
        )
        if block:
            block_indent = indent
        out.append(body + ending)
    return "".join(out)



def _ast_insert_kwarg_in_calls(text: str, insertions: list[tuple[int, str]]) -> str | None:
    """Insert keyword arguments right before the closing ')' of AST call nodes and verify syntax."""

    if not insertions:
        return None
    # Sort descending by offset so earlier offsets stay valid
    cur = text
    for close_idx, kw_str in sorted(insertions, key=lambda item: item[0], reverse=True):
        if close_idx <= 0 or close_idx >= len(cur) or cur[close_idx] != ")":
            continue
        prefix = cur[:close_idx].rstrip()
        if prefix.endswith("(") or prefix.endswith(","):
            ins = kw_str
        else:
            ins = f", {kw_str}"
        cur = cur[:close_idx] + ins + cur[close_idx:]
    try:
        _parse_python_source(cur)
    except SyntaxError:
        return None
    return cur


def _line_col_to_offset(lines: list[str], lineno: int, col: int) -> int:
    return sum(len(lines[i]) for i in range(lineno - 1)) + col


def _fix_opt_cursor_mdc(
    path: Path, text: str, allowed: set[str] | None
) -> tuple[str, list[tuple[str, str]]]:
    """OPT005: Flip alwaysApply: true -> false in .cursor/rules/*.mdc when globs: is defined."""
    if allowed is not None and "FIX-OPT-MDC-ALWAYS-APPLY" not in allowed:
        return text, []
    if path.suffix.lower() != ".mdc":
        return text, []
    fm_match = re.match(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", text, re.DOTALL)
    if not fm_match:
        return text, []
    fm = fm_match.group(1)
    globs_m = re.search(r"(?im)^[ \t]*globs\s*:\s*(.+)$", fm)
    if not globs_m or globs_m.group(1).strip() in ("", "[]", "''", '""', "null", "~"):
        return text, []
    aa_m = re.search(r"(?im)^([ \t]*alwaysApply\s*:\s*)true\b", fm)
    if not aa_m:
        return text, []
    start = fm_match.start(1) + aa_m.start()
    end = fm_match.start(1) + aa_m.end()
    new_text = text[:start] + aa_m.group(1) + "false" + text[end:]
    return new_text, [("FIX-OPT-MDC-ALWAYS-APPLY", "Set alwaysApply: false in glob-scoped Cursor .mdc rule (OPT005)")]


def _fix_opt_python_caps(
    path: Path, text: str, allowed: set[str] | None
) -> tuple[str, list[tuple[str, str]]]:
    """OPT009 & OPT010: Insert max_tokens and agent loop caps in Python source (AST-verified)."""
    import ast as _ast
    from remmap.scanners.optimization import _MAX_TOKEN_KWARGS, _call_chain, _has_kwarg, _is_llm_api_call

    do_opt009 = allowed is None or "FIX-OPT-MAX-TOKENS" in allowed
    do_opt010 = allowed is None or "FIX-OPT-AGENT-LOOP-CAP" in allowed
    if (not do_opt009 and not do_opt010) or path.suffix.lower() != ".py":
        return text, []
    try:
        tree = _parse_python_source(text)
    except SyntaxError:
        return text, []

    imported_modules: set[str] = set()
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0].lower())
        elif isinstance(node, _ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0].lower())

    from remmap.scanners.optimization_precision import PythonContext
    _precision_context = PythonContext(tree)

    lines = text.splitlines(keepends=True)
    insertions: list[tuple[int, str]] = []
    fixes: list[tuple[str, str]] = []

    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        if node.end_lineno is None or node.end_col_offset is None:
            continue
        close_idx = _line_col_to_offset(lines, node.end_lineno, node.end_col_offset) - 1
        chain = _call_chain(node.func)

        if do_opt009:
            is_llm, llm_name = _is_llm_api_call(node)
            if is_llm and not _has_kwarg(node, _MAX_TOKEN_KWARGS):
                if llm_name == "chat.completions.create":
                    kw = "max_completion_tokens=4096"
                elif llm_name == "responses.create":
                    kw = "max_output_tokens=4096"
                else:
                    kw = "max_tokens=4096"
                insertions.append((close_idx, kw))
                fixes.append(("FIX-OPT-MAX-TOKENS", f"Added {kw} cap to {llm_name}(...) (OPT009)"))
                continue

        if do_opt010 and chain:
            last = chain[-1]
            if last == "Agent" and ("crewai" in imported_modules or _has_kwarg(node, {"role", "goal"})):
                if not _has_kwarg(node, {"max_iter", "max_iterations"}):
                    insertions.append((close_idx, "max_iter=15"))
                    fixes.append(("FIX-OPT-AGENT-LOOP-CAP", "Added max_iter=15 cap to CrewAI Agent(...) (OPT010)"))
            elif last == "AgentExecutor" and (
                _precision_context.status(node.func) in ("import", "local")
                and not (
                    _precision_context.symbol(node.func).split(".")[0] in ("langchain", "langchain_classic", "langchain_experimental")
                    or _precision_context.symbol(node.func).split(".")[0].startswith("langchain_")
                )
            ):
                continue
            elif last == "AgentExecutor":
                if not _has_kwarg(node, {"max_iterations"}):
                    insertions.append((close_idx, "max_iterations=15"))
                    fixes.append(("FIX-OPT-AGENT-LOOP-CAP", "Added max_iterations=15 cap to AgentExecutor(...) (OPT010)"))
            elif len(chain) >= 2 and chain[-2] == "Runner" and last in ("run", "run_sync", "run_streamed"):
                if not _has_kwarg(node, {"max_turns"}):
                    insertions.append((close_idx, "max_turns=15"))
                    fixes.append(("FIX-OPT-AGENT-LOOP-CAP", f"Added max_turns=15 cap to Runner.{last}(...) (OPT010)"))
            elif last in ("initiate_chat", "a_initiate_chat"):
                if not _has_kwarg(node, {"max_turns"}):
                    insertions.append((close_idx, "max_turns=15"))
                    fixes.append(("FIX-OPT-AGENT-LOOP-CAP", f"Added max_turns=15 cap to {last}(...) (OPT010)"))

    if not insertions:
        return text, []
    new_text = _ast_insert_kwarg_in_calls(text, insertions)
    if new_text is None or new_text == text:
        return text, []
    return new_text, fixes


def run_fix(
    target: str | Path = ".",
    *,
    apply: bool = False,
    optimize_mcp: bool = False,
    rules: Sequence[str] | None = None,
    backup: bool = True,
    verify: bool = False,
) -> FixReport:
    """Preview (default) or apply safe deterministic fixes under target."""
    root = Path(target)
    allowed, unknown = resolve_rule_filter(rules)
    report = FixReport(
        target=str(target),
        apply=apply,
        rules_filter=[str(r).strip().upper() for r in (rules or ()) if str(r).strip()],
    )
    if unknown:
        report.errors.append(
            f"Unknown fix rule(s): {', '.join(unknown)}. Run 'remmap fix --list-rules' to see supported rules."
        )
        return report
    if not root.exists():
        report.errors.append(f"Target does not exist: {target}")
        return report

    before_rule_counts: dict[str, int] = {}
    if verify:
        from remmap.scanners.auto import scan_auto

        from remmap.scanners.optimization import scan_optimization

        pre_scan = scan_auto(root)
        pre_opt = scan_optimization(root)
        pre_all = list(pre_scan.findings) + list(pre_opt.findings)
        report.findings_before = len(pre_all)
        for f in pre_all:
            before_rule_counts[f.rule_id] = before_rule_counts.get(f.rule_id, 0) + 1

    files = iter_files(root)
    fix_fns = [
        _fix_ollama_bind,
        _fix_mcp_and_a2a_json,
        _fix_mcp_secret_templating,
        _fix_mcp_bind_source,
        _fix_prompt_instructions,
        _fix_yaml_configs,
        _fix_dockerfile,
        _fix_terraform_iac,
        _fix_helm_values,
        _fix_opt_cursor_mdc,
        _fix_opt_python_caps,
    ]
    if optimize_mcp or (allowed is not None and "FIX-MCP-MINIFY" in allowed):
        fix_fns.append(_fix_optimize_mcp_schema)

    targeted_rule_ids: set[str] = set()
    for path in files:
        if path.name.endswith(".remmap.bak"):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            original = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        report.files_inspected += 1
        cur = original
        applied_fixes: list[tuple[str, str]] = []

        for fn in fix_fns:
            cur, fixes = fn(path, cur, allowed)
            applied_fixes.extend(fixes)

        if cur == original or not applied_fixes:
            continue

        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        preview_original, preview_cur = original, cur
        redacted_preview = _redact_mcp_preview(path, original, cur)
        if redacted_preview is not None:
            preview_original, preview_cur = redacted_preview
        else:
            preview_original = _redact_preview_text(original)
            preview_cur = _redact_preview_text(cur)
        diff = "".join(
            difflib.unified_diff(
                preview_original.splitlines(keepends=True),
                preview_cur.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        tok_delta = max(0, estimate_tokens(original) - estimate_tokens(cur))
        fix_id_list = [fid for fid, _ in applied_fixes]
        fix_ids = ",".join(fix_id_list)
        rule_ids = _rule_ids_for_fix_ids(fix_id_list)
        targeted_rule_ids.update(rule_ids)
        if "FIX-MCP-SECRET-TEMPLATE" in fix_ids and redacted_preview is None:
            diff = re.sub(r"(-\s*\"[A-Za-z0-9_]+\"\s*:\s*\")([^\"]{6,})(\")", r"\1[REDACTED]\3", diff)
        desc = "; ".join(d for _, d in applied_fixes)

        backup_path: str | None = None
        did_apply = False
        if apply:
            try:
                backup_path = _atomic_write(path, cur, backup=backup)
                did_apply = True
            except OSError as exc:
                report.errors.append(f"Failed to write {rel}: {exc}")
                continue

        report.changes.append(
            FixChange(
                fix_id=fix_ids,
                rule_ids=rule_ids,
                path=rel,
                description=desc,
                diff=diff,
                estimated_tokens_saved=tok_delta,
                applied=did_apply,
                backup_path=backup_path,
            )
        )

    if verify and apply:
        from remmap.scanners.auto import scan_auto

        from remmap.scanners.optimization import scan_optimization

        post_scan = scan_auto(root)
        post_opt = scan_optimization(root)
        post_all = list(post_scan.findings) + list(post_opt.findings)
        report.verified = True
        report.findings_after = len(post_all)
        after_rule_counts: dict[str, int] = {}
        for f in post_all:
            after_rule_counts[f.rule_id] = after_rule_counts.get(f.rule_id, 0) + 1
        for rid in sorted(targeted_rule_ids):
            if before_rule_counts.get(rid, 0) > 0 and after_rule_counts.get(rid, 0) == 0:
                report.cleared_rule_ids.append(rid)
            elif after_rule_counts.get(rid, 0) > 0:
                report.remaining_rule_ids.append(rid)

    return report


def format_fix_diff(report: FixReport) -> str:
    """Return raw concatenated unified diffs for all proposed/applied changes."""
    chunks = [ch.diff.rstrip("\n") for ch in report.changes if ch.diff.strip()]
    if not chunks:
        return ""
    return "\n".join(chunks) + "\n"


def format_fix_rules_text() -> str:
    """Format the supported deterministic auto-fix rules table for CLI display."""
    lines = [
        "RemMap Fix — Supported Deterministic Auto-Fix Rules",
        "=" * 56,
    ]
    for spec in FIX_REGISTRY:
        rids = ", ".join(spec.rule_ids) if spec.rule_ids else "hygiene"
        opt = " [opt-in: --optimize-mcp]" if spec.opt_in else ""
        lines.append(f"  {spec.fix_id:24s} ({rids}) — {spec.description}{opt}")
    return "\n".join(lines) + "\n"


def format_fix_text(report: FixReport) -> str:
    mode = "APPLY" if report.apply else "DRY-RUN (no files modified; pass --apply to write)"
    lines = [
        f"RemMap Fix — {mode}",
        "=" * 56,
        f"Target: {report.target} | Files inspected: {report.files_inspected} | Changes: {len(report.changes)}",
    ]
    if report.rules_filter:
        lines.append(f"Rule filter: {', '.join(report.rules_filter)}")
    if report.total_estimated_tokens_saved > 0:
        lines.append(
            f"Estimated Tokens Reclaimed (heuristic): ~{report.total_estimated_tokens_saved}"
        )
    if report.verified:
        lines.append(
            f"Verification re-scan: {report.findings_before} -> {report.findings_after} total findings"
            + (f" | Cleared: {', '.join(report.cleared_rule_ids)}" if report.cleared_rule_ids else "")
            + (f" | Remaining: {', '.join(report.remaining_rule_ids)}" if report.remaining_rule_ids else "")
        )
    if not report.changes:
        lines.append("No safe deterministic fixes needed.")
    else:
        for ch in report.changes:
            lines.append("")
            rule_tag = f" ({', '.join(ch.rule_ids)})" if ch.rule_ids else ""
            lines.append(f"[{ch.fix_id}]{rule_tag} {ch.path} — {ch.description}")
            if ch.backup_path:
                lines.append(f"  Backup: {ch.backup_path}")
            lines.append(ch.diff.rstrip())
    if report.errors:
        lines.append("")
        lines.append("Errors:")
        for e in report.errors:
            lines.append(f"  - {e}")
    return "\n".join(lines) + "\n"