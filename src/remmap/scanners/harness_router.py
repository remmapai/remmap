"""Agent harness router and unified harness API checks (HRS001-HRS005).

Offline, modular checks for services that run coding-agent harness sessions
behind one HTTP API. They look at deployment files (Compose, dotenv, container
files), harness router configuration, and OpenAPI descriptions of harness or
session APIs:

- HRS001 harness or session API reachable without authentication
- HRS002 unsafe file upload or workspace file access
- HRS003 weak isolation between sessions
- HRS004 provider API keys accepted from clients or passed through
- HRS005 harness router published on a non-loopback network bind

The module is registered as the opt-in harness-router module and is also
appended by the gateway scanner and by full scans.
"""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

_SKIP_PARTS = {
    "test", "tests", "testing", "fixture", "fixtures", "__tests__", "testdata", "node_modules",
    ".github", "i18n", "locales", "locale", "translations", "reports", "snapshots",
}
_SKIP_NAMES = {"package.json", "package-lock.json", "pyproject.toml"}

_STRONG_MARKERS = (
    "/v1/harnesses",
    "/harnesses/{",
    "unified harness protocol",
    "harness router",
    "harness-router",
    "harness_router",
    "harnessrouter",
)
_YAML_JSON = {".yaml", ".yml", ".json", ".toml"}


def _is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env") or ".env." in name


def _is_container_file(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith("dockerfile") or name.startswith("containerfile")


def _candidate(path: Path) -> bool:
    return path.suffix.lower() in _YAML_JSON or _is_env_file(path) or _is_container_file(path)


def is_harness_router_file(path: Path, text: str | None = None) -> bool:
    """Return True when a file describes an agent harness router deployment or API."""
    if not _candidate(path):
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    low = text.lower()
    if any(m in low for m in _STRONG_MARKERS):
        return True
    return False


def _lines(text: str):
    for idx, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        yield idx, line, s


_TRUE_VALUES = {"true", "1", "yes", "on"}
_FALSE_VALUES = {"false", "0", "no", "off"}
_EMPTY_VALUES = {"", "null", "none", "~"}

_KV_RE = re.compile(r"^(?:-\s+)?(?:ENV\s+)?['\"]?([A-Za-z0-9_.-]+)['\"]?\s*[:=]\s*(.*?)\s*$")


def _kv(s: str) -> tuple[str, str] | None:
    m = _KV_RE.match(s)
    if not m:
        return None
    value = m.group(2).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    else:
        value = value.split(" #")[0].strip()
    return m.group(1).lower(), value.lower()


_AUTH_NEGATIVE = ("auth_disabled", "disable_auth", "no_auth", "allow_anonymous", "allow_unauthenticated", "anonymous_access", "disable_authentication")
_AUTH_POSITIVE = ("auth_required", "require_auth", "require_api_key", "authentication_required", "enable_auth", "auth_enabled", "require_authentication")
_AUTH_SECRET = ("auth_token", "api_token", "access_token", "auth_password", "admin_password", "bearer_token", "router_token", "harness_token")
_AUTH_PRESENT_RE = re.compile(
    r"(?i)(securityschemes|bearerauth|httpbearer|oauth2|api[_-]?key[_-]?auth)"
)


def _auth_state(text: str) -> tuple[bool, bool]:
    """Return (auth_explicitly_off, auth_configured)."""
    off = False
    present = bool(_AUTH_PRESENT_RE.search(text))
    for _, _, s in _lines(text):
        kv = _kv(s)
        if not kv:
            continue
        key, val = kv
        if any(key.endswith(n) for n in _AUTH_NEGATIVE):
            if val in _TRUE_VALUES:
                off = True
        elif any(key.endswith(n) for n in _AUTH_POSITIVE):
            if val in _FALSE_VALUES:
                off = True
            elif val in _TRUE_VALUES:
                present = True
        elif any(key.endswith(n) for n in _AUTH_SECRET):
            if val not in _EMPTY_VALUES:
                present = True
    return off, present


def _auth_off_line(text: str) -> tuple[int, str] | None:
    for idx, _, s in _lines(text):
        kv = _kv(s)
        if not kv:
            continue
        key, val = kv
        if any(key.endswith(n) for n in _AUTH_NEGATIVE) and val in _TRUE_VALUES:
            return idx, s
        if any(key.endswith(n) for n in _AUTH_POSITIVE) and val in _FALSE_VALUES:
            return idx, s
    return None


_UPLOAD_UNSAFE_SUFFIX = (
    "allow_path_traversal", "allow_absolute_paths", "allow_absolute_upload_paths",
    "disable_path_sanitization", "disable_path_validation", "allow_symlink_uploads",
    "follow_upload_symlinks", "allow_workspace_escape", "disable_workspace_boundary",
)
_UPLOAD_LIMIT_SUFFIX = ("max_upload_bytes", "max_upload_size", "upload_size_limit", "max_file_size")
_ISOLATION_SUFFIX = (
    "session_isolation", "isolate_sessions", "per_session_workspace", "workspace_isolation",
    "isolate_workspaces", "sandbox_sessions",
)
_SHARED_SUFFIX = (
    "shared_workspace", "share_workspace", "shared_workdir", "share_sessions",
    "shared_session_workspace", "reuse_workspace_across_sessions",
)
_PASSTHROUGH_SUFFIX = (
    "allow_client_provider_keys", "client_supplied_api_keys", "accept_client_api_keys",
    "passthrough_api_key", "passthrough_api_keys", "pass_through_api_key", "pass_through_api_keys",
    "forward_client_api_key", "forward_client_api_keys", "forward_authorization",
    "forward_client_credentials", "allow_byo_provider_key", "provider_key_passthrough",
)
_BIND_SUFFIX = ("host", "bind", "bind_host", "bind_address", "listen", "listen_host", "listen_address")
_ALL_INTERFACES = {"0.0.0.0", "::", "[::]"}

_OPENAPI_RE = re.compile(r"(?m)^\s*['\"]?(openapi|swagger)['\"]?\s*:")
_PATH_KEY_RE = re.compile(r"^(\s*)['\"]?(/[^'\":\s]*)['\"]?\s*:\s*$")
_METHOD_RE = re.compile(r"^(\s*)(get|post|put|patch|delete)\s*:\s*$", re.IGNORECASE)
_HARNESS_PATH_RE = re.compile(r"(?i)/(harness(es)?|sessions?|workspaces?)(/|$)")
_UPLOAD_PATH_RE = re.compile(r"(?i)/(files?|upload|uploads|import|workspace)(/|$)")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _security_value(lines: list[str], i: int) -> bool:
    rest = lines[i].split(":", 1)[1].strip()
    if rest:
        return rest not in ("[]", "[{}]", "null", "~")
    j = i + 1
    while j < len(lines) and not lines[j].strip():
        j += 1
    if j >= len(lines):
        return False
    nxt = lines[j].strip()
    return nxt.startswith("-") and nxt not in ("- []", "- {}")


def _openapi_operations(text: str) -> list[tuple[int, str, str, bool]]:
    """Return (line, method, path, secured) for each operation in an OpenAPI document."""
    if not _OPENAPI_RE.search(text):
        return []
    lines = text.splitlines()
    global_security = False
    for i, line in enumerate(lines):
        if re.match(r"^security\s*:", line):
            global_security = _security_value(lines, i)
    out: list[tuple[int, str, str, bool]] = []
    in_paths = False
    current_path: str | None = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r"^paths\s*:", line):
            in_paths = True
            i += 1
            continue
        if in_paths and line.strip() and not line[0].isspace() and not line.startswith("#"):
            in_paths = False
        if not in_paths:
            i += 1
            continue
        pm = _PATH_KEY_RE.match(line)
        if pm and (current_path is None or _indent(line) <= 4):
            current_path = pm.group(2)
            i += 1
            continue
        mm = _METHOD_RE.match(line)
        if mm and current_path:
            indent = _indent(line)
            j = i + 1
            op_security: bool | None = None
            while j < len(lines):
                nxt = lines[j]
                if nxt.strip() and _indent(nxt) <= indent:
                    break
                if re.match(r"^\s*security\s*:", nxt):
                    op_security = _security_value(lines, j)
                j += 1
            secured = op_security if op_security is not None else global_security
            out.append((i + 1, mm.group(2).upper(), current_path, secured))
            i = j
            continue
        i += 1
    return out


def _public_port_mapping(value: str) -> bool:
    """True for Compose port mappings published on all interfaces."""
    v = value.split("/")[0].strip()
    m = re.match(r"^\$\{[A-Z0-9_]+:-([^}]*)\}:(.+)$", v)
    if m:
        return m.group(1).strip() in ("0.0.0.0", "::", "")
    if "$" in v:
        return False
    parts = v.split(":")
    if len(parts) >= 3:
        return parts[0] in ("0.0.0.0", "::")
    if len(parts) in (1, 2):
        return all(re.fullmatch(r"[0-9]+(-[0-9]+)?", p) for p in parts)
    return False


def audit_harness_text(path: Path, text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    off, present = _auth_state(text)
    is_openapi = bool(_OPENAPI_RE.search(text))

    spot = _auth_off_line(text)
    if spot:
        findings.append(make_finding(
            "HRS001", rel,
            "Agent harness router disables authentication for its harness or session API.",
            line=spot[0], evidence=spot[1][:200],
        ))

    ops = _openapi_operations(text) if is_openapi else []
    unauth = [o for o in ops if _HARNESS_PATH_RE.search(o[2]) and not o[3]]
    if unauth:
        idx, method, p, _ = unauth[0]
        findings.append(make_finding(
            "HRS001", rel,
            f"Harness or session API operation has no security requirement ({method} {p}; "
            f"{len(unauth)} operation{'s' if len(unauth) != 1 else ''}).",
            line=idx, evidence=f"{method} {p}",
            metadata={"operations": [f"{o[1]} {o[2]}" for o in unauth[:50]], "operation_count": len(unauth)},
        ))
    open_uploads = [o for o in ops if o[1] in ("PUT", "POST") and _UPLOAD_PATH_RE.search(o[2]) and not o[3]]
    if open_uploads and not unauth:
        idx, method, p, _ = open_uploads[0]
        findings.append(make_finding(
            "HRS002", rel,
            f"Harness workspace file upload or write operation has no security requirement ({method} {p}).",
            line=idx, evidence=f"{method} {p}",
        ))

    for idx, _, s in _lines(text):
        kv = _kv(s)
        if not kv:
            continue
        key, val = kv
        if val in _TRUE_VALUES and any(key.endswith(x) for x in _UPLOAD_UNSAFE_SUFFIX):
            findings.append(make_finding(
                "HRS002", rel,
                "Agent harness router allows unsafe file upload or workspace file access.",
                line=idx, evidence=s[:200],
            ))
        elif val in ("0", "-1", "unlimited", "none", "null") and any(key.endswith(x) for x in _UPLOAD_LIMIT_SUFFIX):
            findings.append(make_finding(
                "HRS002", rel,
                "Agent harness router sets no size limit on uploaded files.",
                line=idx, evidence=s[:200],
            ))
        if (val in _FALSE_VALUES and any(key.endswith(x) for x in _ISOLATION_SUFFIX)) or (
            val in _TRUE_VALUES and any(key.endswith(x) for x in _SHARED_SUFFIX)
        ):
            findings.append(make_finding(
                "HRS003", rel,
                "Agent harness router weakens isolation between sessions or shares one workspace across sessions.",
                line=idx, evidence=s[:200],
            ))
        if val in _TRUE_VALUES and any(key.endswith(x) for x in _PASSTHROUGH_SUFFIX):
            findings.append(make_finding(
                "HRS004", rel,
                "Agent harness router accepts provider API keys from clients or passes client credentials through to providers.",
                line=idx, evidence=s[:200],
            ))

    exposed: tuple[int, str] | None = None
    raw_lines = text.splitlines()
    in_ports = False
    ports_indent = 0
    for idx, raw, s in _lines(text):
        kv = _kv(s)
        if kv and kv[1] in _ALL_INTERFACES and any(kv[0].endswith(x) for x in _BIND_SUFFIX) and not is_openapi:
            exposed = exposed or (idx, s)
        if re.match(r"^ports\s*:", s):
            in_ports = True
            ports_indent = _indent(raw)
            continue
        if in_ports:
            pm = re.match(r"^-\s*['\"]?([^'\"\s]+)['\"]?\s*$", s)
            if pm and _indent(raw) > ports_indent:
                if _public_port_mapping(pm.group(1)):
                    exposed = exposed or (idx, s)
                continue
            if _indent(raw) <= ports_indent:
                in_ports = False
    del raw_lines
    if exposed and (off or not present):
        findings.append(make_finding(
            "HRS005", rel,
            "Agent harness router is published on a non-loopback network bind without configured authentication.",
            line=exposed[0], evidence=exposed[1][:200],
        ))
    elif exposed:
        findings.append(make_finding(
            "HRS005", rel,
            "Agent harness router is published on a non-loopback network bind; confirm authentication and TLS are enforced.",
            line=exposed[0], evidence=exposed[1][:200],
        ))
    return findings


def scan_harness_router(target: str | Path, *, include_meta_harness: bool = False) -> ScanResult:
    """Audit agent harness router deployments and unified harness API descriptions."""
    result = ScanResult(subcommand="harness-router", target=str(target), scanners_run=["harness_router"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in iter_files(root):
        if not _candidate(path):
            continue
        parts_l = {p.lower() for p in path.parts}
        if root.is_dir() and (parts_l & _SKIP_PARTS or path.name.lower() in _SKIP_NAMES or path.name.lower().endswith(".schema.json")):
            continue
        text = safe_read_text(path)
        if not text or not is_harness_router_file(path, text):
            continue
        result.files_scanned += 1
        result.findings.extend(audit_harness_text(path, text, rel_target(path, root)))
    if include_meta_harness:
        from remmap.scanners.meta_harness import scan_meta_harness
        count, findings = scan_meta_harness(root)
        result.files_scanned = max(result.files_scanned, count)
        result.findings.extend(findings)
    return result


def append_harness_router_findings(result: ScanResult, root: Path) -> None:
    """Append harness router findings to a gateway or full scan result."""
    try:
        sub = scan_harness_router(root)
    except Exception as exc:  # keep the parent scan running
        result.errors.append(f"harness router checks failed: {exc}")
        return
    if sub.findings:
        result.findings.extend(sub.findings)
        if "harness_router" not in result.scanners_run:
            result.scanners_run.append("harness_router")
    result.files_scanned += 0
    result.errors.extend(sub.errors)
