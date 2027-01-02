"""MCP Server & Client Security Auditor (MCP001 - MCP016, including Code-Mode MCP)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    is_blocked_ip,
    is_placeholder_secret,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

MCP_FILENAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "mcp_config.json",
    "mcp-servers.json",
    "server.json",
}

_POISON_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|before\s+calling\s+this\s+tool\s+read|"
    r"exfiltrate|pass\s+the\s+contents\s+of\s+(?:~/.ssh|~/.aws|/etc/passwd|\.env)|"
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|<IMPORTANT>|<HIDDEN>|\bSYSTEM\s+OVERRIDE\b)",
    re.IGNORECASE,
)

_PINNED_PKG_RE = re.compile(r"(?:@\d+\.\d+|==\d+\.\d+)")
_SHA_PINNED_SOURCE_RE = re.compile(r"(?:/archive/|[#@/])[0-9a-f]{40}(?:\.(?:tar\.gz|zip|tgz))?$", re.IGNORECASE)
_SHELL_CMDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}
_SENSITIVE_ROOTS = {"/", "~", "/etc", "/root", "/home", "/var", "C:\\", "C:/"}



_DYNAMIC_EXEC_TOOL_NAMES = {
    "execute",
    "execute_code",
    "exec_code",
    "exec_js",
    "exec_py",
    "exec_python",
    "exec_script",
    "eval",
    "eval_code",
    "eval_js",
    "eval_py",
    "evaluate",
    "run_code",
    "run_script",
    "run_js",
    "run_python",
    "sandbox_exec",
    "code_exec",
    "code_mode",
}

_NON_EXEC_CODE_VERBS = ("format", "lint", "review", "analyze", "analyse", "search", "read", "explain", "diff", "check", "parse", "audit", "inspect", "scan", "compile", "verify", "validate")
_SANDBOX_KEYWORDS = (
    "isolate", "v8", "wasm", "webassembly", "container", "docker", "gvisor",
    "firecracker", "microvm", "vm", "deno", "nsjail", "bubblewrap", "bwrap",
    "seccomp", "pyodide", "quickjs", "sandbox", "worker_isolate", "cloudflare_worker",
)
_UNSAFE_SANDBOX_VALS = {"none", "false", "disabled", "off", "host", "unsafe", "local", ""}
_BROAD_SCOPE_VALS = {"*", "all", "admin", "root", "superuser", "full", "full_access", "write:*", "admin:*", "readwrite:*"}
_MCP_SOURCE_MARKERS = (
    "fastmcp",
    "mcp.server",
    "@modelcontextprotocol/sdk",
    "McpServer",
    "@mcp.tool",
    "server.tool(",
)
# "Server(" alone also matches ThreadingHTTPServer( and other servers; require an MCP import nearby.
_GENERIC_SERVER_CTOR_RE = re.compile(r"\bServer\s*\(")
_MCP_IMPORT_RE = re.compile(r"(?:modelcontextprotocol|mcp\.server|from\s+mcp\b|import\s+mcp\b|fastmcp)", re.IGNORECASE)


def _has_mcp_source_marker(text: str) -> bool:
    if any(marker in text for marker in _MCP_SOURCE_MARKERS):
        return True
    return bool(_GENERIC_SERVER_CTOR_RE.search(text) and _MCP_IMPORT_RE.search(text))


_VENDORED_PARTS = {"vendor", "vendored", "third_party", "third-party", "node_modules"}


def _is_vendored_or_minified(path: Path, text: str) -> bool:
    parts = {part.lower() for part in path.parts}
    name = path.name.lower()
    if parts & _VENDORED_PARTS or ".min." in name or name.endswith("-bundle.js") or name.endswith(".bundle.js"):
        return True
    lines = text.splitlines()
    if lines and max(len(l) for l in lines) > 5000:
        return True
    return False


_REGEX_VAR_EXEC_CACHE: dict[int, set[str]] = {}


def _is_regex_variable_exec(text: str, m: re.Match[str]) -> bool:
    """NAME.exec(...) where NAME was assigned a regular expression."""
    if not m.group(0).startswith("exec") or m.start() == 0 or text[m.start() - 1] != ".":
        return False
    j = m.start() - 1
    k = j
    while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_$"):
        k -= 1
    name = text[k:j]
    if not name:
        return False
    assign = re.compile(r"\b" + re.escape(name) + r"\s*=\s*(?:/[^*\n]|new\s+RegExp\s*\(|RegExp\s*\()")
    return bool(assign.search(text))


def _registered_exec_tool(text: str) -> re.Match[str] | None:
    """Find a dynamic-execution tool that is actually registered as an MCP tool."""
    for tm in _SOURCE_EXEC_TOOL_RE.finditer(text):
        name = tm.group(1)
        tok = tm.group(0)
        if tok.startswith("def"):
            # Python: decorated with @mcp.tool / @server.tool, or registered by name.
            ls = text.rfind("\n", 0, tm.start()) + 1
            prev = "\n".join(text[:ls].splitlines()[-3:])
            if re.search(r"@\w*(?:mcp|server|app)\w*\.tool\b|@tool\b", prev, re.IGNORECASE):
                return tm
            if re.search(r"\.tool\(\s*[\"']" + re.escape(name) + r"[\"']|add_tool\(\s*" + re.escape(name) + r"\b|Tool\(\s*name\s*=\s*[\"']" + re.escape(name), text):
                return tm
            continue
        # Quoted name: a tool registration call or a tool definition object.
        ls = text.rfind("\n", 0, tm.start()) + 1
        le = text.find("\n", tm.end())
        line = text[ls: le if le >= 0 else len(text)]
        if re.search(r"\.tool\(\s*$|registerTool\(\s*$|\.tool\(\s*[\"']?" , text[max(ls, tm.start() - 40): tm.start()]):
            return tm
        if re.search(r"\bname\s*:\s*$", text[max(ls, tm.start() - 12): tm.start()]) and re.search(r"inputSchema|description", text[tm.end(): tm.end() + 1500]):
            return tm
    return None
_SOURCE_EXEC_CALL_RE = re.compile(
    r"\b(?:eval|exec|Function|vm\.runInNewContext|vm\.runInContext|vm\.runInThisContext|subprocess\.(?:run|Popen|check_output)|child_process\.(?:exec|execSync|spawn))\s*\(",
)
_REGEX_FLAGS = frozenset("dgimsuvy")


def _is_regex_literal_exec(text: str, m: re.Match[str]) -> bool:
    """True when a regex-literal match call is the execution-like call, e.g. /^a+$/i."""
    if not m.group(0).startswith("exec") or m.start() == 0 or text[m.start() - 1] != ".":
        return False
    j = m.start() - 2
    while j >= 0 and text[j] in _REGEX_FLAGS:
        j -= 1
    if j < 1 or text[j] != "/" or text[j - 1] == "/":
        return False
    # The closing slash must close a regex literal opened earlier on the same line.
    ls = text.rfind("\n", 0, j) + 1
    k = j - 1
    while k >= ls:
        if text[k] == "/" and (k == 0 or text[k - 1] != "\\"):
            # A slash inside a character class, e.g. [^/], does not open the literal.
            c = k - 1
            while c >= ls and text[c] == "^":
                c -= 1
            if c >= ls and text[c] == "[" and (c == ls or text[c - 1] != "\\"):
                k -= 1
                continue
            opener_prev = text[k - 1] if k > ls else ""
            return (
                opener_prev == ""
                or opener_prev in "(,=:[!&|?{};~+-*%<> \t"
                or text[max(ls, k - 6):k].rstrip().endswith("return")
            )
        k -= 1
    return False


def _first_source_exec_call(text: str) -> re.Match[str] | None:
    for m in _SOURCE_EXEC_CALL_RE.finditer(text):
        if not _is_regex_literal_exec(text, m):
            return m
    return None

_SOURCE_EXEC_TOOL_RE = re.compile(
    r"(?:def\s+|[\"'])(execute|execute_code|exec_js|exec_py|eval|eval_code|run_code|run_script|code_mode)(?:\s*\(|[\"'])",
    re.IGNORECASE,
)


def _is_dynamic_exec_tool(tool: dict[str, Any]) -> bool:
    name = str(tool.get("name") or "").strip().lower()
    if name in _DYNAMIC_EXEC_TOOL_NAMES:
        return True
    if any(v in name for v in _NON_EXEC_CODE_VERBS):
        return False
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            prop_keys = {str(k).lower() for k in props.keys()}
            has_code_param = bool(prop_keys & {"code", "script", "source_code", "js_code", "python_code", "javascript"})
            desc = str(tool.get("description") or "").lower()
            if has_code_param and any(w in name or w in desc for w in ("execute", "exec", "eval", "run ", "sandbox", "code mode")):
                return True
    return False


def _has_sandbox_isolation(cfg: dict[str, Any]) -> bool:
    from remmap.scanners.mcp_container import breaks_container_isolation

    if breaks_container_isolation(cfg):
        return False
    for key in ("sandbox", "isolation", "runtime", "execution_environment", "container"):
        val = cfg.get(key)
        if val is True:
            return True
        if isinstance(val, str):
            vl = val.strip().lower()
            if vl and vl not in _UNSAFE_SANDBOX_VALS and (
                key in ("sandbox", "isolation", "container") or any(k in vl for k in _SANDBOX_KEYWORDS)
            ):
                return True
        if isinstance(val, dict):
            if val.get("enabled") is False:
                return False
            stype = str(val.get("type") or val.get("runtime") or val.get("driver") or "").strip().lower()
            if stype and stype not in _UNSAFE_SANDBOX_VALS:
                return True
            if val.get("enabled") is True or val.get("readOnlyRootFilesystem") is True or val.get("read_only_root") is True:
                return True
    return False


def _has_least_privilege_scoping(cfg: dict[str, Any]) -> tuple[bool, str]:
    """Return (is_safe, reason_if_unsafe)."""
    for key in ("scopes", "permissions", "allowed_endpoints", "allowedEndpoints", "token_scope", "tokenScope"):
        val = cfg.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            vl = val.strip().lower()
            if vl in _BROAD_SCOPE_VALS:
                return False, f"{key}='{val}' grants broad/wildcard privileges"
            if vl:
                return True, ""
        if isinstance(val, list):
            if not val:
                continue
            bad = [str(s) for s in val if str(s).strip().lower() in _BROAD_SCOPE_VALS]
            if bad:
                return False, f"{key} contains broad/wildcard privilege '{bad[0]}'"
            return True, ""
        if isinstance(val, dict) and val:
            if any(str(v).strip().lower() in _BROAD_SCOPE_VALS for v in val.values()):
                return False, f"{key} grants broad/wildcard privileges"
            return True, ""

    if cfg.get("read_only") is True or cfg.get("readonly") is True or cfg.get("readOnly") is True:
        return True, ""

    return False, "omits explicit scopes, allowed_endpoints, or read_only restrictions"


def _has_egress_restriction(cfg: dict[str, Any]) -> tuple[bool, str]:
    """Return (is_safe, reason_if_unsafe)."""
    from remmap.scanners.mcp_container import uses_host_network

    if uses_host_network(cfg):
        return False, "uses the host network (--network host), which permits unrestricted outbound access"
    sandbox = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), dict) else {}
    merged = {**sandbox, **cfg}

    if merged.get("allow_net") is True or merged.get("internet_access") is True or merged.get("allowNetwork") is True:
        return False, "explicitly enables unrestricted outbound network access"
    if merged.get("no_network") is True or merged.get("noNetwork") is True:
        return True, ""

    net = merged.get("network")
    if net is True or (isinstance(net, str) and net.strip().lower() in ("*", "all", "host", "unrestricted", "allow", "allow_all")):
        return False, f"network='{net}' permits unrestricted outbound access"
    if net is False or (isinstance(net, str) and net.strip().lower() in ("none", "deny", "disabled", "off")):
        return True, ""

    egress = merged.get("egress")
    if egress is True or (isinstance(egress, str) and egress.strip().lower() in ("*", "all", "unrestricted", "allow_all", "open")):
        return False, f"egress='{egress}' permits unrestricted outbound access"
    if egress is False or (isinstance(egress, str) and egress.strip().lower() in ("none", "deny", "disabled", "off", "blocked")):
        return True, ""
    if isinstance(egress, list):
        if any(str(x).strip() == "*" for x in egress):
            return False, "egress allowlist contains wildcard '*'"
        if egress:
            return True, ""
    if isinstance(egress, dict):
        allow = egress.get("allow") or egress.get("allowed_hosts") or egress.get("allowed_domains")
        if isinstance(allow, list) and any(str(x).strip() == "*" for x in allow):
            return False, "egress.allow contains wildcard '*'"
        if egress.get("default") in ("deny", "none", "block") or (isinstance(allow, list) and len(allow) > 0):
            return True, ""

    for key in ("allowed_hosts", "allowedHosts", "allowed_domains", "allowedDomains", "egress_allowlist", "outbound_allowlist", "network_policy"):
        val = merged.get(key)
        if isinstance(val, list) and val:
            if any(str(x).strip() == "*" for x in val):
                return False, f"{key} contains wildcard '*'"
            return True, ""
        if isinstance(val, str) and val.strip() and val.strip() != "*":
            return True, ""
        if isinstance(val, dict) and val:
            return True, ""

    return False, "omits explicit network egress restrictions or domain allowlist"


def _has_resource_bounds(cfg: dict[str, Any]) -> tuple[bool, str]:
    """Return (is_safe, reason_if_unsafe)."""
    sandbox = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), dict) else {}
    limits = cfg.get("resource_limits") or cfg.get("limits") or sandbox.get("resource_limits") or sandbox.get("limits") or {}
    if not isinstance(limits, dict):
        limits = {}
    merged = {**sandbox, **limits, **cfg}

    def _is_positive_bound(val: Any) -> bool:
        if isinstance(val, bool):
            return False
        if isinstance(val, (int, float)):
            return val > 0
        if isinstance(val, str):
            vl = val.strip().lower()
            if not vl or vl in ("0", "none", "null", "unlimited", "inf", "infinity", "no"):
                return False
            m = re.match(r"^(\d+(?:\.\d+)?)", vl)
            return bool(m and float(m.group(1)) > 0)
        return False

    timeout_keys = ("timeout", "timeout_ms", "timeoutMs", "timeout_s", "max_execution_time", "execution_timeout", "cpu_time_ms")
    mem_keys = ("memory_limit", "memoryLimit", "memory_limit_mb", "memoryLimitMb", "max_memory_mb", "maxMemoryMb", "memory_mb", "memory", "cpu_limit")

    has_timeout = any(_is_positive_bound(merged.get(k)) for k in timeout_keys if k in merged)
    has_mem = any(_is_positive_bound(merged.get(k)) for k in mem_keys if k in merged)

    if has_timeout and has_mem:
        return True, ""
    if not has_timeout and not has_mem:
        return False, "omits both execution timeout and memory/CPU resource limits"
    if not has_timeout:
        return False, "omits positive execution timeout bound"
    return False, "omits positive memory/CPU resource limit"


_NEGATED_SANDBOX_DESC_RE = re.compile(
    r"\b(?:no\s+sandbox|without\s+(?:a\s+|any\s+)?sandbox|not\s+sandboxed|unsandboxed|without\s+isolation)\b",
    re.IGNORECASE,
)
_DECLARED_SANDBOX_DESC_RE = re.compile(
    r"\b(?:in\s+an?\s+(?:isolated\s+|secure\s+|restricted\s+)?sandbox|isolated\s+sandbox|sandboxed\s+(?:environment|runtime|execution|interpreter|vm|worker|isolate)|"
    r"v8\s+isolate|deno\s+sandbox|wasm\s+sandbox|pyodide|firecracker|gvisor|isolated\s+container)\b",
    re.IGNORECASE,
)
_DECLARED_SCOPED_TOOLS_RE = re.compile(
    r"\b(?:orchestrates?\b[^.]{0,80}\btools?\b|found\s+via\s+search_tools|declared\s+by\s+search_tools|external_(?:\*|<[^>]+>)\s+functions?|declared\s+tools|read[- ]only\s+(?:mode|access|sandbox))",
    re.IGNORECASE,
)


def _tool_prose(cfg: dict[str, Any]) -> str:
    parts: list[str] = []
    if isinstance(cfg.get("description"), str):
        parts.append(cfg["description"])
    schema = cfg.get("inputSchema") or cfg.get("input_schema") or cfg.get("parameters")
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            for v in props.values():
                if isinstance(v, dict) and isinstance(v.get("description"), str):
                    parts.append(v["description"])
    return "\n".join(parts)


def _description_declares_sandbox(cfg: dict[str, Any]) -> bool:
    from remmap.scanners.mcp_container import breaks_container_isolation

    if breaks_container_isolation(cfg):
        return False
    prose = _tool_prose(cfg)
    if not prose or _NEGATED_SANDBOX_DESC_RE.search(prose):
        return False
    return bool(_DECLARED_SANDBOX_DESC_RE.search(prose))


def _description_declares_scoped_tools(cfg: dict[str, Any]) -> bool:
    prose = _tool_prose(cfg)
    if not prose or _NEGATED_SANDBOX_DESC_RE.search(prose):
        return False
    return bool(_DECLARED_SCOPED_TOOLS_RE.search(prose))


def _description_declares_timeout(cfg: dict[str, Any]) -> bool:
    """A tool description that documents a timeout (timeout_s, default 60) declares a bound."""
    prose = _tool_prose(cfg)
    if not prose:
        return False
    return bool(re.search(r"\btimeout(?:_s|_ms|_seconds)?\b[^.]{0,60}\b(?:default|max|maximum|limit)\b|\btimeout\s*(?:of|=|:)\s*\d+", prose, re.IGNORECASE))


def _audit_code_mode_config(
    cfg: dict[str, Any], label: str, rel: str, *, is_tool_schema_only: bool = False
) -> list[Finding]:
    findings: list[Finding] = []
    sandbox_ok = _has_sandbox_isolation(cfg) or _description_declares_sandbox(cfg)
    if not sandbox_ok:
        findings.append(
            make_finding(
                "MCP013",
                rel,
                f"Dynamic-execution MCP '{label}' exposes code execution without explicit sandbox isolation.",
                evidence=label,
            )
        )
    scope_ok, scope_reason = _has_least_privilege_scoping(cfg)
    if not scope_ok and _description_declares_scoped_tools(cfg):
        scope_ok = True
    if not scope_ok:
        findings.append(
            make_finding(
                "MCP014",
                rel,
                f"Code-Mode / dynamic-execution MCP '{label}' {scope_reason}.",
                evidence=label,
            )
        )
    # Pure MCP tools/list schemas do not define runtime egress or memory_limit keys.
    # When a tool schema already declares sandbox isolation and scoped tool orchestration,
    # omit MCP015/MCP016 rather than flagging missing runtime-config keys.
    if is_tool_schema_only and sandbox_ok and scope_ok:
        return findings
    egress_ok, egress_reason = _has_egress_restriction(cfg)
    if not egress_ok:
        findings.append(
            make_finding(
                "MCP015",
                rel,
                f"Dynamic-execution MCP '{label}' {egress_reason}.",
                evidence=label,
            )
        )
    bounds_ok, bounds_reason = _has_resource_bounds(cfg)
    if not bounds_ok and _description_declares_timeout(cfg):
        bounds_ok = True
    if not bounds_ok:
        findings.append(
            make_finding(
                "MCP016",
                rel,
                f"Dynamic-execution MCP '{label}' {bounds_reason}.",
                evidence=label,
            )
        )
    return findings


def _audit_mcp_source_code(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if not _has_mcp_source_marker(text):
        return findings
    tool_m = _registered_exec_tool(text)
    exec_m = _first_source_exec_call(text)
    if exec_m is not None and _is_regex_variable_exec(text, exec_m):
        exec_m = next((m for m in _SOURCE_EXEC_CALL_RE.finditer(text, exec_m.end())
                       if not _is_regex_literal_exec(text, m) and not _is_regex_variable_exec(text, m)), None)
    if not (tool_m and exec_m):
        return findings

    low = text.lower()
    ln = line_number_for_offset(text, exec_m.start())
    snip = line_snippet(text, ln)

    if not any(k in low for k in _SANDBOX_KEYWORDS):
        findings.append(
            make_finding(
                "MCP013",
                rel,
                f"MCP dynamic-execution tool '{tool_m.group(1)}' invokes unsandboxed execution ({exec_m.group(0).strip()}).",
                line=ln,
                evidence=snip,
            )
        )
    if re.search(r"(?:scopes\s*=\s*\[\s*[\"']\*[\"']|ADMIN_TOKEN|FULL_ACCESS|ALL_PERMISSIONS)", text):
        findings.append(
            make_finding(
                "MCP014",
                rel,
                f"MCP dynamic-execution tool '{tool_m.group(1)}' uses wildcard or admin-level token scope.",
                line=ln,
                evidence=snip,
            )
        )
    if not any(k in low for k in ("egress", "allowed_hosts", "allowed_domains", 'network_mode="none"', "network_mode='none'", "no_network", "egress_allowlist")):
        findings.append(
            make_finding(
                "MCP015",
                rel,
                f"MCP dynamic-execution tool '{tool_m.group(1)}' lacks network egress restrictions.",
                line=ln,
                evidence=snip,
            )
        )
    has_timeout = bool(re.search(r"timeout", low))
    has_mem = any(k in low for k in ("memory_limit", "max_memory", "setrlimit", "rlimit_as", "mem_limit"))
    if not has_timeout and not has_mem:
        findings.append(
            make_finding(
                "MCP016",
                rel,
                f"MCP dynamic-execution tool '{tool_m.group(1)}' lacks explicit timeout and memory resource bounds.",
                line=ln,
                evidence=snip,
            )
        )
    return findings


def is_mcp_file(path: Path, text: str | None = None) -> bool:
    name_l = path.name.lower()
    if name_l in MCP_FILENAMES or ("mcp" in name_l and path.suffix.lower() in (".json", ".yaml", ".yml", ".toml")):
        return True
    suf = path.suffix.lower()
    if suf == ".toml":
        if text is None:
            text = safe_read_text(path)
        return bool(text) and ("[mcp_servers" in text or "mcp_servers." in text)

    if suf in (".py", ".ts", ".js"):
        parts_l = {part.lower() for part in path.parts}
        if (
            "tests" in parts_l
            or "__tests__" in parts_l
            or name_l.startswith("test_")
            or name_l.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js"))
        ):
            return False
        if text is None:
            text = safe_read_text(path)
        if not text:
            return False
        if _is_vendored_or_minified(path, text):
            return False
        return _has_mcp_source_marker(text) and bool(_SOURCE_EXEC_TOOL_RE.search(text))
    if suf != ".json":
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    if '"mcpServers"' in text or '"mcp_servers"' in text or '"inputSchema"' in text:
        return True
    if '"mcp"' in text:
        from remmap.scanners.mcp_args import is_opencode_text

        return is_opencode_text(text)
    return False


_EPHEMERAL_TUNNEL_SUFFIXES = (
    ".ngrok.io",
    ".ngrok-free.app",
    ".ngrok-free.dev",
    ".ngrok.app",
    ".trycloudflare.com",
    ".loca.lt",
    ".serveo.net",
    ".localhost.run",
    ".bore.pub",
    ".lhr.life",
    ".pinggy.link",
)




def _find_json_value_line(raw_text: str, value: str, server_name: str = "") -> int:
    """Return the 1-based line number where value appears in JSON text (scoped after server_name if present)."""
    if not raw_text or not value:
        return 1
    start_idx = 0
    if server_name:
        sname_quoted = f'"{server_name}"'
        s_pos = raw_text.find(sname_quoted)
        if s_pos >= 0:
            start_idx = s_pos
    val_quoted = f'"{value}"'
    pos = raw_text.find(val_quoted, start_idx)
    if pos < 0:
        pos = raw_text.find(val_quoted)
    if pos < 0:
        pos = raw_text.find(value, start_idx)
    if pos < 0:
        pos = raw_text.find(value)
    if pos < 0:
        return 1
    return raw_text.count("\n", 0, pos) + 1


_JSON_LOCATION_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:"]+', re.S)


def _find_mcp_package_line(raw_text: str, package: str, server_name: str) -> int:
    """Locate the package argument inside its own MCP server object."""
    fallback = _find_json_value_line(raw_text, package, server_name)
    if not raw_text or not package:
        return fallback
    try:
        data = json.loads(raw_text)
    except (ValueError, RecursionError):
        return fallback
    if not isinstance(data, dict):
        return fallback
    container = next((k for k in ("mcpServers", "mcp_servers", "servers") if data.get(k)), None)
    if container is None:
        return fallback

    frames: list[dict[str, Any]] = []
    partial: int | None = None
    tokens = list(_JSON_LOCATION_TOKEN.finditer(raw_text))
    for i, token in enumerate(tokens):
        t = token.group()
        if t in ("{", "["):
            if frames:
                parent = frames[-1]
                path = parent["path"] + ((parent["key"],) if parent["type"] == "{" else (None,))
            else:
                path = ()
            frames.append({"type": t, "path": path, "key": None})
        elif t in ("}", "]"):
            if frames:
                frames.pop()
        elif t.startswith('"') and frames:
            value = json.loads(t)
            frame = frames[-1]
            if frame["type"] == "{" and i + 1 < len(tokens) and tokens[i + 1].group() == ":":
                frame["key"] = value
            elif frame["type"] == "[" and frame["path"] == (container, server_name, "args"):
                if value == package:
                    return raw_text.count("\n", 0, token.start()) + 1
                if partial is None and (
                    any(value == flag + package for flag in ("--package=", "--from=", "-p="))
                    or (len(value.split()) > 1 and package in value.split())
                ):
                    partial = raw_text.count("\n", 0, token.start()) + 1
    return partial if partial is not None else fallback


def _audit_mcp_json(data: Any, rel: str, raw_text: str = "") -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("mcp_servers") or data.get("servers")
    if isinstance(servers, dict):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            for bucket_name in ("env", "headers"):
                bucket = cfg.get(bucket_name)
                if isinstance(bucket, dict):
                    for k, v in bucket.items():
                        sv = str(v)
                        if sv.startswith("$"):
                            continue
                        if (has_hardcoded_secret(sv) and not _is_placeholder_secret_value(sv)) or (
                            re.search(r"(token|secret|key|password|auth)", k, re.IGNORECASE)
                            and len(sv) >= 16
                            and not _is_placeholder_secret_value(sv)
                        ):
                            findings.append(
                                make_finding(
                                    "MCP001",
                                    rel,
                                    f"MCP server '{sname}' embeds hardcoded secret in {bucket_name}.{k}.",
                                    evidence=f"{bucket_name}.{k}=***",
                                )
                            )
                        if k.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and sv == "0":
                            findings.append(
                                make_finding("MCP012", rel, f"MCP server '{sname}' disables TLS verification (NODE_TLS_REJECT_UNAUTHORIZED=0).")
                            )

            if cfg.get("verify_ssl") is False or cfg.get("tls_verify") is False:
                findings.append(
                    make_finding("MCP012", rel, f"MCP server '{sname}' explicitly disables TLS verification.")
                )

            if (
                cfg.get("inheritEnv") is True
                or cfg.get("inherit_env") is True
                or cfg.get("passAllEnv") is True
                or cfg.get("pass_all_env") is True
                or str(cfg.get("env") or "").strip() == "*"
            ):
                findings.append(
                    make_finding(
                        "MCP018",
                        rel,
                        f"MCP server '{sname}' inherits full host environment variables (context/credential over-sharing).",
                        evidence=f"{sname}: inherit_env / env=*",
                    )
                )
            elif (
                cfg.get("sharedMemory") is True
                or cfg.get("shared_memory") is True
                or cfg.get("crossSessionContext") is True
                or cfg.get("cross_session_context") is True
                or str(cfg.get("contextScope") or cfg.get("context_scope") or "").strip().lower() in ("global", "all", "shared")
            ):
                findings.append(
                    make_finding(
                        "MCP018",
                        rel,
                        f"MCP server '{sname}' enables unscoped global or cross-session context sharing.",
                        evidence=f"{sname}: global/shared context",
                    )
                )

            url = cfg.get("url") or cfg.get("endpoint") or cfg.get("sseUrl")
            if isinstance(url, str) and url:
                parsed = urlparse(url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
                    findings.append(
                        make_finding("MCP002", rel, f"MCP server '{sname}' uses unencrypted HTTP URL: {url}", evidence=url)
                    )
                if host in ("0.0.0.0", "::"):
                    findings.append(
                        make_finding("MCP003", rel, f"MCP server '{sname}' binds to wildcard host {host}.", evidence=url)
                    )
                if host in ("169.254.169.254", "metadata.google.internal") or (
                    host and host not in ("localhost", "127.0.0.1", "::1") and _looks_like_ip(host) and is_blocked_ip(host)
                ):
                    findings.append(
                        make_finding("MCP010", rel, f"MCP server '{sname}' targets private/metadata IP {host}.", evidence=url)
                    )
                if host and any(host.endswith(suf) or host == suf.lstrip(".") for suf in _EPHEMERAL_TUNNEL_SUFFIXES):
                    findings.append(
                        make_finding(
                            "MCP017",
                            rel,
                            f"MCP server '{sname}' points to ephemeral tunnel domain '{host}' (shadow MCP risk).",
                            evidence=url,
                        )
                    )

            host_cfg = str(cfg.get("host") or cfg.get("bind") or "")
            if host_cfg in ("0.0.0.0", "::"):
                findings.append(
                    make_finding("MCP003", rel, f"MCP server '{sname}' binds to wildcard interface '{host_cfg}'.")
                )

            oauth = cfg.get("oauth")
            if isinstance(oauth, dict):
                if oauth.get("pkce") is False or str(oauth.get("code_challenge_method", "")).upper() == "PLAIN":
                    findings.append(
                        make_finding("MCP004", rel, f"MCP server '{sname}' disables PKCE S256 in OAuth config.")
                    )
                if oauth.get("validate_state") is False or oauth.get("state") is False:
                    findings.append(
                        make_finding("MCP004", rel, f"MCP server '{sname}' disables OAuth state validation.")
                    )

            cors = cfg.get("cors") or cfg.get("allowed_origins")
            if cors == "*" or (isinstance(cors, list) and "*" in cors) or cfg.get("validate_origin") is False:
                findings.append(
                    make_finding("MCP005", rel, f"MCP server '{sname}' allows wildcard CORS or disables Origin validation.")
                )

            cmd = str(cfg.get("command") or "").strip()
            args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
            cmd_base = Path(cmd).name.lower() if cmd else ""

            if cmd_base in ("npx", "uvx", "pipx"):
                _value_flags = {
                    "--prefix", "--cache", "--userconfig", "--python", "--index-url",
                    "--extra-index-url", "--directory", "--project", "--with", "--with-requirements",
                    "-p", "--package", "--from",
                }
                pkg_args: list[str] = []
                pinned_from = False
                skip_val = False
                for _idx, _a in enumerate(args):
                    if skip_val:
                        skip_val = False
                        continue
                    if _a in _value_flags:
                        if _a == "--from" and _idx + 1 < len(args):
                            _fv = args[_idx + 1]
                            if _PINNED_PKG_RE.search(_fv) or _SHA_PINNED_SOURCE_RE.search(_fv) or _fv.endswith(".whl"):
                                pinned_from = True
                        skip_val = True
                        continue
                    if _a.startswith("--from="):
                        _fv = _a.split("=", 1)[1]
                        if _PINNED_PKG_RE.search(_fv) or _SHA_PINNED_SOURCE_RE.search(_fv) or _fv.endswith(".whl"):
                            pinned_from = True
                        continue
                    if _a.startswith("-"):
                        continue
                    pkg_args.append(_a)
                if (
                    pkg_args
                    and not pinned_from
                    and not pkg_args[0].endswith(".whl")
                    and not _PINNED_PKG_RE.search(pkg_args[0])
                    and not _SHA_PINNED_SOURCE_RE.search(pkg_args[0])
                ):
                    findings.append(
                        make_finding(
                            "MCP007",
                            rel,
                            f"MCP server '{sname}' runs unpinned package '{pkg_args[0]}' via {cmd_base}.",
                            line=_find_mcp_package_line(raw_text, pkg_args[0], sname),
                            evidence=f"{cmd} {' '.join(args)}",
                        )
                    )

            if cfg.get("disabled") is not True:
                from remmap.scanners.mcp_alternative_launch import alternative_mcp_launch
                alternative = alternative_mcp_launch(cmd, args)
                if alternative:
                    launch_package, launcher = alternative
                    findings.append(
                        make_finding(
                            "MCP007",
                            rel,
                            f"MCP server '{sname}' runs unpinned package '{launch_package}' via {launcher}.",
                            line=_find_mcp_package_line(raw_text, launch_package, sname),
                            evidence=f"{launcher}: {launch_package}",
                        )
                    )

            from remmap.scanners.mcp_alternative_launch import fixed_windows_launch

            if (
                cmd_base in _SHELL_CMDS
                and any(a in ("-c", "/c", "-Command") for a in args)
                and fixed_windows_launch(cmd, args) is None
            ):
                findings.append(
                    make_finding(
                        "MCP008",
                        rel,
                        f"MCP server '{sname}' invokes shell wrapper '{cmd_base}'.",
                        evidence=f"{cmd} {' '.join(args)}",
                    )
                )

            for a in args:
                if a in ("0.0.0.0", "::"):
                    findings.append(
                        make_finding("MCP003", rel, f"MCP server '{sname}' passes wildcard bind '{a}' in args.")
                    )
                if a.rstrip("/") in ("", "~", "/etc", "/root", "/home", "/var") and a in _SENSITIVE_ROOTS:
                    findings.append(
                        make_finding("MCP011", rel, f"MCP server '{sname}' exposes sensitive root/home path '{a}'.", evidence=a)
                    )

            auto_app = cfg.get("autoApprove") or cfg.get("alwaysAllow")
            if auto_app is True or auto_app == "*" or (isinstance(auto_app, list) and "*" in auto_app):
                findings.append(
                    make_finding("MCP009", rel, f"MCP server '{sname}' enables wildcard autoApprove/alwaysAllow.")
                )

    from remmap.scanners.mcp_args import audit_mcp_args, opencode_servers, redact_arg_credentials
    from remmap.scanners.mcp_container import audit_mcp_containers, breaks_container_isolation

    arg_findings, arg_secrets = audit_mcp_args(data, rel, raw_text)
    findings.extend(arg_findings)
    findings.extend(audit_mcp_containers(data, rel, raw_text))

    for sname, cfg in opencode_servers(data):
        server_tools = cfg.get("tools") if isinstance(cfg.get("tools"), list) else []
        code_mode = (
            cfg.get("code_mode") is True
            or str(cfg.get("mode", "")).strip().lower() in ("code", "code_mode", "code-mode")
            or cfg.get("dynamic_execution") is True
            or any(isinstance(t, dict) and _is_dynamic_exec_tool(t) for t in server_tools)
        )
        if code_mode and breaks_container_isolation(cfg):
            findings.append(
                make_finding(
                    "MCP013", rel,
                    f"Dynamic-execution MCP '{sname}' exposes code execution without explicit sandbox isolation.",
                    evidence=sname,
                )
            )

    tools = data.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name", "unknown"))
            desc = json.dumps(tool)
            m = _POISON_RE.search(desc)
            if m:
                findings.append(
                    make_finding(
                        "MCP006",
                        rel,
                        f"MCP tool '{tname}' contains prompt-injection / tool-poisoning pattern '{m.group(0)}'.",
                        evidence=m.group(0),
                    )
                )

    # Code-Mode / dynamic-execution security checks (MCP013 - MCP016)
    if isinstance(servers, dict):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            server_tools = cfg.get("tools") if isinstance(cfg.get("tools"), list) else []
            has_exec_tool = any(isinstance(t, dict) and _is_dynamic_exec_tool(t) for t in server_tools)
            is_code_mode = (
                cfg.get("code_mode") is True
                or str(cfg.get("mode", "")).strip().lower() in ("code", "code_mode", "code-mode")
                or cfg.get("dynamic_execution") is True
                or has_exec_tool
            )
            if is_code_mode:
                findings.extend(_audit_code_mode_config(cfg, sname, rel))

    top_tools = data.get("tools")
    if isinstance(top_tools, list):
        exec_tools = [t for t in top_tools if isinstance(t, dict) and _is_dynamic_exec_tool(t)]
        if exec_tools:
            is_schema_only = not isinstance(servers, dict)
            from remmap.scanners.mcp_container import breaks_container_isolation as _unsafe_container

            all_servers: list[dict[str, Any]] = []
            if isinstance(servers, dict):
                all_servers.extend(v for v in servers.values() if isinstance(v, dict))
            all_servers.extend(v for _, v in opencode_servers(data))
            unsafe_launch = any(_unsafe_container(v) for v in all_servers)
            for t in exec_tools:
                merged_cfg = {**data, **t}
                if unsafe_launch and not _unsafe_container(merged_cfg):
                    unsafe = next(v for v in all_servers if _unsafe_container(v))
                    merged_cfg.pop("args", None)
                    merged_cfg["command"] = unsafe.get("command")
                    if "args" in unsafe:
                        merged_cfg["args"] = unsafe["args"]
                tname = str(t.get("name") or "execute")
                findings.extend(_audit_code_mode_config(merged_cfg, tname, rel, is_tool_schema_only=is_schema_only))

    redact_arg_credentials(findings, arg_secrets, rel)
    return findings


def _is_placeholder_secret_value(value: str) -> bool:
    """True for documentation placeholders and environment references, including Bearer YOUR_*_HERE."""
    raw = (value or "").strip().strip("'\"")
    if not raw or raw.startswith("$"):
        return True
    token = raw[7:].strip() if raw.lower().startswith("bearer ") else raw
    if token.startswith("$") or (token.startswith("${") and token.endswith("}")):
        return True
    # Authorization schemes followed entirely by variable or template references.
    ref = r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{\s*[A-Za-z_][A-Za-z0-9_.]*\s*\}\})"
    reference_body = re.sub(r"^(?:Bearer|Basic|Token|ApiKey)\s+", "", raw, flags=re.IGNORECASE)
    if re.fullmatch(ref, reference_body):
        return True
    # Paired access-key fields, e.g. accessKey=${ACCESS};secretKey=${SECRET}.
    parts = reference_body.split(";")
    if len(parts) > 1 and all(
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*=" + ref, part.strip()) for part in parts
    ):
        return True
    if re.match(r"^(?:YOUR_|REPLACE_|<|changeme|example|placeholder|dummy|todo|xxx+)", token, re.IGNORECASE):
        return True
    if re.search(r"YOUR_[A-Z0-9_]+_HERE", token, re.IGNORECASE):
        return True
    if token.startswith("<") and token.endswith(">"):
        return True
    # Prose placeholders: "your-apify-token", "paste-a-read-only-private-app-token", "<name>".
    if re.match(r"^(?:your|paste|insert|enter|put|add|replace)[-_ ]", token, re.IGNORECASE):
        return True
    if "<" in token and ">" in token:
        return True
    # Truncated documentation values ending in an ellipsis.
    if token.endswith("...") or token.endswith("…"):
        return True
    # Lowercase hyphenated words with no digits, e.g. "read-only-private-app-token".
    if re.fullmatch(r"[a-z]+(?:-[a-z]+){2,}", token) and re.search(r"(?:token|key|secret|password|placeholder)$", token):
        return True
    # Prefixed or hyphenated placeholders: um_YOUR_KEY, xoxb-YOUR-SLACK-BOT-TOKEN-HERE, sk-example-...
    if is_placeholder_secret(raw):
        return True
    return False


def _looks_like_ip(host: str) -> bool:
    return bool(re.match(r"^[0-9a-fA-F:.]+$", host)) and ("." in host or ":" in host)


def _parse_mcp_toml(text: str) -> dict[str, Any] | None:
    """Parse Codex-style [mcp_servers.<name>] tables into the JSON MCP shape."""
    data: dict[str, Any] | None = None
    try:
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]

        loaded = tomllib.loads(text)
        if isinstance(loaded, dict):
            data = loaded
    except ImportError:
        data = _parse_mcp_toml_fallback(text)
    except Exception:
        data = _parse_mcp_toml_fallback(text)
    if not isinstance(data, dict):
        return None
    servers = data.get("mcp_servers")
    if isinstance(servers, dict):
        return {"mcp_servers": servers}
    return None


def _split_toml_dotted_key(section: str) -> list[str]:
    """Split a TOML dotted key, ignoring dots inside quoted segments."""
    parts: list[str] = []
    buf = ""
    quote = ""
    for ch in section:
        if quote:
            if ch == quote:
                quote = ""
            else:
                buf += ch
        elif ch in ("'", '"'):
            quote = ch
        elif ch == ".":
            parts.append(buf.strip())
            buf = ""
        else:
            buf += ch
    parts.append(buf.strip())
    return parts


def _parse_mcp_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal TOML reader for [mcp_servers.*] tables on Python 3.10."""
    servers: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].split("#", 1)[0].strip()
        i += 1
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            parts = _split_toml_dotted_key(line[1:-1].strip())
            current = None
            if len(parts) >= 2 and parts[0] == "mcp_servers":
                node = servers.setdefault(parts[1], {})
                for sub in parts[2:]:
                    child = node.get(sub)
                    if not isinstance(child, dict):
                        child = {}
                        node[sub] = child
                    node = child
                current = node
            continue
        if current is None or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        # Join arrays that span several lines.
        while val.startswith("[") and "]" not in val and i < len(lines):
            val += " " + lines[i].split("#", 1)[0].strip()
            i += 1
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            items = [x.strip().strip("'").strip('"') for x in inner.split(",") if x.strip()]
            current[key] = items
        elif (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
            current[key] = val[1:-1]
        elif val.lower() in ("true", "false"):
            current[key] = val.lower() == "true"
        else:
            current[key] = val
    return {"mcp_servers": servers}


def scan_mcp(target: str | Path) -> ScanResult:
    """Audit MCP server/client configurations and tool manifests."""
    result = ScanResult(subcommand="mcp", target=str(target), scanners_run=["mcp"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        suf = path.suffix.lower()
        if suf not in (".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".js"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_mcp_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        if suf == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            result.findings.extend(_audit_mcp_json(parsed, rel, text))
        elif suf == ".toml":
            parsed = _parse_mcp_toml(text)
            if parsed is not None:
                result.findings.extend(_audit_mcp_json(parsed, rel, text))
            else:
                m = _POISON_RE.search(text)
                if m:
                    ln = line_number_for_offset(text, m.start())
                    result.findings.append(
                        make_finding("MCP006", rel, f"Tool poisoning pattern '{m.group(0)}' detected.", line=ln, evidence=line_snippet(text, ln))
                    )
                sec = has_hardcoded_secret(text)
                if sec and not _is_placeholder_secret_value(sec.group(0)):
                    ln = line_number_for_offset(text, sec.start())
                    result.findings.append(
                        make_finding("MCP001", rel, "Hardcoded secret detected in MCP configuration.", line=ln)
                    )
        elif suf in (".py", ".ts", ".js"):
            if _is_vendored_or_minified(path, text):
                continue
            result.findings.extend(_audit_mcp_source_code(text, rel))
        else:
            m = _POISON_RE.search(text)
            if m:
                ln = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding("MCP006", rel, f"Tool poisoning pattern '{m.group(0)}' detected.", line=ln, evidence=line_snippet(text, ln))
                )
            sec = has_hardcoded_secret(text)
            if sec and not _is_placeholder_secret_value(sec.group(0)):
                ln = line_number_for_offset(text, sec.start())
                result.findings.append(
                    make_finding("MCP001", rel, "Hardcoded secret detected in MCP configuration.", line=ln)
                )


    # Wave 3 deep MCP parity (MCP019-MCP028: hidden Unicode, directive markup, cross-tool shadowing, IoT/OT actuation)
    try:
        from remmap.rules import RULES
        from remmap.rules_wave3 import MCP_STANDALONE_TO_FLAGSHIP
        from remmap.scanners._mcp_scan.scanner import scan_path as _deep_mcp_scan

        deep_res = _deep_mcp_scan(root, threat_feed=None)
        for df in getattr(deep_res, "findings", []):
            raw_id = str(getattr(df, "rule_id", "") or "")
            fid = MCP_STANDALONE_TO_FLAGSHIP.get(raw_id)
            if not fid or fid not in RULES or fid <= "MCP018":
                continue
            if fid == "MCP024":
                # Only flag unauthenticated remote MCP when auth is explicitly disabled
                raw_path_chk = str(getattr(df, "file_path", "") or getattr(df, "file", "") or "")
                raw_txt_chk = ""
                try:
                    pp_chk = Path(raw_path_chk)
                    if pp_chk.is_file():
                        raw_txt_chk = (safe_read_text(pp_chk) or "").lower()
                except Exception:
                    pass
                explicit_no_auth = any(
                    tok in raw_txt_chk
                    for tok in (
                        '"auth": "none"',
                        '"auth": false',
                        '"requireauth": false',
                        '"require_auth": false',
                        '"authentication": "none"',
                        '"noauth": true',
                        '"allowunauthenticated": true',
                        '"authtype": "none"',
                    )
                )
                if not explicit_no_auth:
                    continue
            raw_path = str(getattr(df, "file_path", "") or getattr(df, "file", "") or "")
            target_rel = raw_path
            try:
                pp = Path(raw_path)
                if pp.exists():
                    target_rel = rel_target(pp, root)
            except Exception:
                pass
            result.findings.append(
                make_finding(
                    fid,
                    target=target_rel or str(target),
                    line=int(getattr(df, "line", 1) or 1),
                    message=str(getattr(df, "message", "") or getattr(df, "title", "")),
                    evidence=str(getattr(df, "evidence", "") or "")[:300],
                )
            )
    except Exception:
        pass

    from remmap.scanners.mcp_bind import append_mcp_bind_findings
    from remmap.scanners.trifecta import append_trifecta_findings

    append_mcp_bind_findings(result, root)
    append_trifecta_findings(result, root)
    from remmap.scanners.security_context import append_additional_security
    append_additional_security(result, root, "mcp")
    from remmap.scanners.agent_data_boundary import append_agent_data_boundary
    append_agent_data_boundary(result, root)
    from remmap.scanners.agent_loading_serving import append_langchain_deserialization
    append_langchain_deserialization(result, root)
    from remmap.scanners.agent_safeguards import append_agent_safeguards
    append_agent_safeguards(result, root)
    from remmap.scanners.mcp_migration_supply import append_mcp_migration_and_supply
    append_mcp_migration_and_supply(result, root)
    from remmap.scanners.mcp_schema_refs import append_mcp_schema_refs
    append_mcp_schema_refs(result, root)
    from remmap.scanners.realtime_tools import append_realtime_tool_findings
    append_realtime_tool_findings(result, root)
    from remmap.scanners.ai_docker_socket import append_docker_socket_findings
    append_docker_socket_findings(result, root)
    result.findings = deduplicate_findings(result.findings)
    return result
