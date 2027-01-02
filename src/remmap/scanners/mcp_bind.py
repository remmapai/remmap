"""MCP029: HTTP/SSE/Streamable HTTP MCP servers bound to all network interfaces.

Flags an HTTP MCP server whose listen address is, or defaults to, every interface
('0.0.0.0', '::', or an empty host) when the server requires no authentication or
does not validate the Host/Origin header (DNS rebinding). Localhost binds, stdio
servers, binds chosen by an environment variable or flag whose default is
localhost, and test fixtures or documentation are not reported.
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, Severity
from remmap.rules import make_finding
from remmap.scanners.common import FIXTURE_DIR_NAMES, safe_read_text

RULE_ID = "MCP029"

_SOURCE_SUFFIXES = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py"}
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".cache", "coverage",
    "vendor", "third_party", "site-packages",
}
_DOC_DIRS = {"docs", "doc", "documentation", "website", "websites", "examples", "example", "samples"}
_TEST_DIRS = {
    "test", "tests", "__tests__", "e2e", "spec", "specs", "__mocks__", "__snapshots__",
    "integration-tests", "integration_tests", "test-servers", "test_servers", "testing",
}
_TEST_NAME_RE = re.compile(
    r"(?:^test_|[._-](?:test|spec)\.[cm]?[jt]sx?$|_test\.py$|^conftest\.py$)", re.I
)

_MCP_MARKER_RE = re.compile(
    r"@modelcontextprotocol/|modelcontextprotocol|StreamableHTTPServerTransport|SSEServerTransport"
    r"|\bMcpServer\b|\bFastMCP\b|mcp\.server|mcp-http-server|startSseAndStreamableHttpMcpServer"
)
_HTTP_TRANSPORT_RE = re.compile(
    r"StreamableHTTPServerTransport|SSEServerTransport|server/sse\.js|server/streamableHttp"
    r"|startSseAndStreamableHttpMcpServer|sse_app|streamable_http_app|SseServerTransport"
    r"|transport\s*=\s*['\"](?:sse|streamable-http|http)['\"]"
    r"|['\"]/(?:mcp|sse|messages/?)['\"]"
)

_ALL_HOSTS = {"", "0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0"}
_HOST_NAME_RE = re.compile(r"(?:^|\.)(?:defaultHost|default_host|host|hostname|bind|bindhost|bind_host|address|listenhost|listen_host)$", re.I)

_AUTH_RE = re.compile(
    r"requireBearerAuth|bearerAuth|ProxyOAuthServerProvider|mcpAuthRouter|verifyAccessToken|express-jwt|passport"
    r"|requireAuth|require_auth|authMiddleware|auth_middleware|authenticationMiddleware|checkAuth|ensureAuthenticated"
    r"|apiKeyAuth|api_key_auth|www-authenticate"
    r"|headers\s*(?:\.|\[\s*['\"])\s*authorization|authorization['\"]?\s*\]|compare_digest|timingSafeEqual"
    r"|x-api-key|tokenVerifier|TokenVerifier|verify_token|jwt\.verify|\bjose\b"
    r"|HTTPBearer|APIKeyHeader|OAuth2",
    re.I,
)

_HOST_ORIGIN_CHECK_RE = re.compile(
    r"enableDnsRebindingProtection\s*:\s*(?:true|!0)|allowedHosts|allowed_hosts|allowedOrigins|allowed_origins"
    r"|TrustedHostMiddleware|validateHost|validateOrigin|hostAllowlist|originAllowlist"
    r"|headers\s*(?:\.|\[\s*['\"])\s*(?:host|origin)\b|get\(\s*['\"](?:host|origin)['\"]",
    re.I,
)


def _is_skipped_path(path: Path, root: Path) -> bool:
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = (path.name,)
    dirs = [p.lower() for p in parts[:-1]]
    if any(d in _DOC_DIRS or d in _TEST_DIRS or d in FIXTURE_DIR_NAMES for d in dirs):
        return True
    if _TEST_NAME_RE.search(path.name):
        return True
    return path.name.endswith(".d.ts")


def _iter_sources(target: Path):
    if target.is_file():
        yield target
        return
    for dirpath, dirnames, filenames in os.walk(target):
        # dist/ and build/ are kept: published npm packages ship only built files.
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and d.lower() not in FIXTURE_DIR_NAMES
        )
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() in _SOURCE_SUFFIXES:
                yield p


def _strip_comments(text: str, suffix: str) -> str:
    """Blank out comments while keeping offsets and newlines stable."""
    out = list(text)
    i, n = 0, len(text)
    py = suffix == ".py"
    while i < n:
        c = text[i]
        if c in "'\"\x60":
            q = c
            i += 1
            while i < n and text[i] != q:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "\n" and q != "\x60":
                    break
                i += 1
            i += 1
            continue
        if (py and c == "#") or (not py and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if not py and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _literal(expr: str) -> str | None:
    expr = expr.strip()
    if len(expr) >= 2 and expr[0] in "'\"\x60" and expr[-1] == expr[0]:
        return expr[1:-1]
    return None


def _split_args(args: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    q: str | None = None
    for ch in args:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "'\"\x60":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def _matching(code: str, open_idx: int) -> int:
    depth = 0
    q: str | None = None
    for i in range(open_idx, len(code)):
        ch = code[i]
        if q:
            if ch == q:
                q = None
            continue
        if ch in "'\"\x60":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return len(code)


_ENV_RE = re.compile(r"process\.env\b|os\.environ\b|os\.getenv\b|getenv\(|Deno\.env|Bun\.env|import\.meta\.env")
_FALLBACK_SPLIT_RE = re.compile(r"\|\||\?\?|\bor\b")


def _classify_host_expr(code: str, expr: str, depth: int = 0) -> str:
    """Return 'all', 'local', or 'unknown' for a host expression."""
    expr = expr.strip()
    while expr.startswith("(") and _matching(expr, 0) == len(expr) - 1:
        expr = expr[1:-1].strip()
    lit = _literal(expr)
    if lit is not None:
        return "all" if lit.strip() in _ALL_HOSTS else "local"
    pieces = _FALLBACK_SPLIT_RE.split(expr)
    if len(pieces) > 1:
        last = pieces[-1].strip()
        lit = _literal(last)
        if lit is not None:
            return "all" if lit.strip() in _ALL_HOSTS else "local"
        if _ENV_RE.search(expr) and all(_ENV_RE.search(p) or not p.strip() for p in pieces[1:]):
            return "all"  # env chain with no literal fallback -> unset means every interface
        return _classify_host_expr(code, last, depth + 1)
    if _ENV_RE.search(expr):
        m = re.search(r"(?:environ\.get|getenv)\(\s*['\"]\w+['\"]\s*,\s*(['\"])(.*?)\1", expr)
        if m:
            return "all" if m.group(2).strip() in _ALL_HOSTS else "local"
        return "all"
    if depth < 3 and re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?", expr):
        return _classify_variable(code, expr, depth + 1)
    return "unknown"


def _classify_variable(code: str, var: str, depth: int) -> str:
    esc = re.escape(var)
    results: set[str] = set()
    # Assignment or default: NAME = expr   (not ==, =>, :, or property key)
    for m in re.finditer(r"(?<![\w$.])" + esc + r"\s*=\s*(?![=>])", code):
        start = m.end()
        end = start
        d = 0
        q = None
        while end < len(code):
            ch = code[end]
            if q:
                if ch == q:
                    q = None
            elif ch in "'\"\x60":
                q = ch
            elif ch in "([{":
                d += 1
            elif ch in ")]}":
                if d == 0:
                    break
                d -= 1
            elif d == 0 and (ch in ",;\n"):
                break
            end += 1
        rhs = code[start:end].strip()
        if not rhs:
            continue
        results.add(_classify_host_expr(code, rhs, depth))
    # JS/TS object literal property lookup: e.g. HTTP_SERVER_CONFIG = { defaultHost: "0.0.0.0" }
    if not results and "." in var:
        obj_name, prop_name = var.split(".", 1)
        obj_m = re.search(r"(?<![\w$.])" + re.escape(obj_name) + r"\s*=\s*\{", code)
        if obj_m:
            open_brace = code.index("{", obj_m.start())
            close_brace = _matching(code, open_brace)
            obj_body = code[open_brace + 1 : close_brace]
            for pm in re.finditer(r"(?<![\w$])" + re.escape(prop_name) + r"\s*:\s*", obj_body):
                pstart = pm.end()
                pend = pstart
                pd = 0
                pq = None
                while pend < len(obj_body):
                    ch = obj_body[pend]
                    if pq:
                        if ch == pq:
                            pq = None
                    elif ch in ("'", '"', chr(96)):
                        pq = ch
                    elif ch in "([{":
                        pd += 1
                    elif ch in ")]}":
                        if pd == 0:
                            break
                        pd -= 1
                    elif pd == 0 and ch in ",;\n":
                        break
                    pend += 1
                prhs = obj_body[pstart:pend].strip()
                if prhs:
                    results.add(_classify_host_expr(code, prhs, depth))
    if not results and _HOST_NAME_RE.search(var):
        prop_only = var.rsplit(".", 1)[-1]
        for pm in re.finditer(r"(?<![\w$])" + re.escape(prop_only) + r"\s*:\s*(['\"\x60])([^'\"\x60]*)\1", code):
            results.add("all" if pm.group(2).strip() in _ALL_HOSTS else "local")
    # Python keyword default: def f(host: str = '0.0.0.0') handled by assignment pattern above.
    if not results:
        # Parameter without a default that is never assigned: caller decides; unknown.
        return "unknown"
    if "all" in results and "local" not in results:
        return "all"
    if "local" in results:
        return "local"
    return "unknown"


def _is_callback(arg: str) -> bool:
    a = arg.strip()
    return a.startswith(("(", "function", "async")) or "=>" in a


def _is_port_probe(code: str, start: int, close: int) -> bool:
    """listen(0, cb) on a bare TCP server that is closed right away only asks the OS for a free port."""
    window = code[start : close + 300]
    stmt_start = max(code.rfind(chr(10), 0, start), 0)
    line = code[stmt_start:start]
    recv = re.search(r"([A-Za-z_$][\w$]*)\s*$", line.rstrip("."))
    name = recv.group(1) if recv else ""
    if not name:
        return False
    return bool(re.search(r"\b" + re.escape(name) + r"\.close\s*\(", window))


def find_all_interface_binds(code: str, suffix: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    if suffix != ".py":
        for m in re.finditer(r"\.listen\s*\(", code):
            open_idx = code.index("(", m.start())
            close = _matching(code, open_idx)
            args = _split_args(code[open_idx + 1 : close])
            if not args:
                continue
            host_expr: str | None = None
            if args[0].startswith("{"):
                obj = args[0]
                hm = re.search(r"\b(?:host|hostname)\s*:\s*", obj)
                if hm is None:
                    short = re.search(r"[{,]\s*(host|hostname)\s*(?=[,}])", obj)
                    if short is not None:
                        if _classify_host_expr(code, short.group(1)) == "all":
                            hits.append((m.start(), "default all interfaces"))
                        continue
                    if re.search(r"\bport\b", obj):
                        hits.append((m.start(), "no host (all interfaces)"))
                    continue
                rest = obj[hm.end():]
                host_expr = _split_args(rest)[0].rstrip("}").strip() if rest.strip() else ""
            elif len(args) >= 2 and not _is_callback(args[1]):
                host_expr = args[1]
            elif _is_port_probe(code, m.start(), close):
                continue
            else:
                # listen(port) / listen(port, cb): Node binds every interface.
                if re.fullmatch(r"[\w.$]+|\d+", args[0].strip()) or "PORT" in args[0].upper():
                    hits.append((m.start(), "no host (all interfaces)"))
                continue
            verdict = _classify_host_expr(code, host_expr)
            if verdict == "all":
                lit = _literal(host_expr)
                label = (lit if lit else "default all interfaces") if lit != "" else "(empty host)"
                hits.append((m.start(), label))
        for m in re.finditer(r"\b(?:Bun\.serve|Deno\.serve|serve)\s*\(\s*\{", code):
            open_idx = code.index("{", m.start())
            obj = code[open_idx : _matching(code, open_idx) + 1]
            hm = re.search(r"\bhostname\s*:\s*([^,}]+)", obj)
            if hm and _classify_host_expr(code, hm.group(1)) == "all":
                hits.append((m.start(), _literal(hm.group(1)) or "default all interfaces"))
    else:
        call_re = re.compile(
            r"\b(?:uvicorn\.run|uvicorn\.Server|serve|app\.run|mcp\.run|server\.run|run_sse_async|run_streamable_http_async|"
            r"FastMCP|run_http|start_http|HTTPServer|ThreadingHTTPServer)\s*\("
        )
        for m in call_re.finditer(code):
            open_idx = code.index("(", m.end() - 1)
            close = _matching(code, open_idx)
            args = _split_args(code[open_idx + 1 : close])
            for a in args:
                hm = re.match(r"host(?:name)?\s*=\s*(.+)$", a, re.S)
                if hm and _classify_host_expr(code, hm.group(1)) == "all":
                    lit = _literal(hm.group(1))
                    hits.append((m.start(), (lit or "default all interfaces") if lit != "" else "(empty host)"))
        for m in re.finditer(r"\.settings\.host\s*=\s*([^\n]+)", code):
            if _classify_host_expr(code, m.group(1)) == "all":
                hits.append((m.start(), _literal(m.group(1)) or "default all interfaces"))
    return hits


def _has_required_auth(code: str) -> bool:
    return bool(_AUTH_RE.search(code))


_MCP_TOOL_MARKER_RE = re.compile(
    r"@modelcontextprotocol/|modelcontextprotocol|\bMcpServer\b|\bFastMCP\b|mcp\.server|"
    r"\bCallToolRequestSchema\b|\bserver\.tool\s*\(|\bmcp\.tool\s*\(|\bregisterTool\s*\(",
)

_JS_SPAWN_RE = re.compile(
    r"\b(?:child_process\.)?(?:spawn|spawnSync|execFile|execFileSync)\s*\(",
)
_PY_SUBPROCESS_RE = re.compile(
    r"\bsubprocess\.(?:run|Popen|check_output|check_call|call)\s*\(",
)
_OPTION_GUARD_RE = re.compile(
    r"startsWith\s*\(\s*['\"]-|startswith\s*\(\s*['\"]-|\bvalidateProvider|\ballowlist\b|\ballowed_?args\b",
    re.I,
)

_JS_PATH_JOIN_RE = re.compile(r"\b(?:path\.)?join\s*\(")
_JS_WRITE_SINK_RE = re.compile(
    r"\b(?:writeFile|writeFileSync|createWriteStream|Bun\.write|fs\.open|fs\.promises\.writeFile|fsp\.writeFile)\s*\(",
)
_JS_PATH_GUARD_RE = re.compile(
    r"\b(?:path\.)?basename\s*\(|"
    r"(?:path\.)?resolve\s*\([^)]*\)[\s\S]{0,240}\.startsWith\s*\(|"
    r"\.startsWith\s*\([^)]*(?:path\.sep|resolved|baseDir|savePath|safeDir)|"
    r"\b(?:path\.)?relative\s*\([^)]*\)[\s\S]{0,160}\.\.|"
    r"includes\s*\(\s*['\"]\.\.['\"]\s*\)|"
    r"\.replace\s*\(\s*/\[\^a-zA-Z0-9",
    re.I,
)

_PY_PATH_JOIN_RE = re.compile(r"\bos\.path\.join\s*\(|\bPath\s*\([^)]+\)\s*/\s*([A-Za-z_][\w.]*)")
_PY_WRITE_SINK_RE = re.compile(
    r"\bopen\s*\([^)]*,\s*['\"][wa][bt]?['\"]|\.(?:write_bytes|write_text)\s*\(",
)
_PY_PATH_GUARD_RE = re.compile(
    r"\bos\.path\.basename\s*\(|\.is_relative_to\s*\(|\bos\.path\.commonpath\s*\(|"
    r"(?:resolve|realpath)\s*\([^)]*\)[\s\S]{0,200}\.startswith\s*\(|"
    r"['\"]\.\.['\"]\s+in\b",
    re.I,
)


def _is_static_literal(expr: str) -> bool:
    s = expr.strip()
    if not s:
        return True
    if _literal(s) is not None:
        return True
    if s.startswith(chr(96)) and s.endswith(chr(96)) and ("$" + "{") not in s:
        return True
    return False


def _js_fixed_url_prefix(code: str, expr: str) -> bool:
    """An argument beginning with a literal URL scheme cannot be parsed as an option."""
    expr = expr.strip()
    bt = chr(96)

    def prefixed(value: str) -> bool:
        value = value.strip()
        return bool(re.match(r"""(?:["']https?://[^"']*["']|""" + bt + "https?://" + r""")""", value))

    if prefixed(expr):
        return True
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        values = re.findall(r"\bconst\s+" + re.escape(expr) + r"\s*=\s*([^\n;]+)", code)
        if len(values) == 1:
            return prefixed(values[0])
    return False


_GENERATED_SEGMENT = (
    r"(?:Date\.now\(\)|new\s+Date\(\)\.(?:toISOString\(\)|getTime\(\))"
    r"(?:\.replace(?:All)?\(\s*/(?:\\.|[^/\n])+/[a-z]*\s*,\s*['\"][A-Za-z0-9_-]*['\"]\s*\))*"
    r"|(?:crypto\.)?randomUUID\(\)|uuid(?:v4)?\(\)"
    r"|time\.time(?:_ns)?\(\)|int\(\s*time\.time(?:_ns)?\(\)\s*\)"
    r"|(?:str\(\s*)?uuid\.uuid4\(\)\)?)"
)


def _generated_path_segment(code: str, expr: str) -> bool:
    expr = expr.strip()
    if re.fullmatch(_GENERATED_SEGMENT, expr):
        return True
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        js = re.findall(r"\bconst\s+" + re.escape(expr) + r"\s*=\s*([^;\n]+)", code)
        if len(js) == 1:
            return bool(re.fullmatch(_GENERATED_SEGMENT, js[0].strip()))
        py = re.findall(r"(?m)^\s*" + re.escape(expr) + r"\s*=\s*([^\n#]+)", code)
        if len(py) == 1:
            return bool(re.fullmatch(_GENERATED_SEGMENT, py[0].strip()))
    return False


def _python_mentions_mcp_only_as_text(text: str) -> bool:
    """Documentation and embedded example programs do not expose MCP tools."""
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    marker = _MCP_TOOL_MARKER_RE
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            if any(marker.search(a.name) or marker.search(a.asname or "") or re.search(r"(^|\.)(fast)?mcp($|\.)", a.name, re.I) for a in n.names):
                return False
        elif isinstance(n, ast.ImportFrom):
            names = [n.module or ""] + [a.name for a in n.names] + [a.asname or "" for a in n.names]
            if any(marker.search(x) or re.search(r"(^|\.)(fast)?mcp($|\.)", x, re.I) for x in names):
                return False
        elif isinstance(n, (ast.Name, ast.Attribute)):
            value = n.id if isinstance(n, ast.Name) else ast.unparse(n)
            if marker.search(value) or re.search(r"(?:^|\.)_?(?:mcp|fastmcp)$", value, re.I):
                return False
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if marker.search(n.name) or n.decorator_list and any(marker.search(ast.unparse(d)) for d in n.decorator_list):
                return False
        elif isinstance(n, ast.Call):
            fn = ast.unparse(n.func)
            if fn.rsplit(".", 1)[-1] in {
                "import_module", "__import__", "add_tool", "register_tool", "add_request_handler",
                "set_request_handler", "tool", "resource", "prompt", "registerTool",
            }:
                return False
    return True


def _js_client_only(text: str) -> bool:
    """An MCP client module without server or tool declarations is not a tool handler."""
    client = re.compile(r"""['"]@modelcontextprotocol/(?:client(?:/[^'"]*)?|sdk/client/[^'"]*)['"]""")
    if not client.search(text):
        return False
    rest = client.sub("", text)
    if re.search(
        r"\b(?:registerTool|registerResource|registerPrompt|addTool|add_tool|setRequestHandler|"
        r"CallToolRequestSchema|ListToolsRequestSchema|McpServer)\b|"
        r"\b(?:server|mcp)\.(?:tool|resource|prompt)\s*\(|/server(?:/|['\"])",
        rest,
    ):
        return False
    # Importing the FastMCP class alone is ambiguous; retain those files unless
    # the only SDK import is a client and no server is constructed.
    rest = re.sub(r"\bFastMCP\b", "", rest)
    if re.search(r"\bnew\s+FastMCP\b|\bFastMCP\s*\(", text):
        return False
    return not _MCP_TOOL_MARKER_RE.search(rest)


class _PythonArguments:
    """Recognize Python arguments that cannot be interpreted as command options."""

    def __init__(self, text: str):
        self.ok = False
        self.values: dict[str, ast.AST] = {}
        self.calls: list[ast.Call] = []
        try:
            tree = _parse_python_source(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return
        writes: dict[str, int] = {}
        assigned: dict[str, ast.AST] = {}
        for n in ast.walk(tree):
            names: list[str] = []
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                names = [n.id]
            elif isinstance(n, ast.arg):
                names = [n.arg]
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                names = [(a.asname or a.name).split(".")[0] for a in n.names]
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [n.name]
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                names = list(n.names)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                names = [n.name]
            for name in names:
                writes[name] = writes.get(name, 0) + 1
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                assigned[n.targets[0].id] = n.value
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                assigned[n.target.id] = n.value
            elif isinstance(n, ast.Call):
                self.calls.append(n)
        self.values = {k: v for k, v in assigned.items() if writes.get(k) == 1}
        self.writes = writes
        self.ok = True

    def safe(self, n: ast.AST, seen: frozenset[str] = frozenset()) -> bool:
        if len(seen) > 12:
            return False
        if isinstance(n, ast.Constant):
            return isinstance(n.value, str) and bool(n.value) and not n.value.startswith("-")
        if isinstance(n, ast.JoinedStr):
            return bool(n.values) and isinstance(n.values[0], ast.Constant) and self.safe(n.values[0], seen)
        if isinstance(n, ast.Name):
            if n.id in seen or n.id not in self.values:
                return False
            return self.safe(self.values[n.id], seen | {n.id})
        if isinstance(n, ast.BinOp):
            if isinstance(n.op, ast.Add):
                return self.safe(n.left, seen)
            if isinstance(n.op, ast.Div):
                # An absolute pathlib base remains absolute unless the right side is absolute.
                return self.absolute(n.left, seen) and (
                    self.absolute(n.right, seen) or self.safe(n.right, seen)
                )
        if isinstance(n, ast.Call):
            fn = ast.unparse(n.func)
            if fn in ("str", "os.fspath", "pathlib.Path", "Path") and len(n.args) == 1 and not n.keywords:
                return self.safe(n.args[0], seen)
            if fn in ("textwrap.dedent", "dedent") and len(n.args) == 1 and not n.keywords:
                arg = n.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    value = arg.value.lstrip()
                    return bool(value) and not value.startswith("-")
                return self.safe(arg, seen)
            if self.absolute(n, seen):
                return True
            if isinstance(n.func, ast.Attribute) and fn.rsplit(".", 1)[-1] in ("resolve", "absolute"):
                return False
        return False

    def absolute(self, n: ast.AST, seen: frozenset[str] = frozenset()) -> bool:
        if len(seen) > 12:
            return False
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", n.value))
        if isinstance(n, ast.Name):
            return n.id not in seen and n.id in self.values and self.absolute(self.values[n.id], seen | {n.id})
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):
            return self.absolute(n.left, seen)
        if isinstance(n, ast.Call):
            fn = ast.unparse(n.func)
            if fn in ("tempfile.mkdtemp", "tempfile.gettempdir"):
                return True
            if fn in ("Path", "pathlib.Path", "str", "os.fspath") and len(n.args) == 1:
                return self.absolute(n.args[0], seen)
            if isinstance(n.func, ast.Attribute) and n.func.attr in ("resolve", "absolute") and not n.args:
                base = n.func.value
                if isinstance(base, ast.Call) and ast.unparse(base.func) in ("Path", "pathlib.Path") and base.args:
                    return True
                return self.absolute(base, seen)
        return False

    def dynamic(self, lineno: int, elems: list[str], dynamic: list[str]) -> list[str]:
        if not self.ok:
            return dynamic
        candidates = [
            c for c in self.calls
            if c.lineno == lineno and ast.unparse(c.func) in {
                "subprocess.run", "subprocess.Popen", "subprocess.check_output",
                "subprocess.check_call", "subprocess.call",
            }
        ]
        if len(candidates) != 1 or not candidates[0].args:
            return dynamic
        argv = candidates[0].args[0]
        if not isinstance(argv, (ast.List, ast.Tuple)) or len(argv.elts) != len(elems):
            return dynamic
        exe = argv.elts[0]
        exe_name = ast.unparse(exe)
        is_python = exe_name == "sys.executable" or (
            isinstance(exe, ast.Constant) and isinstance(exe.value, str)
            and bool(re.fullmatch(r"(?:.*[/\\])?python(?:[0-9]+(?:\.[0-9]+)*)?(?:\.exe)?", exe.value))
        )
        remaining: list[str] = []
        removed: set[int] = set()
        for i, node in enumerate(argv.elts[1:], 1):
            # Python consumes the argument immediately following -c as source code.
            previous = argv.elts[i - 1]
            interpreter_code = (
                is_python and isinstance(previous, ast.Constant) and previous.value == "-c"
                and not isinstance(node, ast.Starred)
                and all(isinstance(x, ast.Constant) for x in argv.elts[1:i])
            )
            if interpreter_code or self.safe(node):
                removed.add(i)
        for i, el in enumerate(elems[1:], 1):
            if el == "--":
                break
            lit = _literal(el)
            if lit == "--":
                break
            if not _is_static_literal(el) and i not in removed:
                remaining.append(el.strip())
        return remaining


def _js_non_option_argument(code: str, expr: str) -> bool:
    expr = expr.strip()
    bt = chr(96)
    if re.fullmatch(
        r"""fileURLToPath\s*\(\s*new\s+URL\s*\(\s*(['"])[^'"]*\1\s*,\s*import\.meta\.url\s*\)\s*\)""",
        expr,
    ):
        return True
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        values = re.findall(r"\bconst\s+" + re.escape(expr) + r"\s*=\s*([^;\n]+)", code)
        if len(values) == 1:
            expr = values[0].strip()
        else:
            return False
    if len(expr) >= 3 and expr[0] in ("'", '"', bt):
        q = expr[0]
        # Only a complete literal or a template literal; concatenation is handled
        # when its first operand is a quoted literal followed directly by '+'.
        end = expr.find(q, 1)
        if end > 1:
            prefix = expr[1:end]
            tail = expr[end + 1:].strip()
            if tail and not tail.startswith("+"):
                return False
            if "\\" in prefix:
                return False
            return not prefix.startswith(("-", "$"))
    return False


def _find_spawn_option_injection(code: str, text: str, suffix: str, rel: str) -> list[Finding]:
    """MCP030: Detect dynamic tool input passed to spawn/execFile/subprocess without '--'."""
    findings: list[Finding] = []
    lines = text.splitlines()

    if suffix != ".py":
        for m in _JS_SPAWN_RE.finditer(code):
            open_idx = code.index("(", m.start())
            close_idx = _matching(code, open_idx)
            args = _split_args(code[open_idx + 1 : close_idx])
            if len(args) < 2:
                continue
            argv_expr = args[1].strip()
            if not (argv_expr.startswith("[") and argv_expr.endswith("]")):
                continue
            elems = _split_args(argv_expr[1:-1])
            if not elems:
                continue
            seen_separator = False
            dynamic_elems: list[str] = []
            for el in elems:
                lit = _literal(el)
                if lit == "--":
                    seen_separator = True
                    continue
                if seen_separator:
                    continue
                if not _is_static_literal(el):
                    dynamic_elems.append(el.strip())
            dynamic_elems = [
                el for el in dynamic_elems
                if not _js_fixed_url_prefix(code, el) and not _js_non_option_argument(code, el)
            ]
            if not dynamic_elems:
                continue
            ctx_start = max(0, m.start() - 600)
            ctx = code[ctx_start : close_idx + 80]
            if _OPTION_GUARD_RE.search(ctx):
                continue
            lineno = _line_of(code, m.start())
            snippet = lines[lineno - 1].strip()[:240] if 0 < lineno <= len(lines) else ""
            findings.append(
                make_finding(
                    "MCP030",
                    rel,
                    f"MCP tool passes dynamic argument ({dynamic_elems[0][:60]}) to subprocess argv without a '--' end-of-options separator.",
                    line=lineno,
                    evidence=snippet,
                    severity=Severity.HIGH,
                )
            )
    else:
        python_args = _PythonArguments(text) if _PY_SUBPROCESS_RE.search(code) else None
        for m in _PY_SUBPROCESS_RE.finditer(code):
            open_idx = code.index("(", m.start())
            close_idx = _matching(code, open_idx)
            args = _split_args(code[open_idx + 1 : close_idx])
            if not args:
                continue
            argv_expr = args[0].strip()
            if not (argv_expr.startswith("[") and argv_expr.endswith("]")):
                continue
            elems = _split_args(argv_expr[1:-1])
            if len(elems) < 2:
                continue
            seen_separator = False
            dynamic_elems = []
            for el in elems[1:]:
                lit = _literal(el)
                if lit == "--":
                    seen_separator = True
                    continue
                if seen_separator:
                    continue
                if not _is_static_literal(el):
                    dynamic_elems.append(el.strip())
            if dynamic_elems and python_args is not None:
                dynamic_elems = python_args.dynamic(_line_of(code, m.start()), elems, dynamic_elems)
            if not dynamic_elems:
                continue
            ctx_start = max(0, m.start() - 600)
            ctx = code[ctx_start : close_idx + 80]
            if _OPTION_GUARD_RE.search(ctx):
                continue
            lineno = _line_of(code, m.start())
            snippet = lines[lineno - 1].strip()[:240] if 0 < lineno <= len(lines) else ""
            findings.append(
                make_finding(
                    "MCP030",
                    rel,
                    f"MCP tool passes dynamic argument ({dynamic_elems[0][:60]}) to subprocess argv without a '--' end-of-options separator.",
                    line=lineno,
                    evidence=snippet,
                    severity=Severity.HIGH,
                )
            )

    return findings


def _find_file_write_path_traversal(code: str, text: str, suffix: str, rel: str) -> list[Finding]:
    """MCP031: Detect MCP tool file-write path traversal via unguarded path.join / os.path.join."""
    findings: list[Finding] = []
    lines = text.splitlines()

    if suffix != ".py":
        for m in _JS_PATH_JOIN_RE.finditer(code):
            open_idx = code.index("(", m.start())
            close_idx = _matching(code, open_idx)
            args = _split_args(code[open_idx + 1 : close_idx])
            if len(args) < 2:
                continue
            dyn_segs = [a.strip() for a in args[1:] if not _is_static_literal(a) and not _generated_path_segment(code, a)]
            if not dyn_segs:
                continue
            if all(re.search(r"\bbasename\s*\(|\.replace\s*\(\s*/\[\^a-zA-Z0-9", seg) for seg in dyn_segs):
                continue
            win_start = max(0, m.start() - 500)
            win_end = min(len(code), close_idx + 1200)
            window = code[win_start:win_end]
            if not _JS_WRITE_SINK_RE.search(window):
                continue
            if _JS_PATH_GUARD_RE.search(window):
                continue
            lineno = _line_of(code, m.start())
            snippet = lines[lineno - 1].strip()[:240] if 0 < lineno <= len(lines) else ""
            findings.append(
                make_finding(
                    "MCP031",
                    rel,
                    f"MCP tool joins dynamic path segment ({dyn_segs[0][:60]}) and writes to disk without basename sanitization or resolved-path containment.",
                    line=lineno,
                    evidence=snippet,
                    severity=Severity.HIGH,
                )
            )
            break
    else:
        for m in _PY_PATH_JOIN_RE.finditer(code):
            if m.group(0).startswith("os.path.join"):
                open_idx = code.index("(", m.start())
                close_idx = _matching(code, open_idx)
                args = _split_args(code[open_idx + 1 : close_idx])
                if len(args) < 2:
                    continue
                dyn_segs = [a.strip() for a in args[1:] if not _is_static_literal(a) and not _generated_path_segment(code, a)]
                if not dyn_segs:
                    continue
                if all("basename(" in seg for seg in dyn_segs):
                    continue
                seg_label = dyn_segs[0][:60]
                end_pos = close_idx
            else:
                seg_label = (m.group(1) or "filename")[:60]
                end_pos = m.end()
            win_start = max(0, m.start() - 500)
            win_end = min(len(code), end_pos + 1200)
            window = code[win_start:win_end]
            if not _PY_WRITE_SINK_RE.search(window):
                continue
            if _PY_PATH_GUARD_RE.search(window):
                continue
            lineno = _line_of(code, m.start())
            snippet = lines[lineno - 1].strip()[:240] if 0 < lineno <= len(lines) else ""
            findings.append(
                make_finding(
                    "MCP031",
                    rel,
                    f"MCP tool joins dynamic path segment ({seg_label}) and writes to disk without basename sanitization or resolved-path containment.",
                    line=lineno,
                    evidence=snippet,
                    severity=Severity.HIGH,
                )
            )
            break

    return findings


def _mentions_only_mcp_packages(text: str) -> bool:
    """A maintenance script may list SDK package names without defining an MCP server."""
    if re.search(
        r"""(?:import|from|require\s*\(|import\s*\()\s*[^\n;]{0,120}(?:@modelcontextprotocol/|modelcontextprotocol)"""
        r"""|\b(?:McpServer|FastMCP|CallToolRequestSchema|registerTool)\b|\b(?:server|mcp)\.tool\s*\(|mcp\.server""",
        text,
    ):
        return False
    matches = list(_MCP_TOOL_MARKER_RE.finditer(text))
    return bool(matches) and all(
        "modelcontextprotocol" in m.group(0).lower() for m in matches
    )


def analyze_source(path: Path, text: str, rel: str) -> list[Finding]:
    suffix = path.suffix.lower()
    if not _MCP_TOOL_MARKER_RE.search(text):
        return []
    code = _strip_comments(text, suffix)
    findings: list[Finding] = []

    if _MCP_MARKER_RE.search(text) and _HTTP_TRANSPORT_RE.search(text):
        hits = find_all_interface_binds(code, suffix)
        if hits:
            auth = _has_required_auth(code)
            host_check = bool(_HOST_ORIGIN_CHECK_RE.search(code))
            if not (auth and host_check):
                offset, label = hits[0]
                line = _line_of(code, offset)
                gaps: list[str] = []
                if not auth:
                    gaps.append("no authentication middleware detected")
                if not host_check:
                    gaps.append("no Host/Origin validation detected")
                msg = (
                    f"HTTP MCP server listens on {label} with {' and '.join(gaps)}; "
                    "bind 127.0.0.1 or require auth and Host/Origin checks."
                )
                lines = text.splitlines()
                snippet = lines[line - 1].strip()[:240] if 0 < line <= len(lines) else ""
                findings.append(
                    make_finding(
                        RULE_ID,
                        rel,
                        msg,
                        line=line,
                        evidence=snippet,
                        severity=Severity.HIGH if not auth else Severity.MEDIUM,
                    )
                )

    if _mentions_only_mcp_packages(text):
        return findings
    if suffix == ".py" and _python_mentions_mcp_only_as_text(text):
        return findings
    if suffix != ".py" and _js_client_only(code):
        return findings
    findings.extend(_find_spawn_option_injection(code, text, suffix, rel))
    findings.extend(_find_file_write_path_traversal(code, text, suffix, rel))
    return findings


def _load_known_bad() -> list[dict]:
    p = Path(__file__).resolve().parent.parent / "data" / "known-bad-mcp-packages.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    pkgs = data.get("packages", [])
    return pkgs if isinstance(pkgs, list) else []


def _dep_specs(manifest: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
        deps = manifest.get(key)
        if isinstance(deps, dict):
            for k, v in deps.items():
                if isinstance(v, str):
                    out[str(k)] = v
    return out


def _package_ships_affected_build(pkg_dir: Path) -> bool:
    """The fixed source kept version 1.2.4, so a version match alone is not enough.

    Report the package only when its built output (or, without a build, its source)
    still defaults the listen host to every interface.
    """
    dist = pkg_dir / "dist"
    files: list[Path] = []
    if dist.is_dir():
        files = [p for p in dist.rglob("*") if p.suffix.lower() in {".js", ".mjs", ".cjs"}]
    if not files:
        src = pkg_dir / "src"
        base = src if src.is_dir() else pkg_dir
        files = [p for p in base.rglob("*") if p.suffix.lower() in {".ts", ".js", ".mjs", ".cjs"} and "test" not in p.name.lower()]
    pat = re.compile(r"\bhost\s*\|\|\s*['\"\x60](?:::|0\\.0\\.0\\.0)['\"\x60]")
    for f in files[:500]:
        text = safe_read_text(f)
        if text and pat.search(text):
            return True
    return False


def _scan_manifests(target: Path) -> list[Finding]:
    known = _load_known_bad()
    if not known:
        return []
    findings: list[Finding] = []
    root = target if target.is_dir() else target.parent
    candidates: list[Path] = []
    if target.is_file():
        if target.name == "package.json":
            candidates.append(target)
    else:
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = sorted(
                d for d in dirnames if d not in _SKIP_DIRS and d.lower() not in FIXTURE_DIR_NAMES
            )
            if "package.json" in filenames:
                candidates.append(Path(dirpath) / "package.json")
    for pj in candidates:
        try:
            relparts = [p.lower() for p in pj.relative_to(root).parts[:-1]]
        except ValueError:
            relparts = []
        if any(p in _TEST_DIRS or p in FIXTURE_DIR_NAMES for p in relparts):
            continue
        text = safe_read_text(pj)
        if not text:
            continue
        try:
            manifest = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(manifest, dict):
            continue
        try:
            rel = str(pj.relative_to(root))
        except ValueError:
            rel = pj.name
        for entry in known:
            name = entry["name"]
            versions = set(entry["versions"])
            title = entry.get("title", "")
            adv = entry.get("advisory", "")
            if (
                manifest.get("name") == name
                and str(manifest.get("version")) in versions
                and _package_ships_affected_build(pj.parent)
            ):
                ver = str(manifest.get("version"))
                findings.append(
                    make_finding(
                        "MCP025",
                        rel,
                        f"Package {name}@{ver} is affected by {adv}: {title}.",
                        line=_line_of(text, max(text.find('"version"'), 0)),
                        evidence=f"{name}@{ver}",
                        severity=Severity.CRITICAL,
                    )
                )
            spec = _dep_specs(manifest).get(name)
            if spec is not None:
                pinned = spec.strip()
                if pinned.startswith("=") and not pinned.startswith("=="):
                    pinned = pinned[1:].strip()
                if pinned in versions:
                    findings.append(
                        make_finding(
                            "MCP025",
                            rel,
                            f"Dependency {name}@{pinned} is affected by {adv}: {title}.",
                            line=_line_of(text, max(text.find(f'"{name}"'), 0)),
                            evidence=f'"{name}": "{spec}"',
                            severity=Severity.CRITICAL,
                        )
                    )
    return findings


def scan_mcp_bind(target: str | Path) -> tuple[list[Finding], int]:
    root = Path(target)
    if not root.exists():
        return [], 0
    findings: list[Finding] = []
    scanned = 0
    base = root if root.is_dir() else root.parent
    for path in _iter_sources(root):
        if root.is_dir() and _is_skipped_path(path, root):
            continue
        if path.name.endswith(".d.ts"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        lines = text.splitlines()
        if lines and max(len(l) for l in lines) > 5000:
            continue
        scanned += 1
        try:
            rel = str(path.relative_to(base))
        except ValueError:
            rel = path.name
        source_findings = analyze_source(path, text, rel)
        if path.suffix.lower() == ".py" and any(f.rule_id == RULE_ID for f in source_findings):
            from remmap.scanners.mcp_asgi import mounted_asgi_authentication

            try:
                protection = mounted_asgi_authentication(path, root)
            except (ValueError, RecursionError, OSError):
                protection = None
            if protection:
                updated: list[Finding] = []
                for f in source_findings:
                    if f.rule_id != RULE_ID:
                        updated.append(f)
                        continue
                    if protection == "bearer" or _HOST_ORIGIN_CHECK_RE.search(_strip_comments(text, ".py")):
                        continue
                    f.message = re.sub(
                        r" with no authentication middleware detected(?: and )?",
                        " with ",
                        f.message,
                        count=1,
                    )
                    f.severity = Severity.MEDIUM
                    updated.append(f)
                source_findings = updated
        findings.extend(source_findings)
    findings.extend(_scan_manifests(root))
    return findings, scanned


def append_mcp_bind_findings(result, target: str | Path) -> None:
    """Add MCP029 and verified known-affected package findings to a scan result."""
    from remmap.scanners.common import deduplicate_findings

    findings, scanned = scan_mcp_bind(target)
    if findings:
        result.findings.extend(findings)
        result.findings = deduplicate_findings(result.findings)
    if scanned and "mcp" not in result.scanners_run:
        result.scanners_run.append("mcp")
