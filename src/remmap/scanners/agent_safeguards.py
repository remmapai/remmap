"""Agent checkpoint and approval settings (MCP040/MCP041), and repeated request tools (OPT026)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from remmap._python_parse import literal_source as _literal_python_source
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text
from remmap.scanners.agent_data_boundary import _SKIP, _TEST_NAME, _Scope, _chain, _scopes
from remmap.scanners.scan_cache import parse_python, walk_python

_JS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_APPROVAL_SERVERS = {"MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp"}


def _imports(tree: ast.AST) -> dict[str, str]:
    names: dict[str, str] = {}
    for n in walk_python(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    names[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    names[top] = top
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                if a.name != "*":
                    names[a.asname or a.name] = n.module + "." + a.name
    return names


def _resolved(call: ast.Call, imports: dict[str, str]) -> str:
    chain = _chain(call.func)
    head, sep, tail = chain.partition(".")
    if head not in imports:
        return ""
    return imports[head] + (sep + tail if sep else "")


def _options(call: ast.Call, scope: _Scope) -> dict[str, ast.AST]:
    out: dict[str, ast.AST] = {}
    for kw in call.keywords:
        if kw.arg:
            out[kw.arg] = scope.resolve(kw.value)
        else:
            value = scope.resolve(kw.value)
            if isinstance(value, ast.Dict):
                for k, v in zip(value.keys, value.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        out[k.value] = scope.resolve(v)
    return out


def scan_agent_safeguards(rel: str, text: str, suffix: str) -> list[Finding]:
    try:
        if suffix == ".py":
            if not any(x in text for x in (
                "pickle_fallback", "allowed_json_modules", "bypassPermissions",
                "require_approval",
            )):
                return []
            tree = parse_python(text)
            imports = _imports(tree)
            out: dict[tuple[str, int], Finding] = {}
            for _, nodes in _scopes(tree):
                scope = _Scope(nodes)
                for call in nodes:
                    if not isinstance(call, ast.Call):
                        continue
                    name = _resolved(call, imports)
                    if not name:
                        continue
                    leaf = name.rsplit(".", 1)[-1]
                    opts = _options(call, scope)
                    if name.startswith("langgraph.") and leaf == "JsonPlusSerializer":
                        enabled = [
                            key for key in ("pickle_fallback", "allowed_json_modules")
                            if isinstance(opts.get(key), ast.Constant) and opts[key].value is True
                        ]
                        if enabled:
                            detail = ", ".join(key + "=True" for key in enabled)
                            out[("MCP040", call.lineno)] = make_finding(
                                "MCP040", rel,
                                "LangGraph checkpoint serializer enables unrestricted deserialization; "
                                "modified checkpoint data can instantiate unsafe objects.",
                                line=call.lineno, evidence=detail,
                            )
                    bypass = False
                    detail = ""
                    if name == "claude_agent_sdk.ClaudeAgentOptions" or (
                        name.startswith("claude_agent_sdk.") and leaf == "ClaudeAgentOptions"
                    ):
                        value = opts.get("permission_mode")
                        bypass = isinstance(value, ast.Constant) and value.value == "bypassPermissions"
                        detail = "permission_mode=bypassPermissions"
                    elif name.startswith("agents.") and leaf in _APPROVAL_SERVERS:
                        value = opts.get("require_approval")
                        bypass = isinstance(value, ast.Constant) and (
                            value.value == "never" or value.value is False
                        )
                        detail = "require_approval=never"
                    if bypass:
                        out[("MCP041", call.lineno)] = make_finding(
                            "MCP041", rel,
                            "Agent configuration disables approval for every tool call, including tools that change data or execute actions.",
                            line=call.lineno, evidence=detail,
                        )
            return [out[k] for k in sorted(out, key=lambda x: (x[1], x[0]))]
        if suffix in _JS and "bypassPermissions" in text and re.search(
            r"""['"]@anthropic-ai/claude(?:-code|-agent)-sdk['"]|['"]@anthropic-ai/claude-agent-sdk/""", text
        ):
            from remmap.scanners.mcp_bind import _strip_comments
            code = _strip_comments(text, ".js")
            # Mask string contents while retaining line structure, then inspect
            # property syntax in executable object literals.
            out_js: list[Finding] = []
            pattern = re.compile(
                r"""(?:^|[{,\s])(?:permissionMode|["']permissionMode["'])\s*:\s*["']bypassPermissions["']\s*(?=[,}\n]|$)"""
            )
            positions = _js_code_positions(code)
            for m in pattern.finditer(code):
                start = m.start()
                while start < m.end() and code[start] in "{, \t\r\n":
                    start += 1
                if start >= len(code) or not positions[start]:
                    continue
                line = code.count("\n", 0, start) + 1
                out_js.append(make_finding(
                    "MCP041", rel,
                    "Agent configuration disables approval for every tool call, including tools that change data or execute actions.",
                    line=line, evidence="permissionMode=bypassPermissions",
                ))
            return out_js
    except (SyntaxError, ValueError, RecursionError, MemoryError, TypeError):
        return []
    return []


def _js_code_positions(code: str) -> list[bool]:
    """Mark characters outside string literals."""
    out = [True] * len(code)
    quote = ""
    i = 0
    while i < len(code):
        c = code[i]
        if quote:
            out[i] = False
            if c == "\\" and i + 1 < len(code):
                out[i + 1] = False
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"\x60":
            quote = c
        i += 1
    return out


def append_agent_safeguards(result, target: str | Path) -> None:
    root = Path(target)
    paths = [root] if root.is_file() else iter_files(root)
    for path in paths:
        suffix = path.suffix.lower()
        if suffix != ".py" and suffix not in _JS:
            continue
        if path.is_symlink() or path.name.endswith(".d.ts"):
            continue
        if root.is_dir():
            parts = path.relative_to(root).parts
            if any(p.lower() in _SKIP for p in parts[:-1]) or _TEST_NAME.search(path.name):
                continue
        text = safe_read_text(path)
        if text:
            result.findings.extend(scan_agent_safeguards(rel_target(path, root), text, suffix))


def _tool_definition(value) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("type") == "function" and isinstance(value.get("function"), dict):
        return isinstance(value["function"].get("name"), str) and bool(value["function"]["name"])
    return isinstance(value.get("name"), str) and bool(value["name"]) and any(
        k in value for k in ("parameters", "input_schema", "description")
    )


def _tool_finding(rel: str, line: int, tools: list) -> Finding | None:
    seen: set[str] = set()
    duplicates = 0
    chars = 0
    for tool in tools:
        if not _tool_definition(tool):
            continue
        encoded = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if encoded in seen:
            duplicates += 1
            chars += len(encoded)
        else:
            seen.add(encoded)
    if not duplicates:
        return None
    from remmap.scanners.optimization import _opt_metadata
    msg = f"LLM request sends {duplicates} duplicate tool definition(s); send each identical tool definition once."
    return make_finding(
        "OPT026", rel, msg, line=line, evidence=f"duplicate tool definitions: {duplicates}",
        metadata=_opt_metadata("context-bloat", max(1, (chars + 3) // 4)),
    )


def _python_tool_list(value: ast.AST | None, scope: _Scope) -> list:
    if value is None:
        return []
    value = scope.resolve(value)
    if not isinstance(value, (ast.List, ast.Tuple)):
        return []
    tools = []
    for item in value.elts:
        try:
            tools.append(_literal_python_source(scope.resolve(item)))
        except (ValueError, TypeError, SyntaxError, RecursionError):
            continue
    return tools


def _js_literal(value: str):
    """Parse a small, static JavaScript object or array without evaluating code."""
    token_re = re.compile(
        r"""\s*(?:("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(-?\d+(?:\.\d+)?)|([A-Za-z_$][\w$]*)|([\[\]{}:,]))"""
    )
    tokens: list[tuple[str, str]] = []
    pos = 0
    value = value.strip()
    while pos < len(value):
        m = token_re.match(value, pos)
        if not m:
            raise ValueError("nonliteral value")
        pos = m.end()
        if m.group(1) is not None:
            s = m.group(1)
            tokens.append(("string", json.loads(s) if s[0] == '"' else _literal_python_source(s)))
        elif m.group(2) is not None:
            tokens.append(("number", m.group(2)))
        elif m.group(3) is not None:
            tokens.append(("name", m.group(3)))
        else:
            tokens.append(("punct", m.group(4)))
    idx = 0

    def peek():
        return tokens[idx] if idx < len(tokens) else ("", "")

    def take():
        nonlocal idx
        t = peek()
        if t == ("", ""):
            raise ValueError("unexpected end")
        idx += 1
        return t

    def parse(depth=0):
        if depth > 30:
            raise ValueError("too deeply nested")
        kind, val = take()
        if kind == "string":
            return val
        if kind == "number":
            return json.loads(val)
        if (kind, val) == ("punct", "["):
            arr = []
            while peek() != ("punct", "]"):
                arr.append(parse(depth + 1))
                if peek() == ("punct", ","):
                    take()
                elif peek() != ("punct", "]"):
                    raise ValueError("expected array separator")
            take()
            return arr
        if (kind, val) == ("punct", "{"):
            obj = {}
            while peek() != ("punct", "}"):
                kkind, key = take()
                if kkind not in ("string", "name") or key in obj:
                    raise ValueError("invalid or repeated key")
                if take() != ("punct", ":"):
                    raise ValueError("expected key separator")
                obj[key] = parse(depth + 1)
                if peek() == ("punct", ","):
                    take()
                elif peek() != ("punct", "}"):
                    raise ValueError("expected object separator")
            take()
            return obj
        if kind == "name" and val in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[val]
        raise ValueError("nonliteral value")

    result = parse()
    if idx != len(tokens):
        raise ValueError("trailing tokens")
    return result


_JS_REQUEST = re.compile(
    r"(?<![\w$.])(?:(?:[\w$]+\.)+(?:chat\.completions\.create|responses\.create|messages\.create|messages\.stream|bindTools))"
    r"\s*\("
)


def scan_duplicate_request_tools(rel: str, text: str, suffix: str) -> list[Finding]:
    if "tools" not in text and "bindTools" not in text:
        return []
    out: list[Finding] = []
    try:
        if suffix == ".py":
            tree = parse_python(text)
            for _, nodes in _scopes(tree):
                scope = _Scope(nodes)
                for call in nodes:
                    if not isinstance(call, ast.Call):
                        continue
                    chain = _chain(call.func)
                    opts = _options(call, scope)
                    value = None
                    if chain.endswith((
                        "chat.completions.create", "responses.create", "messages.create", "messages.stream",
                    )) or chain in {"litellm.completion", "litellm.acompletion"}:
                        value = next((kw.value for kw in call.keywords if kw.arg == "tools"), None)
                        if value is None:
                            value = opts.get("tools")
                    elif chain.endswith(".bind_tools") and call.args:
                        value = call.args[0]
                    if value is None:
                        continue
                    if isinstance(value, ast.Name) and _python_mutated(value.id, tree):
                        continue
                    tools = _python_tool_list(value, scope)
                    if isinstance(value, ast.Name):
                        resolved = scope.resolve(value)
                    else:
                        resolved = value
                    if isinstance(resolved, (ast.List, ast.Tuple)):
                        if any(isinstance(e, ast.Name) and _python_mutated(e.id, tree) for e in resolved.elts):
                            continue
                    f = _tool_finding(rel, call.lineno, tools)
                    if f:
                        out.append(f)
        elif suffix in _JS:
            from remmap.scanners.mcp_bind import _strip_comments
            from remmap.scanners.security_context import close_bracket, split_top, variable_value
            code = _strip_comments(text, ".js")
            positions = _js_code_positions(code)

            def resolve(value: str) -> str:
                value = value.strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", value):
                    esc = re.escape(value)
                    declarations = re.findall(r"\b(?:const|let|var)\s+" + esc + r"\b", code)
                    if len(declarations) != 1 or not re.search(r"\bconst\s+" + esc + r"\b", code):
                        return ""
                    if re.search(r"\b" + esc + r"\s*(?:\[|\.\s*[A-Za-z_$])", code):
                        return ""
                    return variable_value(code, value) or ""
                return value

            for m in _JS_REQUEST.finditer(code):
                if not positions[m.start()]:
                    continue
                body = code[m.end():close_bracket(code, m.end() - 1)]
                args = split_top(body)
                value = ""
                if m.group(0).rstrip().rstrip("(").strip().endswith("bindTools"):
                    value = args[0] if args else ""
                else:
                    obj = resolve(args[0]) if args else ""
                    if not (obj.startswith("{") and obj.endswith("}")):
                        continue
                    props = [p.strip() for p in split_top(obj[1:-1])]
                    if any(p.startswith("...") for p in props):
                        continue
                    for p in props:
                        pm = re.fullmatch(r"""(?:tools|["']tools["'])\s*:\s*(.+)""", p, re.S)
                        if pm:
                            value = pm.group(1).strip()
                        elif p == "tools":
                            value = "tools"
                value = resolve(value)
                if not (value.startswith("[") and value.endswith("]")):
                    continue
                tools = []
                for item in split_top(value[1:-1]):
                    try:
                        tools.append(_js_literal(resolve(item)))
                    except (ValueError, SyntaxError, TypeError, RecursionError):
                        continue
                f = _tool_finding(rel, code.count("\n", 0, m.start()) + 1, tools)
                if f:
                    out.append(f)
    except (SyntaxError, ValueError, RecursionError, MemoryError, TypeError):
        return []
    return sorted(out, key=lambda f: f.line)


def _python_mutated(name: str, tree: ast.AST) -> bool:
    """Skip variables whose list or dictionary contents may have changed."""
    for n in walk_python(tree):
        if isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, (ast.Store, ast.Del)):
            base = n.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name) and base.id == name:
                return True
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == name:
                if n.func.attr in {
                    "append", "extend", "insert", "pop", "remove", "clear", "update",
                    "setdefault", "sort", "reverse", "popitem", "__setitem__", "__delitem__",
                }:
                    return True
        if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == name:
            return True
    return False
