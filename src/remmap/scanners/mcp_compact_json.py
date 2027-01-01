"""Detect indentation overhead in JSON returned directly by MCP tools (OPT027)."""
from __future__ import annotations

import ast
import re

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.mcp_migration_supply import JS, end_of, lex_js, line
from remmap.scanners.scan_cache import parse_python, walk_python

_CONTEXT = re.compile(r"@modelcontextprotocol/|\bfastmcp\b|\bmcp\.server\b|\bfrom\s+mcp\b|\bimport\s+mcp\b|\bmcp\.types\b|\bmcpserver\b", re.I)


def _finding(rel: str, ln: int) -> Finding:
    return make_finding(
        "OPT027", rel,
        "MCP text content serializes JSON with added whitespace; compact JSON preserves the same data with fewer context tokens.",
        line=ln, evidence="indented JSON serialization in MCP text content",
    )


def _split(code: str, mask: str, start: int, end: int) -> list[tuple[int, int]]:
    result = []
    a = start
    i = start
    while i < end:
        c = mask[i]
        if c in "([{":
            i = end_of(mask, i)
        elif c == ",":
            result.append((a, i))
            a = i + 1
        i += 1
    result.append((a, end))
    return result


def _js(rel: str, text: str) -> list[Finding]:
    code, mask = lex_js(text)
    enclosing: dict[int, int] = {}
    # Track the nearest object enclosing each direct text property.
    brace_stack: list[tuple[str, int]] = []
    text_props = list(re.finditer(r"""(?:(?<![\w$.])text\b|["']text["'])\s*:""", code))
    wanted = {m.end(): m.start() for m in text_props}

    for i, c in enumerate(mask):
        if i in wanted:
            if brace_stack and brace_stack[-1][0] == "{":
                enclosing[i] = brace_stack[-1][1]
        if c in "([{":
            brace_stack.append((c, i))
        elif c in ")]}":
            if brace_stack:
                brace_stack.pop()

    assignments: dict[str, list[tuple[int, int]]] = {}
    from remmap.scanners.mcp_migration_supply import _statement_end
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*", mask):
        assignments.setdefault(m.group(1), []).append((m.end(), _statement_end(mask, m.end())))

    out: list[Finding] = []
    for endprop, beginprop in wanted.items():
        if mask[beginprop] == " " or endprop not in enclosing:
            continue
        obj = enclosing[endprop]
        obj_end = end_of(mask, obj)
        props = _split(code, mask, obj + 1, obj_end)
        direct = [code[a:b].strip() for a, b in props]
        if not any(re.fullmatch(r"""["']?type["']?\s*:\s*["']text["']""", p) for p in direct):
            continue
        value = ""
        value_mask = ""
        for a, b in props:
            if a <= beginprop < b or (a <= endprop <= b and beginprop < endprop and code[a:beginprop].strip() == ""):
                colon = code.find(":", beginprop, b)
                value = code[colon + 1:b]
                value_mask = mask[colon + 1:b]
                break
        value, value_mask = value.strip(), value_mask.strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", value):
            defs = assignments.get(value, [])
            if len(defs) != 1:
                continue
            a, b = defs[0]
            value, value_mask = code[a:b].strip(), mask[a:b].strip()
        call = re.match(r"JSON\s*\.\s*stringify\s*\(", value_mask)
        if not call:
            continue
        op = call.end() - 1
        cp = end_of(value_mask, op)
        if cp != len(value) - 1:
            continue
        args = [value[a:b].strip() for a, b in _split(value, value_mask, op + 1, cp)]
        if len(args) == 3 and re.fullmatch(r"""(?:[1-9][0-9]?|["'](?: +|\\t+|\t+)["'])""", args[2]):
            out.append(_finding(rel, line(code, beginprop)))
    return sorted(out, key=lambda f: f.line)


def _py(rel: str, text: str) -> list[Finding]:
    tree = parse_python(text)
    json_names = {"json.dumps"}
    text_names = {"TextContent"}
    for n in walk_python(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "json":
                    json_names.add((a.asname or "json") + ".dumps")
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                if n.module == "json" and a.name == "dumps":
                    json_names.add(a.asname or a.name)
                if a.name == "TextContent" and n.module and ("mcp" in n.module):
                    text_names.add(a.asname or a.name)

    def chain(n: ast.AST) -> str:
        if isinstance(n, ast.Name):
            return n.id
        if isinstance(n, ast.Attribute):
            return chain(n.value) + "." + n.attr
        return ""

    def pretty(n: ast.AST | None) -> bool:
        if not isinstance(n, ast.Call) or chain(n.func) not in json_names:
            return False
        indent = next((k.value for k in n.keywords if k.arg == "indent"), None)
        if indent is None and len(n.args) >= 4:
            indent = n.args[3]
        return isinstance(indent, ast.Constant) and (
            (type(indent.value) is int and indent.value > 0)
            or (isinstance(indent.value, str) and bool(indent.value) and not indent.value.strip())
        )

    out: list[Finding] = []
    scopes = [tree] + [n for n in walk_python(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope in scopes:
        nodes: list[ast.AST] = []

        def collect(n: ast.AST) -> None:
            for ch in ast.iter_child_nodes(n):
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                nodes.append(ch)
                collect(ch)

        collect(scope)
        defs: dict[str, list[ast.AST]] = {}
        for n in nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        defs.setdefault(t.id, []).append(n.value)
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign)) and isinstance(n.target, ast.Name):
                defs.setdefault(n.target.id, []).append(n)

        def check(n: ast.AST | None) -> bool:
            if isinstance(n, ast.Name):
                values = defs.get(n.id, [])
                return len(values) == 1 and pretty(values[0])
            return pretty(n)

        for n in nodes:
            value = None
            if isinstance(n, ast.Call):
                name = chain(n.func)
                if name in text_names or name in {"types.TextContent", "mcp.types.TextContent"}:
                    value = next((k.value for k in n.keywords if k.arg == "text"), None)
            elif isinstance(n, ast.Dict):
                d = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                typ = d.get("type")
                if isinstance(typ, ast.Constant) and typ.value == "text":
                    value = d.get("text")
            if check(value):
                out.append(_finding(rel, getattr(n, "lineno", 1)))
    return sorted(out, key=lambda f: f.line)


def scan_mcp_compact_json(rel: str, text: str, suffix: str) -> list[Finding]:
    if suffix != ".py" and suffix not in JS:
        return []
    if ("JSON" not in text and "dumps" not in text) or not _CONTEXT.search(text):
        return []
    try:
        return _py(rel, text) if suffix == ".py" else _js(rel, text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, TypeError):
        return []
