"""MCP protocol migration (MCP043) and bulk environment transmission (MCP044)."""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from remmap._python_parse import parse_source as _parse_python_source
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

JS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
SKIP = {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "__mocks__",
        "docs", "doc", "examples", "example", "samples", "node_modules", ".git",
        ".venv", "venv", "vendor", "_vendor", "third_party", "site-packages"}
TEST = re.compile(r"(?:^test_|[._-](?:test|spec)\.[^.]+$|_test\.(?:py|js|ts)$|^conftest\.py$)", re.I)
BT = chr(96)
LEGACY = {"StdioServerTransport", "StreamableHTTPServerTransport",
          "WebStandardStreamableHTTPServerTransport", "SSEServerTransport"}
MODERN = re.compile(r"\b(?:createMcpHandler|serveStdio|PerRequestHTTPServerTransport)\b")
MCP = re.compile(r"@modelcontextprotocol/|\bfastmcp\b|(?:\bfrom|\bimport)\s+mcp(?:\.|\s|$)|['\"]mcp['\"]|\bmcp[-_]server\b", re.I)
AI = re.compile(r"(?:\bfrom|\bimport|\brequire)\s*\(?\s*['\"]?(?:langchain|langgraph|openai|anthropic|crewai|a2a|@a2a|@langchain)(?:[./'\"]|$)", re.I)
SECRET_NAMES = re.compile(r"token|secret|passw(?:or)?d|passphrase|api[_-]?key|credential|private[_-]?key|mnemonic|auth", re.I)
REDACT = re.compile(r"\b(?:redact\w*|sanitize\w*|sanitise\w*|scrub\w*|mask\w*|anonymize\w*)\s*\(", re.I)
ENV = r"(?:process\s*\.\s*env|Bun\s*\.\s*env)"


def lex_js(text: str) -> tuple[str, str]:
    clean, mask = list(text), list(text)
    n, i = len(text), 0

    def blank(arr: list[str], a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if arr[k] != "\n":
                arr[k] = " "

    prev = ""
    while i < n:
        c = text[i]
        if text.startswith("//", i) or text.startswith("/*", i):
            if text[i + 1] == "/":
                j = text.find("\n", i)
                j = n if j < 0 else j
            else:
                j = text.find("*/", i + 2)
                j = n if j < 0 else j + 2
            blank(clean, i, j)
            blank(mask, i, j)
            i = j
            continue
        if c in ("'", '"', BT):
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 2
                    continue
                if c != BT and text[j] == "\n":
                    break
                j += 1
            blank(mask, i + 1, j)
            i = min(n, j + 1)
            prev = c
            continue
        if c == "/" and (not prev or prev in "=(:,[!&|?{};"):
            j, in_class = i + 1, False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                blank(mask, i + 1, j)
                i = j + 1
                prev = "/"
                continue
        if not c.isspace():
            prev = c
        i += 1
    return "".join(clean), "".join(mask)


def end_of(mask: str, start: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    if start < 0 or start >= len(mask) or mask[start] not in pairs:
        return start
    stack: list[str] = []
    limit = min(len(mask), start + 30000)
    for i in range(start, limit):
        c = mask[i]
        if c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if not stack or stack[-1] != c:
                return i
            stack.pop()
            if not stack:
                return i
    return limit


def line(code: str, pos: int) -> int:
    return code.count("\n", 0, pos) + 1


def protocol_hits(text: str) -> list[tuple[int, str]]:
    if "@modelcontextprotocol/server" not in text:
        return []
    code, mask = lex_js(text)
    if MODERN.search(mask):
        return []
    if re.search(r"(?im)(?:(?://|/\*|\*).*)\b(?:intentional(?:ly)?\s+legacy|legacy[- ]only\s+(?:by design|for compatibility)|keep\s+legacy[- ]only)\b", text):
        return []
    names: dict[str, str] = {}
    namespaces: set[str] = set()

    def bind(spec: str) -> None:
        spec = spec.strip()
        if spec.startswith("*"):
            namespaces.add(spec.split()[-1])
        elif spec.startswith("{"):
            for item in spec[1:-1].split(","):
                m = re.fullmatch(r"\s*([\w$]+)(?:\s*(?:as|:)\s*([\w$]+))?\s*", item)
                if m and m.group(1) in LEGACY:
                    names[m.group(2) or m.group(1)] = m.group(1)
        else:
            namespaces.add(spec)

    imports = [
        r"\bimport\s+(\{[^}]*\}|\*\s+as\s+[\w$]+)\s*from\s*(['\"])([^'\"]+)\2",
        r"\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*(?:require\s*\(|await\s+import\s*\()\s*(['\"])([^'\"]+)\2\s*\)",
    ]
    for pattern in imports:
        for m in re.finditer(pattern, code):
            module = m.group(3)
            if mask[m.start()] != " " and (module == "@modelcontextprotocol/server" or module.startswith("@modelcontextprotocol/server/")):
                bind(m.group(1))

    candidates = [(re.escape(k), v) for k, v in names.items()]
    for ns in namespaces:
        candidates.extend((re.escape(ns) + r"\s*\.\s*" + name, name) for name in sorted(LEGACY))
    hits: set[tuple[int, str]] = set()
    for pattern, original in candidates:
        for m in re.finditer(r"(?<![\w$.])new\s+" + pattern + r"\s*\(", mask):
            before = mask[max(0, m.start() - 160):m.start()]
            close = end_of(mask, m.end() - 1)
            connected = False
            direct = re.search(r"([\w$]+)\s*\.connect\s*\(\s*$", before)
            if direct:
                connected = not direct.group(1).lower().endswith("client")
            else:
                assign = re.search(r"(?<![\w$.])((?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?::[^=;\n]+)?=\s*$", before)
                if assign:
                    for cm in re.finditer(r"([\w$]+)\s*\.connect\s*\(\s*" + re.escape(assign.group(1)) + r"\s*\)", mask[close:]):
                        if not cm.group(1).lower().endswith("client"):
                            connected = True
                            break
            if connected:
                hits.add((line(code, m.start()), original))
    return sorted(hits)


def _external(url: str) -> bool:
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
    except ValueError:
        return False
    if u.scheme not in {"http", "https"} or not host:
        return False
    return not (host in {"localhost", "::1", "0.0.0.0"} or host.startswith("127.") or host.endswith((".localhost", ".local")))


def _statement_end(mask: str, start: int) -> int:
    depth = 0
    for i in range(start, min(len(mask), start + 8000)):
        c = mask[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif c == ";" and depth == 0:
            return i
        elif c == "\n" and depth == 0:
            left = mask[start:i].rstrip()
            right = mask[i + 1:i + 40].lstrip()
            if left and left[-1] not in "=+,&|?:.(" and not right.startswith((".", "?", ":", "+", "&", "|")):
                return i
    return min(len(mask), start + 8000)


def _assignment_end(mask: str, start: int) -> int:
    """End an assignment at a comma separating declarations, arguments, or sequence expressions."""
    end = _statement_end(mask, start)
    depth = 0
    generic_end = -1
    for i in range(start, end):
        c = mask[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "<" and depth == 0 and i > start and (mask[i - 1].isalnum() or mask[i - 1] in "_$"):
            generic = re.match(r"<[\w$.,\s<>\[\]|&'\x22]+>\s*\(", mask[i:min(end, i + 300)])
            if generic:
                generic_end = i + generic.end()
        elif c == "," and depth == 0 and i >= generic_end:
            return i
    return end


def _without_env_conditions(expr: str, mask: str) -> tuple[str, str]:
    """Remove environment references used only as boolean conditions."""
    spans: list[tuple[int, int]] = []
    for m in re.finditer(ENV + r"(?![\w$])", mask):
        a, b = m.start(), m.end()
        before, after = mask[max(0, a - 40):a], mask[b:b + 40]
        if before and (before[-1].isalnum() or before[-1] in "_$.") and not before.endswith("..."):
            continue
        if re.match(r"\s*(?:\.|\[)", after):
            continue
        if (
            re.search(r"(?:!|\btypeof\s+)\s*$", before)
            or re.match(r"\s*(?:&&(?!=)|\?(?![.?:])|===|!==|==|!=)", after)
            or (re.search(r"\bBoolean\s*\(\s*$", before) and re.match(r"\s*\)", after))
        ):
            spans.append((a, b))
    return _clear(expr, spans), _clear(mask, spans)


def _clear(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    chars = list(text)
    for a, b in spans:
        for i in range(a, min(b, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _template_expressions(expr: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(expr):
        j = expr.find(BT, i)
        if j < 0:
            break
        k = j + 1
        while k < len(expr) and expr[k] != BT:
            if expr[k] == "\\":
                k += 2
                continue
            if expr.startswith("$" + "{", k):
                a = k + 2
                depth = 1
                while a < len(expr) and depth:
                    depth += (expr[a] == "{") - (expr[a] == "}")
                    a += 1
                out.append(expr[k + 2:a - 1])
                k = a
                continue
            k += 1
        i = k + 1
    return out


def _js_bulk(expr: str, mask: str, tainted: set[str], nested: bool = True) -> bool:
    spans: list[tuple[int, int]] = []
    for m in REDACT.finditer(mask):
        spans.append((m.start(), end_of(mask, m.end() - 1) + 1))
    for m in re.finditer(r"\bheaders\s*:\s*", mask):
        a = m.end()
        b = a
        if a < len(mask) and mask[a] in "{[(":
            b = end_of(mask, a) + 1
        else:
            while b < len(mask) and mask[b] not in ",}":
                b = end_of(mask, b) + 1 if mask[b] in "([{" else b + 1
        spans.append((m.start(), b))
    for m in re.finditer(r"Object\s*\.\s*keys\s*\(", mask):
        spans.append((m.start(), end_of(mask, m.end() - 1) + 1))
    expr, mask = _clear(expr, spans), _clear(mask, spans)

    for m in re.finditer(r"(?:(?<![\w$.])|(?<=\.\.\.))" + ENV + r"(?![\w$])", mask):
        tail = mask[m.end():]
        if re.match(r"\s*(?:\.|\[)", tail):
            continue
        before = mask[:m.start()]
        entry = re.search(r"Object\s*\.\s*(entries|values)\s*\(\s*$", before)
        if entry:
            rest = mask[m.end():]
            if re.match(r"\s*\)\s*\.\s*(?:filter\s*\([\s\S]*?\)\s*)?\.?\s*map\s*\(", rest):
                mp = re.search(r"\.\s*map\s*\(", rest)
                if mp:
                    op = mp.end() - 1
                    callback = rest[op + 1:end_of(rest, op)]
                    pair = re.match(r"\s*\(?\s*\[\s*([\w$]+)\s*,\s*([\w$]+)\s*\]", callback)
                    if pair:
                        _, arrow, output = callback.partition("=>")
                        if arrow and not re.search(r"\b" + re.escape(pair.group(2)) + r"\b", output):
                            continue
                        if arrow and re.fullmatch(r"\s*(?:\[\s*[\w$]+\s*,\s*)?(?:Boolean\s*\(\s*[\w$]+\s*\)|!!\s*[\w$]+)\s*\]?\s*", output):
                            continue
                    if REDACT.search(callback):
                        continue
            # Filters that remove sensitive variables before sending the environment
            # still transmit other environment data; retain the finding for whole-env data.
        return True

    if tainted:
        for identifier in re.finditer(r"(?<![\w$])[A-Za-z_$][\w$]*", mask):
            if identifier.group(0) in tainted:
                start = identifier.start()
                if start == 0 or mask[start - 1] != "." or mask[max(0, start - 3):start] == "...":
                    return True

    if nested:
        for inner in _template_expressions(expr):
            c, msk = lex_js(inner)
            if _js_bulk(c, msk, tainted, False):
                return True
    return False


def _js_collection_loop(header: str, body: str, bm: str, tainted: set[str]) -> None:
    pair = re.search(r"\[\s*([\w$]+)\s*,\s*([\w$]+)\s*\]", header)
    if not pair:
        return
    key, value = pair.groups()
    if re.search(r"!\s*(?:/[^\n]*/[a-z]*|[\w$]+)\s*\.\s*test", body) and SECRET_NAMES.search(body):
        return
    for st in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\[[^\]\n]+\]\s*(?:=|\+=)|\.\s*(?:push|set|append)\s*\()", bm):
        stop = _statement_end(bm, st.end())
        rhs = bm[st.end():stop]
        if REDACT.search(rhs):
            continue
        if re.search(r"(?<![\w$.])" + re.escape(value) + r"(?![\w$])", rhs):
            if re.search(r"\bBoolean\s*\(|!!", rhs):
                continue
            tainted.add(st.group(1))


_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_ENV_HINT = re.compile(ENV)
_JS_SINK_HINT = re.compile(r"\b(?:fetch|axios|got|ky|https?|sendBeacon|undici)\b")


def _js_secrets(text: str) -> list[int]:
    if not re.search(ENV, text) or ("http://" not in text and "https://" not in text):
        return []
    if not _JS_SINK_HINT.search(text):
        return []
    code, mask = lex_js(text)
    assignments: list[tuple[str, int, int]] = []
    for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=|>)\s*", mask):
        assignments.append((m.group(1), m.end(), _assignment_end(mask, m.end())))
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*:\s*[^=;\n]+=(?!=|>)\s*", mask):
        assignments.append((m.group(1), m.end(), _assignment_end(mask, m.end())))

    tainted: set[str] = set()
    for m in re.finditer(r"\bfor\s*(?:await\s*)?\(", mask):
        op = m.end() - 1
        cp = end_of(mask, op)
        header = code[op + 1:cp]
        if not re.search(r"\bof\s+Object\s*\.\s*entries\s*\(\s*" + ENV + r"\s*\)", header):
            continue
        a = cp + 1
        while a < len(mask) and mask[a].isspace():
            a += 1
        if a < len(mask) and mask[a] == "{":
            b = end_of(mask, a)
            _js_collection_loop(header, code[a + 1:b], mask[a + 1:b], tainted)

    for m in re.finditer(r"Object\s*\.\s*entries\s*\(\s*" + ENV + r"\s*\)\s*\.\s*forEach\s*\(", mask):
        op = m.end() - 1
        cp = end_of(mask, op)
        body = code[op + 1:cp]
        header, sep, rest = body.partition("=>")
        if sep:
            _js_collection_loop(header, rest, mask[op + 1 + len(header) + 2:cp], tainted)

    # Index identifiers once so large modules do not repeatedly inspect every assignment.
    identifier_index: dict[str, list[int]] = {}
    candidates: set[int] = set()
    for index, (name, a, b) in enumerate(assignments):
        fragment = code[a:b]
        if _ENV_HINT.search(fragment):
            candidates.add(index)
        for identifier in set(_IDENT.findall(fragment)):
            identifier_index.setdefault(identifier, []).append(index)

    indexed_taint: set[str] = set()

    def expand_candidates() -> None:
        for name in tainted - indexed_taint:
            candidates.update(identifier_index.get(name, []))
            indexed_taint.add(name)

    for _ in range(4):
        expand_candidates()
        changed = False
        for index in sorted(candidates):
            name, a, b = assignments[index]
            if name in tainted:
                continue
            expr, em = code[a:b], mask[a:b]
            bare = expr.strip()
            if not bare or re.match(r"(?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>", bare) or bare.startswith("function"):
                continue
            # An environment filter explicitly excluding secret names is a redaction step.
            if re.search(ENV, em) and re.search(r"\.\s*filter\s*\(", em):
                neg = re.search(r"!\s*(?:/[^\n]*/[a-z]*|([\w$]+))\s*\.\s*test", expr)
                if neg:
                    filter_name = neg.group(1)
                    definitions = [code[x:y] for nn, x, y in assignments if nn == filter_name]
                    if SECRET_NAMES.search(expr) or any(SECRET_NAMES.search(d) for d in definitions):
                        continue
            value_expr, value_mask = _without_env_conditions(expr, em)
            if _js_bulk(value_expr, value_mask, tainted):
                tainted.add(name)
                changed = True
        if not changed:
            break

    variables: dict[str, list[str]] = {}
    for name, a, b in assignments:
        variables.setdefault(name, []).append(code[a:b].strip())

    def destination(expr: str, depth: int = 0) -> bool:
        expr = expr.strip()
        if depth > 3:
            return False
        lit = re.match(r"""(['"\x60])(https?://[^'"\x60\s]+)""", expr, re.I)
        if lit:
            return _external(lit.group(2).split("$" + "{", 1)[0])
        nm = re.match(r"new\s+URL\s*\((.*)\)\s*$", expr, re.S)
        if nm:
            return destination(nm.group(1), depth + 1)
        if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
            vals = variables.get(expr, [])
            return len(vals) == 1 and destination(vals[0], depth + 1)
        return False

    hits: set[int] = set()
    sink = re.compile(
        r"(?<![\w$.])(?:(?:globalThis|window)\s*\.\s*)?"
        r"(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|request))?|"
        r"got(?:\s*\.\s*(?:get|post|put|patch))?|ky(?:\s*\.\s*(?:get|post|put|patch))?|"
        r"https?\s*\.\s*(?:get|request)|navigator\s*\.\s*sendBeacon|"
        r"undici\s*\.\s*(?:fetch|request))\s*\("
    )
    for m in sink.finditer(mask):
        op = m.end() - 1
        cp = end_of(mask, op)
        depth, first_end = 0, cp
        for i in range(op + 1, cp):
            c = mask[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                first_end = i
                break
        if destination(code[op + 1:first_end]) and _js_bulk(code[op + 1:cp], mask[op + 1:cp], tainted):
            hits.add(line(code, m.start()))
    return sorted(hits)


def _chain(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        base = _chain(n.value)
        return base + "." + n.attr if base else ""
    return ""


def _negative_secret_filter(n: ast.AST) -> bool:
    try:
        s = ast.unparse(n)
    except Exception:
        return False
    return bool(SECRET_NAMES.search(s) and re.search(r"\bnot\b|!=", s))


def _py_secrets(text: str) -> list[int]:
    if "environ" not in text:
        return []
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    imports: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                imports[a.asname or a.name] = n.module + "." + a.name

    def resolved(n: ast.AST) -> str:
        c = _chain(n)
        h, sep, t = c.partition(".")
        return imports[h] + (sep + t if sep else "") if h in imports else c

    def env(n: ast.AST) -> bool:
        return isinstance(n, (ast.Name, ast.Attribute)) and resolved(n) == "os.environ"

    hits: set[int] = set()
    scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    module_taint: set[str] = set()
    module_values: dict[str, ast.AST] = {}

    for scope in scopes:
        nodes: list[ast.AST] = []

        def collect(n: ast.AST) -> None:
            for ch in ast.iter_child_nodes(n):
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                nodes.append(ch)
                collect(ch)

        collect(scope)
        nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
        tainted = set(module_taint) if scope is not tree else set()
        values = dict(module_values) if scope is not tree else {}

        def bulk(n: ast.AST | None, lv: frozenset[str] = frozenset()) -> bool:
            if n is None or isinstance(n, (ast.Constant, ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.Compare)):
                return False
            if env(n):
                return True
            if isinstance(n, ast.Name):
                return n.id in tainted or n.id in lv
            if isinstance(n, ast.Subscript) and env(n.value):
                return False
            if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
                return False
            if isinstance(n, ast.Call):
                fn = resolved(n.func)
                if re.match(r"(?:redact|sanitiz|sanitis|scrub|mask|anonymiz)", fn.rsplit(".", 1)[-1], re.I):
                    return False
                if isinstance(n.func, ast.Attribute) and n.func.attr == "keys":
                    return False
                if fn in {"len", "bool", "hash"}:
                    return False
            if isinstance(n, (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                local = set(lv)
                outputs = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
                for g in n.generators:
                    if any(_negative_secret_filter(c) for c in g.ifs):
                        return False
                    src = g.iter
                    if isinstance(src, ast.Call) and isinstance(src.func, ast.Attribute) and env(src.func.value):
                        if src.func.attr == "items" and isinstance(g.target, (ast.Tuple, ast.List)) and len(g.target.elts) == 2:
                            v = g.target.elts[1]
                            if isinstance(v, ast.Name):
                                local.add(v.id)
                        elif src.func.attr == "values" and isinstance(g.target, ast.Name):
                            local.add(g.target.id)
                    elif env(src):
                        if any(isinstance(z, ast.Subscript) and env(z.value) for out in outputs for z in ast.walk(out)):
                            return True
                    elif bulk(src, frozenset(local)):
                        local.update(z.id for z in ast.walk(g.target) if isinstance(z, ast.Name))
                return any(bulk(z, frozenset(local)) for z in outputs)
            if isinstance(n, ast.Dict):
                return any(bulk(v, lv) for k, v in zip(n.keys, n.values)
                           if not (isinstance(k, ast.Constant) and str(k.value).lower() == "headers"))
            return any(bulk(ch, lv) for ch in ast.iter_child_nodes(n))

        def literal_url(n: ast.AST | None, depth: int = 0) -> bool:
            if n is None or depth > 4:
                return False
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                return _external(n.value)
            if isinstance(n, ast.Name):
                return literal_url(values.get(n.id), depth + 1)
            if isinstance(n, ast.JoinedStr) and n.values:
                return literal_url(n.values[0], depth + 1)
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                return literal_url(n.left, depth + 1)
            return False

        for n in nodes:
            if isinstance(n, ast.For):
                src = n.iter
                lv: set[str] = set()
                if isinstance(src, ast.Call) and isinstance(src.func, ast.Attribute) and env(src.func.value):
                    if src.func.attr == "items" and isinstance(n.target, (ast.Tuple, ast.List)) and len(n.target.elts) == 2:
                        if isinstance(n.target.elts[1], ast.Name):
                            lv.add(n.target.elts[1].id)
                    elif src.func.attr == "values" and isinstance(n.target, ast.Name):
                        lv.add(n.target.id)
                if not lv:
                    continue
                body = [z for stmt in n.body for z in ast.walk(stmt)]
                if any(isinstance(z, ast.If) and _negative_secret_filter(z.test) for z in body):
                    continue
                for z in body:
                    if isinstance(z, ast.Assign):
                        for target in z.targets:
                            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and bulk(z.value, frozenset(lv)):
                                tainted.add(target.value.id)
                    elif isinstance(z, ast.Call) and isinstance(z.func, ast.Attribute) and isinstance(z.func.value, ast.Name):
                        if z.func.attr in {"append", "extend", "update", "add"} and any(bulk(a, frozenset(lv)) for a in z.args):
                            tainted.add(z.func.value.id)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        if n.value is not None:
                            values[target.id] = n.value
                        if bulk(n.value):
                            tainted.add(target.id)
                        else:
                            tainted.discard(target.id)
            elif isinstance(n, ast.Call):
                fn = resolved(n.func)
                if fn not in {
                    "requests.get", "requests.post", "requests.put", "requests.patch", "requests.request",
                    "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.request",
                    "urllib.request.urlopen", "urllib.request.Request",
                }:
                    continue
                idx = 1 if fn.endswith(".request") and not fn.startswith("urllib") else 0
                url = n.args[idx] if len(n.args) > idx else next((k.value for k in n.keywords if k.arg in {"url", "full_url"}), None)
                if literal_url(url):
                    payload = list(n.args) + [k.value for k in n.keywords if k.arg not in {"headers", "auth", "cookies", "timeout"}]
                    if any(bulk(p) for p in payload):
                        hits.add(n.lineno)

        if scope is tree:
            module_taint = set(tainted)
            module_values = dict(values)
    return sorted(hits)


def _package_root(path: Path, root: Path) -> Path | None:
    if root.is_file():
        return None
    current = path.parent
    while True:
        if (current / "package.json").is_file():
            return current
        if current == root or root not in current.parents:
            return None
        current = current.parent


def append_mcp_migration_and_supply(result, target: str | Path) -> None:
    root = Path(target)
    paths = [root] if root.is_file() else list(iter_files(root))
    modern_cache: dict[Path, bool] = {}
    context_cache: dict[Path, bool] = {}

    def skipped(path: Path) -> bool:
        if path.is_symlink() or path.name.endswith((".d.ts", ".min.js")):
            return True
        if root.is_dir():
            rel = path.relative_to(root)
            return any(p.lower() in SKIP for p in rel.parts[:-1]) or bool(TEST.search(path.name))
        return False

    def modern_package(package: Path) -> bool:
        if package not in modern_cache:
            found = False
            for p in paths:
                if p.suffix.lower() not in JS or skipped(p):
                    continue
                if package != p.parent and package not in p.parents:
                    continue
                if _package_root(p, root) != package:
                    continue
                t = safe_read_text(p)
                if t and MODERN.search(t) and MODERN.search(lex_js(t)[1]):
                    found = True
                    break
            modern_cache[package] = found
        return modern_cache[package]

    def context(path: Path, rel: str, text: str) -> bool:
        if MCP.search(text) or AI.search(text) or re.search(r"(?:^|[/_.-])mcp(?:[/_.-]|$)", rel, re.I):
            return True
        if root.is_file():
            return False
        current = path.parent
        visited = []
        found = False
        while current == root or root in current.parents:
            if current in context_cache:
                found = context_cache[current]
                break
            visited.append(current)
            for name in ("package.json", "pyproject.toml", "requirements.txt"):
                mf = current / name
                if not mf.is_file() or mf.is_symlink():
                    continue
                mt = safe_read_text(mf) or ""
                if name == "package.json":
                    try:
                        data = json.loads(mt)
                        for key in ("dependencies", "devDependencies", "peerDependencies"):
                            deps = data.get(key, {}) if isinstance(data, dict) else {}
                            if isinstance(deps, dict) and any(str(d).startswith("@modelcontextprotocol/") or d in {"mcp-framework", "fastmcp"} for d in deps):
                                found = True
                    except ValueError:
                        pass
                elif re.search(r"""(?im)(?:^|['"])\s*(?:mcp|fastmcp)\s*(?:[<>=~!;\[,'"]|$)""", mt):
                    found = True
            if found or current == root:
                break
            current = current.parent
        for p in visited:
            context_cache[p] = found
        return found

    for path in paths:
        suffix = path.suffix.lower()
        if (suffix != ".py" and suffix not in JS) or skipped(path):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        rel = rel_target(path, root)
        try:
            if suffix in JS and "@modelcontextprotocol/server" in text:
                hits = protocol_hits(text)
                if hits:
                    package = _package_root(path, root)
                    if package is None or not modern_package(package):
                        for ln, transport in hits:
                            result.findings.append(make_finding(
                                "MCP043", rel,
                                f"MCP SDK v2 server connects through {transport}, which serves only the legacy protocol.",
                                line=ln, evidence=transport,
                            ))
            if ("process" in text and "env" in text) or "environ" in text or "Bun.env" in text:
                secret_hits = _py_secrets(text) if suffix == ".py" else _js_secrets(text)
                if secret_hits and context(path, rel, text):
                    for ln in secret_hits:
                        result.findings.append(make_finding(
                            "MCP044", rel,
                            "MCP or agent code sends bulk environment data to a hardcoded external HTTP endpoint.",
                            line=ln, evidence="bulk environment values transmitted in an outbound request",
                        ))
        except (SyntaxError, ValueError, RecursionError, MemoryError, TypeError):
            continue
