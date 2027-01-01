"""Deterministic encoding offload (OPT021) and unused LLM completions (OPT022)."""

from __future__ import annotations

import ast
import re

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.scan_cache import parse_python, walk_python

BT = chr(96)
_TASKS = (
    (
        re.compile(r"^\s*(?:please\s+)?(?:compute|calculate|generate|return|get|create|output)\s+"
                   r"(?:the\s+|a\s+|an\s+)?(?:sha[-_ ]?(?:1|224|256|384|512)|md5|blake2[bs]?|crc32)\b", re.I),
        "cryptographic hash or checksum", "a hashing library such as Python hashlib or Node.js crypto",
    ),
    (
        re.compile(r"^\s*(?:please\s+)?(?:(?:base64|base-64|url|hex)[- ]?(?:encode|decode)\b"
                   r"|(?:encode|decode)\s+[^\n]{0,100}?\b(?:as|to|into|in|from|using|with)\s+(?:base64|base-64|hexadecimal)\b)", re.I),
        "text encoding or decoding", "a standard encoding library such as Python base64 or Node.js Buffer",
    ),
    (
        re.compile(r"^\s*(?:please\s+)?(?:generate|create|return|give me|make)\s+"
                   r"(?:a\s+|an\s+|one\s+|\d+\s+)?(?:new\s+)?(?:random\s+)?(?:uuid(?:v?4)?|guid|nonce)\b", re.I),
        "identifier generation", "a UUID or cryptographic random generator such as Python uuid or Node.js crypto",
    ),
)
_EXCLUDE = re.compile(r"\b(?:explain|implement|tutorial|algorithm|review|compare|function|script|program|code\s+that)\b", re.I)


def _task(prompt: str):
    if not prompt or _EXCLUDE.search(prompt.split("\n", 1)[0]):
        return None
    for pattern, label, alternative in _TASKS:
        if pattern.search(prompt):
            return label, alternative
    return None


def _encoding(rel: str, line: int, task) -> Finding:
    from remmap.scanners.optimization import _opt_metadata
    msg = f"LLM call is used for deterministic {task[0]}; replace it with {task[1]}."
    return make_finding("OPT021", rel, msg, line=line, evidence=msg,
                        metadata=_opt_metadata("deterministic-offload", 150, offload_tier="tier1_deterministic"))


def _multiple(rel: str, line: int, count: int) -> Finding:
    from remmap.scanners.optimization import _opt_metadata
    msg = f"LLM request asks for {count} completions but only the first completion is used; request a single completion."
    return make_finding("OPT022", rel, msg, line=line, evidence=msg,
                        metadata=_opt_metadata("cost", 300 * (count - 1)))


def _chain(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        left = _chain(n.value)
        return (left + "." if left else "") + n.attr
    return ""


def _text(n: ast.AST | None, variables: dict, depth: int = 0) -> str:
    if n is None or depth > 6:
        return ""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.Name) and n.id in variables:
        return _text(variables[n.id], variables, depth + 1)
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "<value>" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _text(n.left, variables, depth + 1) + _text(n.right, variables, depth + 1)
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format":
        return _text(n.func.value, variables, depth + 1)
    return ""


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _first(expr: ast.AST, parents: dict) -> bool:
    p = parents.get(expr)
    if isinstance(p, ast.Await):
        expr, p = p, parents.get(p)
    if isinstance(p, ast.Attribute) and p.attr == "choices":
        sub = parents.get(p)
        return isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Constant) and type(sub.slice.value) is int and sub.slice.value == 0
    return False


def _python(rel: str, text: str) -> list[Finding]:
    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError):
        return []
    parents = {c: p for p in walk_python(tree) for c in ast.iter_child_nodes(p)}
    out: list[Finding] = []
    scopes = [tree] + [n for n in walk_python(tree) if isinstance(n, _SCOPES)]
    for scope in scopes:
        nodes: list[ast.AST] = []
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            n = stack.pop()
            nodes.append(n)
            if not isinstance(n, _SCOPES):
                stack.extend(ast.iter_child_nodes(n))
        assigned: dict[str, list] = {}
        for n in nodes:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                assigned.setdefault(n.targets[0].id, []).append(n.value)
        variables = {k: v[0] for k, v in assigned.items() if len(v) == 1}
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            chain = _chain(call.func)
            kw = {k.arg: k.value for k in call.keywords if k.arg}
            completion = chain.endswith("completions.create") or chain in ("completion", "acompletion", "litellm.completion", "litellm.acompletion")
            llm = completion or chain.endswith(("messages.create", "messages.stream", "responses.create")) or chain.split(".")[-1] in ("generate_content", "generate_content_async")
            if not llm:
                continue
            if chain in ("completion", "acompletion") and not ("model" in kw and ("messages" in kw or "prompt" in kw)):
                continue
            prompts = [_text(kw[k], variables) for k in ("prompt", "input", "contents") if k in kw]
            msgs = kw.get("messages")
            if isinstance(msgs, ast.Name):
                msgs = variables.get(msgs.id)
            if isinstance(msgs, (ast.List, ast.Tuple)) and msgs.elts and isinstance(msgs.elts[-1], ast.Dict):
                d = msgs.elts[-1]
                pairs = {_text(k, variables): v for k, v in zip(d.keys, d.values) if k is not None}
                if _text(pairs.get("role"), variables) == "user":
                    prompts.append(_text(pairs.get("content"), variables))
            for prompt in prompts:
                task = _task(prompt)
                if task:
                    out.append(_encoding(rel, call.lineno, task))
                    break

            nv = kw.get("n")
            if not completion or not (isinstance(nv, ast.Constant) and type(nv.value) is int and nv.value > 1):
                continue
            stream = kw.get("stream")
            if stream is not None and not (isinstance(stream, ast.Constant) and stream.value is False):
                continue
            if _first(call, parents):
                out.append(_multiple(rel, call.lineno, nv.value))
                continue
            parent = parents.get(call)
            if isinstance(parent, ast.Await):
                parent = parents.get(parent)
            if not (isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name)):
                continue
            name = parent.targets[0].id
            whole = list(walk_python(scope))
            writes = [x for x in whole if isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, (ast.Store, ast.Del))]
            uses = [x for x in whole if isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, ast.Load)]
            if len(writes) == 1 and uses and all(_first(u, parents) for u in uses):
                out.append(_multiple(rel, call.lineno, nv.value))
    return out


_JS_CALL = re.compile(r"(?:(?:[\w$]+\.)*?(?:chat\.completions\.create|completions\.create|responses\.create|messages\.create)|\bgenerateText)\s*\(")
_STR = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60)"""


def _js(rel: str, text: str) -> list[Finding]:
    from remmap.scanners.mcp_bind import _strip_comments
    from remmap.scanners.security_context import close_bracket, variable_value

    code = _strip_comments(text, ".js")
    out: list[Finding] = []
    for m in _JS_CALL.finditer(code):
        end = close_bracket(code, m.end() - 1)
        body = code[m.end():end]
        line = code.count("\n", 0, m.start()) + 1
        candidates: list[str] = []
        direct = re.search(r"\bprompt\s*:\s*(" + _STR + r"|[A-Za-z_$][\w$]*)", body)
        if direct:
            candidates.append(direct.group(1))
        roles = list(re.finditer(r"""\brole\s*:\s*(["'])(user|assistant|system)\1""", body))
        if roles and roles[-1].group(2) == "user":
            start = body.rfind("{", 0, roles[-1].start())
            if start >= 0:
                obj = body[start:close_bracket(body, start) + 1]
                cm = re.search(r"\bcontent\s*:\s*(" + _STR + r"|[A-Za-z_$][\w$]*)", obj)
                if cm:
                    candidates.append(cm.group(1))
        for c in candidates:
            if c[0] not in "'\"" + BT:
                c = variable_value(code, c) or ""
            if len(c) >= 2 and c[0] in "'\"" + BT:
                task = _task(c[1:-1])
                if task:
                    out.append(_encoding(rel, line, task))
                    break

        if "completions.create" not in m.group(0):
            continue
        nm = re.search(r"""(?:^|[,{\s])["']?n["']?\s*:\s*(\d+)\s*(?=[,}\n])""", body)
        if not nm or int(nm.group(1)) <= 1:
            continue
        if re.search(r"\bstream\s*:\s*(?!false\b)\w+", body) or "..." in body:
            continue
        count = int(nm.group(1))
        after, before = code[end + 1:], code[:m.start()]
        if re.match(r"\s*\.\s*choices\s*\[\s*0\s*\]", after):
            out.append(_multiple(rel, line, count))
            continue
        if re.search(r"\(\s*(?:await\s+)?$", before) and re.match(r"\s*\)\s*\.\s*choices\s*\[\s*0\s*\]", after):
            out.append(_multiple(rel, line, count))
            continue
        assign = re.search(r"\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:await\s+)?$", before)
        if not assign:
            continue
        name = re.escape(assign.group(1))
        if len(re.findall(r"\b(?:const|let|var)\s+" + name + r"\b", code)) != 1:
            continue
        ref = r"(?<![\w$.])" + name + r"(?![\w$])"
        uses = re.findall(ref, after)
        first = re.findall(ref + r"(?:\?\.|\.)choices\s*(?:\?\.)?\[\s*0\s*\]", after)
        if uses and len(uses) == len(first) and not re.search(ref, before[:assign.start()]):
            out.append(_multiple(rel, line, count))
    return out


def scan_additional_optimization(rel: str, text: str, suffix: str) -> list[Finding]:
    if not re.search(r"completions|messages|responses|completion|generate_content|generateText", text):
        return []
    return _python(rel, text) if suffix == ".py" else _js(rel, text)
