"""Deterministic checks (OPT024) and duplicate embedding inputs (OPT025)."""

from __future__ import annotations

import ast
import json
import re

from remmap._python_parse import literal_source as _literal_python_source
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.scan_cache import parse_python

_OBJ = r"(?:this|the|the\s+following|following)"
_TEXT = r"(?:string|text|word|phrase)"
_TASKS = (
    (
        re.compile(
            r"^(?:please\s+)?(?:"
            r"(?:check|determine|tell\s+me|verify|answer)\s+(?:if|whether)\s+"
            r"(?:" + _OBJ + r"\s+" + _TEXT + r"|<value>)\s+is\s+(?:a\s+)?(?:literal\s+)?palindrome"
            r"|is\s+(?:" + _OBJ + r"\s+" + _TEXT + r"|<value>)\s+(?:a\s+)?palindrome"
            r")\s*(?:\?|\.)?$", re.I),
        "palindrome checking", "a native string comparison",
    ),
    (
        re.compile(
            r"^(?:please\s+)?(?:"
            r"(?:check|determine|tell\s+me|verify)\s+(?:if|whether)\s+"
            r"(?:(?:the\s+)?year\s+)?(?:" + _OBJ + r"\s+year|\d{1,6}|<value>)\s+is\s+(?:a\s+)?(?:gregorian\s+)?leap\s+year"
            r"|is\s+(?:(?:the\s+)?year\s+)?(?:" + _OBJ + r"\s+year|\d{1,6}|<value>)\s+(?:a\s+)?leap\s+year"
            r")\s*(?:\?|\.)?$", re.I),
        "Gregorian leap-year checking", "a calendar library such as Python calendar.isleap",
    ),
    (
        re.compile(
            r"^(?:please\s+)?(?:extract|return|get|output)\s+(?:only\s+)?(?:the\s+)?"
            r"(?:file\s*name\s+extension|file\s+extension|filename\s+suffix)"
            r"(?:\s+(?:from|of)\s+(?:" + _OBJ + r"\s+(?:file\s*name|file|path)|<value>))?\s*[?.]?$", re.I),
        "file extension extraction", "a path library such as Python pathlib or Node.js path.extname",
    ),
)
_EXCLUDE = re.compile(
    r"\b(?:explain|explanation|why|implement|tutorial|algorithm|write|function|script|program|"
    r"summarize|summarise|translate|creative|semantically|use\s+(?:a|the)\s+tool|call\s+(?:a|the)\s+tool)\b", re.I)


def _task(prompt: str):
    if not prompt:
        return None
    lines = prompt.strip().splitlines()
    first = lines[0][:1000].strip()
    instruction, sep, rest = first.partition(":")
    instruction = instruction.strip()
    if _EXCLUDE.search(instruction):
        return None
    # Only permit a short output-only suffix after the instruction.
    remaining = ([rest] if sep and rest.strip() else []) + [ln.strip() for ln in lines[1:] if ln.strip()]
    for item in remaining:
        if re.search(r"\b(?:and|then|also|explain|describe|summarize|summarise|translate|why|suggest)\b", item, re.I):
            return None
    if len(remaining) > 1:
        return None
    for pattern, label, alternative in _TASKS:
        if pattern.fullmatch(instruction):
            return label, alternative
    return None


def _finding(rel: str, line: int, task) -> Finding:
    from remmap.scanners.optimization import _opt_metadata
    msg = f"LLM call is used for deterministic {task[0]}; replace it with {task[1]}."
    return make_finding("OPT024", rel, msg, line=line, evidence=msg,
                        metadata=_opt_metadata("deterministic-offload", 150, offload_tier="tier1_deterministic"))


def _python(rel: str, text: str) -> list[Finding]:
    from remmap.scanners.additional_optimization import _chain, _text
    from remmap.scanners.agent_data_boundary import _Scope, _scopes

    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out: list[Finding] = []
    for _, nodes in _scopes(tree):
        variables = _Scope(nodes).values
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            chain = _chain(call.func)
            kw = {k.arg: k.value for k in call.keywords if k.arg}
            llm = chain.endswith(("completions.create", "messages.create", "messages.stream", "responses.create")) or chain in {
                "completion", "acompletion", "litellm.completion", "litellm.acompletion", "ollama.chat", "ollama.generate"
            } or chain.split(".")[-1] in {"generate_content", "generate_content_async"}
            if not llm:
                continue
            if chain in {"completion", "acompletion"} and not ("model" in kw and ("messages" in kw or "prompt" in kw)):
                continue
            if any(k in kw for k in ("tools", "functions", "tool_choice")) or None in [k.arg for k in call.keywords]:
                continue
            prompts = [_text(kw[k], variables) for k in ("prompt", "input", "contents") if k in kw]
            msgs = kw.get("messages")
            if isinstance(msgs, ast.Name):
                msgs = variables.get(msgs.id)
            if isinstance(msgs, (ast.List, ast.Tuple)) and msgs.elts:
                d = msgs.elts[-1]
                if isinstance(d, ast.Dict):
                    pairs = {_text(k, variables): v for k, v in zip(d.keys, d.values) if k is not None}
                    if _text(pairs.get("role"), variables) == "user":
                        prompts.append(_text(pairs.get("content"), variables))
            for prompt in prompts:
                task = _task(prompt)
                if task:
                    out.append(_finding(rel, call.lineno, task))
                    break
    return sorted(out, key=lambda f: f.line)


def _js(rel: str, text: str) -> list[Finding]:
    from remmap.scanners.additional_optimization import _JS_CALL, _STR
    from remmap.scanners.mcp_bind import _strip_comments
    from remmap.scanners.security_context import close_bracket, variable_value

    code = _strip_comments(text, ".js")
    out: list[Finding] = []
    for m in _JS_CALL.finditer(code):
        body = code[m.end():close_bracket(code, m.end() - 1)]
        if re.search(r"(?:^|[,{\s])(?:tools|functions|tool_choice)\s*[:,}\n]", body) or "..." in body:
            continue
        candidates: list[str] = []
        direct = re.search(r"\b(?:prompt|input)\s*:\s*(" + _STR + r"|[A-Za-z_$][\w$]*)", body)
        if direct:
            candidates.append(direct.group(1))
        elif re.search(r"[{,]\s*prompt\s*[,}]", body):
            candidates.append("prompt")
        roles = list(re.finditer(r"""\brole\s*:\s*(["'])(user|assistant|system)\1""", body))
        if roles and roles[-1].group(2) == "user":
            start = body.rfind("{", 0, roles[-1].start())
            if start >= 0:
                obj = body[start:close_bracket(body, start) + 1]
                cm = re.search(r"\bcontent\s*:\s*(" + _STR + r"|[A-Za-z_$][\w$]*)", obj)
                if cm:
                    candidates.append(cm.group(1))
        for c in candidates:
            if c[0] not in "'\"\x60":
                c = variable_value(code, c) or ""
            if len(c) >= 2 and c[0] in "'\"\x60":
                value = c[1:-1].replace("\\n", "\n").replace("\\'", "'")
                # Replace interpolated values so they cannot change the instruction.
                if c[0] == "\x60":
                    value = re.sub(r"\$\{[^{}]*\}", "<value>", value)
                task = _task(value)
                if task:
                    out.append(_finding(rel, code.count("\n", 0, m.start()) + 1, task))
                    break
    return out




def scan_predicate_offload(rel: str, text: str, suffix: str) -> list[Finding]:
    if not re.search(r"palindrome|leap\s+year|extension|suffix", text, re.I):
        return []
    try:
        if suffix == ".py":
            return _python(rel, text)
        return _js(rel, text)
    except (RecursionError, ValueError, MemoryError):
        return []


def _duplicates(values) -> int:
    if not isinstance(values, (list, tuple)) or len(values) < 2:
        return 0
    if not all(isinstance(v, str) for v in values):
        return 0
    nonempty = [v for v in values if v]
    return len(nonempty) - len(set(nonempty))


def _embedding_finding(rel: str, line: int, values: list[str]) -> Finding:
    from remmap.scanners.optimization import _opt_metadata
    seen: set[str] = set()
    duplicate = 0
    chars = 0
    for v in values:
        if v and v in seen:
            duplicate += 1
            chars += len(v)
        seen.add(v)
    msg = (f"Embedding request contains {duplicate} duplicate literal input(s); "
           "embed each distinct text once and reuse the resulting vector.")
    return make_finding("OPT025", rel, msg, line=line, evidence=msg,
                        metadata=_opt_metadata("redundant-embedding", max(1, chars // 4)))


def scan_duplicate_embeddings(rel: str, text: str, suffix: str) -> list[Finding]:
    if not re.search(r"embed", text, re.I):
        return []
    try:
        return _embedding_python(rel, text) if suffix == ".py" else _embedding_js(rel, text)
    except (SyntaxError, RecursionError, ValueError, MemoryError, TypeError):
        return []


def _embedding_python(rel: str, text: str) -> list[Finding]:
    from remmap.scanners.additional_optimization import _chain
    from remmap.scanners.agent_data_boundary import _Scope, _scopes

    tree = parse_python(text)
    out: list[Finding] = []
    for _, nodes in _scopes(tree):
        scope = _Scope(nodes)
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            chain = _chain(call.func)
            kw = {k.arg: k.value for k in call.keywords if k.arg}
            value = None
            if chain == "embeddings.create" or chain.endswith(".embeddings.create"):
                value = kw.get("input")
            elif chain in {"ollama.embed"}:
                value = kw.get("input")
            elif chain.endswith((".embed_documents", ".aembed_documents")):
                value = call.args[0] if call.args else kw.get("texts")
            if value is None:
                continue
            value = scope.resolve(value)
            if not isinstance(value, (ast.List, ast.Tuple)):
                continue
            if not all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts):
                continue
            values = [e.value for e in value.elts]
            if _duplicates(values):
                out.append(_embedding_finding(rel, call.lineno, values))
    return sorted(out, key=lambda f: f.line)


_JS_EMBED = re.compile(
    r"(?<![\w$.])(?:(?:[\w$]+\.)*embeddings\.create|(?:[\w$]+\.)+embedDocuments|embedMany)\s*\("
)
_LITERAL = re.compile(r"""\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60\\]*\x60)\s*""")


def _js_array(value: str):
    from remmap.scanners.security_context import split_top
    value = value.strip()
    if not (value.startswith("[") and value.endswith("]")):
        return None
    out = []
    for item in split_top(value[1:-1]):
        item = item.strip()
        m = _LITERAL.fullmatch(item)
        if not m:
            return None
        if item[0] == "\x60":
            if "$" + "{" in item:
                return None
            out.append(item[1:-1])
        else:
            try:
                parsed = json.loads(item) if item[0] == '"' else _literal_python_source(item)
            except (ValueError, SyntaxError):
                return None
            out.append(parsed)
    return out


def _embedding_js(rel: str, text: str) -> list[Finding]:
    from remmap.scanners.mcp_bind import _strip_comments
    from remmap.scanners.security_context import close_bracket, split_top, variable_value

    code = _strip_comments(text, ".js")
    out: list[Finding] = []
    for m in _JS_EMBED.finditer(code):
        name = m.group(0).rstrip().rstrip("(").strip()
        body = code[m.end():close_bracket(code, m.end() - 1)]
        args = split_top(body)
        if not args:
            continue
        first = args[0].strip()
        if name.endswith("embedDocuments"):
            value = first
        else:
            if re.fullmatch(r"[A-Za-z_$][\w$]*", first):
                first = variable_value(code, first) or ""
            if not (first.startswith("{") and first.endswith("}")):
                continue
            key = "values" if name == "embedMany" else "input"
            value = ""
            props = split_top(first[1:-1])
            if any(p.strip().startswith("...") for p in props):
                continue
            for p in props:
                p = p.strip()
                pm = re.fullmatch(r"""["']?""" + key + r"""["']?\s*:\s*(.+)""", p, re.S)
                if pm:
                    value = pm.group(1).strip()
                elif p == key:
                    value = key
        if re.fullmatch(r"[A-Za-z_$][\w$]*", value):
            # Ambiguous declarations and later mutations are not treated as constants.
            declarations = re.findall(r"\b(?:const|let|var)\s+" + re.escape(value) + r"\b", code)
            if len(declarations) != 1 or re.search(r"\b" + re.escape(value) + r"\s*\.\s*(?:push|pop|splice|shift|unshift)\s*\(", code):
                continue
            value = variable_value(code, value) or ""
        values = _js_array(value)
        if values and _duplicates(values):
            out.append(_embedding_finding(rel, code.count("\n", 0, m.start()) + 1, values))
    return out


def scan_extra_optimization(rel: str, text: str, suffix: str) -> list[Finding]:
    return scan_predicate_offload(rel, text, suffix) + scan_duplicate_embeddings(rel, text, suffix)
