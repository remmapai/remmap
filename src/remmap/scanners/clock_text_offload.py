"""Deterministic offload for clock readings and exact text measurements (OPT023)."""

from __future__ import annotations

import ast
import re

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.scan_cache import parse_python

_TASKS = (
    (
        re.compile(
            r"^\s*(?:please\s+)?(?:"
            r"what(?:'s|\s+is|\s+are)?\s+(?:the\s+)?(?:current|today's)\s+(?:utc\s+)?(?:date(?:\s+and\s+time)?|time|timestamp|year|day(?:\s+of\s+(?:the\s+)?week)?)"
            r"|(?:return|get|give\s+me|tell\s+me|output|print|report)\s+(?:only\s+)?(?:the\s+)?(?:current|today's)\s+(?:utc\s+)?(?:date(?:\s+and\s+time)?|time|timestamp|year|day(?:\s+of\s+(?:the\s+)?week)?)"
            r")(?:\s+(?:in\s+)?(?:utc|gmt|iso[- ]?8601|unix\s+(?:time|timestamp)))*"
            r"(?:\s+(?:only|please))?\s*[?.!]?\s*$", re.I),
        "current date or time", "the system clock, such as Python datetime or JavaScript Date",
    ),
    (
        re.compile(
            r"^\s*(?:please\s+)?(?:count|return|output|calculate|compute)\s+(?:exactly\s+)?"
            r"(?:the\s+)?(?:(?:exact\s+)?(?:number|count)\s+of\s+(?:characters|letters|words|lines|bytes|whitespace\s+characters)"
            r"|(?:characters|letters|words|lines|bytes))"
            r"(?:\s+(?:in|of|within)\b|\s*:|\s*$)", re.I),
        "exact text measurement", "native string and byte operations",
    ),
    (
        re.compile(r"^\s*(?:please\s+)?reverse\s+(?:the\s+characters\s+(?:in|of)\s+)?"
                   r"(?:this|the|the\s+following|following)\s+(?:string|text|word)\b", re.I),
        "literal text reversal", "native string reversal",
    ),
    (
        re.compile(r"^\s*(?:please\s+)?extract\s+(?:only\s+)?(?:the\s+)?"
                   r"(?:hostname|host\s+name|domain(?:\s+name)?|query\s+parameters?)"
                   r"\s+(?:from|of)\s+(?:this|the|the\s+following|following)\s+url\b", re.I),
        "URL component extraction", "a URL parser such as Python urllib.parse or JavaScript URL",
    ),
)
_EXCLUDE = re.compile(
    r"\b(?:explain|explanation|why|implement|tutorial|algorithm|write\s+(?:a|an)|function|script|program|"
    r"approximately|approximate|estimate|summarize|summarise|translate|creative|creatively|"
    r"use\s+(?:the\s+|a\s+)?tool|call\s+(?:the\s+|a\s+)?tool)\b", re.I)


def _task(prompt: str):
    if not prompt:
        return None
    first = prompt.strip().split("\n", 1)[0][:1000]
    instruction = first.split(":", 1)[0]
    # Preserve trailing colon for anchored expressions.
    candidate = instruction + (":" if ":" in first else "")
    if _EXCLUDE.search(instruction):
        return None
    for pattern, label, alternative in _TASKS:
        if pattern.search(candidate):
            # A second instruction after the input may ask for semantic work.
            lines = prompt.strip().splitlines()
            if any(re.match(r"\s*(?:then|also|and|finally|explain|summarize|translate)\b", ln, re.I) for ln in lines[1:]):
                return None
            return label, alternative
    return None


def _finding(rel: str, line: int, task) -> Finding:
    from remmap.scanners.optimization import _opt_metadata
    msg = f"LLM call is used for deterministic {task[0]}; replace it with {task[1]}."
    return make_finding("OPT023", rel, msg, line=line, evidence=msg,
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


def scan_clock_text_offload(rel: str, text: str, suffix: str) -> list[Finding]:
    if not re.search(r"count|number|current|today|reverse|extract", text, re.I):
        return []
    try:
        return _python(rel, text) if suffix == ".py" else _js(rel, text)
    except (RecursionError, ValueError, MemoryError):
        return []
