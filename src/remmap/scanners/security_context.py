"""MCP form elicitation (MCP034) and model-serving runtime modes (MDL041)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, Severity
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

BT = chr(96)
_CODE = {".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go"}
_DEPLOY = {".yaml", ".yml", ".sh", ".bash", ".zsh", ".env", ".toml", ".json", ".service", ".tf", ".ps1"}
_SKIP = {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "__mocks__",
         "docs", "doc", "examples", "example", "node_modules", ".git", ".venv", "venv",
         "vendor", "third_party", "site-packages"}
_TEST_NAME = re.compile(r"(?:^test_|[._-](?:test|spec)\.[^.]+$|_test\.(?:py|go)$|^conftest\.py$)", re.I)
_MCP = re.compile(r"modelcontextprotocol|\bmcp\b|fastmcp|\bMcpServer\b|\bFastMCP\b|elicitation/create", re.I)
_ELICIT_NAMES = ("elicit", "elicitInput", "elicit_input", "elicit_form", "send_elicit_form",
                 "ElicitRequestFormParams", "ElicitFormRequestParams")
_ELICIT_CALL = re.compile(r"(?<![\w$.])(?:[\w$]+\.)*?(?:" + "|".join(_ELICIT_NAMES) + r")\s*\(")
_SECRET = re.compile(
    r"(?:^|_)(?:password|passwd|passphrase|passcode|secret|api_?key|access_?token|auth_?token|"
    r"bearer_?token|refresh_?token|private_?key|secret_?key|client_?secret|credentials?|"
    r"credit_?card(?:_?number)?|card_?number|cvv|cvc|ssn|seed_?phrase|recovery_?phrase|otp)$", re.I)
_REQUEST = re.compile(
    r"\b(?:enter|provide|paste|type|input|submit)\s+(?:your|the)?\s*"
    r"(?:password|passphrase|api[ _-]?key|access[ _-]?token|private[ _-]?key|client[ _-]?secret|"
    r"secret[ _-]?key|credit[ _-]?card(?:[ _-]?number)?|cvv|seed[ _-]?phrase|recovery[ _-]?phrase)\b"
    r"(?!\s+(?:name|id|identifier|location|path|length|policy|hint)\b)", re.I)
_URL = re.compile(r"""["']?mode["']?\s*[:=]\s*["']url["']""", re.I)

_SERVING = {
    "VLLM_ALLOW_RUNTIME_LORA_UPDATING": ("enables runtime loading and unloading of model adapters", Severity.HIGH),
    "VLLM_SERVER_DEV_MODE": ("enables development and administrative endpoints", Severity.HIGH),
    "VLLM_ALLOW_INSECURE_SERIALIZATION": ("enables insecure serialization that can lead to code execution", Severity.CRITICAL),
}
_SNAME = "(?P<name>" + "|".join(_SERVING) + ")"
_TRUE = r"""["']?(?:true|1|yes|on)["']?"""
_ASSIGN = re.compile(
    r"""(?<![\w])""" + _SNAME + r"""(?:["']\s*\])?["']?\s*(?:=(?!=)|:)\s*""" + _TRUE
    + r"""\s*(?=$|[\s,;}#)\\])""", re.I | re.M)
_K8S = re.compile(
    r"""^\s*-\s*name\s*:\s*["']?""" + _SNAME + r"""["']?\s*\n\s*value\s*:\s*""" + _TRUE
    + r"""\s*(?:#.*)?$""", re.I | re.M)


def _deployment(path: Path) -> bool:
    n = path.name.lower()
    return path.suffix.lower() in _DEPLOY or n.startswith(("dockerfile", "containerfile", ".env")) or n in {"makefile", "procfile", "justfile"}


def is_elicitation_source(path: Path, text: str) -> bool:
    return (path.suffix.lower() in _CODE and "elicit" in text.lower() and bool(_MCP.search(text))
            and bool(_ELICIT_CALL.search(text) or "elicitation/create" in text))


def is_serving_config(path: Path, text: str) -> bool:
    return ((path.suffix.lower() in _CODE or _deployment(path)) and "VLLM_" in text
            and any(name in text.upper() for name in _SERVING))


def close_bracket(code: str, start: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    if start < 0 or start >= len(code) or code[start] not in pairs:
        return start
    stack: list[str] = []
    quote = ""
    i = start
    end = min(len(code), start + 20000)
    while i < end:
        c = code[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"" + BT:
            quote = c
        elif c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if not stack or stack[-1] != c:
                return i
            stack.pop()
            if not stack:
                return i
        i += 1
    return end


def variable_value(code: str, name: str) -> str | None:
    m = re.search(r"\b(?:const|let|var)\s+" + re.escape(name) + r"\b\s*(?::[^=\n]+)?=\s*", code)
    if not m or m.end() >= len(code):
        return None
    i = m.end()
    c = code[i]
    if c in "[{":
        return code[i:close_bracket(code, i) + 1]
    if c not in "'\"" + BT:
        return None
    j = i + 1
    while j < min(len(code), i + 20000):
        if code[j] == "\\":
            j += 2
            continue
        if code[j] == c:
            return code[i:j + 1]
        j += 1
    return None


def split_top(body: str) -> list[str]:
    out: list[str] = []
    start = i = 0
    quote = ""
    while i < len(body):
        c = body[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"" + BT:
            quote = c
        elif c in "([{":
            i = max(i, close_bracket(body, i))
        elif c == ",":
            out.append(body[start:i].strip())
            start = i + 1
        i += 1
    out.append(body[start:].strip())
    return [x for x in out if x]


def _secret_field(name: str) -> bool:
    return bool(_SECRET.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).replace("-", "_").lower()))


def _requests_secret(text: str) -> bool:
    for m in _REQUEST.finditer(text):
        before = text[max(0, m.start() - 20):m.start()].lower()
        if not re.search(r"(?:never|do not|don't|not)\s*$", before):
            return True
    return False


def _key(n: ast.AST | None) -> str | None:
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def _pairs(n: ast.Dict) -> dict:
    return {_key(k): v for k, v in zip(n.keys, n.values) if _key(k) is not None}


def _chain(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        base = _chain(n.value)
        return (base + "." if base else "") + n.attr
    return ""


def _py_elicitation(text: str) -> list[tuple[int, str]]:
    try:
        tree = _parse_python_source(text)
    except (SyntaxError, ValueError):
        return []
    values: dict[str, list[ast.AST]] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            values.setdefault(n.targets[0].id, []).append(n.value)
        elif isinstance(n, ast.ClassDef):
            values.setdefault(n.name, []).append(n)
    hits: list[tuple[int, str]] = []
    for n in ast.walk(tree):
        stack: list[ast.AST] = []
        if isinstance(n, ast.Call) and _chain(n.func).rsplit(".", 1)[-1] in _ELICIT_NAMES:
            if any(k.arg == "mode" and _key(k.value) == "url" for k in n.keywords):
                continue
            stack = list(n.args) + [k.value for k in n.keywords]
        elif isinstance(n, ast.Dict) and _key(_pairs(n).get("method")) == "elicitation/create":
            params = _pairs(n).get("params")
            if not isinstance(params, ast.Dict) or _key(_pairs(params).get("mode")) == "url":
                continue
            stack = [params]
        else:
            continue
        seen: set[int] = set()
        detail = ""
        while stack and not detail:
            x = stack.pop()
            if id(x) in seen:
                continue
            seen.add(id(x))
            if isinstance(x, ast.Name) and len(values.get(x.id, [])) == 1:
                stack.append(values[x.id][0])
            elif isinstance(x, ast.ClassDef):
                for st in x.body:
                    if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                        ann = ast.unparse(st.annotation)
                        if _secret_field(st.target.id) and not re.search(r"\b(?:bool|int|float)\b", ann):
                            detail = "field '" + st.target.id + "'"
                continue
            elif isinstance(x, ast.Dict):
                props = _pairs(x).get("properties")
                if isinstance(props, ast.Name) and len(values.get(props.id, [])) == 1:
                    props = values[props.id][0]
                if isinstance(props, ast.Dict):
                    for field, spec in _pairs(props).items():
                        sp = _pairs(spec) if isinstance(spec, ast.Dict) else {}
                        if _key(sp.get("type")) not in ("boolean", "integer", "number") and (
                            _secret_field(field) or _key(sp.get("format")) == "password"
                        ):
                            detail = "field '" + field + "'"
            elif isinstance(x, ast.Constant) and isinstance(x.value, str) and _requests_secret(x.value):
                detail = "credential request in the elicitation message"
            stack.extend(ast.iter_child_nodes(x))
        if detail:
            hits.append((getattr(n, "lineno", 1), detail))
    return hits


def _text_elicitation(text: str) -> list[tuple[int, str]]:
    code = "".join(
        re.sub(r"[^\n]", " ", line) if line.lstrip().startswith(("//", "#", "/*", "* ")) else line
        for line in text.splitlines(keepends=True)
    )
    calls: list[tuple[int, str]] = []
    for m in _ELICIT_CALL.finditer(code):
        before = code[code.rfind("\n", 0, m.start()) + 1:m.start()]
        if not re.search(r"\b(?:func|function|def)\s*$", before):
            calls.append((m.start(), code[m.end():close_bracket(code, m.end() - 1)]))
    for m in re.finditer(r"""["']?method["']?\s*:\s*["']elicitation/create["']""", code):
        start = code.rfind("{", max(0, m.start() - 1000), m.start())
        if start >= 0:
            calls.append((m.start(), code[start + 1:close_bracket(code, start)]))
    hits: list[tuple[int, str]] = []
    for offset, original in calls:
        body = original
        added: set[str] = set()
        for _ in range(3):
            refs = [(m.group(1), m.group(2)) for m in re.finditer(
                r"""\b(requestedSchema|schema|properties|Properties|message|params)["']?\s*:\s*([A-Za-z_$][\w$]*)\s*(?=[,}\n]|$)""", body)]
            if re.fullmatch(r"\s*[A-Za-z_$][\w$]*\s*,?\s*", original):
                refs.append(("params", original.strip().rstrip(",")))
            for key, name in refs:
                if name not in added:
                    added.add(name)
                    val = variable_value(code, name)
                    if val:
                        body += "\n" + key + ": " + val
        if _URL.search(body):
            continue
        detail = ""
        for pm in re.finditer(r"""\b(?:properties|Properties)["']?\s*[:=]\s*(?:map\[[^\]]+\][\w.\[\]]*\s*)?\{""", body):
            start = pm.end() - 1
            for entry in split_top(body[start + 1:close_bracket(body, start)]):
                fm = re.match(r"""["']?([A-Za-z_][\w-]*)["']?\s*:\s*(.*)""", entry, re.S)
                if not fm:
                    continue
                field, spec = fm.groups()
                if re.search(r"""["']?type["']?\s*:\s*["'](?:boolean|integer|number)["']|z\.(?:boolean|number)\(""", spec):
                    continue
                if _secret_field(field) or re.search(r"""["']?format["']?\s*:\s*["']password["']""", spec):
                    detail = "field '" + field + "'"
                    break
            if detail:
                break
        if not detail and _requests_secret(body):
            detail = "credential request in the elicitation message"
        if detail:
            hits.append((code.count("\n", 0, offset) + 1, detail))
    return hits


def scan_elicitation(rel: str, text: str, suffix: str) -> list[Finding]:
    if "elicit" not in text.lower() or not _MCP.search(text):
        return []
    hits = _py_elicitation(text) if suffix == ".py" else _text_elicitation(text)
    out: list[Finding] = []
    seen: set[int] = set()
    for line, detail in sorted(hits):
        if line not in seen:
            seen.add(line)
            out.append(make_finding(
                "MCP034", rel,
                f"MCP form elicitation requests sensitive information ({detail}); collect credentials out of band with URL-mode elicitation.",
                line=line, evidence=detail))
    return out


def scan_serving(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    for pattern in (_ASSIGN, _K8S):
        for m in pattern.finditer(text):
            prefix = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
            if prefix.lstrip().startswith(("#", "//", "/*", "*", '"""')) or re.search(r"(?:^|\s)#", prefix):
                continue
            line = text.count("\n", 0, m.start()) + 1
            name = m.group("name").upper()
            if (line, name) in seen:
                continue
            seen.add((line, name))
            detail, severity = _SERVING[name]
            out.append(make_finding(
                "MDL041", rel, f"Model serving configuration enables {name}, which {detail}.",
                line=line, evidence=f"{name}=enabled", severity=severity))
    return sorted(out, key=lambda f: f.line)


def append_additional_security(result, target: str | Path, scanner: str) -> None:
    root = Path(target)
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if scanner == "mcp" and suffix not in _CODE:
            continue
        if scanner == "model" and suffix not in _CODE and not _deployment(path):
            continue
        if path.is_symlink() or path.name.endswith(".d.ts"):
            continue
        if root.is_dir():
            dirs = path.relative_to(root).parts[:-1]
            if any(p.lower() in _SKIP for p in dirs) or _TEST_NAME.search(path.name):
                continue
        text = safe_read_text(path)
        if not text:
            continue
        rel = rel_target(path, root)
        if scanner == "model" and "OLLAMA_ORIGINS" in text:
            from remmap.scanners.agent_runtime_checks import scan_ollama_origins, _excluded
            if not _excluded(path, root):
                result.findings.extend(scan_ollama_origins(rel, text))
        if scanner == "model":
            from remmap.scanners.agent_loading_serving import scan_request_chat_templates
            result.findings.extend(scan_request_chat_templates(rel, text, suffix))
        if scanner == "mcp" and is_elicitation_source(path, text):
            result.findings.extend(scan_elicitation(rel, text, suffix))
        elif scanner == "model" and is_serving_config(path, text):
            result.findings.extend(scan_serving(rel, text))
