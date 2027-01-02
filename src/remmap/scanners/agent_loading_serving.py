"""LangChain deserialization (MCP039) and request-supplied serving chat templates (MDL042)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text
from remmap.scanners.agent_data_boundary import _SKIP, _TEST_NAME, _Scope, _chain, _scopes

_LANGCHAIN = re.compile(r"^\s*(?:from|import)\s+langchain\w*\b", re.M)
_LOADERS = {"load_local", "aload_local", "load_llm", "load_chain", "load_prompt", "load", "loads", "load_agent", "load_embedded_docs"}
_FLAG = re.compile(r"(?<![\w-])--trust[-_]request[-_]chat[-_]template(?![\w-])(?P<value>\s*=\s*[^\s,\]\\]+)?", re.I)
_ASSIGN = re.compile(
    r"""(?<![\w-])["']?trust_request_chat_template["']?\s*(?:=(?!=)|:)\s*["']?(?:true|1|yes)["']?(?![\w])""",
    re.I,
)


def _is_true(n, scope):
    if n is None:
        return False
    n = scope.resolve(n)
    return isinstance(n, ast.Constant) and n.value is True


def scan_langchain_deserialization(rel: str, text: str, suffix: str) -> list[Finding]:
    if suffix != ".py" or "allow_dangerous_deserialization" not in text or not _LANGCHAIN.search(text):
        return []
    try:
        tree = _parse_python_source(text)
        hits = set()
        for _, nodes in _scopes(tree):
            scope = _Scope(nodes)
            for n in nodes:
                if not isinstance(n, ast.Call):
                    continue
                name = _chain(n.func).rsplit(".", 1)[-1]
                if isinstance(n.func, ast.Attribute):
                    name = n.func.attr
                if name not in _LOADERS:
                    continue
                for kw in n.keywords:
                    if kw.arg == "allow_dangerous_deserialization" and _is_true(kw.value, scope):
                        hits.add(n.lineno)
                    elif kw.arg is None:
                        options = scope.resolve(kw.value)
                        if isinstance(options, ast.Dict):
                            for k, v in zip(options.keys, options.values):
                                if isinstance(k, ast.Constant) and k.value == "allow_dangerous_deserialization" and _is_true(v, scope):
                                    hits.add(n.lineno)
        return [
            make_finding(
                "MCP039", rel,
                "LangChain loader explicitly enables dangerous deserialization; untrusted serialized data can execute code.",
                line=line, evidence="allow_dangerous_deserialization=True",
            )
            for line in sorted(hits)
        ]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []


def append_langchain_deserialization(result, target: str | Path) -> None:
    root = Path(target)
    for path in iter_files(root):
        if path.suffix.lower() != ".py" or path.is_symlink():
            continue
        if root.is_dir():
            parts = path.relative_to(root).parts
            if any(p.lower() in _SKIP for p in parts[:-1]) or _TEST_NAME.search(path.name):
                continue
        text = safe_read_text(path)
        if text and "allow_dangerous_deserialization" in text:
            result.findings.extend(scan_langchain_deserialization(rel_target(path, root), text, ".py"))


def _flag_enabled(value: str) -> bool:
    m = _FLAG.fullmatch(value.strip())
    if not m:
        return False
    assigned = m.group("value")
    return assigned is None or assigned.lstrip()[1:].strip().strip("\"'").lower() in {"true", "1", "yes"}


def _without_comment(line: str, suffix: str) -> str:
    quote = ""
    i = 0
    while i < len(line):
        c = line[i]
        if c == "\\" and quote:
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
        elif suffix in {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".go"} and line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def scan_request_chat_templates(rel: str, text: str, suffix: str) -> list[Finding]:
    low = text.lower()
    if "vllm" not in low or not ("trust-request-chat-template" in low or "trust_request_chat_template" in low):
        return []
    hits: set[int] = set()
    try:
        if suffix == ".py":
            tree = _parse_python_source(text)
            for _, nodes in _scopes(tree):
                scope = _Scope(nodes)
                for n in nodes:
                    if isinstance(n, ast.Call):
                        for kw in n.keywords:
                            if kw.arg == "trust_request_chat_template" and _is_true(kw.value, scope):
                                hits.add(n.lineno)
                    elif isinstance(n, ast.Dict):
                        for k, v in zip(n.keys, n.values):
                            if isinstance(k, ast.Constant) and k.value == "trust_request_chat_template" and _is_true(v, scope):
                                hits.add(getattr(k, "lineno", n.lineno))
                    if isinstance(n, (ast.List, ast.Tuple)):
                        for e in n.elts:
                            if isinstance(e, ast.Constant) and isinstance(e.value, str) and _flag_enabled(e.value):
                                hits.add(e.lineno)
                    if isinstance(n, ast.Call):
                        name = _chain(n.func)
                        if name in {"os.system", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "os.putenv"}:
                            if n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                                for m in _FLAG.finditer(n.args[0].value):
                                    if _flag_enabled(m.group(0)):
                                        hits.add(n.lineno)
                        if name in {"os.putenv", "os.environ.setdefault"} and len(n.args) >= 2:
                            k, v = n.args[:2]
                            if isinstance(k, ast.Constant) and k.value == "trust_request_chat_template" and isinstance(v, ast.Constant) and str(v.value).lower() in {"true", "1", "yes"}:
                                hits.add(n.lineno)
                    if isinstance(n, ast.Assign):
                        for t in n.targets:
                            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and t.slice.value == "trust_request_chat_template" and _is_true(n.value, scope):
                                hits.add(n.lineno)
        else:
            code = text
            if suffix in {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".go"}:
                from remmap.scanners.mcp_bind import _strip_comments
                code = _strip_comments(text, ".js")
            for i, original in enumerate(code.splitlines(), 1):
                stripped = original.lstrip()
                if stripped.startswith(("#", "//", "/*", "* ")):
                    continue
                line = _without_comment(original, suffix)
                clean = line.lstrip()
                if re.match(r"(?:RUN\s+)?echo\b|(?:description|help)\s*:", clean, re.I):
                    continue
                enabled = any(_flag_enabled(m.group(0)) for m in _FLAG.finditer(line))
                if _ASSIGN.search(line):
                    enabled = True
                if enabled:
                    hits.add(i)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return [
        make_finding(
            "MDL042", rel,
            "vLLM accepts caller-supplied chat templates; callers can override the server's prompt structure.",
            line=line, evidence="trust_request_chat_template=enabled",
        )
        for line in sorted(hits)
    ]
