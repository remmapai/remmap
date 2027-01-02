"""Agent code execution, LLM gateway authentication, and model serving checks (A2A030, GWY007, MDL043, OPT028)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

_JS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_SKIP = {
    "tests", "test", "__tests__", "integration_tests", "fixtures", "fixture", "testdata", "__mocks__",
    "docs", "doc", "examples", "example", "samples", "cookbook", "node_modules", ".git", ".venv",
    "venv", "vendor", "_vendor", "third_party", "site-packages", "dist", "build",
}
_TEST = re.compile(r"(?:^test_|[._-](?:test|spec)\.[^.]+$|_test\.(?:py|go)$|^conftest\.py$)", re.I)
_EXECUTORS = {
    "UnsafeLocalCodeExecutor": ("google.adk",),
    "LocalCommandLineCodeExecutor": ("autogen_ext", "autogen"),
    "PythonREPLTool": ("langchain_experimental", "langchain_community", "langchain"),
}
_MESSAGES = {
    "A2A030": "Agent framework configures an executor that runs model-generated code directly on the host.",
    "GWY007": "LiteLLM gateway allows requests when database authentication checks are unavailable.",
    "MDL043": "Ollama allows browser requests from every origin through a universal wildcard.",
    "OPT028": "vLLM explicitly disables automatic prefix caching, repeating computation for shared prompt prefixes.",
}


def _in_package(module: str, packages: tuple[str, ...]) -> bool:
    return any(module == p or module.startswith(p + ".") for p in packages)


def _chain(n: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
    else:
        return ""
    return ".".join(reversed(parts))


def _deployment(name: str) -> bool:
    p = Path(name)
    n = p.name.lower()
    return (
        p.suffix.lower() in {".yaml", ".yml", ".sh", ".bash", ".zsh", ".env", ".toml", ".json", ".service", ".tf", ".ps1"}
        or n.startswith(("dockerfile", "containerfile", ".env"))
        or n in {"makefile", "procfile", "justfile"}
    )


def _relevant(name: str, module: str) -> bool:
    suffix = Path(name).suffix.lower()
    if module == "a2a":
        return suffix == ".py" or suffix in _JS
    if module == "gateway":
        return suffix in {".yaml", ".yml", ".json"} or _deployment(name)
    if module == "model":
        return suffix == ".py" or suffix in _JS or _deployment(name)
    if module == "optimization":
        return suffix == ".py" or _deployment(name)
    return False


def _tokens(module: str, text: str) -> bool:
    if module == "a2a":
        return any(k in text for k in _EXECUTORS)
    if module == "gateway":
        return "allow_requests_on_db_unavailable" in text
    if module == "model":
        return "OLLAMA_ORIGINS" in text
    return "enable_prefix_caching" in text or "enable-prefix-caching" in text


def _findings(rule: str, rel: str, hits: dict[int, str]) -> list[Finding]:
    return [make_finding(rule, rel, _MESSAGES[rule], line=line, evidence=evidence) for line, evidence in sorted(hits.items())]


def _js_code(text: str) -> str:
    """Remove JavaScript comments while preserving strings and line numbers."""
    out: list[str] = []
    i = 0
    quote = ""
    while i < len(text):
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "\"'\x60":
            quote = c
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:end]))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def scan_local_executors(rel: str, text: str) -> list[Finding]:
    suffix = Path(rel).suffix.lower()
    if not _tokens("a2a", text):
        return []
    hits: dict[int, str] = {}
    try:
        if suffix == ".py":
            tree = _parse_python_source(text)
            direct: dict[str, str] = {}
            modules: dict[str, str] = {}
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom) and n.module and not n.level:
                    for a in n.names:
                        local = a.asname or a.name
                        if a.name in _EXECUTORS and _in_package(n.module, _EXECUTORS[a.name]):
                            direct[local] = a.name
                        else:
                            full = n.module + "." + a.name
                            if any(full == p or full.startswith(p + ".") or p.startswith(full + ".")
                                   for ps in _EXECUTORS.values() for p in ps):
                                modules[local] = full
                elif isinstance(n, ast.Import):
                    for a in n.names:
                        if any(a.name == p or a.name.startswith(p + ".") or p.startswith(a.name + ".")
                               for ps in _EXECUTORS.values() for p in ps):
                            if a.asname:
                                modules[a.asname] = a.name
                            else:
                                root = a.name.split(".")[0]
                                modules[root] = root
            # A locally defined class or function with the same name is not the framework class.
            shadowed = {n.name for n in ast.walk(tree) if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))}
            for n in ast.walk(tree):
                if not isinstance(n, ast.Call):
                    continue
                name = _chain(n.func)
                if not name:
                    continue
                root, _, rest = name.partition(".")
                if root in shadowed:
                    continue
                found = None
                if not rest:
                    found = direct.get(root)
                elif root in modules:
                    full = modules[root] + "." + rest
                    parent, _, last = full.rpartition(".")
                    if last in _EXECUTORS and _in_package(parent, _EXECUTORS[last]):
                        found = last
                if found:
                    hits[n.lineno] = found
        elif suffix in _JS and "@google/adk" in text:
            code = _js_code(text)
            names: set[str] = set()
            for m in re.finditer(r"""import\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"]@google/adk(?:/[^'"]*)?['"]""", code):
                for part in m.group(1).split(","):
                    a = re.fullmatch(r"\s*UnsafeLocalCodeExecutor(?:\s+as\s+([\w$]+))?\s*", part)
                    if a:
                        names.add(a.group(1) or "UnsafeLocalCodeExecutor")
            for m in re.finditer(r"""import\s+\*\s+as\s+([\w$]+)\s+from\s*['"]@google/adk(?:/[^'"]*)?['"]""", code):
                names.add(m.group(1) + ".UnsafeLocalCodeExecutor")
            for name in names:
                for m in re.finditer(r"(?<![\w$.])new\s+" + re.escape(name) + r"\s*\(", code):
                    # Ignore matches occurring inside a string on the same line.
                    start = code.rfind("\n", 0, m.start()) + 1
                    prefix = code[start:m.start()]
                    if prefix.count("'") % 2 or prefix.count('"') % 2 or prefix.count("\x60") % 2:
                        continue
                    hits[code.count("\n", 0, m.start()) + 1] = "UnsafeLocalCodeExecutor"
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return _findings("A2A030", rel, hits)


_GWY = "allow_requests_on_db_unavailable"
_TRUE_VALUES = {"true", "yes", "on", "1"}


def _gateway_true(v) -> bool:
    return v is True or (type(v) is int and v == 1) or (isinstance(v, str) and v.strip().lower() in _TRUE_VALUES)


def scan_gateway_fail_open(rel: str, text: str) -> list[Finding]:
    if _GWY not in text:
        return []
    p = Path(rel)
    suffix = p.suffix.lower()
    hits: dict[int, str] = {}
    if suffix == ".json":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return []
        enabled = False
        stack = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                general = item.get("general_settings")
                if isinstance(general, dict) and _gateway_true(general.get(_GWY)):
                    enabled = True
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
        if enabled:
            for i, line in enumerate(text.splitlines(), 1):
                if re.search(r'"' + _GWY + r'''"\s*:\s*(?:true|1\b|["'](?:true|yes|on|1)["'])''', line, re.I):
                    hits[i] = _GWY + "=true"
        return _findings("GWY007", rel, hits)

    if suffix in {".yaml", ".yml"}:
        section: int | None = None
        child: int | None = None
        for i, raw in enumerate(text.splitlines(), 1):
            line = re.sub(r"(?:^|\s+)#.*$", "", raw).rstrip()
            if not line.strip():
                continue
            if line.strip() in {"---", "..."}:
                section = child = None
                continue
            indent = len(line) - len(line.lstrip(" "))
            content = line.strip()
            if content.startswith("- "):
                indent += len(content) - len(content[2:].lstrip())
                content = content[2:].lstrip()
            if section is not None and indent <= section:
                section = child = None
            m = re.fullmatch(r"""["']?general_settings["']?\s*:\s*(.*)""", content)
            if m:
                section, child = indent, None
                value = m.group(1).strip()
                if value.startswith("{"):
                    f = re.search(r"""(?:^|[{,])\s*["']?""" + _GWY + r"""["']?\s*:\s*["']?(true|yes|on|1)["']?\s*(?=[,}])""", value, re.I)
                    if f:
                        hits[i] = _GWY + "=true"
                continue
            if section is not None and indent > section:
                if child is None:
                    child = indent
                if indent == child:
                    f = re.fullmatch(r"""["']?""" + _GWY + r"""["']?\s*:\s*["']?(true|yes|on|1)["']?""", content, re.I)
                    if f:
                        hits[i] = _GWY + "=true"
        return _findings("GWY007", rel, hits)
    return []


def _universal_origin(value) -> bool:
    if not isinstance(value, str):
        return False
    return any(part.strip() in {"*", "http://*", "https://*", "http://*:*", "https://*:*"} for part in value.split(","))


_ORIGIN_ASSIGN = re.compile(
    r"""(?<![\w])OLLAMA_ORIGINS(?:["']\s*\])?["']?\s*(?:=(?!=)|:)\s*"""
    r"""(?:\\?"([^"\n]*)\\?"|'([^'\n]*)'|([^\s;,&]+))"""
)


def _strip_hash(line: str) -> str:
    quote = ""
    for i, c in enumerate(line):
        if quote:
            if c == quote and (i == 0 or line[i - 1] != "\\"):
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def _ignored(line: str) -> bool:
    return bool(re.match(r"""\s*(?:#|//|/\*|\*\s|(?:RUN\s+)?echo\b|printf\b|(?:description|help)\s*:)""", line, re.I))


_JSON_ORIGIN_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:"]+', re.S)
_JSON_ORIGIN_ENTRY = re.compile(r"OLLAMA_ORIGINS\s*=\s*([^\r\n]*)")


def _json_ollama_origins(rel: str, text: str) -> list[Finding]:
    """Read structured Ollama environment settings from JSON configuration."""
    try:
        json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return []
    hits: dict[int, str] = {}
    frames: list[dict] = []
    tokens = list(_JSON_ORIGIN_TOKEN.finditer(text))

    def record(token) -> None:
        hits[text.count("\n", 0, token.start()) + 1] = "OLLAMA_ORIGINS=*"

    for i, token in enumerate(tokens):
        t = token.group()
        if t in ("{", "["):
            parent = frames[-1] if frames else None
            frames.append({"type": t, "key": None, "fields": {}, "parent": parent})
        elif t in ("}", "]"):
            if not frames:
                continue
            frame = frames.pop()
            if frame["type"] == "{":
                fields = frame["fields"]
                name = fields.get("name") or fields.get("Key")
                value = fields.get("value") or fields.get("Value")
                if name and name[0] == "OLLAMA_ORIGINS" and value and _universal_origin(value[0]):
                    record(name[1])
        elif t.startswith('"') and frames:
            value = json.loads(t)
            frame = frames[-1]
            if frame["type"] == "{" and i + 1 < len(tokens) and tokens[i + 1].group() == ":":
                frame["key"] = value
            elif frame["type"] == "{":
                key = frame["key"]
                frame["fields"][key] = (value, token)
                if key == "OLLAMA_ORIGINS" and _universal_origin(value):
                    record(token)
                elif key == "OLLAMA_ORIGINS":
                    continue
                elif len(frames) >= 2:
                    parent = frames[-2]
                    if (
                        parent
                        and parent["type"] == "{"
                        and parent.get("key") in {"data", "stringData"}
                        and parent["fields"].get("kind", (None,))[0] == "ConfigMap"
                    ):
                        suffix = Path(str(key)).suffix.lower()
                        if suffix in {".env", ".yaml", ".yml", ".json", ".sh"}:
                            if scan_ollama_origins(str(key), value):
                                record(token)
            elif frame["type"] == "[":
                entry = _JSON_ORIGIN_ENTRY.fullmatch(value)
                if entry and _universal_origin(entry.group(1)):
                    record(token)
    return _findings("MDL043", rel, hits)


def scan_ollama_origins(rel: str, text: str) -> list[Finding]:
    if "OLLAMA_ORIGINS" not in text:
        return []
    suffix = Path(rel).suffix.lower()
    hits: dict[int, str] = {}
    if suffix == ".json":
        try:
            return _json_ollama_origins(rel, text)
        except (ValueError, RecursionError, MemoryError):
            return []
    try:
        if suffix == ".py":
            tree = _parse_python_source(text)
            for n in ast.walk(tree):
                pairs: list[tuple[ast.AST, ast.AST]] = []
                if isinstance(n, ast.Dict):
                    pairs.extend((k, v) for k, v in zip(n.keys, n.values) if k is not None)
                    mapping = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                    if isinstance(mapping.get("name"), ast.Constant) and mapping["name"].value == "OLLAMA_ORIGINS" and "value" in mapping:
                        if isinstance(mapping["value"], ast.Constant) and _universal_origin(mapping["value"].value):
                            hits[n.lineno] = "OLLAMA_ORIGINS=*"
                elif isinstance(n, ast.Assign):
                    for t in n.targets:
                        if isinstance(t, ast.Subscript):
                            pairs.append((t.slice, n.value))
                elif isinstance(n, ast.Call) and _chain(n.func) in {"os.putenv", "os.environ.setdefault", "os.environ.update"} and len(n.args) >= 2:
                    pairs.append((n.args[0], n.args[1]))
                for k, v in pairs:
                    if (isinstance(k, ast.Constant) and k.value == "OLLAMA_ORIGINS"
                            and isinstance(v, ast.Constant) and _universal_origin(v.value)):
                        hits[getattr(k, "lineno", n.lineno)] = "OLLAMA_ORIGINS=*"
            return _findings("MDL043", rel, hits)

        code = _js_code(text) if suffix in _JS else text
        lines = code.splitlines()
        for i, raw in enumerate(lines, 1):
            if _ignored(raw):
                continue
            line = raw if suffix in _JS or suffix == ".json" else _strip_hash(raw)
            for m in _ORIGIN_ASSIGN.finditer(line):
                # Do not treat conditional property access or trailing comments as settings.
                value = next((g for g in m.groups() if g is not None), "")
                if _universal_origin(value):
                    hits[i] = "OLLAMA_ORIGINS=*"
            k = re.fullmatch(r"""\s*-\s*["']?name["']?\s*:\s*["']?OLLAMA_ORIGINS["']?\s*""", line)
            if k:
                for follow in lines[i:i + 3]:
                    s = _strip_hash(follow).strip()
                    if not s:
                        continue
                    if s.startswith("- "):
                        break
                    v = re.fullmatch(r"""["']?value["']?\s*:\s*(.*)""", s)
                    if v:
                        value = v.group(1).strip()
                        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                            value = value[1:-1]
                        if _universal_origin(value):
                            hits[i] = "OLLAMA_ORIGINS=*"
                        break
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return _findings("MDL043", rel, hits)


_VLLM_CALLS = {"LLM", "EngineArgs", "AsyncEngineArgs", "CacheConfig", "AsyncLLMEngine", "from_engine_args", "LLMEngine"}
_PREFIX_CLI = re.compile(r"(?<![\w-])--no[-_]enable[-_]prefix[-_]caching(?![\w-])(?:\s*=\s*([^\s,\]\\]+))?")


def _cli_disabled(arg: str) -> bool:
    m = _PREFIX_CLI.search(arg)
    return bool(m and (m.group(1) is None or m.group(1).strip("\"'").lower() in {"true", "1"}))


def scan_vllm_prefix_cache(rel: str, text: str) -> list[Finding]:
    if not _tokens("optimization", text) or "vllm" not in text.lower():
        return []
    suffix = Path(rel).suffix.lower()
    hits: dict[int, str] = {}
    try:
        if suffix == ".py":
            tree = _parse_python_source(text)
            imported: dict[str, str] = {}
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom) and n.module and _in_package(n.module, ("vllm",)):
                    for a in n.names:
                        imported[a.asname or a.name] = "vllm." + a.name
                elif isinstance(n, ast.Import):
                    for a in n.names:
                        if _in_package(a.name, ("vllm",)):
                            imported[a.asname or "vllm"] = a.name if a.asname else "vllm"
            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    name = _chain(n.func)
                    root, _, rest = name.partition(".")
                    full = (imported[root] + ("." + rest if rest else "")) if root in imported else ""
                    if full.startswith("vllm.") and full.rsplit(".", 1)[-1] in _VLLM_CALLS:
                        for kw in n.keywords:
                            if kw.arg == "enable_prefix_caching" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                                hits[kw.value.lineno] = "enable_prefix_caching=False"
                    if name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call",
                                "subprocess.check_output", "os.system", "asyncio.create_subprocess_exec",
                                "asyncio.create_subprocess_shell"}:
                        strings = [x for x in ast.walk(n) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
                        if any("vllm" in x.value.lower() for x in strings):
                            for x in strings:
                                if _cli_disabled(x.value):
                                    hits[x.lineno] = "--no-enable-prefix-caching"
                elif isinstance(n, ast.Dict) and imported:
                    for k, v in zip(n.keys, n.values):
                        if isinstance(k, ast.Constant) and k.value == "enable_prefix_caching" and isinstance(v, ast.Constant) and v.value is False:
                            hits[k.lineno] = "enable_prefix_caching=False"
            return _findings("OPT028", rel, hits)

        if not _deployment(rel):
            return []
        lines = text.splitlines()
        # Join shell and Dockerfile continuations while retaining the original line numbers.
        for i, raw in enumerate(lines, 1):
            if _ignored(raw):
                continue
            line = raw if suffix == ".json" else _strip_hash(raw)
            cli = _cli_disabled(line)
            if cli:
                # Require a model-server command in the same logical command or argument list.
                start = i - 1
                while start > 0 and lines[start - 1].rstrip().endswith("\\"):
                    start -= 1
                context = "\n".join(lines[start:i])
                structured = suffix in {".yaml", ".yml", ".json"} or bool(re.match(r"\s*(?:CMD|ENTRYPOINT|RUN)\b", lines[start], re.I))
                if "vllm" in context.lower() or structured:
                    hits[i] = "--no-enable-prefix-caching"
            if suffix in {".yaml", ".yml", ".json", ".toml"}:
                if re.search(r"""(?:^|[\s{,])["']?enable_prefix_caching["']?\s*[:=]\s*["']?false["']?\s*(?=$|[,}\s])""", line, re.I):
                    hits[i] = "enable_prefix_caching=false"
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return _findings("OPT028", rel, hits)


_SCANNERS = {
    "a2a": scan_local_executors,
    "gateway": scan_gateway_fail_open,
    "model": scan_ollama_origins,
    "optimization": scan_vllm_prefix_cache,
}


def _excluded(path: Path, root: Path) -> bool:
    if not root.is_dir():
        return False
    parts = path.relative_to(root).parts
    return bool(_TEST.search(path.name)) or any(p.lower() in _SKIP or p.lower().endswith("_tests") for p in parts[:-1])


def append_agent_runtime_checks(result, target: str | Path, module: str, *, additional_only: bool = False) -> None:
    root = Path(target)
    findings: list[Finding] = []
    for path in iter_files(root):
        if path.is_symlink() or not _relevant(path.name, module) or _excluded(path, root):
            continue
        if additional_only:
            from remmap.scanners.optimization import is_optimization_file
            if is_optimization_file(path):
                continue
        text = safe_read_text(path)
        if text and _tokens(module, text):
            findings.extend(_SCANNERS[module](rel_target(path, root), text) )
    for finding in findings:
        if module == "optimization":
            from remmap.scanners.optimization_precision import zero_savings
            zero_savings(finding, "inference-performance", "Prefix caching can reduce repeated inference computation; token savings are not estimated.")
    if isinstance(result, list):
        result.extend(findings)
    else:
        result.findings.extend(findings)
