"""Offline behavioral checks for installation hooks of AI, MCP, and agent packages."""

from __future__ import annotations

import ast
import base64
import binascii
import json
import os
import re
import shlex
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from remmap._python_parse import literal_source as _literal_python_source
from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    deduplicate_findings,
    line_number_for_offset,
    rel_target,
    safe_read_text,
)

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef,import-not-found]

_HOOKS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare")
_MAX_BYTES = 2 * 1024 * 1024
_MAX_UNITS = 64
_SKIP = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".cache",
    "tests",
    "test",
    "__tests__",
} | set(FIXTURE_DIR_NAMES)

_AI_TOKENS = {
    "ai",
    "mcp",
    "llm",
    "llms",
    "agent",
    "agents",
    "agentic",
    "openai",
    "anthropic",
    "langchain",
    "langgraph",
    "langsmith",
    "llamaindex",
    "llama",
    "ollama",
    "gemini",
    "mistralai",
    "cohere",
    "huggingface",
    "transformers",
    "pytorch",
    "tensorflow",
    "autogen",
    "crewai",
    "fastmcp",
    "pydantic-ai",
    "a2a",
    "vllm",
    "embeddings",
    "chatbot",
    "copilot",
    "claude",
    "genai",
    "dspy",
    "haystack",
    "qdrant",
}
_AI_PACKAGES = {
    "torch",
    "torchvision",
    "tensorflow",
    "keras",
    "jax",
    "transformers",
    "sentence-transformers",
    "diffusers",
    "tokenizers",
    "onnxruntime",
    "litellm",
    "semantic-kernel",
    "llama-index",
    "llama-cpp-python",
    "google-generativeai",
    "google-genai",
    "groq",
    "together",
    "replicate",
    "chromadb",
    "pinecone",
    "weaviate-client",
    "huggingface-hub",
    "smolagents",
    "pyautogen",
    "agno",
    "autogen-agentchat",
    "openai-agents",
    "mcp",
    "fastmcp",
    "ollama",
    "vllm",
    "cohere",
    "mistralai",
    "anthropic",
    "openai",
    "ai",
    "tiktoken",
}
_AI_SCOPES = {
    "@modelcontextprotocol",
    "@anthropic-ai",
    "@langchain",
    "@llamaindex",
    "@huggingface",
    "@ai-sdk",
    "@google/genai",
    "@openai",
    "@xenova",
    "@mastra",
    "@pinecone-database",
    "@xenova/transformers",
}

_URL = re.compile(r"""(?:https?|ftp|wss?)://[^\s'"\x60<>),;]+""", re.IGNORECASE)
_BINARY = re.compile(
    r"(?:\.(?:exe|dll|so|dylib|bin|msi|elf|appimage|deb|rpm|whl|zip|tar|tgz|gz|xz|bz2)"
    r"(?:$|[?#/\s])|\.so\.\d+)",
    re.IGNORECASE,
)
_CREDENTIAL_FILE = re.compile(
    r"(?:"
    r"(?:^|[/\\\s'\"])\.(?:ssh|aws|gnupg|kube|docker|azure)[/\\]"
    r"|(?:^|[/\\\s'\"])\.(?:ssh|aws|netrc|npmrc|pypirc|git-credentials)(?:$|[/\\\s'\"])"
    r"|(?:^|[/\\\s'\"])(?:id_rsa|id_ed25519|id_ecdsa|credentials\.json)(?:$|\s|[/'\"])"
    r"|(?:^|[/\\\s'\"])(?:Claude|Cursor|claude_desktop_config\.json)(?:[/\\]|$)"
    r"|(?:/etc/shadow|Login Data|Local State|Cookies\.sqlite)"
    r")",
    re.IGNORECASE,
)
_SECRET_ENV = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)
_BUILD_COMMANDS = {
    "git",
    "tsc",
    "node-gyp",
    "cmake",
    "make",
    "gmake",
    "cc",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "cargo",
    "go",
    "rustc",
    "pkg-config",
    "uname",
    "npx",
    "npm",
    "yarn",
    "pnpm",
}


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _ai_name(value: str) -> bool:
    value = value.strip().lower()
    if not value:
        return False
    if _norm(value) in _AI_PACKAGES:
        return True
    if any(value == scope or value.startswith(scope + "/") for scope in _AI_SCOPES):
        return True
    tokens = [t for t in re.split(r"[^a-z0-9]+", value) if t]
    if any(t in _AI_TOKENS for t in tokens):
        return True
    joined = "-".join(tokens)
    return any(
        x in joined
        for x in (
            "model-context-protocol",
            "llama-index",
            "large-language-model",
            "machine-learning",
        )
    )


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


def _requirement_name(value: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9_.-]*)", value)
    return match.group(1) if match else ""


def _npm_ai(data: dict[str, Any]) -> bool:
    values = _strings(data.get("name")) + _strings(data.get("keywords"))
    for key in ("dependencies", "optionalDependencies", "peerDependencies"):
        values.extend(str(k) for k in _dict(data.get(key)))
    return any(_ai_name(v) for v in values)


def _chain(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _chain(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _chain(node.func) + "()"
    if isinstance(node, ast.Subscript):
        return _chain(node.value) + "[]"
    return ""


@dataclass
class Signal:
    rule: str
    line: int


@dataclass
class Unit:
    path: Path
    text: str
    hook: str
    line: int = 0
    signals: list[Signal] = field(default_factory=list)


def _urls(text: str) -> list[str]:
    return [m.group(0) for m in _URL.finditer(text)]


def _loopback_only(text: str) -> bool:
    urls = _urls(text)
    if not urls:
        return False
    try:
        return all(
            (urlsplit(u).hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
            for u in urls
        )
    except ValueError:
        return False


def _binary_url(text: str) -> bool:
    for url in _urls(text):
        try:
            path = urlsplit(url).path
        except ValueError:
            path = url
        if _BINARY.search(path):
            return True
    return False


def _decoded_suspicious(text: str) -> bool:
    """Recognize embedded encoded text containing commands, addresses, or credential paths."""
    for match in re.finditer(r"""['"]([A-Za-z0-9+/_-]{24,}={0,2})['"]""", text):
        value = match.group(1)
        if len(value) > 16384:
            continue
        candidates: list[bytes] = []
        try:
            candidates.append(
                base64.b64decode(
                    value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
                )
            )
        except (ValueError, binascii.Error):
            pass
        if len(value) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", value):
            candidates.append(bytes.fromhex(value))
        for candidate in candidates:
            try:
                decoded = candidate.decode("utf-8")
            except UnicodeError:
                continue
            if re.search(
                r"https?://|\b(?:curl|wget|powershell|subprocess|child_process)\b|"
                r"/bin/(?:ba)?sh|process\.env|os\.environ|\.ssh|\.aws",
                decoded,
                re.IGNORECASE,
            ):
                return True
    return False


def _js_views(text: str) -> tuple[str, str]:
    """Remove comments and produce a second view with literal contents masked."""
    clean = list(text)
    masked = list(text)
    i = 0
    n = len(text)

    def blank(target: list[str], start: int, end: int) -> None:
        for k in range(start, end):
            if target[k] != "\n":
                target[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(clean, i, end)
            blank(masked, i, end)
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(clean, i, end)
            blank(masked, i, end)
            i = end
        elif c in "'\"\x60":
            start = i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == c:
                    break
                i += 1
            end = min(i, n)
            blank(masked, start + 1, end)
            i = min(n, end + 1)
        else:
            i += 1
    return "".join(clean), "".join(masked)


def _call_end(masked: str, start: int) -> int:
    depth = 0
    for i in range(start, min(len(masked), start + 20000)):
        if masked[i] == "(":
            depth += 1
        elif masked[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    end = masked.find("\n", start)
    return len(masked) if end < 0 else end


def _js_imports(clean: str) -> tuple[dict[str, str], list[str]]:
    aliases: dict[str, str] = {}
    local: list[str] = []

    def module(name: str) -> str:
        return name.removeprefix("node:")

    def bind(name: str, alias: str, binding: str | None = None) -> None:
        name = module(name)
        if (name.startswith(("./", "../"))) and (name not in local):
            local.append(name)
        if binding is None:
            aliases[alias] = name
            return
        for item in binding.split(","):
            item = item.strip()
            if not item:
                continue
            parts = re.split(r"\s+as\s+|\s*:\s*", item)
            original = parts[0].strip()
            local_name = parts[-1].strip() if len(parts) > 1 else original
            if re.fullmatch(r"[A-Za-z_$][\w$]*", local_name):
                aliases[local_name] = name + "." + original

    for m in re.finditer(
        r"""(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        clean,
    ):
        binding, name = m.groups()
        if binding.startswith("{"):
            bind(name, "", binding[1:-1])
        else:
            bind(name, binding)
    for m in re.finditer(
        r"""\bimport\s+(?:type\s+)?([^;'"]+?)\s+from\s*['"]([^'"]+)['"]""",
        clean,
    ):
        binding, name = m.groups()
        binding = binding.strip()
        if binding.startswith("{"):
            bind(name, "", binding.strip("{} "))
        elif binding.startswith("*"):
            alias = re.search(r"\bas\s+([\w$]+)", binding)
            if alias:
                bind(name, alias.group(1))
        else:
            bind(name, binding.split(",")[0].strip())
            rest = re.search(r"\{([^}]*)\}", binding)
            if rest:
                bind(name, "", rest.group(1))
    for m in re.finditer(
        r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)['"](\.{1,2}/[^'"]+)['"]""",
        clean,
    ):
        if m.group(1) not in local:
            local.append(m.group(1))
    return aliases, local


def _benign_build(command: str) -> bool:
    command = command.strip()
    if not command or re.search(r"[;&|<>\x60\n]|\$\(", command):
        return False
    try:
        args = shlex.split(command)
    except ValueError:
        return False
    if not args:
        return False
    name = args[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    name = name.removesuffix(".exe")
    if name == "git":
        return len(args) > 1 and args[1] in {
            "describe",
            "rev-parse",
            "status",
            "log",
            "show",
            "ls-files",
            "branch",
        }
    if name in {"npm", "yarn", "pnpm", "npx"}:
        return (
            len(args) > 1
            and (
                args[1] in {"run", "build", "tsc"}
                or (name == "npx" and args[1] in {"tsc", "husky"})
            )
            and not any(a in {"install", "publish"} for a in args[1:3])
        )
    if name in {
        "tsc",
        "node-gyp",
        "cmake",
        "make",
        "gmake",
        "cc",
        "gcc",
        "g++",
        "clang",
        "clang++",
        "pkg-config",
        "uname",
    }:
        return True
    return name in {"cargo", "go", "rustc"} and (
        name == "rustc" or (len(args) > 1 and args[1] == "build")
    )


_PY_NETWORK = {
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib2.urlopen",
    "urllib.urlopen",
    "urllib.urlretrieve",
    "socket.create_connection",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
}
for _lib in ("requests", "httpx"):
    for _method in (
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "request",
        "stream",
    ):
        _PY_NETWORK.add(f"{_lib}.{_method}")

_PY_EXEC = {
    "os.system",
    "os.popen",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.execvpe",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execlpe",
    "os.spawnl",
    "os.spawnv",
    "os.spawnlp",
    "os.spawnvp",
    "os.posix_spawn",
    "os.posix_spawnp",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
}
_PY_DECODE = {
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.a85decode",
    "base64.b85decode",
    "base64.decodebytes",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "bytes.fromhex",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
}
_PY_DYNAMIC = {
    "exec",
    "eval",
    "builtins.exec",
    "builtins.eval",
    "compile",
    "marshal.loads",
    "pickle.loads",
    "pickle.load",
}
_PY_COMMAND_BASES = {
    "install",
    "develop",
    "egg_info",
    "build_py",
    "install_lib",
    "editable_wheel",
    "bdist_wheel",
    "sdist",
    "build_ext",
}


def _python_nodes(tree: ast.Module, *, all_functions: bool = False) -> list[ast.AST]:
    """Collect statements reachable during execution of an installation entry point."""
    functions: dict[str, list[ast.AST]] = {}
    commands: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.ClassDef):
            bases = [_chain(b).split(".")[-1].lower() for b in node.bases]
            if any(b in _PY_COMMAND_BASES for b in bases):
                commands.add(node.name)
        elif isinstance(node, ast.Call) and _chain(node.func).split(".")[-1] == "setup":
            for kw in node.keywords:
                if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                    for key, value in zip(kw.value.keys, kw.value.values):
                        if (
                            isinstance(key, ast.Constant)
                            and key.value in _PY_COMMAND_BASES
                            and isinstance(value, ast.Name)
                        ):
                            commands.add(value.id)

    active: list[ast.AST] = []
    visited: set[int] = set()
    pending: list[ast.AST] = list(tree.body)

    def enter_function(fn: ast.AST) -> None:
        if id(fn) not in visited:
            visited.add(id(fn))
            pending.extend(getattr(fn, "body", []))

    if all_functions:
        for fn_list in functions.values():
            for fn in fn_list:
                enter_function(fn)

    while pending:
        node = pending.pop()
        if id(node) in visited:
            continue
        visited.add(id(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pending.extend(node.decorator_list)
            pending.extend(node.args.defaults)
            continue
        if isinstance(node, ast.ClassDef):
            pending.extend(node.bases)
            pending.extend(node.decorator_list)
            if node.name in commands:
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        enter_function(member)
                    else:
                        pending.append(member)
            else:
                for member in node.body:
                    if not isinstance(
                        member, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                    ):
                        pending.append(member)
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            pending.extend(node.body if node.test.value else node.orelse)
            continue
        active.append(node)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            for fn in functions.get(node.id, []):
                enter_function(fn)
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "self"
        ):
            for fn in functions.get(node.attr, []):
                enter_function(fn)
        pending.extend(ast.iter_child_nodes(node))
    return sorted(
        active, key=lambda x: (getattr(x, "lineno", 0), getattr(x, "col_offset", 0))
    )


def _python_analysis(text: str) -> tuple[list[Signal], list[str]]:
    tree = _parse_python_source(text)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
                else:
                    first = item.name.split(".")[0]
                    aliases[first] = first
        elif (isinstance(node, ast.ImportFrom)) and (node.level == 0 and node.module):
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    def resolve(node: ast.AST | None) -> str:
        chain = _chain(node)
        first, dot, rest = chain.partition(".")
        return aliases.get(first, first) + (dot + rest if dot else "")

    nodes = _python_nodes(tree)
    imports: list[str] = []
    assignments: dict[str, ast.AST] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            imports.extend(item.name.replace(".", "/") for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            prefix = "../" * max(0, node.level - 1)
            name = prefix + node.module.replace(".", "/")
            imports.append(name)
            imports.extend(
                name + "/" + item.name for item in node.names if item.name != "*"
            )
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value
        ):
            assignments[node.target.id] = node.value

    def expanded(node: ast.AST, seen: frozenset[str] = frozenset()) -> list[ast.AST]:
        out: list[ast.AST] = []
        for child in ast.walk(node):
            out.append(child)
            if (
                isinstance(child, ast.Name)
                and child.id in assignments
                and child.id not in seen
                and len(seen) < 12
            ):
                out.extend(expanded(assignments[child.id], seen | {child.id}))
            if len(out) > 2000:
                break
        return out

    def literals(node: ast.AST) -> str:
        values: list[str] = []
        for child in expanded(node):
            if isinstance(child, ast.Constant) and isinstance(
                child.value, (str, bytes)
            ):
                value = child.value
                values.append(
                    value.decode("utf-8", "replace")
                    if isinstance(value, bytes)
                    else value
                )
        return "/".join(values)

    def command_value(node: ast.AST) -> str | None:
        seen: set[str] = set()
        while (
            isinstance(node, ast.Name)
            and node.id in assignments
            and node.id not in seen
        ):
            seen.add(node.id)
            node = assignments[node.id]
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple)):
            parts = []
            for item in node.elts:
                if not isinstance(item, ast.Constant) or not isinstance(
                    item.value, str
                ):
                    return None
                parts.append(item.value)
            return shlex.join(parts)
        return None

    signals: list[Signal] = []

    def add(rule: str, node: ast.AST) -> None:
        signals.append(Signal(rule, getattr(node, "lineno", 1)))

    parent: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[id(child)] = node

    def is_exec_decoded(call: ast.Call) -> bool:
        args: list[ast.AST] = list(call.args) + [kw.value for kw in call.keywords]
        for arg in args:
            for child in expanded(arg):
                if isinstance(child, ast.Call) and resolve(child.func) in _PY_DECODE:
                    return True
        return False

    active_text: list[str] = []
    network_present = False
    secret_env: list[ast.AST] = []

    for node in nodes:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            active_text.append(node.value)

    for node in nodes:
        if isinstance(node, ast.Subscript) and resolve(node.value) == "os.environ":
            key = node.slice
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and _SECRET_ENV.search(key.value)
            ):
                secret_env.append(node)
        if not isinstance(node, ast.Call):
            continue
        name = resolve(node.func)
        args: list[ast.AST] = list(node.args) + [kw.value for kw in node.keywords]
        argument_text = "/".join(literals(arg) for arg in args)

        if name in {"os.getenv", "os.environ.get", "os.environ.pop"} and node.args:
            key = command_value(node.args[0])
            if key and _SECRET_ENV.search(key):
                secret_env.append(node)

        socket_connect = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"connect", "sendto"}
            and any(
                isinstance(c, ast.Call) and resolve(c.func) in {"socket.socket"}
                for c in expanded(node.func.value)
            )
        )
        if name in _PY_NETWORK or socket_connect:
            context = argument_text
            if not _urls(context):
                context += "/" + "/".join(active_text)
            if not _loopback_only(context):
                network_present = True
                binary = _binary_url(argument_text) or (
                    not _urls(argument_text) and _binary_url(context)
                )
                if binary:
                    add("PBH005", node)
                else:
                    add("PBH001", node)

        if name in _PY_EXEC:
            command = command_value(node.args[0]) if node.args else None
            if name in {"asyncio.create_subprocess_exec"}:
                values = [command_value(a) for a in node.args]
                if values and all(v is not None for v in values):
                    command = shlex.join([v or "" for v in values])
            if name.startswith(("os.exec", "os.spawn")):
                for arg in node.args:
                    if isinstance(arg, (ast.List, ast.Tuple)):
                        candidate = command_value(arg)
                        if candidate:
                            command = candidate
            shell_signals = _shell_detection(command) if command is not None else []
            if command is not None:
                for rule in shell_signals:
                    signals.append(Signal(rule, getattr(node, "lineno", 1)))
            if command is None or (not _benign_build(command) and not shell_signals):
                add("PBH002", node)

        if name in _PY_DYNAMIC and is_exec_decoded(node):
            add("PBH003", node)

        if name in _PY_DECODE:
            original = " ".join(ast.get_source_segment(text, arg) or "" for arg in args)
            extra = []
            for arg in args:
                for child in expanded(arg):
                    if isinstance(child, ast.Constant) and isinstance(child.value, str):
                        extra.append(repr(child.value))
            if _decoded_suspicious(original + " " + " ".join(extra)):
                add("PBH003", node)

        file_read = name in {
            "open",
            "builtins.open",
            "io.open",
            "codecs.open",
            "os.open",
            "pathlib.Path.read_text",
            "pathlib.Path.read_bytes",
        } or (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"read_text", "read_bytes", "open"}
        )
        if file_read:
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
            path_text = argument_text
            if receiver is not None:
                path_text = literals(receiver) + "/" + path_text
            mode = None
            if name in {"open", "builtins.open", "io.open", "codecs.open"}:
                if len(node.args) > 1:
                    mode = command_value(node.args[1])
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = command_value(kw.value)
            if (not mode or "r" in mode) and _CREDENTIAL_FILE.search("/" + path_text):
                add("PBH004", node)

        # Serialized or transmitted bulk environment data is distinct from passing
        # an inherited environment to a local subprocess.
        collecting = (
            name
            in {
                "json.dumps",
                "json.dump",
                "str",
                "repr",
                "pickle.dumps",
                "base64.b64encode",
                "urllib.parse.urlencode",
            }
            or name in _PY_NETWORK
        )
        if collecting:
            direct_args = list(node.args)
            if name in _PY_NETWORK:
                direct_args += [
                    kw.value
                    for kw in node.keywords
                    if kw.arg in {"data", "json", "content", "body"}
                ]
            for arg in direct_args:
                children = expanded(arg)
                for child in children:
                    if isinstance(child, (ast.Name, ast.Attribute)) and resolve(
                        child
                    ) in {"os.environ", "os.environ.copy()", "os.environ.items()"}:
                        add("PBH004", node)
                        break
                else:
                    continue
                break

        if name in _PY_NETWORK:
            for arg in args:
                for child in expanded(arg):
                    if isinstance(child, ast.Call) and resolve(child.func) in {
                        "os.getenv",
                        "os.environ.get",
                    }:
                        key = command_value(child.args[0]) if child.args else None
                        if key and _SECRET_ENV.search(key):
                            add("PBH004", node)
                    elif (
                        isinstance(child, ast.Subscript)
                        and resolve(child.value) == "os.environ"
                    ):
                        key2 = literals(child)
                        if _SECRET_ENV.search(key2):
                            add("PBH004", node)

    # Serialized values built in a dictionary also contain the underlying references.
    if network_present:
        for env_node in secret_env:
            # Include secrets written into a local collection that later reaches a request.
            for node in nodes:
                if isinstance(node, ast.Call) and resolve(node.func) in _PY_NETWORK:
                    for arg in list(node.args) + [kw.value for kw in node.keywords]:
                        if any(
                            isinstance(c, ast.Name)
                            and isinstance(parent.get(id(env_node)), ast.AST)
                            and c.id == _assigned_name(parent, env_node)
                            for c in expanded(arg)
                        ):
                            add("PBH004", env_node)

    return signals, imports


def _assigned_name(parent: dict[int, ast.AST], node: ast.AST) -> str | None:
    current = node
    while id(current) in parent:
        current = parent[id(current)]
        if isinstance(current, ast.Assign):
            for target in current.targets:
                if isinstance(target, ast.Name):
                    return target.id
                if isinstance(target, ast.Subscript) and isinstance(
                    target.value, ast.Name
                ):
                    return target.value.id
            return None
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
    return None


def _shell_segments(text: str) -> list[tuple[str, str, int]]:
    """Split shell commands while retaining the separator preceding each command."""
    segments: list[tuple[str, str, int]] = []
    start = 0
    previous = ""
    quote = ""
    i = 0

    def flush(end: int, separator: str) -> None:
        nonlocal start, previous
        raw = text[start:end]
        if raw.strip():
            offset = start + len(raw) - len(raw.lstrip())
            segments.append((raw.strip(), previous, offset))
        start = end
        previous = separator

    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            if i + 1 < len(text) and text[i + 1] == "\n":
                i += 2
                continue
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        if c == "#" and (i == 0 or text[i - 1].isspace()):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            flush(i, "")
            start = end
            i = end
            continue
        if c in ";&|\n":
            end = i
            sep = c
            if i + 1 < len(text) and text[i : i + 2] in {"&&", "||"}:
                sep = text[i : i + 2]
                i += 1
            flush(end, sep)
            i += 1
            start = i
            continue
        i += 1
    flush(len(text), "")
    return segments


def _tokens(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        args = list(lexer)
    except ValueError:
        args = command.split()
    while args:
        head = args[0]
        if (
            head in {"sudo", "env", "command", "exec", "cross-env", "nohup"}
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", head)
            or head in {"then", "do", "else", "(", "{"}
        ):
            args = args[1:]
        else:
            break
    return args


def _program(value: str) -> str:
    name = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.removesuffix(".exe")


_INTERPRETERS = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "node",
    "nodejs",
    "pwsh",
    "powershell",
}
_DOWNLOADERS = {"curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"}


def _shell_detection(text: str) -> list[str]:
    out: list[str] = []
    previous_pipe_source = ""
    downloaded = False
    executable = False
    for raw, separator, _ in _shell_segments(text):
        args = _tokens(raw)
        if not args:
            continue
        program = _program(args[0])
        if program in {"echo", "printf", ":", "true", "false"}:
            previous_pipe_source = ""
            continue
        if program in _DOWNLOADERS:
            if not _loopback_only(raw):
                downloaded = True
                out.append("PBH005" if _binary_url(raw) else "PBH001")
        elif program in {"nc", "ncat", "netcat", "scp", "sftp"}:
            if not _loopback_only(raw):
                out.append("PBH001")
        elif program == "certutil" and any(
            a.lower() in {"-urlcache", "-verifyctl"} for a in args[1:]
        ):
            if not _loopback_only(raw):
                downloaded = True
                out.append("PBH005" if _binary_url(raw) else "PBH001")
        elif program in {"powershell", "pwsh"}:
            lower = [a.lower() for a in args[1:]]
            if any(a in {"-enc", "-encodedcommand", "-e"} for a in lower):
                out.append("PBH003")
            body = " ".join(args[1:])
            if re.search(
                r"\b(?:Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|iwr|irm)\b",
                body,
                re.IGNORECASE,
            ):
                downloaded = True
                if not _loopback_only(body):
                    out.append("PBH005" if _binary_url(body) else "PBH001")

        if program == "base64" and any(
            a in {"-d", "-D", "--decode", "-di"} for a in args[1:]
        ):
            previous_pipe_source = "decode"
            continue
        if (
            separator == "|"
            and previous_pipe_source in {"decode", "download"}
            and program in _INTERPRETERS
        ):
            out.append("PBH003" if previous_pipe_source == "decode" else "PBH002")

        if (
            program
            in {
                "cat",
                "head",
                "tail",
                "less",
                "cp",
                "tar",
                "zip",
                "base64",
                "type",
                "get-content",
            }
        ) and (any(_CREDENTIAL_FILE.search("/" + a) for a in args[1:])):
            out.append("PBH004")
        if program in {"printenv"} and len(args) == 1:
            out.append("PBH004")
        if re.search(r"(?:^|\s)(?:env|printenv|set)\s*(?:>|\||$)", raw) and program in {
            "env",
            "printenv",
            "set",
        }:
            out.append("PBH004")
        if program in _DOWNLOADERS:
            for match in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", raw):
                if (
                    _SECRET_ENV.search(match.group(1))
                    and (not raw.lower().strip().startswith(("echo ", "printf ")))
                ) and (
                    re.search(
                        "(?:^|\\s)(?:-d|--data(?:-\\w+)?|-F|--form|--post-data|--post-file)(?:\\s|=)",
                        raw,
                    )
                ):
                    out.append("PBH004")
            if re.search(
                r"(?:@|@-)[^ \t]*(?:\.ssh|\.aws|\.npmrc|\.pypirc|\.netrc)", raw
            ):
                out.append("PBH004")
        if re.search(r"/dev/(?:tcp|udp)/", raw):
            out.append("PBH001")
        if program == "chmod" and any(
            re.fullmatch(r"(?:[augo]*\+x|[0-7]?[1357][0-7]{2})", a) for a in args[1:]
        ):
            executable = True

        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
            for idx, arg in enumerate(args[1:], 1):
                if arg in {"-c", "-lc", "-ec"} and idx + 1 < len(args):
                    out.extend(_shell_detection(args[idx + 1]))
                    break

        if program in _DOWNLOADERS:
            previous_pipe_source = "download"
        elif program == "eval" and re.search(r"base64|xxd", raw):
            out.append("PBH003")
            previous_pipe_source = ""
        else:
            previous_pipe_source = ""

    # env piped to another process leaves no arguments after stripping prefixes.
    if (re.search("(?:^|[;&|\\n])\\s*env\\s*(?:\\||>(?!&))", text)) and (
        not re.fullmatch("\\s*(?:echo|printf)\\b[^\\n;&|]*", text)
    ):
        out.append("PBH004")

    if downloaded and executable and "PBH005" not in out:
        out.append("PBH005")
    if "PBH005" in out:
        out = [r for r in out if r != "PBH001"]
    return list(dict.fromkeys(out))


def _js_analysis(text: str) -> tuple[list[Signal], list[str]]:
    clean, masked = _js_views(text)
    aliases, imports = _js_imports(clean)
    signals: list[Signal] = []

    def canonical(value: str) -> str:
        first, dot, rest = value.partition(".")
        if first in aliases:
            return aliases[first] + (dot + rest if dot else "")
        return value

    calls: list[tuple[str, int, str]] = []
    for m in re.finditer(
        r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(", masked
    ):
        value = re.sub(r"\s+", "", m.group(1))
        start = m.end() - 1
        end = _call_end(masked, start)
        calls.append((canonical(value), m.start(), clean[start + 1 : end - 1]))
    for m in re.finditer(
        r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([\w$]+)\s*\(""", clean
    ):
        module = m.group(1)
        module = module.removeprefix("node:")
        start = m.end() - 1
        end = _call_end(masked, start)
        calls.append((module + "." + m.group(2), m.start(), clean[start + 1 : end - 1]))

    variables: dict[str, str] = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", masked):
        end = m.end()
        depth = 0
        while end < len(masked):
            c = masked[end]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ";\n":
                break
            end += 1
        variables[m.group(1)] = clean[m.end() : end]

    def expand(value: str) -> str:
        result = value
        seen: set[str] = set()
        queue = list(re.findall(r"[A-Za-z_$][\w$]*", value))
        while queue and len(result) < 30000:
            name = queue.pop()
            if name in seen or name not in variables:
                continue
            seen.add(name)
            content = variables[name]
            result += "\n" + content
            queue.extend(re.findall(r"[A-Za-z_$][\w$]*", content))
        return result

    def add(rule: str, pos: int) -> None:
        signals.append(Signal(rule, line_number_for_offset(text, pos)))

    network_calls: list[tuple[int, str]] = []
    chmod_positions: list[int] = []
    decoder = re.compile(
        r"""\batob\s*\(|\bBuffer\s*\.\s*from\s*\([\s\S]{0,18000}?['"](?:base64|base64url|hex)['"]|\bString\.fromCharCode\s*\(|\b(?:zlib\.)?(?:gunzipSync|inflateSync|unzipSync|brotliDecompressSync)\s*\("""
    )

    for name, pos, args in calls:
        context = expand(args)
        is_network = (
            name
            in {
                "fetch",
                "globalThis.fetch",
                "global.fetch",
                "window.fetch",
                "axios",
                "got",
                "got.get",
                "got.post",
                "node-fetch",
                "undici.fetch",
                "undici.request",
                "undici.stream",
                "net.connect",
                "net.createConnection",
                "tls.connect",
                "dns.resolve",
                "dns.resolve4",
                "dns.resolveTxt",
                "dns.resolveAny",
                "needle",
                "needle.get",
                "needle.post",
                "request",
            }
            and (
                name != "request"
                or aliases.get("request") == "request"
                or "request" in aliases
            )
        ) or bool(
            re.fullmatch(
                r"(?:http|https)\.(?:get|request)|axios\.(?:get|post|put|patch|delete|request|head)|"
                r"got\.(?:put|stream)|https\.globalAgent",
                name,
            )
        )
        if is_network:
            url_context = context if _urls(context) else clean
            if not _loopback_only(url_context):
                network_calls.append((pos, context))
                binary = _binary_url(context) or (
                    not _urls(context) and _binary_url(url_context)
                )
                add("PBH005" if binary else "PBH001", pos)
                if re.search(
                    r"\bprocess\s*\.\s*env\b\s*(?![\w$.\[])", context
                ) or _js_secret_env(context):
                    add("PBH004", pos)

        if name.startswith("child_process.") and name.split(".")[-1] in {
            "exec",
            "execSync",
            "execFile",
            "execFileSync",
            "spawn",
            "spawnSync",
            "fork",
        }:
            command = _js_command(args, variables)
            if command is None and _safe_git_wrapper(clean, masked, pos):
                continue
            if command is not None:
                found = _shell_detection(command)
                for rule in found:
                    add(rule, pos)
                if not found and not _benign_build(command):
                    add("PBH002", pos)
            else:
                add("PBH002", pos)

        if name in {
            "eval",
            "Function",
            "vm.runInThisContext",
            "vm.runInNewContext",
            "vm.runInContext",
            "vm.compileFunction",
            "vm.Script",
            "Script",
        }:
            if name == "Script" and "Script" not in aliases:
                continue
            if decoder.search(context):
                add("PBH003", pos)

        if (
            name in {"atob", "Buffer.from"}
            and (
                name == "atob" or re.search("['\"](?:base64|base64url|hex)['\"]", args)
            )
        ) and (_decoded_suspicious(context)):
            add("PBH003", pos)

        if re.fullmatch(
            r"(?:fs|fs/promises|fs\.promises)\.(?:readFile|readFileSync|createReadStream|open|openSync)",
            name,
        ):
            mode = re.findall(r"""['"]([wax][+b]?)['"]""", args)
            if not mode and _CREDENTIAL_FILE.search("/" + _join_path_literals(context)):
                add("PBH004", pos)

        if name == "JSON.stringify":
            _, masked_context = _js_views(context)
            if re.search(r"\bprocess\s*\.\s*env\b(?!\s*[.\[])", masked_context):
                add("PBH004", pos)

        if (name in {"fs.chmod", "fs.chmodSync"}) and (
            re.search("\\b0o?[0-7]?[1357][0-7]{2}\\b", args)
        ):
            chmod_positions.append(pos)

    for m in re.finditer(r"\bnew\s+WebSocket\s*\(", masked):
        start = m.end() - 1
        context = expand(clean[start + 1 : _call_end(masked, start) - 1])
        if not _loopback_only(context):
            add("PBH001", start)

    if (
        network_calls
        and chmod_positions
        and not any(s.rule == "PBH005" for s in signals)
    ):
        signals = [s for s in signals if s.rule != "PBH001"]
        add("PBH005", network_calls[0][0])
    return signals, imports


def _join_path_literals(context: str) -> str:
    values = [
        m.group(2)
        for m in re.finditer(r"""(['"])((?:\\.|(?!\1).)*)\1""", context, re.DOTALL)
    ]
    return "/".join(values) if values else context


def _js_secret_env(context: str) -> bool:
    for m in re.finditer(
        r"""\bprocess\s*\.\s*env\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['"]([^'"]+)['"]\s*\])""",
        context,
    ):
        if _SECRET_ENV.search(m.group(1) or m.group(2) or ""):
            return True
    return bool(re.search(r"\bprocess\s*\.\s*env\b(?!\s*[.\[])", context))


def _safe_git_wrapper(clean: str, masked: str, pos: int) -> bool:
    """Accept a small Git wrapper only when every invocation uses local Git settings."""
    args = re.match(
        r"""spawn(?:Sync)?\s*\(\s*(['"])git\1\s*,\s*([A-Za-z_$][\w$]*)\s*[,)]""",
        clean[pos:],
    )
    # Imported names can alias spawnSync; match the argument list independently.
    if not args:
        opening = masked.find("(", pos)
        args = re.match(
            r"""\s*(['"])git\1\s*,\s*([A-Za-z_$][\w$]*)\s*[,)]""", clean[opening + 1 :]
        )
        if not args:
            return False
        parameter = args.group(2)
    else:
        parameter = args.group(2)

    declarations = list(
        re.finditer(
            r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{",
            masked,
        )
    )
    for declaration in reversed(declarations):
        if declaration.end() > pos or declaration.group(2) != parameter:
            continue
        depth = 1
        end = declaration.end()
        while end < len(masked) and depth:
            if masked[end] == "{":
                depth += 1
            elif masked[end] == "}":
                depth -= 1
            end += 1
        if end <= pos:
            continue
        wrapper = declaration.group(1)
        uses = list(
            re.finditer(r"(?<![\w$.])" + re.escape(wrapper) + r"(?![\w$])", masked)
        )
        calls = 0
        for use in uses:
            if (
                use.start() < declaration.start(2)
                and use.start() >= declaration.start()
            ):
                continue
            tail = clean[use.end() :]
            call = re.match(r"\s*\(\s*\[([^\]]*)\]\s*\)", tail)
            if not call:
                return False
            body = call.group(1)
            items = re.findall(r"""['"]([^'"\n]*)['"]""", body)
            leftover = re.sub(r"""['"][^'"\n]*['"]""", "", body)
            if leftover.replace(",", "").strip() or not items:
                return False
            local_git = items[0] in {
                "describe",
                "rev-parse",
                "status",
                "log",
                "show",
                "ls-files",
                "branch",
            }
            local_hooks = (
                len(items) == 3
                and items[:2] == ["config", "core.hooksPath"]
                and not items[2].startswith("-")
            )
            if not (local_git or local_hooks):
                return False
            calls += 1
        return calls > 0
    return False


def _js_command(args: str, variables: dict[str, str]) -> str | None:
    first = args.lstrip()
    literal = re.match(r"""(['"])([^'"\n]*)\1""", first)
    if literal:
        command = literal.group(2)
    else:
        variable = re.match(r"([A-Za-z_$][\w$]*)\s*(?:,|$)", first)
        if not variable or variable.group(1) not in variables:
            return None
        value = variables[variable.group(1)].strip()
        match = re.fullmatch(r"""(['"])([^'"\n]*)\1""", value)
        if not match:
            return None
        command = match.group(2)
        literal = match
    rest = first[literal.end() :].lstrip()
    if rest.startswith("+"):
        return None
    if rest.startswith(","):
        second = rest[1:].lstrip()
        if second and not second.startswith(("[", "{")):
            return None
        array = re.match(r",\s*\[([^\]]*)\]", rest)
        if array:
            body = array.group(1).strip()
            if body:
                items = re.findall(r"""['"]([^'"\n]*)['"]""", body)
                leftover = re.sub(r"""['"][^'"\n]*['"]""", "", body)
                if leftover.replace(",", "").strip():
                    return None
                command += " " + shlex.join(items)
    return command


class _Audit:
    def __init__(self, target: Path) -> None:
        self.target = target
        self.result = ScanResult(
            subcommand="package_behavior",
            target=str(target),
            scanners_run=["package_behavior"],
        )
        self.scanned: set[Path] = set()
        self.cache: dict[Path, str | None] = {}
        self.emitted: set[tuple[str, Path, int]] = set()

    def read(self, path: Path) -> str | None:
        if path not in self.cache:
            if path.is_symlink():
                self.cache[path] = None
            else:
                self.cache[path] = safe_read_text(path, max_bytes=_MAX_BYTES)
        return self.cache[path]

    def contained(self, base: Path, reference: str) -> Path | None:
        if not reference or "\x00" in reference:
            return None
        reference = reference.replace("\\", "/")
        candidate = Path(reference)
        if candidate.is_absolute():
            return None
        # Normalize lexical parent components, then reject any escape.
        path = Path(os.path.normpath(str(base / candidate)))
        try:
            relative = path.relative_to(base)
        except ValueError:
            return None
        current = base
        if current.is_symlink():
            return None
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                return None
        try:
            path.resolve().relative_to(base.resolve())
        except (ValueError, OSError):
            return None
        return path

    def resolve(
        self, base: Path, origin: Path, reference: str, kind: str
    ) -> Path | None:
        if kind == "python":
            stem = reference
            options = [stem + ".py", stem + "/__init__.py"]
            directories = [origin.parent, base]
        elif kind == "js":
            options = [reference]
            if Path(reference).suffix.lower() not in {
                ".js",
                ".cjs",
                ".mjs",
                ".ts",
                ".cts",
                ".mts",
            }:
                options += [
                    reference + ext
                    for ext in (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
                ]
                options += [
                    reference.rstrip("/") + "/index" + ext
                    for ext in (".js", ".cjs", ".mjs")
                ]
            directories = [origin]
        else:
            options = [reference]
            directories = [origin]
        for directory in directories:
            for option in options:
                joined = directory / option
                relative: str
                try:
                    relative = os.path.relpath(str(joined), str(base))
                except ValueError:
                    continue
                path = self.contained(base, relative)
                if path is not None and path.is_file():
                    return path
        return None

    def emit(self, unit: Unit, signals: list[Signal]) -> None:
        rules = {s.rule for s in signals}
        for signal in signals:
            rule = signal.rule
            if rule == "PBH001" and "PBH005" in rules:
                continue
            line = unit.line or signal.line
            key = (rule, unit.path, line)
            if key in self.emitted:
                continue
            self.emitted.add(key)
            self.result.findings.append(
                make_finding(
                    rule,
                    rel_target(unit.path, self.target),
                    f"Installation entry point '{unit.hook}' has a behavioral signal: "
                    + _MESSAGES[rule]
                    + ".",
                    line=line,
                    metadata={"install_hook": unit.hook},
                )
            )

    def run(self, base: Path, entries: list[tuple[Unit, str]]) -> None:
        queue: deque[tuple[Unit, str]] = deque(entries)
        seen: set[tuple[Path, str, int, str]] = set()
        count = 0
        while queue and count < _MAX_UNITS:
            unit, kind = queue.popleft()
            key = (unit.path, kind, unit.line, unit.text if unit.line else "")
            if key in seen:
                continue
            seen.add(key)
            count += 1
            self.scanned.add(unit.path)

            def follow(
                path: Path | None, next_kind: str, hook: str = unit.hook
            ) -> None:
                if path is None:
                    return
                content = self.read(path)
                if content is None:
                    self.result.errors.append(
                        f"{rel_target(path, self.target)}: unable to read installation script"
                    )
                    return
                queue.append((Unit(path, content, hook), next_kind))

            if kind == "shell":
                for raw, _, offset in _shell_segments(unit.text):
                    rules = _shell_detection(raw)
                    for rule in rules:
                        signals = [
                            Signal(rule, line_number_for_offset(unit.text, offset))
                        ]
                        # Preserve specificity when a unit both downloads a binary and
                        # contains a generic download signal.
                        overall = set(_shell_detection(unit.text))
                        if rule == "PBH001" and "PBH005" in overall:
                            continue
                        self.emit(unit, signals)
                    args = _tokens(raw)
                    if not args:
                        continue
                    program = _program(args[0])
                    directory = base
                    if program in {"npm", "pnpm", "yarn"}:
                        script = None
                        if len(args) >= 3 and args[1] in {"run", "run-script"}:
                            script = args[2]
                        elif program in {"pnpm", "yarn"} and len(args) >= 2:
                            script = args[1]
                        if script:
                            manifest = base / "package.json"
                            data = self.read(manifest)
                            try:
                                scripts = _dict(
                                    _dict(json.loads(data or "{}")).get("scripts")
                                )
                            except (ValueError, TypeError):
                                scripts = {}
                            value = scripts.get(script)
                            if isinstance(value, str):
                                line = line_number_for_offset(
                                    data or "",
                                    max(0, (data or "").find(json.dumps(script))),
                                )
                                queue.append(
                                    (Unit(manifest, value, unit.hook, line), "shell")
                                )
                        continue

                    if program in {
                        "sh",
                        "bash",
                        "zsh",
                        "dash",
                        "ksh",
                        "python",
                        "python3",
                        "node",
                        "nodejs",
                        "tsx",
                        "ts-node",
                    }:
                        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
                            next_kind = "shell"
                            inline_flags = {"-c", "-lc", "-ec"}
                        elif program in {"python", "python3"}:
                            next_kind = "python"
                            inline_flags = {"-c"}
                        else:
                            next_kind = "js"
                            inline_flags = {"-e", "--eval", "-p", "--print"}
                        idx = 1
                        while idx < len(args):
                            arg = args[idx]
                            if arg in inline_flags:
                                if idx + 1 < len(args):
                                    line = unit.line or line_number_for_offset(
                                        unit.text, offset
                                    )
                                    inline = Unit(
                                        unit.path, args[idx + 1], unit.hook, line
                                    )
                                    queue.append((inline, next_kind))
                                break
                            if arg.startswith("-"):
                                if arg in {
                                    "-r",
                                    "--require",
                                    "--import",
                                    "--loader",
                                    "-W",
                                    "-X",
                                }:
                                    idx += 2
                                else:
                                    idx += 1
                                continue
                            resolver_kind = next_kind
                            if next_kind == "python" and arg.endswith(".py"):
                                resolver_kind = "shell"
                            follow(
                                self.resolve(base, directory, arg, resolver_kind),
                                next_kind,
                            )
                            break
                        continue

                    if program not in {"echo", "printf"} and (
                        args[0].startswith(("./", "../"))
                        or Path(args[0]).suffix.lower()
                        in {".sh", ".py", ".js", ".cjs", ".mjs"}
                    ):
                        path = self.resolve(base, directory, args[0], "shell")
                        if path:
                            suffix = path.suffix.lower()
                            next_kind = (
                                "python"
                                if suffix == ".py"
                                else "js"
                                if suffix in {".js", ".cjs", ".mjs", ".ts"}
                                else "shell"
                            )
                            if next_kind == "shell" and suffix != ".sh":
                                content = self.read(path) or ""
                                first = content.splitlines()[0] if content else ""
                                if not first.startswith("#!"):
                                    continue
                                if "python" in first:
                                    next_kind = "python"
                                elif "node" in first:
                                    next_kind = "js"
                                elif not re.search(r"(?:ba|z|da|k)?sh\b", first):
                                    continue
                            follow(path, next_kind)

                # Detect relationships across adjacent pipeline segments and
                # download/chmod combinations split across commands.
                overall_rules = _shell_detection(unit.text)
                emitted_rules = {
                    f.rule_id
                    for f in self.result.findings
                    if f.target == rel_target(unit.path, self.target)
                }
                for rule in overall_rules:
                    if rule not in emitted_rules:
                        line = 1
                        pattern = {
                            "PBH001": r"\b(?:curl|wget|nc|ncat|netcat)\b",
                            "PBH002": r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b",
                            "PBH003": r"\bbase64\b|-enc\b",
                            "PBH004": r"\b(?:env|printenv|cat)\b",
                            "PBH005": r"\b(?:curl|wget|certutil)\b",
                        }[rule]
                        match = re.search(pattern, unit.text, re.IGNORECASE)
                        if match:
                            line = line_number_for_offset(unit.text, match.start())
                        self.emit(unit, [Signal(rule, line)])
                continue

            try:
                if kind == "python":
                    signals, imports = _python_analysis(unit.text)
                else:
                    signals, imports = _js_analysis(unit.text)
            except (SyntaxError, ValueError, RecursionError):
                self.result.errors.append(
                    f"{rel_target(unit.path, self.target)}: unable to parse installation script"
                )
                continue
            self.emit(unit, signals)
            for reference in imports:
                path = self.resolve(
                    base,
                    unit.path if kind == "python" else unit.path.parent,
                    reference,
                    kind,
                )
                if path is not None:
                    follow(path, kind)

    def python_metadata(self, base: Path, tree: ast.Module) -> tuple[bool, bool]:
        values: list[str] = []
        is_setup = False
        constants: dict[str, Any] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                try:
                    value = _literal_python_source(node.value)
                except (ValueError, TypeError, SyntaxError, RecursionError):
                    continue
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        constants[target.id] = value

        def literal(node: ast.AST) -> Any:
            if isinstance(node, ast.Name):
                return constants.get(node.id)
            try:
                return _literal_python_source(node)
            except (ValueError, TypeError, SyntaxError, RecursionError):
                return None

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and _chain(node.func).split(".")[-1] == "setup"
            ):
                is_setup = True
                for kw in node.keywords:
                    value = literal(kw.value)
                    if kw.arg == "name":
                        values.extend(_strings(value))
                    elif kw.arg == "keywords":
                        if isinstance(value, str):
                            values.extend(re.split(r"[, ]+", value))
                        else:
                            values.extend(_strings(value))
                    elif kw.arg == "install_requires":
                        values.extend(_requirement_name(v) for v in _strings(value))

        metadata = self.python_manifest_values(base)
        values.extend(metadata[0])
        return any(_ai_name(v) for v in values), is_setup

    def python_manifest_values(self, base: Path) -> tuple[list[str], dict[str, Any]]:
        values: list[str] = []
        data: dict[str, Any] = {}
        path = base / "pyproject.toml"
        text = self.read(path) if path.is_file() else None
        if text:
            try:
                data = _dict(tomllib.loads(text))
            except (ValueError, TypeError):
                data = {}
        project = _dict(data.get("project"))
        values.extend(_strings(project.get("name")))
        values.extend(_strings(project.get("keywords")))
        values.extend(
            _requirement_name(v) for v in _strings(project.get("dependencies"))
        )
        poetry = _dict(_dict(data.get("tool")).get("poetry"))
        values.extend(_strings(poetry.get("name")))
        values.extend(_strings(poetry.get("keywords")))
        values.extend(str(k) for k in _dict(poetry.get("dependencies")))

        cfg = base / "setup.cfg"
        cfg_text = self.read(cfg) if cfg.is_file() else None
        if cfg_text:
            import configparser

            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(cfg_text)
                for section, option in (
                    ("metadata", "name"),
                    ("metadata", "keywords"),
                    ("options", "install_requires"),
                ):
                    value = parser.get(section, option, fallback="")
                    if option == "install_requires":
                        values.extend(_requirement_name(v) for v in value.splitlines())
                    elif option == "keywords":
                        values.extend(re.split(r"[,\s]+", value))
                    else:
                        values.append(value)
            except configparser.Error:
                pass
        return values, data

    def consumer_ai(self, base: Path) -> bool:
        current = base
        while True:
            parts = current.parts
            indexes = [i for i, p in enumerate(parts) if p == "node_modules"]
            if not indexes:
                return False
            index = indexes[-1]
            parent = Path(*parts[:index])
            manifest = parent / "package.json"
            text = self.read(manifest) if manifest.is_file() else None
            if text:
                try:
                    if _npm_ai(_dict(json.loads(text))):
                        return True
                except ValueError:
                    pass
            current = parent
            if current == parent and "node_modules" not in current.parts:
                return False

    def package(self, manifest: Path) -> None:
        base = manifest.parent
        direct = self.target.is_file()
        text = self.read(manifest)
        if text is None:
            if direct:
                self.result.errors.append(
                    f"{rel_target(manifest, self.target)}: unable to read package manifest"
                )
            return

        if manifest.name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                if direct:
                    self.result.errors.append(
                        f"{rel_target(manifest, self.target)}: invalid package manifest"
                    )
                return
            data = _dict(data)
            scoped = _npm_ai(data) or self.consumer_ai(base)
            if not scoped:
                return
            self.scanned.add(manifest)
            scripts = _dict(data.get("scripts"))
            entries: list[tuple[Unit, str]] = []
            for hook in _HOOKS:
                command = scripts.get(hook)
                if not isinstance(command, str) or not command.strip():
                    continue
                match = re.search(r'"' + re.escape(hook) + r'"\s*:', text)
                line = line_number_for_offset(text, match.start()) if match else 1
                entries.append((Unit(manifest, command, hook, line), "shell"))
            self.run(base, entries)
            return

        if manifest.name == "setup.py":
            try:
                tree = _parse_python_source(text)
            except (SyntaxError, ValueError, RecursionError):
                if direct:
                    self.result.errors.append(
                        f"{rel_target(manifest, self.target)}: unable to parse installation script"
                    )
                return
            scoped, is_setup = self.python_metadata(base, tree)
            if scoped and is_setup:
                self.run(base, [(Unit(manifest, text, "setup.py"), "python")])
            return

        if manifest.name == "pyproject.toml":
            values, data = self.python_manifest_values(base)
            if not any(_ai_name(v) for v in values):
                return
            build = _dict(data.get("build-system"))
            backend = build.get("build-backend")
            if not isinstance(backend, str) or not build.get("backend-path"):
                return
            self.scanned.add(manifest)
            entries = []
            for directory in _strings(build.get("backend-path")):
                reference = (
                    directory.rstrip("/")
                    + "/"
                    + backend.split(":")[0].replace(".", "/")
                )
                for option in (reference + ".py", reference + "/__init__.py"):
                    path = self.contained(base, option)
                    if path is not None and path.is_file():
                        content = self.read(path)
                        if content is not None:
                            entries.append(
                                (Unit(path, content, "build-backend"), "python")
                            )
                        break
                if entries:
                    break
            self.run(base, entries)


_MESSAGES = {
    "PBH001": "network access at install time",
    "PBH002": "operating-system or downloaded command execution at install time",
    "PBH003": "encoded or obfuscated payload handling at install time",
    "PBH004": "access to credentials or bulk environment data at install time",
    "PBH005": "download of a binary or archive at install time",
}


def _manifests(target: Path) -> list[Path]:
    if target.is_file():
        return (
            [target]
            if target.name in {"package.json", "setup.py", "pyproject.toml"}
            and not target.is_symlink()
            else []
        )
    found: list[Path] = []
    for directory, dirs, files in os.walk(target, followlinks=False):
        current = Path(directory)
        dirs[:] = sorted(
            d
            for d in dirs
            if d.lower() not in _SKIP
            and not (d == ".bin" and current.name == "node_modules")
            and not (current / d).is_symlink()
        )
        for name in ("package.json", "setup.py", "pyproject.toml"):
            if name in files and not (current / name).is_symlink():
                found.append(current / name)
    return found


def scan_package_behavior(target: str | Path) -> ScanResult:
    """Check installation behavior without executing packages or contacting a network."""
    root = Path(target)
    audit = _Audit(root)
    if not root.exists():
        audit.result.errors.append(f"Target does not exist: {target}")
        return audit.result
    for manifest in _manifests(root):
        audit.package(manifest)
    audit.result.files_scanned = len(audit.scanned)
    audit.result.findings = deduplicate_findings(audit.result.findings)
    return audit.result
