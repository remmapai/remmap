"""Opt-in offline audit of agent and non-human identity posture (NHI001-NHI005)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source as _parse_python_source
from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import _strip_jsonc, parse_yaml_subset
from remmap.scanners.common import (
    MAX_TEXT_BYTES,
    deduplicate_findings,
    is_placeholder_secret,
    iter_files,
    rel_target,
)

try:
    import tomllib
except ImportError:  # Python 3.10
    from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]


def _s(words: str) -> set[str]:
    return {re.sub(r"[^a-z0-9]", "", w.lower()) for w in words.split()}


def _n(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


_CONFIG = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
_SKIP_DIRS = _s(
    "tests test __tests__ fixtures fixture docs documentation examples example samples sample "
    "benchmarks templates template vendor vendors third_party site-packages node_modules "
    "snapshots golden expected_outputs"
)
_MANIFESTS = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "composer.json",
    "composer.lock",
    "pyproject.toml",
    "pipfile",
    "uv.lock",
    "poetry.lock",
    "pnpm-lock.yaml",
    "cargo.toml",
    "deno.json",
    "deno.jsonc",
    "jsr.json",
}
_SKIP_TREES = _s(
    "properties patternProperties definitions $defs $id default defaults_schema inputs "
    "$schema dependencies devDependencies peerDependencies"
)
_SDK_DIRS = _s("sdk sdks _internal internal_sdk adapters_sdk")
_SDK_PACKAGES = re.compile(
    r"(?:^|[/@_.-])(?:sdk|sdks)$|^@(?:modelcontextprotocol|a2a-js|langchain|google-adk)/"
    r"(?:sdk|core|server|client|shared|protocol)$|"
    r"^(?:mcp|fastmcp|a2a-sdk|a2a-python|langchain|langchain-core|langgraph|"
    r"openai-agents|crewai|autogen|autogen-core|autogen-agentchat|semantic-kernel|"
    r"pydantic-ai|pydantic-ai-slim|google-adk|llama-index-core|haystack-ai|"
    r"@mastra/core|mastra|ai)$",
    re.IGNORECASE,
)
_AGENT_MODULES = (
    "mcp",
    "fastmcp",
    "a2a",
    "agents",
    "langchain",
    "langchain_core",
    "langgraph",
    "crewai",
    "autogen",
    "autogen_agentchat",
    "autogen_core",
    "semantic_kernel",
    "pydantic_ai",
    "google.adk",
    "llama_index",
    "haystack",
    "openai.agents",
    "agent_framework",
    "strands",
    "smolagents",
)
_MCP = _s("mcpServers mcp_servers context_servers mcp.servers")
_AGENTS = _s("agents subagents sub_agents child_agents worker_agents")
_SUBAGENTS = _s("subagents sub_agents child_agents worker_agents")
_NESTED = {
    "env",
    "environment",
    "headers",
    "httpheaders",
    "customheaders",
    "auth",
    "authentication",
    "credentials",
    "identity",
    "oauth",
    "oauth2",
    "serviceaccount",
    "secrets",
    "token",
    "tokens",
    "security",
    "settings",
    "config",
}
_MODEL_KEYS = re.compile(
    r"(?:openai|anthropic|gemini|google_?api|google_?genai|openrouter|groq|mistral|"
    r"cohere|together|deepseek|xai|huggingface|hf_?token|ollama|azure_?openai|"
    r"fireworks|perplexity|llm|langsmith|langchain)",
    re.IGNORECASE,
)
_CRED = re.compile(
    r"(?:token|apikey|clientsecret|authorization|bearer|secretaccesskey|privatekey|"
    r"serviceaccount|serviceaccountkey|credentialsjson|password|accesstoken)$"
)
_FORWARD = _s(
    "forward_client_token forward_user_token forward_access_token forward_authorization "
    "forward_authorization_header forward_incoming_token forward_incoming_authorization "
    "pass_through_token passthrough_token token_passthrough token_pass_through "
    "relay_user_token propagate_user_token propagate_access_token forward_oauth_token"
)
_INHERIT = _s(
    "inherit_credentials inherit_parent_credentials inherit_all_credentials "
    "copy_parent_credentials pass_all_credentials share_parent_credentials "
    "forward_all_credentials inherit_secrets inherit_parent_secrets"
)
_CRED_CONTAINER = _s("credentials secrets parent_credentials credential_set")
_LIMIT_CREDS = _s(
    "allowed_credentials credential_allowlist allowed_secrets secret_allowlist "
    "credentials_subset scoped_credentials"
)
_AUDIENCE = _s(
    "audience audiences aud resource resources target_audience target_resource "
    "allowed_audiences allowed_audience expected_audience"
)
_SCOPE = _s("scope scopes allowed_scopes delegated_scopes granted_scopes")
_TTL = {
    "expiresin": 1,
    "tokenttl": 1,
    "accesstokenttl": 1,
    "tokenexpiresin": 1,
    "accesstokenexpiresin": 1,
    "jwtttl": 1,
    "jwtexpiresin": 1,
    "tokenlifetime": 1,
    "accesstokenlifetime": 1,
    "credentialttl": 1,
    "credentiallifetime": 1,
    "agenttokenttl": 1,
    "tokenttlseconds": 1,
    "accesstokenttlseconds": 1,
    "jwtexpirationseconds": 1,
    "tokenexpirationseconds": 1,
    "tokenttlminutes": 60,
    "accesstokenttlminutes": 60,
    "tokenttldays": 86400,
    "accesstokenttldays": 86400,
    "credentiallifetimedays": 86400,
}
_NEVER = _s(
    "token_never_expires never_expiring_tokens allow_non_expiring_tokens "
    "non_expiring_tokens issue_non_expiring_tokens allow_non_expiring_access_tokens"
)
_CLAIMS = _s(
    "signed is_signed signed_identity identity_signed has_signed_identity "
    "verified_identity identity_verified claims_signed_identity"
)
_SIG = _s(
    "signature signatures jws card_signature card_signatures identity_signature "
    "identity_signatures signed_card signed_identity_token identity_token "
    "signature_file signature_path signature_url detached_signature"
)
_VERIFY_OFF = _s(
    "verify_agent_card_signature verify_agent_card_signatures verify_agent_signatures "
    "verify_agent_signature verify_identity_signature verify_signed_identity "
    "verify_mcp_server_signature verify_server_identity_signature"
)
_EXCHANGES = {
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "token-exchange",
    "token_exchange",
    "on_behalf_of",
    "on-behalf-of",
}
_MAX_TTL = 90 * 86400


@dataclass(frozen=True)
class Expr:
    text: str
    kind: str = "unknown"
    value: str = ""


@dataclass
class Ref:
    path: Path
    name: str


def _d(data: Any) -> dict[str, Any]:
    return {_n(k): v for k, v in data.items()} if isinstance(data, dict) else {}


def _inside(path: Path, root: Path) -> bool:
    try:
        p = path.resolve()
        return p == root or root in p.parents
    except (OSError, RuntimeError):
        return False


def _read(path: Path) -> str:
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TEXT_BYTES:
            raise ValueError("unreadable or oversized file")
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("oversized file")
    return raw.decode("utf-8-sig")


def _parse(path: Path, text: str) -> Any:
    suffix = path.suffix.lower()
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix in {".yaml", ".yml"}:
        if text.lstrip().startswith(("{", "[")):
            return json.loads(text)
        return parse_yaml_subset(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


def _disabled(d: dict[str, Any]) -> bool:
    return d.get("disabled") is True or d.get("enabled") is False


def _chain(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _chain(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _last(node: ast.AST | None) -> str:
    return _chain(node).rsplit(".", 1)[-1]


def _render(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return ""


@dataclass
class Module:
    path: Path
    text: str
    tree: ast.Module
    imports: dict[str, Ref] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    parents: dict[ast.AST, ast.AST] = field(default_factory=dict)
    functions: dict[str, ast.AST] = field(default_factory=dict)


class Audit:
    def __init__(self, root: Path) -> None:
        self.single = root.is_file()
        self.scan_root = root
        self.root = (root.parent if self.single else root).resolve()
        self.modules: dict[Path, Module | None] = {}
        self.packages: dict[Path, tuple[str, Path] | None] = {}
        self.findings: list[Finding] = []

    # Files and local imports -------------------------------------------------

    def module(self, path: Path) -> Module | None:
        path = path.absolute()
        if path in self.modules:
            return self.modules[path]
        self.modules[path] = None
        if path.is_symlink() or not _inside(path, self.root) or not path.is_file():
            return None
        try:
            text = _read(path)
            tree = _parse_python_source(text)
        except (OSError, ValueError, SyntaxError, RecursionError, UnicodeError):
            return None
        mod = Module(path, text, tree)
        self.modules[path] = mod
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                mod.parents[child] = parent
            if isinstance(
                parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                mod.functions.setdefault(parent.name, parent)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod.sources.add(alias.name)
                    target = self.resolve(path, alias.name, 0)
                    if target:
                        if alias.asname:
                            mod.imports[alias.asname] = Ref(target, "")
                        elif "." not in alias.name:
                            mod.imports[alias.name] = Ref(target, "")
            elif isinstance(node, ast.ImportFrom):
                name = node.module or ""
                if not node.level:
                    mod.sources.add(name)
                target = self.resolve(path, name, node.level)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    sub = self.resolve(
                        path, ".".join(x for x in (name, alias.name) if x), node.level
                    )
                    if target and self.has_symbol(target, alias.name):
                        mod.imports[local] = Ref(target, alias.name)
                    elif sub:
                        mod.imports[local] = Ref(sub, "")
                    elif target:
                        mod.imports[local] = Ref(target, alias.name)
        return mod

    def has_symbol(self, path: Path, name: str) -> bool:
        # Avoid recursive parsing while imports are being resolved.
        try:
            if path.is_symlink() or not _inside(path, self.root):
                return False
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            return False
        escaped = re.escape(name)
        return bool(
            re.search(
                rf"(?m)^(?:async\s+def|def|class)\s+{escaped}\b|^{escaped}\s*(?::[^=\n]*)?=",
                text,
            )
        )

    def resolve(self, path: Path, name: str, level: int) -> Path | None:
        bases: list[Path] = []
        if level:
            base = path.parent
            for _ in range(level - 1):
                base = base.parent
            bases.append(base)
        else:
            bases.append(path.parent)
            p = path.parent
            while p != self.root and self.root in p.parents:
                p = p.parent
                bases.append(p)
            bases.append(self.root / "src")
        rel = Path(*name.split(".")) if name else Path(".")
        for base in bases:
            stem = base / rel
            candidates = (
                [stem / "__init__.py"]
                if not name
                else [stem.with_suffix(".py"), stem / "__init__.py"]
            )
            for candidate in candidates:
                candidate = Path(os.path.abspath(candidate))
                if (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and _inside(candidate, self.root)
                ):
                    return candidate
        return None

    def package(self, path: Path) -> tuple[str, Path] | None:
        parent = path.resolve().parent
        start = parent
        visited: list[Path] = []
        found = None
        while parent == self.root or self.root in parent.parents:
            if parent in self.packages:
                found = self.packages[parent]
                break
            visited.append(parent)
            for name in ("package.json", "pyproject.toml"):
                manifest = parent / name
                if not manifest.is_file() or manifest.is_symlink():
                    continue
                try:
                    text = _read(manifest)
                    data = (
                        json.loads(text)
                        if name == "package.json"
                        else tomllib.loads(text)
                    )
                except (OSError, ValueError, RecursionError):
                    continue
                if not isinstance(data, dict):
                    continue
                if name == "package.json":
                    pkg = data.get("name")
                else:
                    project = data.get("project") or {}
                    tool = data.get("tool") or {}
                    poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
                    pkg = (
                        project.get("name") if isinstance(project, dict) else None
                    ) or (poetry.get("name") if isinstance(poetry, dict) else None)
                if isinstance(pkg, str):
                    found = (pkg, parent)
                    break
            if found or parent == self.root:
                break
            parent = parent.parent
        for p in visited:
            self.packages[p] = found
        self.packages[start] = found
        return found

    def sdk(self, path: Path) -> bool:
        try:
            parts = path.resolve().relative_to(self.root).parts[:-1]
        except ValueError:
            parts = ()
        if any(_n(p) in _SDK_DIRS for p in parts):
            return True
        if _n(path.stem) in {"sdk", "sdkcore", "baseadapter"}:
            return True
        pkg = self.package(path)
        if pkg and _SDK_PACKAGES.search(pkg[0]):
            relative = {
                p.lower() for p in path.resolve().relative_to(pkg[1]).parts[:-1]
            }
            return not bool(relative & {"deploy", "deployment", "deployments"})
        return False

    # Bindings ----------------------------------------------------------------

    def scope(self, mod: Module, node: ast.AST) -> ast.AST:
        current = mod.parents.get(node, mod.tree)
        while not isinstance(
            current,
            (
                ast.Module,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.ClassDef,
            ),
        ):
            current = mod.parents.get(current, mod.tree)
        return current

    def binding(
        self, mod: Module, name: str, node: ast.AST | None
    ) -> tuple[Module, ast.AST] | None:
        scopes: list[ast.AST] = []
        current: ast.AST = (
            self.scope(mod, node)
            if node is not None and node in mod.parents
            else mod.tree
        )
        while True:
            if not isinstance(current, ast.ClassDef) or not scopes:
                scopes.append(current)
            if current is mod.tree:
                break
            current = self.scope(mod, current) if current in mod.parents else mod.tree

        limit = getattr(node, "lineno", 10**9)
        for scope in scopes:
            candidates: list[tuple[int, ast.AST | None]] = []
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                args = scope.args
                for arg in [
                    *args.posonlyargs,
                    *args.args,
                    *args.kwonlyargs,
                    args.vararg,
                    args.kwarg,
                ]:
                    if arg is not None and arg.arg == name:
                        candidates.append((0, None))
            body = getattr(scope, "body", [])
            if isinstance(body, list):
                for stmt in self.statements(body):
                    line = getattr(stmt, "lineno", 0)
                    if scope is scopes[0] and node is not None and line > limit:
                        continue
                    targets: list[ast.AST] = []
                    value = None
                    if isinstance(stmt, ast.Assign):
                        targets, value = stmt.targets, stmt.value
                    elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
                        targets, value = [stmt.target], stmt.value
                        if isinstance(stmt, ast.AugAssign):
                            value = None
                    for target in targets:
                        if isinstance(target, ast.Name) and target.id == name:
                            candidates.append((line, value))
                        elif isinstance(target, (ast.Tuple, ast.List)) and any(
                            isinstance(x, ast.Name) and x.id == name
                            for x in ast.walk(target)
                        ):
                            candidates.append((line, None))
            if candidates:
                candidates.sort(key=lambda x: x[0])
                value = candidates[-1][1]
                return (mod, value) if value is not None else None
        ref = mod.imports.get(name)
        if ref and ref.name:
            return self.symbol(ref.path, ref.name, set())
        return None

    def statements(self, body: list[ast.stmt]):
        for stmt in body:
            yield stmt
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                yield from self.statements(stmt.body)
                yield from self.statements(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                yield from self.statements(stmt.body)
            elif isinstance(stmt, ast.Try):
                yield from self.statements(stmt.body)
                yield from self.statements(stmt.orelse)
                yield from self.statements(stmt.finalbody)
                for handler in stmt.handlers:
                    yield from self.statements(handler.body)

    def symbol(
        self, path: Path, name: str, seen: set[tuple[Path, str]]
    ) -> tuple[Module, ast.AST] | None:
        if (path, name) in seen or len(seen) > 5:
            return None
        seen = seen | {(path, name)}
        mod = self.module(path)
        if not mod:
            return None
        if name in mod.functions:
            return mod, mod.functions[name]
        for stmt in mod.tree.body:
            if isinstance(stmt, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                    return mod, stmt.value
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id == name
                and stmt.value is not None
            ):
                return mod, stmt.value
        ref = mod.imports.get(name)
        if ref and ref.name:
            return self.symbol(ref.path, ref.name, seen)
        return None

    def referenced(self, mod: Module, node: ast.AST) -> tuple[Module, ast.AST] | None:
        if isinstance(node, ast.Name):
            ref = mod.imports.get(node.id)
            if ref and ref.name:
                # A local parameter or assignment shadows an imported name.
                bound = self.binding(mod, node.id, node)
                if bound and bound[0] is not mod:
                    return bound
                local = self.symbol(mod.path, node.id, set())
                if local and (not bound or bound[1] is local[1]):
                    return local
                return None
            local_scope = self.scope(mod, node)
            if local_scope is not mod.tree:
                bound = self.binding(mod, node.id, node)
                local = self.symbol(mod.path, node.id, set())
                if local and bound and bound[1] is local[1]:
                    return local
                return None
            return self.symbol(mod.path, node.id, set())
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            ref = mod.imports.get(node.value.id)
            if ref and not ref.name:
                return self.symbol(ref.path, node.attr, set())
        return None

    def value(self, mod: Module, node: ast.AST | None, depth: int = 0) -> Any:
        if node is None:
            return Expr("")
        if depth > 12:
            return Expr(_render(node))
        if isinstance(node, ast.Constant):
            return node.value
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, (int, float))
        ):
            return -node.operand.value
        if isinstance(node, ast.Dict):
            out: dict[str, Any] = {}
            for key, val in zip(node.keys, node.values):
                if key is None:
                    spread = self.value(mod, val, depth + 1)
                    if isinstance(spread, dict):
                        out.update(spread)
                    else:
                        out["__dynamic__"] = spread
                else:
                    k = self.value(mod, key, depth + 1)
                    if isinstance(k, str):
                        out[k] = self.value(mod, val, depth + 1)
                    else:
                        out["__dynamic__"] = Expr(_render(node))
            return out
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [self.value(mod, x, depth + 1) for x in node.elts]
        if isinstance(node, ast.Name):
            bound = self.binding(mod, node.id, node)
            if (
                bound
                and bound[1] is not node
                and not isinstance(
                    bound[1], (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                )
            ):
                return self.value(bound[0], bound[1], depth + 1)
            return Expr(_render(node), "name", _render(node))
        if isinstance(node, ast.Subscript):
            if _chain(node.value) == "os.environ":
                key = self.value(mod, node.slice, depth + 1)
                if isinstance(key, str):
                    return Expr(_render(node), "env", key)
            inbound = _chain(node.value)
            if (
                inbound.endswith(".headers")
                and isinstance(node.slice, ast.Constant)
                and str(node.slice.value).lower() == "authorization"
                and self.inbound(inbound)
            ):
                return Expr(_render(node), "inbound", "authorization")
            return Expr(_render(node), "attribute", _render(node))
        if isinstance(node, ast.Attribute):
            text = _render(node)
            return Expr(text, "attribute", text)
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            envs: list[Expr] = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.append(str(part.value))
                elif isinstance(part, ast.FormattedValue):
                    val = self.value(mod, part.value, depth + 1)
                    if isinstance(val, Expr) and val.kind in {"env", "inbound"}:
                        envs.append(val)
                        parts.append(
                            " + val.value + " if val.kind == "env" else val.text
                        )
                    elif isinstance(val, (str, int)):
                        parts.append(str(val))
                    else:
                        parts.append("{" + _render(part.value) + "}")
            if len(envs) == 1:
                prefix = "".join(parts[:1])
                if prefix.strip().lower() in {"", "bearer", "token", "basic"}:
                    return envs[0]
            return Expr("".join(parts), "formatted", "".join(parts))
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant):
                right = self.value(mod, node.right, depth + 1)
                if (
                    isinstance(node.left.value, str)
                    and node.left.value.strip().lower() in {"bearer", "token"}
                    and isinstance(right, Expr)
                    and right.kind in {"env", "inbound"}
                ):
                    return right
            left = self.value(mod, node.left, depth + 1)
            right = self.value(mod, node.right, depth + 1)
            if (
                isinstance(left, (int, float))
                and isinstance(right, (int, float))
                and not isinstance(left, bool)
                and not isinstance(right, bool)
            ):
                try:
                    if isinstance(node.op, ast.Mult):
                        return left * right
                    if isinstance(node.op, ast.Add):
                        return left + right
                    if isinstance(node.op, ast.Sub):
                        return left - right
                except OverflowError:
                    pass
            return Expr(_render(node), "binary", _render(node))
        if isinstance(node, (ast.Await,)):
            return self.value(mod, node.value, depth + 1)
        if isinstance(node, ast.Call):
            name = _chain(node.func)
            if name in {"os.getenv", "os.environ.get"} and node.args:
                key = self.value(mod, node.args[0], depth + 1)
                if isinstance(key, str):
                    return Expr(_render(node), "env", key)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and node.args
            ):
                base = _chain(node.func.value)
                key = node.args[0]
                if (
                    base.endswith(".headers")
                    and isinstance(key, ast.Constant)
                    and str(key.value).lower() == "authorization"
                    and self.inbound(base)
                ):
                    return Expr(_render(node), "inbound", "authorization")
            if name in {"dict", "copy", "copy.copy", "copy.deepcopy"}:
                if len(node.args) == 1 and not node.keywords:
                    original = self.value(mod, node.args[0], depth + 1)
                    if isinstance(original, dict):
                        return dict(original)
                    if isinstance(original, Expr) and original.kind == "attribute":
                        return original
                elif not node.args and all(k.arg for k in node.keywords):
                    return {
                        str(k.arg): self.value(mod, k.value, depth + 1)
                        for k in node.keywords
                    }
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "copy"
                and not node.args
            ):
                return self.value(mod, node.func.value, depth + 1)
            # Resolve simple helper functions that return one value.
            ref = self.referenced(mod, node.func)
            if ref and isinstance(ref[1], (ast.FunctionDef, ast.AsyncFunctionDef)):
                returns = [x for x in ref[1].body if isinstance(x, ast.Return)]
                body = [
                    x
                    for x in ref[1].body
                    if not (
                        isinstance(x, ast.Expr)
                        and isinstance(x.value, ast.Constant)
                        and isinstance(x.value.value, str)
                    )
                ]
                if len(returns) == 1 and len(body) == 1:
                    return self.value(ref[0], returns[0].value, depth + 1)
        return Expr(_render(node))

    @staticmethod
    def inbound(base: str) -> bool:
        parts = {p.lower() for p in base.split(".")}
        return bool(
            parts & {"request", "req", "incoming_request", "incoming", "http_request"}
        )

    # Controls actually used by a flow ----------------------------------------

    def controls(self, mod: Module, node: ast.AST) -> list[tuple[Module, ast.AST]]:
        scope = self.scope(mod, node)
        owners: list[ast.AST] = []
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            owners.append(scope)
        result: list[tuple[Module, ast.AST]] = []
        seen: set[tuple[Path, int]] = set()

        def collect(current: Module, source: ast.AST, depth: int) -> None:
            for refnode in ast.walk(source):
                target: ast.AST | None = None
                if isinstance(refnode, ast.Call):
                    target = refnode.func
                elif (
                    isinstance(refnode, ast.Name)
                    and isinstance(refnode.ctx, ast.Load)
                    and refnode.id in current.imports
                ):
                    target = refnode
                if target is None:
                    continue
                found = self.referenced(current, target)
                if not found or found[1] is source:
                    continue
                other, obj = found
                key = (other.path, id(obj))
                if key in seen:
                    continue
                seen.add(key)
                if isinstance(obj, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    result.append(found)
                    if depth < 2:
                        collect(other, obj, depth + 1)

        for owner in owners:
            collect(mod, owner, 0)

        # Decorators and controls registered by the enclosing application module.
        # Only side-effect registrations made at module level are considered global.
        for stmt in mod.tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                called = _n(_last(call.func))
                if called.startswith(
                    ("add", "use", "register", "install", "setup", "configure", "apply")
                ):
                    for candidate in [
                        call.func,
                        *call.args,
                        *[k.value for k in call.keywords],
                    ]:
                        if isinstance(candidate, ast.Call):
                            candidate = candidate.func
                        found = self.referenced(mod, candidate)
                        if found and isinstance(
                            found[1], (ast.FunctionDef, ast.AsyncFunctionDef)
                        ):
                            key = (found[0].path, id(found[1]))
                            if key not in seen:
                                seen.add(key)
                                result.append(found)

        # An entry module may install a control while importing this module.
        for other in self.entry_modules(mod):
            for stmt in other.tree.body:
                targets: list[ast.AST] = []
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    call = stmt.value
                    called = _n(_last(call.func))
                    if called.startswith(
                        (
                            "add",
                            "use",
                            "register",
                            "install",
                            "setup",
                            "configure",
                            "apply",
                        )
                    ):
                        targets = [
                            call.func,
                            *call.args,
                            *[k.value for k in call.keywords],
                        ]
                for candidate in targets:
                    if isinstance(candidate, ast.Call):
                        candidate = candidate.func
                    found = self.referenced(other, candidate)
                    if found and isinstance(
                        found[1], (ast.FunctionDef, ast.AsyncFunctionDef)
                    ):
                        key = (found[0].path, id(found[1]))
                        if key not in seen:
                            seen.add(key)
                            result.append(found)
        return result

    def entry_modules(self, mod: Module) -> list[Module]:
        out = []
        for name in ("__init__.py", "app.py", "main.py"):
            path = mod.path.parent / name
            if path == mod.path or not path.is_file() or path.is_symlink():
                continue
            other = self.module(path)
            if other and any(ref.path == mod.path for ref in other.imports.values()):
                out.append(other)
        return out

    def has_control(self, mod: Module, node: ast.AST, kind: str) -> bool:
        for other, obj in self.controls(mod, node):
            if control_body(obj, kind):
                return True
        return False

    # Reporting ---------------------------------------------------------------

    def add(
        self,
        path: Path,
        rule: str,
        message: str,
        line: int,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.findings.append(
            make_finding(
                rule,
                rel_target(path, self.scan_root),
                message,
                line=max(1, line),
                metadata=metadata or {},
            )
        )


def control_body(obj: ast.AST, kind: str) -> bool:
    """Recognize executable restrictions, ignoring declarations, comments and docstrings."""
    if not isinstance(obj, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for node in ast.walk(obj):
        if isinstance(node, ast.Dict):
            for key, val in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    k = _n(key.value)
                    if isinstance(val, ast.Constant) and val.value in (
                        None,
                        False,
                        "",
                        "*",
                        "all",
                        "none",
                    ):
                        continue
                    if kind == "delegation" and k in (_AUDIENCE | {"scopesallowed"}):
                        return True
        if isinstance(node, ast.Call):
            name = _n(_last(node.func))
            if (
                kind == "delegation"
                and any(
                    k.arg
                    and _n(k.arg) in _AUDIENCE
                    and (
                        not (
                            isinstance(k.value, ast.Constant)
                            and k.value.value in (None, False, "", "*")
                        )
                    )
                    for k in node.keywords
                )
            ) and (not name.startswith(("log", "print", "debug"))):
                return True
            if kind == "signature":
                if name in {"jwtdecode", "decode"}:
                    disabled = _disabled_jwt(node)
                    if not disabled and (
                        any(
                            k.arg in {"algorithms", "audience", "issuer"}
                            for k in node.keywords
                        )
                        and _chain(node.func).startswith(
                            ("jwt.", "jose.", "jsonwebtoken.")
                        )
                    ):
                        return True
                if re.fullmatch(
                    r"(?:verify|validate|check)(?:agent|agentcard|card|identity|signedidentity|"
                    r"jws|signature|signatures|agentidentity)(?:signature|signatures)?",
                    name,
                ):
                    return True
                if isinstance(node.func, ast.Attribute) and node.func.attr == "verify":
                    base = _chain(node.func.value).lower()
                    if any(
                        x in base
                        for x in ("key", "verifier", "signature", "jws", "ed25519")
                    ):
                        return True
            if (kind == "lifetime") and (
                any(
                    k.arg
                    and (_n(k.arg) in _TTL or _n(k.arg) == "exp")
                    and isinstance(k.value, ast.Constant)
                    and _finite_lifetime(k.value.value)
                    for k in node.keywords
                )
            ):
                return True
        if isinstance(node, ast.Assign):
            for target in node.targets:
                keyname = ""
                if isinstance(target, ast.Subscript) and isinstance(
                    target.slice, ast.Constant
                ):
                    keyname = str(target.slice.value)
                elif isinstance(target, ast.Attribute):
                    keyname = target.attr
                k = _n(keyname)
                if (
                    kind == "delegation"
                    and k in _AUDIENCE
                    and not (
                        isinstance(node.value, ast.Constant)
                        and node.value.value in (None, "", "*", False)
                    )
                ):
                    return True
                if kind == "lifetime" and k in set(_TTL) | {"exp"}:
                    if isinstance(node.value, ast.BinOp):
                        return True
                    if isinstance(node.value, ast.Constant) and _finite_lifetime(
                        node.value.value
                    ):
                        return True
        if isinstance(node, ast.Dict) and kind == "lifetime":
            for key, val in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    k = _n(key.value)
                    if (
                        k in _TTL
                        and isinstance(val, ast.Constant)
                        and _finite_lifetime(val.value, _TTL[k])
                    ):
                        return True
        if kind in {"delegation", "signature"} and isinstance(node, ast.Compare):
            left = _n(_render(node.left))
            if (
                kind == "delegation"
                and any(x in left for x in ("audience", "aud", "resource"))
                and _contains_rejection(obj)
            ):
                return True
    return False


def _contains_rejection(obj: ast.AST) -> bool:
    return any(isinstance(n, ast.Raise) for n in ast.walk(obj))


def _copied_scope(node: ast.AST) -> bool:
    return bool(
        re.search(
            r"(?:original|incoming|parent|source|subject|user).*scope|scope.*(?:original|incoming|parent)",
            _render(node),
            re.IGNORECASE,
        )
    )


def _disabled_jwt(node: ast.Call) -> bool:
    for kw in node.keywords:
        if (
            kw.arg == "verify"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
        ):
            return True
        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
            for k, v in zip(kw.value.keys, kw.value.values):
                if (
                    isinstance(k, ast.Constant)
                    and k.value == "verify_signature"
                    and isinstance(v, ast.Constant)
                    and v.value is False
                ):
                    return True
        if kw.arg in {"algorithms", "algorithm"}:
            values = (
                kw.value.elts
                if isinstance(kw.value, (ast.List, ast.Tuple))
                else [kw.value]
            )
            if any(
                isinstance(v, ast.Constant) and str(v.value).lower() == "none"
                for v in values
            ):
                return True
    return False


def _duration(value: Any, factor: int = 1) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) * factor
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
            return float(text) * factor
        match = re.fullmatch(
            r"(\d+(?:\.\d+)?)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?|w|weeks?)",
            text,
        )
        if match:
            unit = match.group(2)
            if unit.startswith("s"):
                mult = 1
            elif unit.startswith("m"):
                mult = 60
            elif unit.startswith("h"):
                mult = 3600
            elif unit.startswith("d"):
                mult = 86400
            else:
                mult = 604800
            return float(match.group(1)) * mult
    return None


def _finite_lifetime(value: Any, factor: int = 1) -> bool:
    duration = _duration(value, factor)
    return duration is not None and 0 < duration <= _MAX_TTL


def _long_lifetime(value: Any, factor: int = 1) -> bool:
    if value is False:
        return False
    if isinstance(value, str) and value.strip().lower() in {
        "never",
        "unlimited",
        "infinite",
        "forever",
        "no-expiration",
        "no_expiration",
        "non-expiring",
    }:
        return True
    duration = _duration(value, factor)
    return duration is not None and (
        duration == 0 or duration == -1 or duration > _MAX_TTL
    )


def _wildcard(value: Any) -> bool:
    if isinstance(value, str):
        return any(x in {"*", "all", "**"} for x in value.lower().split())
    if isinstance(value, list):
        return any(
            isinstance(x, str) and x.strip().lower() in {"*", "all", "**"}
            for x in value
        )
    return False


def _empty(value: Any) -> bool:
    return value is None or value is False or value == "" or value == [] or value == {}


def _credential(key: str, value: Any) -> str | None:
    k = _n(key)
    env_key = False
    if k.endswith("envvar"):
        env_key = True
        k = k[:-6]
    elif k.endswith("env") and k not in {"env"}:
        env_key = True
        k = k[:-3]
    if not _CRED.search(k):
        return None
    if k in {
        "csrftoken",
        "nexttoken",
        "paginationtoken",
        "pagetoken",
        "idempotencytoken",
    }:
        return None
    if _MODEL_KEYS.search(key):
        return None

    identity = ""
    if isinstance(value, Expr):
        if value.kind == "env":
            if _MODEL_KEYS.search(value.value):
                return None
            identity = "env:" + value.value
        else:
            return None
    elif isinstance(value, str):
        text = value.strip()
        text = re.sub(
            r"^(?:Bearer|Basic|Token)\s+", "", text, flags=re.IGNORECASE
        ).strip()
        match = re.fullmatch(
            r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}", text
        )
        match = match or re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", text)
        match = match or re.fullmatch(r"\$\{(input:[A-Za-z0-9_.-]+)\}", text)
        match = (
            match
            or re.fullmatch(r"\{\{\s*(?:env\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", text)
            if "{{" in text and "env." in text
            else match
        )
        if match:
            name = match.group(1)
            if _MODEL_KEYS.search(name):
                return None
            identity = "env:" + name
        elif env_key and re.fullmatch(r"[A-Z][A-Z0-9_]*", text):
            if _MODEL_KEYS.search(text):
                return None
            identity = "env:" + text
        elif k == "serviceaccount" and re.fullmatch(
            r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.iam\.gserviceaccount\.com", text
        ):
            identity = "service:" + text
        elif (
            len(text) >= 16
            and not is_placeholder_secret(text)
            and not re.search(r"\s|\$\{|\{\{|[<>]", text)
            and not text.startswith(("/", "./", "http://", "https://", "env:", "file:"))
            and not re.fullmatch(r"[A-Z][A-Z0-9_]*", text)
            and any(c.isdigit() for c in text)
            and any(c.isalpha() for c in text)
        ):
            identity = "literal:" + text
    elif isinstance(value, dict):
        d = _d(value)
        for source in ("env", "fromenv", "secretref", "secretname", "valuefrom"):
            v = d.get(source)
            if isinstance(v, str) and v:
                if _MODEL_KEYS.search(v):
                    return None
                identity = "ref:" + source + ":" + v
                break
    if not identity:
        return None
    return hashlib.sha256(identity.encode()).hexdigest()


def _credentials(data: dict[str, Any], depth: int = 0) -> set[str]:
    out: set[str] = set()
    if depth > 3:
        return out
    for key, value in data.items():
        k = _n(key)
        if k in _SUBAGENTS or k in _AGENTS or k in _MCP:
            continue
        cred = _credential(str(key), value)
        if cred:
            out.add(cred)
        elif isinstance(value, dict) and k in _NESTED:
            out.update(_credentials(value, depth + 1))
        elif k in {"env", "environment"} and isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    val = item.get("value", item.get("valueFrom"))
                    cred = _credential(item["name"], val)
                    if cred:
                        out.add(cred)
    return out


def _endpoint(data: dict[str, Any]) -> str | None:
    d = _d(data)
    for key in ("url", "serverurl", "httpurl", "endpoint", "baseurl"):
        if isinstance(d.get(key), str) and d[key]:
            return key + ":" + d[key].rstrip("/")
    command = d.get("command")
    if command is not None and isinstance(command, (str, list)):
        try:
            return "command:" + json.dumps(
                [command, d.get("args", [])], sort_keys=True, default=str
            )
        except (TypeError, ValueError):
            return None
    return None


def _restricted_credentials(data: dict[str, Any]) -> bool:
    d = _d(data)
    for key in _LIMIT_CREDS:
        if key in d:
            value = d[key]
            if (
                isinstance(value, list)
                and value
                and not _wildcard(value)
                and all(isinstance(x, str) and x for x in value)
            ):
                return True
    creds = d.get("credentials")
    if isinstance(creds, dict):
        cd = _d(creds)
        allow = cd.get("allow", cd.get("allowlist", cd.get("allowed")))
        if isinstance(allow, list) and allow and not _wildcard(allow):
            return True
    return False


def _delegation_controls(data: dict[str, Any]) -> tuple[bool, bool]:
    """Return (audience bound, explicitly unsafe values)."""
    d = _d(data)
    bound = False
    unsafe = False
    for key in _AUDIENCE:
        if key in d:
            v = d[key]
            if _wildcard(v) or (isinstance(v, list) and "*" in v):
                unsafe = True
            elif (
                isinstance(v, str)
                and v.strip()
                or isinstance(v, list)
                and v
                and all(isinstance(x, str) and x for x in v)
            ):
                bound = True
            elif isinstance(v, Expr):
                # A computed audience is accepted unless it is an explicit wildcard.
                bound = True
    for key in _SCOPE:
        if key in d:
            v = d[key]
            if (
                _wildcard(v)
                or isinstance(v, str)
                and any(x.lower() in {"admin", "*:*"} for x in v.split())
                or isinstance(v, list)
                and any(isinstance(x, str) and x.lower() in {"admin", "*:*"} for x in v)
                or isinstance(v, Expr)
                and re.search(
                    r"(?:original|incoming|parent|source|subject|user)[a-z_.\[\]'\"]*scopes?",
                    v.text,
                    re.IGNORECASE,
                )
            ):
                unsafe = True
    return bound, unsafe


def _has_signature(data: dict[str, Any]) -> bool:
    d = _d(data)
    for key in _SIG:
        if key not in d:
            continue
        v = d[key]
        if _empty(v) or v is True:
            continue
        if isinstance(v, str):
            if v.strip().lower() in {"none", "unsigned", "null", "false"}:
                continue
            return True
        if isinstance(v, Expr):
            return True
        if isinstance(v, dict):
            vd = _d(v)
            if str(vd.get("alg", vd.get("algorithm", ""))).lower() == "none":
                continue
            return True
        if isinstance(v, list):
            for item in v:
                if isinstance(item, Expr):
                    return True
                if (
                    isinstance(item, str)
                    and item.strip()
                    and item.lower() not in {"none", "unsigned"}
                ):
                    return True
                if isinstance(item, dict):
                    signature = item.get("signature", item.get("jws"))
                    protected = item.get("protected")
                    alg = str(item.get("alg", "")).lower()
                    if isinstance(protected, str):
                        try:
                            import base64

                            decoded = base64.urlsafe_b64decode(
                                protected + "=" * (-len(protected) % 4)
                            )
                            header = json.loads(decoded)
                            if isinstance(header, dict):
                                alg = str(header.get("alg", alg)).lower()
                        except (ValueError, UnicodeError):
                            pass
                    if alg == "none":
                        continue
                    if isinstance(signature, Expr) or (
                        isinstance(signature, str) and signature.strip()
                    ):
                        return True
            continue
    for key in ("identity", "agentidentity", "serveridentity"):
        nested = d.get(key)
        if isinstance(nested, dict):
            nd = _d(nested)
            for sig in _SIG:
                if sig in nd and not _empty(nd[sig]) and nd[sig] is not True:
                    return _has_signature({sig: nd[sig]})
    return False


def _claims_identity(data: dict[str, Any]) -> bool:
    d = _d(data)
    if any(d.get(k) is True for k in _CLAIMS):
        return True
    for key in ("identitytype", "identitymode", "identityverification"):
        v = d.get(key)
        if isinstance(v, str) and v.lower() in {
            "signed",
            "verified",
            "signed_identity",
            "jws",
        }:
            return True
    for key in ("identity", "agentidentity", "serveridentity"):
        v = d.get(key)
        if isinstance(v, dict):
            nd = _d(v)
            if any(
                nd.get(k) is True
                for k in _s("signed verified is_signed verified_identity")
            ):
                return True
            typ = nd.get("type", nd.get("mode"))
            if isinstance(typ, str) and typ.lower() in {
                "signed",
                "signed_identity",
                "jws",
            }:
                return True
    return False


def _is_card(data: dict[str, Any]) -> bool:
    d = _d(data)
    return isinstance(d.get("name"), str) and (
        (
            "skills" in d
            and any(k in d for k in ("url", "supportedinterfaces", "protocolversion"))
        )
        or (
            "protocolversion" in d
            and "capabilities" in d
            and any(k in d for k in ("url", "supportedinterfaces"))
        )
    )


def _exchange(data: dict[str, Any]) -> bool:
    d = _d(data)
    grant = d.get("granttype", d.get("grant"))
    if isinstance(grant, str) and grant in _EXCHANGES:
        return True
    requested = d.get("requestedtokenuse")
    return requested == "on_behalf_of"


class FileAudit:
    def __init__(
        self, audit: Audit, path: Path, text: str, mod: Module | None = None
    ) -> None:
        self.a = audit
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.mod = mod
        self.relevant = False
        self.components: list[tuple[str, str, dict[str, Any], int]] = []
        self.seen: set[int] = set()

    def line(self, key: str, start: int = 1) -> int:
        pattern = re.compile(
            r"""(?:^|[\s,{])["']?""" + re.escape(str(key)) + r"""["']?\s*[:=]"""
        )
        for offset in range(2):
            indices = (
                range(max(0, start - 1), len(self.lines))
                if offset == 0
                else range(max(0, start - 1))
            )
            for i in indices:
                if pattern.search(self.lines[i]):
                    return i + 1
        return start

    def component_line(self, name: str, start: int, current: int) -> int:
        name = str(name)
        if name.startswith("#"):
            return start
        quoted = re.compile(
            r"""(?:^|[\s,{])["']?""" + re.escape(name) + r"""["']?\s*[:=]"""
        )
        named = re.compile(
            r"""(?:^|[\s,{])["']?(?:name|id)["']?\s*[:=]\s*["']?"""
            + re.escape(name)
            + r"""["']?\s*(?:[,}]|$)"""
        )
        for i in range(max(0, current - 1), len(self.lines)):
            if quoted.search(self.lines[i]) or named.search(self.lines[i]):
                return i + 1
        fallback = self.line(name, start)
        return fallback

    def add(
        self, rule: str, message: str, line: int, metadata: dict[str, Any] | None = None
    ) -> None:
        self.a.add(self.path, rule, message, line, metadata)

    def component(self, name: str, kind: str, data: dict[str, Any], line: int) -> None:
        if not _disabled(_d(data)):
            self.components.append((str(name), kind, data, line))

    def object(
        self,
        data: dict[str, Any],
        line: int,
        *,
        component: bool = False,
        subagent: bool = False,
        node: ast.AST | None = None,
        generic: bool = False,
    ) -> None:
        d = _d(data)
        if _disabled(d):
            return

        def at(keys: set[str] | dict[str, Any]) -> int:
            if node is not None:
                return line
            for key in data:
                if _n(key) in keys:
                    return self.line(str(key), line)
            return line

        def controlled(kind: str) -> bool:
            return bool(
                self.mod is not None
                and node is not None
                and self.a.has_control(self.mod, node, kind)
            )

        bound, unsafe = _delegation_controls(data)
        forwarding = [k for k in _FORWARD if d.get(k) is True]
        mode = d.get("mode", d.get("delegationmode", d.get("tokenmode")))
        if isinstance(mode, str) and _n(mode) in {
            "tokenpassthrough",
            "forwardusertoken",
            "forwardclienttoken",
        }:
            forwarding.append("mode")
        if forwarding:
            # Explicitly forwarding an incoming credential remains passthrough unless replaced
            # by a scoped exchange policy on the same object.
            exchange = d.get("tokenexchange", d.get("exchange"))
            replaced = False
            if isinstance(exchange, dict):
                eb, eu = _delegation_controls(exchange)
                replaced = eb and not eu
            if (
                not replaced
                and not (
                    bound
                    and not unsafe
                    and d.get("exchange") is not False
                    and any(k in d for k in _SCOPE)
                )
                and not controlled("delegation")
            ):
                self.add(
                    "NHI002",
                    "Incoming user or client credentials are forwarded without a scoped, audience-bound token exchange.",
                    at(_FORWARD | {"mode", "delegationmode", "tokenmode"}),
                )

        nested_delegation = component or "delegation" in d or "onbehalfof" in d
        delegation_objects: list[tuple[dict[str, Any], bool]] = []
        if _exchange(data):
            delegation_objects.append((data, True))
        for key in ("delegation", "onbehalfof", "tokenexchange", "obo"):
            value = d.get(key)
            if isinstance(value, dict) and not _exchange(value):
                delegation_objects.append((value, False))
        for obj, is_exchange in delegation_objects:
            if _disabled(_d(obj)):
                continue
            ob = _d(obj)
            b, u = _delegation_controls(obj)
            if node is not None and ("__dynamic__" in obj or generic) and not u:
                continue
            missing = is_exchange and not b
            explicit_missing = any(k in ob and _empty(ob[k]) for k in _AUDIENCE)
            if (missing or u or explicit_missing) and (
                is_exchange or nested_delegation or obj
            ):
                # An implicit missing audience in a reusable request builder is not enough
                # when the request is assembled incrementally later.
                if (
                    missing
                    and not u
                    and self.mod is not None
                    and node is not None
                    and self.mutated(node)
                ):
                    continue
                if not u and controlled("delegation"):
                    continue
                self.add(
                    "NHI002",
                    "Delegated token exchange does not bind a specific destination audience or resource, or requests unrestricted scopes.",
                    at(
                        {
                            "granttype",
                            "grant",
                            "requestedtokenuse",
                            "delegation",
                            "onbehalfof",
                            "tokenexchange",
                            "obo",
                        }
                    ),
                )

        long_keys = {
            k for k, factor in _TTL.items() if k in d and _long_lifetime(d[k], factor)
        }
        never_keys = {k for k in _NEVER if d.get(k) is True}
        if d.get("neverexpires") is True:
            never_keys.add("neverexpires")
        if long_keys or never_keys:
            self.add(
                "NHI003",
                "Agent or MCP credentials are explicitly configured without expiration or with a lifetime longer than 90 days.",
                at(long_keys | never_keys),
            )

        card = _is_card(data)
        if (component or card) and _claims_identity(data) and not _has_signature(data):
            detached = any(
                Path(str(self.path) + suffix).is_file()
                and not Path(str(self.path) + suffix).is_symlink()
                for suffix in (".sig", ".jws", ".signature")
            )
            verified = any(d.get(k) is True for k in _VERIFY_OFF)
            external = (
                any(
                    isinstance(d.get(k), (str, dict, Expr)) and not _empty(d.get(k))
                    for k in _s(
                        "signature_provider signature_verifier identity_verifier jwks_uri jwks_url"
                    )
                )
                and verified
            )
            if not detached and not external and not controlled("signature"):
                self.add(
                    "NHI004",
                    "The agent or MCP server claims a signed or verified identity but provides no usable identity signature or verification control.",
                    at(
                        _CLAIMS
                        | {
                            "identity",
                            "identitytype",
                            "identitymode",
                            "identityverification",
                            "agentidentity",
                            "serveridentity",
                        }
                    ),
                )

        verify_disabled = [k for k in _VERIFY_OFF if d.get(k) is False]
        identity = d.get("identity")
        if isinstance(identity, dict):
            idn = _d(identity)
            if _claims_identity(data) and any(
                idn.get(k) is False
                for k in _s("verify verify_signature require_signature")
            ):
                verify_disabled.append("identity")
        if verify_disabled:
            self.add(
                "NHI004",
                "Verification of the agent or MCP server identity signature is explicitly disabled.",
                at(set(verify_disabled)),
            )

        if not _restricted_credentials(data):
            inherited = [k for k in _INHERIT if d.get(k) is True]
            if subagent:
                for k in _s(
                    "credentials secrets credentialmode credentialpolicy credentials_mode credential_policy"
                ):
                    v = d.get(k)
                    if (
                        (
                            isinstance(v, str)
                            and _n(v)
                            in {
                                "inherit",
                                "inherited",
                                "all",
                                "parent",
                                "inheritparent",
                                "inheritall",
                            }
                            or isinstance(v, str)
                            and v == "*"
                            or isinstance(v, list)
                            and any(x == "*" for x in v if isinstance(x, str))
                        )
                        or (
                            self.mod is not None
                            and k in _CRED_CONTAINER
                            and isinstance(v, Expr)
                        )
                        and (
                            re.fullmatch(
                                "(?:self\\.)?(?:parent|parent_agent|owner|self)\\.(?:credentials|secrets|parent_credentials)",
                                v.value or "",
                            )
                        )
                    ):
                        inherited.append(k)
                env = d.get("env", d.get("environment"))
                if isinstance(env, dict) and self.mod is not None:
                    dynamic = env.get("__dynamic__")
                    if isinstance(dynamic, Expr) and re.search(
                        r"(?:parent|parent_agent)\.(?:credentials|secrets)$",
                        dynamic.text,
                    ):
                        inherited.append("env")
            if inherited:
                self.add(
                    "NHI005",
                    "A subagent is configured to inherit the parent's complete credential set without a credential allowlist.",
                    at(set(inherited)),
                )

    def mutated(self, node: ast.AST) -> bool:
        mod = self.mod
        if mod is None:
            return False
        parent = mod.parents.get(node)
        names: set[str] = set()
        if isinstance(parent, ast.Assign):
            names.update(t.id for t in parent.targets if isinstance(t, ast.Name))
        elif isinstance(parent, ast.AnnAssign) and isinstance(parent.target, ast.Name):
            names.add(parent.target.id)
        scope = self.a.scope(mod, node)
        if not names:
            return False
        for other in ast.walk(scope):
            if getattr(other, "lineno", 0) < getattr(node, "lineno", 0):
                continue
            if (
                isinstance(other, ast.Subscript)
                and isinstance(other.ctx, ast.Store)
                and isinstance(other.value, ast.Name)
                and other.value.id in names
            ):
                key = other.slice
                if not isinstance(key, ast.Constant) or _n(key.value) in (
                    _AUDIENCE | _SCOPE
                ):
                    return True
            if (
                isinstance(other, ast.Call)
                and isinstance(other.func, ast.Attribute)
                and isinstance(other.func.value, ast.Name)
                and other.func.value.id in names
                and other.func.attr in {"update", "setdefault", "__setitem__"}
            ):
                return True
            # Passing the request to a local helper may add restrictions.
            if isinstance(other, ast.Call) and any(
                isinstance(arg, ast.Name) and arg.id in names for arg in other.args
            ):
                ref = self.a.referenced(mod, other.func)
                if ref and control_body(ref[1], "delegation"):
                    return True
        return False

    def shared(self) -> None:
        groups: dict[str, list[tuple[str, str, dict[str, Any], int]]] = {}
        for comp in self.components:
            for cred in _credentials(comp[2]):
                groups.setdefault(cred, []).append(comp)
        for members in groups.values():
            distinct: list[tuple[str, str, dict[str, Any], int]] = []
            for member in members:
                if any(member[0] == x[0] and member[1] == x[1] for x in distinct):
                    continue
                distinct.append(member)
            if len(distinct) < 2:
                continue
            endpoints = [_endpoint(x[2]) for x in distinct]
            if (
                all(x[1] == "mcp" for x in distinct)
                and endpoints[0]
                and all(e == endpoints[0] for e in endpoints)
            ):
                # Multiple aliases for exactly the same MCP endpoint are one service.
                continue
            second = sorted(distinct, key=lambda x: x[3])[1]
            count = len(distinct)
            self.add(
                "NHI001",
                f"{count} distinct agents or MCP servers use the same service credential; assign each component a separate identity.",
                second[3],
                {"locations": sorted({x[3] for x in distinct})[:12]},
            )

    def config(self, data: Any) -> None:
        if not isinstance(data, dict):
            return
        name = self.path.name.lower()
        known_mcp = name in {
            ".mcp.json",
            "mcp.json",
            "mcp_config.json",
            "claude_desktop_config.json",
            "cursor_mcp.json",
        }
        server_json = name == "server.json" and (
            "modelcontextprotocol.io" in str(data.get("$schema", ""))
            or ("packages" in data and "version" in data and "name" in data)
        )

        def inspect(value: Any, depth: int = 0) -> bool:
            if depth > 20:
                return False
            if isinstance(value, dict):
                for key, val in value.items():
                    k = _n(key)
                    if (k in _MCP or k in _AGENTS) and isinstance(val, (dict, list)):
                        return True
                if _is_card(value):
                    return True
                return any(
                    inspect(v, depth + 1)
                    for k, v in value.items()
                    if _n(k) not in _SKIP_TREES and isinstance(v, (dict, list))
                )
            if isinstance(value, list):
                return any(inspect(v, depth + 1) for v in value[:200])
            return False

        self.relevant = bool(known_mcp or server_json or inspect(data))
        if not self.relevant:
            return

        visited = 0

        def walk(
            value: Any,
            line: int,
            depth: int,
            component: bool = False,
            subagent: bool = False,
        ) -> None:
            nonlocal visited
            visited += 1
            if depth > 30 or visited > 10000:
                return
            if isinstance(value, list):
                for item in value:
                    walk(item, line, depth + 1)
                return
            if not isinstance(value, dict):
                return
            if _disabled(_d(value)):
                return
            self.object(value, line, component=component, subagent=subagent)
            for key, child in value.items():
                k = _n(key)
                if k in _SKIP_TREES:
                    continue
                child_line = (
                    self.line(str(key), line)
                    if isinstance(child, (dict, list))
                    else line
                )
                is_mcp = k in _MCP or (
                    k == "servers"
                    and known_mcp
                    and (value is data or _n(key) == "servers")
                )
                if is_mcp or k in _AGENTS:
                    kind = "mcp" if is_mcp else "agent"
                    entries: list[tuple[str, Any]] = []
                    if isinstance(child, dict):
                        entries = [(str(n), v) for n, v in child.items()]
                    elif isinstance(child, list):
                        for i, item in enumerate(child):
                            if isinstance(item, dict):
                                n = item.get("name", item.get("id", f"#{i + 1}"))
                                entries.append((str(n), item))
                    line_used = child_line
                    for i, (n, item) in enumerate(entries):
                        if not isinstance(item, dict):
                            continue
                        item_line = self.component_line(n, child_line, line_used)
                        line_used = item_line + 1
                        self.component(n, kind, item, item_line)
                        walk(
                            item,
                            item_line,
                            depth + 1,
                            component=True,
                            subagent=k in _SUBAGENTS,
                        )
                elif isinstance(child, (dict, list)):
                    walk(child, child_line, depth + 1)

        walk(data, 1, 0, component=server_json)
        self.shared()

    def effective(self, node: ast.AST) -> ast.AST:
        return node

    def python(self) -> None:
        mod = self.mod
        if mod is None:
            return
        agentic = any(
            source == prefix or source.startswith(prefix + ".")
            for source in mod.sources
            for prefix in _AGENT_MODULES
        )
        if not agentic:
            # Application modules may import the framework through a local sibling.
            agentic = any(
                any(
                    source == prefix or source.startswith(prefix + ".")
                    for source in other.sources
                    for prefix in _AGENT_MODULES
                )
                for other in (
                    self.a.module(ref.path)
                    for ref in {r.path: r for r in mod.imports.values()}.values()
                )
                if other is not None
            )
        if not agentic or self.a.sdk(self.path):
            return
        self.relevant = True

        handled_dicts: set[int] = set()

        def generic(node: ast.AST) -> bool:
            current: ast.AST | None = node
            function: ast.AST | None = None
            while current is not None and current is not mod.tree:
                if (
                    isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and function is None
                ):
                    function = current
                if isinstance(current, ast.ClassDef):
                    cn = current.name.lower()
                    bases = " ".join(_render(b).lower() for b in current.bases)
                    if cn.startswith(("base", "abstract")) or cn.endswith(
                        ("adapter", "mixin", "protocol")
                    ):
                        return True
                    if any(x in bases for x in ("protocol", "abc", "baseadapter")):
                        return True
                current = mod.parents.get(current)
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = function.name.lower()
                if function.args.kwarg is not None:
                    for child in ast.walk(function):
                        if isinstance(child, ast.Call) and any(
                            k.arg is None
                            and isinstance(k.value, ast.Name)
                            and k.value.id == function.args.kwarg.arg
                            for k in child.keywords
                        ):
                            return True
                if fn.endswith("_adapter") or fn.startswith(
                    ("build_generic_", "forward_generic_")
                ):
                    return True
            return False

        nodes = [n for n in ast.walk(mod.tree) if isinstance(n, (ast.Dict, ast.Call))]
        nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))

        for node in nodes:
            if isinstance(node, ast.Call):
                cname = _last(node.func)
                normalized = _n(cname)
                agent_ctor = bool(
                    re.fullmatch(
                        r"(?:[a-z]*agent|subagent|childagent|remotesideagent)",
                        normalized,
                    )
                ) and not normalized.startswith(("get", "list", "is", "has"))
                # Constructor names are capitalized in most agent frameworks.
                agent_ctor = agent_ctor and (cname[:1].isupper())
                mcp_ctor = (
                    normalized
                    in {
                        "mcpserver",
                        "fastmcp",
                        "mcpserverstdio",
                        "mcpserverstreamablehttp",
                        "mcpserversse",
                        "streamablehttpconnection",
                        "mcpserverparams",
                        "stdioserverparameters",
                        "mcpserverstreamablehttpparams",
                        "createserver",
                        "multiservermcpclient",
                    }
                    and normalized != "createserver"
                )
                subagent = (
                    normalized
                    in {
                        "subagent",
                        "childagent",
                        "createsubagent",
                        "spawnsuagent",
                        "spawnsubagent",
                        "spawnchildagent",
                        "createchildagent",
                    }
                    or any(k.arg in {"parent", "parent_agent"} for k in node.keywords)
                    and agent_ctor
                )

                if agent_ctor or mcp_ctor or subagent:
                    data: dict[str, Any] = {}
                    for kw in node.keywords:
                        if kw.arg is None:
                            spread = self.a.value(mod, kw.value)
                            if isinstance(spread, dict):
                                data.update(spread)
                            else:
                                data["__dynamic__"] = spread
                            if isinstance(kw.value, ast.Dict):
                                handled_dicts.add(id(kw.value))
                        else:
                            data[kw.arg] = self.a.value(mod, kw.value)
                    if not data:
                        continue
                    parent = mod.parents.get(node)
                    label = data.get("name", data.get("id"))
                    if not isinstance(label, str) or not label:
                        label = ""
                        if (
                            isinstance(parent, ast.Assign)
                            and parent.targets
                            and isinstance(parent.targets[0], ast.Name)
                        ):
                            label = parent.targets[0].id
                    is_instance = (
                        agent_ctor
                        or subagent
                        or normalized
                        in {
                            "mcpserverstdio",
                            "mcpserverstreamablehttp",
                            "mcpserversse",
                            "streamablehttpconnection",
                            "mcpserverparams",
                            "stdioserverparameters",
                            "mcpserverstreamablehttpparams",
                        }
                    )
                    if is_instance and label:
                        self.component(
                            label, "mcp" if mcp_ctor else "agent", data, node.lineno
                        )
                    safe_generic = generic(node)
                    if not safe_generic:
                        self.object(
                            data,
                            node.lineno,
                            component=True,
                            subagent=subagent,
                            node=node,
                            generic=safe_generic,
                        )
                    else:
                        # Reusable factories still report explicit unsafe constant settings,
                        # but not values supplied by their callers.
                        explicit = {
                            k: v
                            for k, v in data.items()
                            if isinstance(v, (str, bool, int, float))
                            or (isinstance(v, Expr) and v.kind == "env")
                        }
                        self.object(
                            explicit,
                            node.lineno,
                            component=True,
                            subagent=subagent,
                            node=node,
                            generic=True,
                        )

                    for kw in node.keywords:
                        if kw.arg in {
                            "mcpServers",
                            "mcp_servers",
                            "agents",
                            "subagents",
                            "sub_agents",
                        }:
                            collection = self.a.value(mod, kw.value)
                            kind = "mcp" if _n(kw.arg) == "mcpservers" else "agent"
                            if isinstance(collection, dict):
                                for n, item in collection.items():
                                    if isinstance(item, dict):
                                        self.component(str(n), kind, item, node.lineno)
                    continue

                chain = _chain(node.func)
                if (
                    chain in {"jwt.encode", "jose.jwt.encode", "jsonwebtoken.encode"}
                    and node.args
                ):
                    payload = self.a.value(mod, node.args[0])
                    if isinstance(payload, dict) and "exp" in payload:
                        exp = payload["exp"]
                        bad = (
                            exp is None
                            or exp is False
                            or (
                                isinstance(exp, str)
                                and exp.lower() in {"never", "unlimited", "infinite"}
                            )
                        )
                        original = node.args[0]
                        if isinstance(original, ast.Name):
                            bound = self.a.binding(mod, original.id, original)
                            if bound and bound[0] is mod:
                                original = bound[1]
                        if isinstance(original, ast.Dict):
                            for key, val in zip(original.keys, original.values):
                                if isinstance(key, ast.Constant) and key.value == "exp":
                                    duration = self.jwt_duration(val)
                                    if duration is not None and duration > _MAX_TTL:
                                        bad = True
                        if (
                            isinstance(exp, (int, float))
                            and not isinstance(exp, bool)
                            and exp in (0, -1)
                        ):
                            bad = True
                        if bad and not self.a.has_control(mod, node, "lifetime"):
                            self.add(
                                "NHI003",
                                "The agent application issues a token with expiration disabled or a lifetime longer than 90 days.",
                                node.lineno,
                            )

                if chain in {"jwt.decode", "jose.jwt.decode", "jsonwebtoken.decode"}:
                    options_disabled = _disabled_jwt(node)
                    for kw in node.keywords:
                        if kw.arg == "options":
                            opts = self.a.value(mod, kw.value)
                            if (
                                isinstance(opts, dict)
                                and opts.get("verify_signature") is False
                            ):
                                options_disabled = True
                    scope = self.a.scope(mod, node)
                    context = " ".join(
                        [
                            getattr(scope, "name", ""),
                            _render(node.args[0]) if node.args else "",
                        ]
                    ).lower()
                    if (
                        options_disabled
                        and re.search(
                            "agent[_ ]?card|agentcard|agent[_ ]?identity|signed[_ ]?identity|identity[_ ]?token|server[_ ]?identity|mcp[_ ]?identity|signed[_ ]?card",
                            context,
                        )
                    ) and (
                        not self.a.has_control(mod, node, "signature")
                        and (not self.verified_locally(node))
                    ):
                        self.add(
                            "NHI004",
                            "An agent identity token is decoded without verifying its signature.",
                            node.lineno,
                        )

                if isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                    "request",
                    "stream",
                    "send",
                    "get_json",
                    "post_json",
                }:
                    base = _chain(node.func.value).lower()
                    if re.search(r"requests|httpx|aiohttp|client|session|http", base):
                        forwarded = False
                        for kw in node.keywords:
                            if kw.arg == "headers":
                                headers = self.a.value(mod, kw.value)
                                if isinstance(headers, dict):
                                    for hk, hv in headers.items():
                                        if (
                                            _n(hk)
                                            in {
                                                "authorization",
                                                "xaccesstoken",
                                                "xforwardedauthorization",
                                            }
                                            and isinstance(hv, Expr)
                                            and hv.kind == "inbound"
                                        ):
                                            forwarded = True
                        if (
                            forwarded
                            and not generic(node)
                            and not self.a.has_control(mod, node, "delegation")
                        ):
                            self.add(
                                "NHI002",
                                "The incoming Authorization credential is sent to another service without exchanging it for a destination-specific token.",
                                node.lineno,
                            )

                # Calls such as exchange_token(..., grant_type=...) can also describe delegation.
                if any(
                    kw.arg == "grant_type"
                    and isinstance(self.a.value(mod, kw.value), str)
                    and self.a.value(mod, kw.value) in _EXCHANGES
                    for kw in node.keywords
                ):
                    data = {
                        str(kw.arg): self.a.value(mod, kw.value)
                        for kw in node.keywords
                        if kw.arg is not None
                    }
                    if any(kw.arg is None for kw in node.keywords):
                        data["__dynamic__"] = Expr("dynamic")
                    self.object(data, node.lineno, node=node, generic=generic(node))

            elif isinstance(node, ast.Dict):
                if id(node) in handled_dicts:
                    continue
                parent = mod.parents.get(node)
                # Nested dictionaries are analyzed through their enclosing dictionary.
                if isinstance(parent, ast.Dict):
                    continue
                # Avoid analyzing a dictionary that is only a function default.
                if isinstance(parent, ast.arguments):
                    continue
                data = self.a.value(mod, node)
                if not isinstance(data, dict):
                    continue

                self.python_dict(node, data, generic(node), handled_dicts)

        self.shared()

    def python_dict(
        self, node: ast.Dict, data: dict[str, Any], generic: bool, handled: set[int]
    ) -> None:
        if id(node) in handled:
            return
        handled.add(id(node))
        for key, child in data.items():
            k = _n(key)
            if k in _MCP or k in _AGENTS:
                kind = "mcp" if k in _MCP else "agent"
                entries: list[tuple[str, Any]] = []
                if isinstance(child, dict):
                    entries = [(str(n), v) for n, v in child.items()]
                elif isinstance(child, list):
                    for i, item in enumerate(child):
                        if isinstance(item, dict):
                            entries.append((str(item.get("name", f"#{i + 1}")), item))
                for n, item in entries:
                    if isinstance(item, dict):
                        marker = id(item)
                        # Spread dictionaries may be reached through more than one path.
                        self.component_unique(n, kind, item, node.lineno, marker)
                        self.object(
                            item,
                            node.lineno,
                            component=True,
                            subagent=k in _SUBAGENTS,
                            node=node,
                            generic=generic,
                        )

        self.object(data, node.lineno, node=node, generic=generic)

        # Traverse literal nested dictionaries written in the same expression.
        for key_node, child_node in zip(node.keys, node.values):
            if not isinstance(key_node, ast.Constant) or not isinstance(
                key_node.value, str
            ):
                continue
            k = _n(key_node.value)
            if k in _MCP or k in _AGENTS:
                if isinstance(child_node, ast.Dict):
                    handled.add(id(child_node))
                    for sub in child_node.values:
                        if isinstance(sub, ast.Dict):
                            handled.add(id(sub))
                continue
            if isinstance(child_node, ast.Dict):
                nested = self.a.value(self.mod, child_node) if self.mod else None
                if isinstance(nested, dict):
                    self.python_dict(child_node, nested, generic, handled)

    def component_unique(
        self, name: str, kind: str, data: dict[str, Any], line: int, marker: int
    ) -> None:
        if marker not in self.seen:
            self.seen.add(marker)
            self.component(name, kind, data, line)

    def verified_locally(self, node: ast.AST) -> bool:
        mod = self.mod
        if mod is None:
            return False
        scope = self.a.scope(mod, node)
        for other in ast.walk(scope):
            if other is node:
                continue
            if isinstance(other, ast.Call):
                chain = _chain(other.func)
                if chain in {
                    "jwt.decode",
                    "jose.jwt.decode",
                    "jsonwebtoken.decode",
                } and not _disabled_jwt(other):
                    return True
                if (
                    isinstance(other.func, ast.Attribute)
                    and other.func.attr == "verify"
                ):
                    return True
        return False

    def jwt_duration(self, node: ast.AST) -> float | None:
        mod = self.mod
        if mod is None:
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            for clock, delta in ((node.left, node.right), (node.right, node.left)):
                value = self.a.value(mod, delta)
                if (
                    isinstance(value, (int, float))
                    and not isinstance(value, bool)
                    and re.search(r"time|now|utcnow", _render(clock), re.IGNORECASE)
                ):
                    return float(value)
                if isinstance(delta, ast.Call) and _last(delta.func) == "timedelta":
                    total = 0.0
                    units = {
                        "days": 86400,
                        "seconds": 1,
                        "microseconds": 0.000001,
                        "milliseconds": 0.001,
                        "minutes": 60,
                        "hours": 3600,
                        "weeks": 604800,
                    }
                    for kw in delta.keywords:
                        v = self.a.value(mod, kw.value)
                        if kw.arg not in units or not isinstance(v, (int, float)):
                            return None
                        total += float(v) * units[kw.arg]
                    return total
            return None
        if (
            isinstance(node, ast.Call)
            and _chain(node.func) == "int"
            and len(node.args) == 1
        ):
            return self.jwt_duration(node.args[0])
        return None


def scan_identity(target: str | Path) -> ScanResult:
    """Audit declared agent identity settings without executing or changing them."""
    result = ScanResult(
        subcommand="identity_audit", target=str(target), scanners_run=["identity_audit"]
    )
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    audit = Audit(root)
    direct = root.is_file()
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if path.is_symlink() or suffix not in _CONFIG | {".py"}:
            continue
        try:
            relative = path.relative_to(root) if root.is_dir() else Path(path.name)
        except ValueError:
            relative = Path(path.name)
        name = path.name.lower()
        if (
            name in _MANIFESTS
            or name.startswith("tsconfig")
            or name in {"jsconfig.json"}
        ):
            continue
        if not direct:
            if any(_n(p) in _SKIP_DIRS for p in relative.parts[:-1]):
                continue
            if name.startswith(("test_", "conftest.")) or name.endswith(
                ("_test.py", ".test.json", ".spec.json")
            ):
                continue

        known = name in {
            ".mcp.json",
            "mcp.json",
            "mcp_config.json",
            "agent-card.json",
            "agent.json",
            "agents.json",
            "agents.yaml",
            "agents.yml",
        }
        try:
            text = _read(path)
        except (OSError, ValueError, UnicodeError):
            if direct or known:
                result.errors.append(
                    f"{rel_target(path, root)}: unable to read identity configuration"
                )
            continue
        if not text.strip():
            continue
        try:
            if suffix == ".py":
                if not re.search(
                    r"agent|mcp|a2a|crewai|langgraph|autogen|pydantic_ai|google\.adk",
                    text,
                    re.IGNORECASE,
                ):
                    continue
                mod = audit.module(path)
                if mod is None:
                    if direct:
                        result.errors.append(
                            f"{rel_target(path, root)}: unable to parse Python source"
                        )
                    continue
                file_audit = FileAudit(audit, path, text, mod)
                file_audit.python()
            else:
                discoverable = known or (
                    name == "server.json"
                    and ("signed" in text.lower() or "identity" in text.lower())
                )
                if (
                    not discoverable
                    and not direct
                    and not re.search(
                        r"(?i)mcpServers|mcp_servers|mcp-servers|context_servers|\"agents\"|\bagents\s*:|"
                        r"subagents|sub_agents|protocolVersion|protocol_version|serverInfo",
                        text,
                    )
                ):
                    continue
                if (
                    "{{" in text
                    and "}}" in text
                    and suffix in {".yaml", ".yml"}
                    and re.search(
                        r"(?m)^\s*\{%|^[^\"'\n]*\{\{\s*[A-Za-z]+\s*\}\}\s*:", text
                    )
                ):
                    continue
                if suffix in {".yaml", ".yml"}:
                    # Anchors and multi-document files cannot be represented faithfully
                    # by the lightweight parser; do not infer missing controls from them.
                    if re.search(
                        r"(?m)^\s*(?:---|\.\.\.)\s*$",
                        text.split("---", 1)[-1] if text.startswith("---") else text,
                    ):
                        continue
                    if re.search(
                        r"(?m)(?:^|[\s:\[])(?:&[A-Za-z_][\w-]*|\*[A-Za-z_][\w-]*)(?:\s|$)",
                        text,
                    ):
                        continue
                data = _parse(path, text)
                file_audit = FileAudit(audit, path, text)
                file_audit.config(data)
            if file_audit.relevant:
                result.files_scanned += 1
        except (ValueError, TypeError, RecursionError, KeyError, AttributeError) as exc:
            if direct or known:
                result.errors.append(
                    f"{rel_target(path, root)}: invalid or excessively nested identity configuration ({type(exc).__name__})"
                )
    result.findings = sorted(
        deduplicate_findings(audit.findings),
        key=lambda f: (f.target, f.line, f.rule_id),
    )
    return result
