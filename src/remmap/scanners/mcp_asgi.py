"""Resolve authentication enforced by mounted ASGI applications."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from remmap._python_parse import parse_source
from remmap.scanners.common import safe_read_text

_AUTH_CALL = re.compile(
    r"auth|verify|verification|validate|decode|check_token|check_credentials|compare_digest|"
    r"get_current_user|current_user|introspect|session",
    re.IGNORECASE,
)
_MCP_PATH = re.compile(r"(?i)(?:^|[/'\"])(?:mcp|sse|messages)(?:[/'\"]|$)")


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return (base + "." if base else "") + node.attr
    return ""


def _has_authorization(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Constant):
            value = n.value
            if isinstance(value, bytes):
                value = value.decode("latin-1")
            if isinstance(value, str) and value.lower() == "authorization":
                return True
    return False


def _reject_status(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if (
            isinstance(n, ast.keyword) and n.arg in {'status_code', 'status'}
            and isinstance(n.value, ast.Constant) and n.value.value in (401, 403)
        ):
            return True
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if (
                    isinstance(k, ast.Constant) and k.value == 'status'
                    and isinstance(v, ast.Constant) and v.value in (401, 403)
                ):
                    return True
        if isinstance(n, ast.Attribute) and n.attr in {
            "HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN", "UNAUTHORIZED", "FORBIDDEN"
        }:
            return True
    return False


def _forwards(node: ast.AST) -> list[int]:
    lines: list[int] = []
    for n in ast.walk(node):
        if not isinstance(n, ast.Call) or len(n.args) + len(n.keywords) < 3:
            continue
        name = _name(n.func)
        if (
            name.endswith((".app", "._app", ".inner", ".downstream"))
            or name in {"app", "inner", "downstream", "next_app", "asgi_app"}
            or any(k.arg == "scope" for k in n.keywords)
        ):
            lines.append(n.lineno)
        elif isinstance(n.args[0] if n.args else None, ast.Name) and n.args[0].id == "scope":
            # Sending a response also takes scope; reject those below.
            call = n.func
            if not isinstance(call, ast.Call) and name not in {"send", "receive"}:
                callee = name.rsplit(".", 1)[-1].lower()
                if not callee.startswith(("_unserved", "jsonresponse")):
                    lines.append(n.lineno)
    return lines


def authentication_kind(cls: ast.ClassDef) -> str | None:
    """Return 'bearer' when an ASGI class rejects unauthenticated requests before forwarding."""
    method = next(
        (n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "__call__"),
        None,
    )
    if method is None:
        return None
    args = [a.arg for a in method.args.args]
    if len(args) < 4:
        return None

    functions = {
        n.name: n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    module = getattr(cls, "_remmap_module", None)
    if module is not None:
        for n in module.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.setdefault(n.name, n)

    # Follow local credential-reading helpers.
    related: list[ast.AST] = [method]
    seen: set[str] = {"__call__"}
    for current in related:
        for n in ast.walk(current):
            if isinstance(n, ast.Call):
                called = _name(n.func).split(".")[-1]
                if called in functions and called not in seen:
                    seen.add(called)
                    related.append(functions[called])
    if not any(_has_authorization(n) for n in related):
        return None

    # Taint credentials read from the Authorization header through assignments.
    tainted: set[str] = set()

    def tainted_expr(node: ast.AST) -> bool:
        if _has_authorization(node):
            return True
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in tainted:
                return True
            if isinstance(n, ast.Call) and _name(n.func).split(".")[-1] in seen - {"__call__"}:
                helper = functions[_name(n.func).split(".")[-1]]
                if _has_authorization(helper):
                    return True
        return False

    verified = False
    for n in sorted(ast.walk(method), key=lambda x: (getattr(x, "lineno", 0), getattr(x, "col_offset", 0))):
        if (
            isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None
            and tainted_expr(n.value)
        ):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for target in targets:
                for item in ast.walk(target):
                    if isinstance(item, ast.Name):
                        tainted.add(item.id)
            for call in ast.walk(n.value):
                if isinstance(call, ast.Call):
                    names = [_name(call.func)]
                    names.extend(_name(a) for a in call.args if isinstance(a, (ast.Name, ast.Attribute)))
                    if any(_AUTH_CALL.search(name.split(".")[-1]) for name in names if name):
                        verified = True

    if not verified:
        return None

    rejection_lines: list[int] = []
    for n in ast.walk(method):
        if not isinstance(n, ast.If) or not tainted_expr(n.test):
            continue
        final = n.body[-1] if n.body else None
        if not isinstance(final, (ast.Return, ast.Raise)):
            continue
        if any(_reject_status(stmt) for stmt in n.body):
            rejection_lines.append(n.lineno)

    if not rejection_lines:
        return None
    rejection = min(rejection_lines)

    # The rejection must be unconditional with respect to the HTTP path:
    # allow only an enclosing top-level or negated non-HTTP early exits.
    if not any(
        isinstance(stmt, ast.If) and stmt.lineno == rejection
        for stmt in method.body
    ):
        return None

    non_http_lines: set[int] = set()
    for stmt in method.body:
        if isinstance(stmt, ast.If) and not stmt.orelse and stmt.body and isinstance(stmt.body[-1], ast.Return):
            test = ast.unparse(stmt.test)
            if test in {"scope['type'] != 'http'", 'scope["type"] != "http"', "scope.get('type') != 'http'"}:
                non_http_lines.update(_forwards(stmt))
    forwards = [line for line in _forwards(method) if line not in non_http_lines]
    if any(line < rejection for line in forwards):
        return None

    # Only explicit bearer-style Authorization credentials prevent a browser
    # from silently sending ambient credentials through DNS rebinding.
    dumped = " ".join(ast.unparse(n) for n in related).lower()
    if "cookie" in dumped:
        return "cookie"
    if "bearer" in dumped:
        return "bearer"
    return "authenticated"


class _Resolver:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.cache: dict[Path, ast.Module | None] = {}

    def tree(self, path: Path) -> ast.Module | None:
        try:
            path = path.resolve()
            path.relative_to(self.root)
        except (OSError, ValueError, RuntimeError):
            return None
        if path not in self.cache:
            text = safe_read_text(path) if path.is_file() and not path.is_symlink() else None
            if not text:
                self.cache[path] = None
            else:
                try:
                    parsed = parse_source(text, filename=str(path))
                    self.cache[path] = parsed if isinstance(parsed, ast.Module) else None
                except (SyntaxError, ValueError, RecursionError):
                    self.cache[path] = None
        return self.cache[path]

    def module(self, current: Path, name: str, level: int = 0) -> Path | None:
        bases: list[Path] = []
        if level:
            base = current.parent
            for _ in range(level - 1):
                base = base.parent
            bases.append(base)
        else:
            base = current.parent
            while True:
                bases.append(base)
                if base == self.root or self.root not in base.parents:
                    break
                base = base.parent
            if self.root not in bases:
                bases.append(self.root)
            if (self.root / "src").is_dir():
                bases.append(self.root / "src")
        parts = [p for p in name.split(".") if p]
        for base in bases:
            candidate = base.joinpath(*parts)
            for p in (candidate.with_suffix(".py") if parts else candidate / "__init__.py", candidate / "__init__.py"):
                try:
                    resolved = p.resolve()
                    resolved.relative_to(self.root)
                except (OSError, ValueError, RuntimeError):
                    continue
                if resolved.is_file():
                    return resolved
        return None

    def resolve(self, path: Path, name: str, seen: frozenset[tuple[str, str]] = frozenset()) -> tuple[Path, ast.AST] | tuple[Path, None] | None:
        key = (str(path), name)
        if key in seen or len(seen) > 12 or not name:
            return None
        seen = seen | {key}
        path = path.resolve()
        tree = self.tree(path)
        if tree is None:
            return None
        head, _, tail = name.partition(".")

        matches: list[tuple[str, Any, Any]] = []
        for stmt in tree.body:
            nodes: list[ast.stmt] = [stmt]
            if isinstance(stmt, ast.If):
                continue
            for node in nodes:
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == head:
                    matches.append(("def", node, None))
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if (alias.asname or alias.name) == head:
                            matches.append(("from", node, alias))
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if (alias.asname or alias.name.split(".")[0]) == head:
                            matches.append(("import", node, alias))
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id == head:
                            matches.append(("assign", node, None))
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == head:
                    matches.append(("assign", node, None))
        if len(matches) != 1:
            return None
        kind, node, alias = matches[0]
        if kind == "def":
            if not tail:
                if isinstance(node, ast.ClassDef):
                    node._remmap_module = tree
                return path, node
            return None
        if kind == "from":
            module = self.module(path, node.module or "", node.level)
            if module is not None:
                found = self.resolve(module, alias.name + ("." + tail if tail else ""), seen)
                if found is not None:
                    return found
            subname = ".".join(x for x in [node.module or "", alias.name] if x)
            sub = self.module(path, subname, node.level)
            if sub is not None:
                return self.resolve(sub, tail, seen) if tail else (sub, None)
            return None
        if kind == "import":
            if alias.asname:
                module_name = alias.name
                rest = tail
            else:
                full = name
                bits = full.split(".")
                for i in range(len(bits), 0, -1):
                    mod = self.module(path, ".".join(bits[:i]))
                    if mod is not None:
                        remaining = ".".join(bits[i:])
                        return self.resolve(mod, remaining, seen) if remaining else (mod, None)
                return None
            mod = self.module(path, module_name)
            if mod is None:
                return None
            return self.resolve(mod, rest, seen) if rest else (mod, None)
        if kind == "assign" and not tail and node.value is not None:
            value = node.value
            if isinstance(value, ast.Call):
                return self.resolve(path, _name(value.func), seen)
            return self.resolve(path, _name(value), seen)
        return None

    def gate(self, path: Path, expr: ast.AST) -> str | None:
        name = _name(expr.func) if isinstance(expr, ast.Call) else _name(expr)
        resolved = self.resolve(path, name)
        if resolved is not None and isinstance(resolved[1], ast.ClassDef):
            return authentication_kind(resolved[1])
        return None


def _bind_call(fn: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call) -> dict[str, ast.AST]:
    env: dict[str, ast.AST] = {}
    positional = [*fn.args.posonlyargs, *fn.args.args]
    for arg, value in zip(positional, call.args):
        env[arg.arg] = value
    for kw in call.keywords:
        if kw.arg:
            env[kw.arg] = kw.value
    return env


def _is_mcp_mount(route: ast.AST, context: ast.AST | None = None) -> bool:
    if isinstance(route, ast.Constant) and isinstance(route.value, str):
        return bool(_MCP_PATH.search(route.value))
    if route is not None and "mcp" in ast.unparse(route).lower():
        return True
    if context is not None:
        for n in ast.walk(context):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and _MCP_PATH.search(n.value):
                return True
            if isinstance(n, ast.Call) and "mcp" in _name(n.func).lower():
                return True
    return False


def mounted_asgi_authentication(path: Path, root: Path) -> str | None:
    """Return the authentication type only if every registered MCP surface is protected."""
    if path.suffix.lower() != ".py":
        return None
    resolver = _Resolver(root if root.is_dir() else root.parent)
    path = path.resolve()
    tree = resolver.tree(path)
    if tree is None:
        return None

    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    protections: list[str | None] = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        # Only registrations executed at module import time are unconditional.
        current = parents.get(call)
        conditional = False
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.Try, ast.For, ast.While, ast.Lambda)):
                conditional = True
                break
            current = parents.get(current)

        func = call.func
        method = func.attr if isinstance(func, ast.Attribute) else ""
        if method in {"mount", "add_middleware"}:
            middleware = method == "add_middleware"
            if middleware:
                child = call.args[0] if call.args else None
                relevant = True
            else:
                route = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "path"), None)
                child = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "app"), None)
                relevant = route is not None and _is_mcp_mount(route)
            if not relevant or child is None:
                continue
            protection = resolver.gate(path, child)
            if middleware and protection is None:
                continue
            protections.append(None if conditional else protection)
            continue
        if method in {"add_api_route", "add_route", "add_api_websocket_route"}:
            route = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "path"), None)
            if route is not None and _is_mcp_mount(route):
                protections.append(None)
            continue

        resolved = resolver.resolve(path, _name(func)) if isinstance(func, (ast.Name, ast.Attribute)) else None
        if resolved is None or not isinstance(resolved[1], (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        helper_path, helper = resolved[0], resolved[1]
        bindings = _bind_call(helper, call)
        # Reject helper bodies whose control flow could skip the mounting operation.
        for inner in ast.walk(helper):
            if not isinstance(inner, ast.Call) or not isinstance(inner.func, ast.Attribute) or inner.func.attr != "mount":
                continue
            route = inner.args[0] if inner.args else next((k.value for k in inner.keywords if k.arg == "path"), None)
            child = inner.args[1] if len(inner.args) > 1 else next((k.value for k in inner.keywords if k.arg == "app"), None)
            if route is None or child is None:
                continue
            if not _is_mcp_mount(route, helper):
                continue
            protection = None
            top_level_mount = any(
                isinstance(stmt, ast.Expr) and stmt.value is inner for stmt in helper.body
            )
            rewritten = any(
                isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))
                and isinstance(child, ast.Name) and n.id == child.id
                for n in ast.walk(helper)
            )
            if top_level_mount and not rewritten and not conditional:
                if isinstance(child, ast.Name) and child.id in bindings:
                    protection = resolver.gate(path, bindings[child.id])
                elif not any(isinstance(n, ast.Name) and n.id in bindings for n in ast.walk(child)):
                    protection = resolver.gate(helper_path, child)
            protections.append(protection)

    # A separately declared route can expose the same server without the gate.
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and (dec.func.attr in {'get', 'post', 'put', 'delete', 'api_route', 'route', 'websocket'})
                    and dec.args and _is_mcp_mount(dec.args[0])
                ):
                    protections.append(None)

    if not protections or any(p is None for p in protections):
        return None
    if all(p == "bearer" for p in protections):
        return "bearer"
    return "authenticated"
