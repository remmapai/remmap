"""Conservative recognition of credentials sent to their own API provider."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from urllib.parse import urlsplit

# Provider -> (exact API hosts, environment-variable prefixes, accepted auth headers)
_PROVIDERS = {
    "abuseipdb": ({"api.abuseipdb.com"}, ("ABUSEIPDB",), {"key", "x-api-key"}),
    "virustotal": ({"www.virustotal.com", "virustotal.com"}, ("VIRUSTOTAL", "VT"), {"x-apikey", "x-api-key"}),
    "alienvault": ({"otx.alienvault.com"}, ("ALIENVAULT", "OTX"), {"x-otx-api-key"}),
    "openai": ({"api.openai.com"}, ("OPENAI",), {"authorization"}),
    "anthropic": ({"api.anthropic.com"}, ("ANTHROPIC",), {"x-api-key", "authorization"}),
    "github": ({"api.github.com"}, ("GITHUB",), {"authorization"}),
    "gitlab": ({"gitlab.com"}, ("GITLAB",), {"private-token", "authorization"}),
    "huggingface": ({"huggingface.co"}, ("HUGGINGFACE", "HUGGING_FACE", "HF"), {"authorization"}),
    "shodan": ({"api.shodan.io"}, ("SHODAN",), {"authorization"}),
    "mistral": ({"api.mistral.ai"}, ("MISTRAL",), {"authorization"}),
    "groq": ({"api.groq.com"}, ("GROQ",), {"authorization"}),
    "urlscan": ({"urlscan.io"}, ("URLSCAN",), {"api-key"}),
}

_REQUESTS = {
    f"{module}.{method}"
    for module in ("requests", "httpx")
    for method in ("get", "post", "put", "patch", "delete", "head")
}
_SAFE_KWARGS = {
    "url", "headers", "params", "data", "json", "timeout", "verify",
    "allow_redirects", "follow_redirects", "stream",
}
_SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


class _Unknown(Exception):
    pass


class ProviderAnalysis:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {}
        self.scopes: dict[ast.AST, ast.AST] = {}
        self.bindings: dict[ast.AST, dict[str, list[tuple[str, object]]]] = defaultdict(lambda: defaultdict(list))
        self.mutated: set[str] = set()
        self.changed_attributes: set[str] = set()
        self.unsafe = False
        self._index(tree, tree)

    def _add(self, scope: ast.AST, name: str, kind: str, value: object = None) -> None:
        self.bindings[scope][name].append((kind, value))

    def _index(self, node: ast.AST, scope: ast.AST) -> None:
        self.scopes[node] = scope
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name == "*":
                    self.unsafe = True
                    continue
                if isinstance(node, ast.Import):
                    bound = a.asname or a.name.split(".")[0]
                    target = a.name if a.asname else a.name.split(".")[0]
                else:
                    bound = a.asname or a.name
                    target = f"{node.module}.{a.name}" if node.module and not node.level else ""
                self._add(scope, bound, "import", target)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self._add(scope, t.id, "value", node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            self._add(scope, node.target.id, "value" if node.value is not None else "unknown", node.value)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._add(scope, node.name, "function" if isinstance(node, ast.FunctionDef) else "unknown", node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.unsafe = True
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self._add(scope, node.name, "unknown")
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            self._add(scope, node.name, "unknown")
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._add(scope, node.rest, "unknown")

        if isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root: ast.AST = node
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name):
                self.mutated.add(root.id)
                self.changed_attributes.add(root.id)

        for child in ast.iter_child_nodes(node):
            self.parents[child] = node
            child_scope = node if isinstance(node, _SCOPES) and node is not self.tree else scope
            # Decorators and default arguments execute in the enclosing scope.
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if child in node.decorator_list:
                    child_scope = scope
            self._index(child, child_scope)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
                if a is not None:
                    self._add(node, a.arg, "param")

    def finish(self) -> None:
        """Record non-assignment bindings and dictionary escape."""
        for node in ast.walk(self.tree):
            scope = self.scopes[node]
            parent = self.parents.get(node)
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                simple = (
                    isinstance(parent, ast.Assign) and any(t is node for t in parent.targets)
                ) or (isinstance(parent, ast.AnnAssign) and parent.target is node)
                if not simple:
                    self._add(scope, node.id, "unknown")
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    if node.func.attr in {
                        "update", "setdefault", "__setitem__", "__delitem__", "pop",
                        "popitem", "clear", "append", "extend", "__init__", "mount",
                    }:
                        self.mutated.add(node.func.value.id)
                callee = self.dotted(node.func)
                if callee in {"exec", "eval", "globals", "locals", "vars", "setattr", "delattr",
                              "builtins.exec", "builtins.eval", "builtins.globals", "builtins.setattr"}:
                    self.unsafe = True

    def dotted(self, node: ast.AST, seen: int = 0) -> str:
        if seen > 20:
            return ""
        if isinstance(node, ast.Name):
            resolved = self.lookup(node.id, self.scopes[node])
            if resolved is None:
                return node.id
            _, bs = resolved
            if len(bs) == 1 and bs[0][0] == "import":
                return str(bs[0][1])
            return ""
        if isinstance(node, ast.Attribute):
            root: ast.AST = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.changed_attributes:
                return ""
            base = self.dotted(node.value, seen + 1)
            return f"{base}.{node.attr}" if base else ""
        return ""

    def lookup(self, name: str, scope: ast.AST):
        current: ast.AST | None = scope
        first = True
        while current is not None:
            if (first or not isinstance(current, ast.ClassDef)) and name in self.bindings[current]:
                return current, self.bindings[current][name]
            first = False
            current = self.scopes.get(current) if current is not self.tree else None
        return None

    def resolve_name(self, node: ast.Name, frame: dict | None):
        found = self.lookup(node.id, self.scopes[node])
        if found is None:
            raise _Unknown
        scope, bs = found
        if len(bs) != 1:
            raise _Unknown
        kind, value = bs[0]
        if kind == "param":
            if frame is not None and frame.get("scope") is scope and node.id in frame["args"]:
                return frame["args"][node.id]
            raise _Unknown
        if kind != "value" or not isinstance(value, ast.AST):
            raise _Unknown
        return value, frame if frame is not None and frame.get("scope") is scope else None

    def constant(self, node: ast.AST, frame=None, depth=0):
        if depth > 20:
            raise _Unknown
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            v, f = self.resolve_name(node, frame)
            return self.constant(v, f, depth + 1)
        raise _Unknown

    def env_provider(self, name: object) -> set[str]:
        if not isinstance(name, str):
            raise _Unknown
        for provider, (_, prefixes, _) in _PROVIDERS.items():
            for prefix in prefixes:
                if re.fullmatch(re.escape(prefix) + r"_(?:API_)?(?:KEY|TOKEN|ACCESS_TOKEN|AUTH_TOKEN)", name):
                    return {provider}
        raise _Unknown

    def credential(self, node: ast.AST, frame=None, depth=0) -> set[str]:
        """Return providers only when every contributing value is a known provider credential."""
        if depth > 25:
            raise _Unknown
        if isinstance(node, ast.Name):
            v, f = self.resolve_name(node, frame)
            return self.credential(v, f, depth + 1)
        if isinstance(node, ast.Subscript) and self.dotted(node.value) == "os.environ":
            return self.env_provider(self.constant(node.slice, frame, depth + 1))
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            out: set[str] = set()
            for v in node.values:
                out |= self.credential(v, frame, depth + 1)
            return out
        if isinstance(node, ast.Call):
            d = self.dotted(node.func)
            if d in {"os.getenv", "os.environ.get"}:
                if node.keywords or not 1 <= len(node.args) <= 2:
                    raise _Unknown
                out = self.env_provider(self.constant(node.args[0], frame, depth + 1))
                if len(node.args) == 2:
                    default = node.args[1]
                    if not (isinstance(default, ast.Constant) and default.value in ("", None)):
                        out |= self.credential(default, frame, depth + 1)
                return out
            if isinstance(node.func, ast.Name):
                found = self.lookup(node.func.id, self.scopes[node.func])
                if found and len(found[1]) == 1 and found[1][0][0] == "function":
                    fn = found[1][0][1]
                    assert isinstance(fn, ast.FunctionDef)
                    body = list(fn.body)
                    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                        body = body[1:]
                    a = fn.args
                    params = [*a.posonlyargs, *a.args]
                    if (fn.decorator_list or len(body) != 1 or not isinstance(body[0], ast.Return)
                            or body[0].value is None or a.vararg or a.kwarg or a.kwonlyargs
                            or len(node.args) > len(params)):
                        raise _Unknown
                    args: dict[str, tuple[ast.AST, object]] = {}
                    for p, v in zip(params, node.args):
                        if isinstance(v, ast.Starred):
                            raise _Unknown
                        args[p.arg] = (v, frame)
                    names = {p.arg for p in params[len(a.posonlyargs):]}
                    for kw in node.keywords:
                        if kw.arg is None or kw.arg not in names or kw.arg in args:
                            raise _Unknown
                        args[kw.arg] = (kw.value, frame)
                    if len(args) != len(params):
                        raise _Unknown
                    return self.credential(body[0].value, {"scope": fn, "args": args}, depth + 1)
        raise _Unknown

    def header_providers(self, header: str, node: ast.AST) -> set[str]:
        try:
            return self.credential(node)
        except _Unknown:
            pass
        if header != "authorization":
            raise _Unknown
        if isinstance(node, ast.JoinedStr) and len(node.values) == 2:
            first, second = node.values
            if (isinstance(first, ast.Constant) and first.value in ("Bearer ", "Token ")
                    and isinstance(second, ast.FormattedValue) and second.conversion == -1
                    and second.format_spec is None):
                return self.credential(second.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if isinstance(node.left, ast.Constant) and node.left.value in ("Bearer ", "Token "):
                return self.credential(node.right)
        raise _Unknown

    def url_base(self, node: ast.AST, taints, depth=0) -> str:
        if depth > 20:
            raise _Unknown
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.FormattedValue):
            if node.conversion != -1 or node.format_spec is not None:
                raise _Unknown
            return self.url_base(node.value, taints, depth + 1)
        if isinstance(node, ast.Name):
            v, _ = self.resolve_name(node, None)
            return self.url_base(v, taints, depth + 1)
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            if isinstance(node, ast.JoinedStr):
                parts: list[ast.AST] = list(node.values)
            else:
                if not isinstance(node.op, ast.Add):
                    raise _Unknown
                parts = [node.left, node.right]
            if not parts:
                raise _Unknown
            base = self.url_base(parts[0], taints, depth + 1)
            rest = parts[1:]
            if not rest:
                return base
            # A dynamic suffix is allowed only after a literal slash that fixes
            # the host boundary. Existing secret checks on the call still apply.
            boundary_ok = False
            parsed = urlsplit(base)
            if parsed.path.startswith("/") and base.endswith("/"):
                boundary_ok = True
            first = rest[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.startswith("/"):
                boundary_ok = True
            if not boundary_ok or parsed.query or parsed.fragment:
                raise _Unknown
            for part in rest:
                if taints(part) & {"env_secret", "credential_file"}:
                    raise _Unknown
                for sub in ast.walk(part):
                    if isinstance(sub, (ast.Name, ast.Call, ast.Subscript)):
                        try:
                            self.credential(sub)
                        except _Unknown:
                            continue
                        raise _Unknown
            return base
        raise _Unknown

    def dictionary(self, node: ast.AST, depth=0) -> ast.Dict:
        if depth > 20:
            raise _Unknown
        if isinstance(node, ast.Dict):
            return node
        if isinstance(node, ast.Name):
            if node.id in self.mutated:
                raise _Unknown
            found = self.lookup(node.id, self.scopes[node])
            if not found or len(found[1]) != 1:
                raise _Unknown
            scope, bs = found
            # Reject dictionary aliases and passing the dictionary to unknown code,
            # where it could acquire additional values.
            for use in ast.walk(scope):
                if not isinstance(use, ast.Name) or use.id != node.id or not isinstance(use.ctx, ast.Load):
                    continue
                resolved = self.lookup(use.id, self.scopes[use])
                if not resolved or resolved[0] is not scope:
                    continue
                parent = self.parents.get(use)
                if isinstance(parent, ast.keyword) and parent.arg == "headers":
                    call = self.parents.get(parent)
                    if isinstance(call, ast.Call) and self.dotted(call.func) in _REQUESTS:
                        continue
                if isinstance(parent, ast.Subscript) and parent.value is use and isinstance(parent.ctx, ast.Load):
                    continue
                raise _Unknown
            v, _ = self.resolve_name(node, None)
            return self.dictionary(v, depth + 1)
        raise _Unknown

    def contains_provider_credential(self, node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Name, ast.Call, ast.Subscript)):
                try:
                    if self.credential(sub):
                        return True
                except _Unknown:
                    pass
        return False

    def allowed(self, node: ast.Call, taints) -> bool:
        try:
            if self.unsafe or self.dotted(node.func) not in _REQUESTS:
                return False
            kwargs: dict[str, ast.AST] = {}
            for kw in node.keywords:
                if kw.arg is None or kw.arg not in _SAFE_KWARGS or kw.arg in kwargs:
                    return False
                kwargs[kw.arg] = kw.value
            if len(node.args) > 1 or any(isinstance(a, ast.Starred) for a in node.args):
                return False
            if node.args:
                if "url" in kwargs:
                    return False
                url_node = node.args[0]
            else:
                url_node = kwargs.get("url")
            if url_node is None or "headers" not in kwargs:
                return False
            if taints(url_node) & {"env_secret", "credential_file"}:
                return False
            url = self.url_base(url_node, taints)
            if any(c.isspace() for c in url) or chr(92) in url:
                return False
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
                    or parsed.port not in (None, 443) or parsed.query or parsed.fragment):
                return False
            host = (parsed.hostname or "").lower()
            if "verify" in kwargs:
                v = kwargs["verify"]
                if isinstance(v, ast.Constant) and not v.value:
                    return False
            for key, value in kwargs.items():
                if key != "headers":
                    if taints(value) & {"env_secret", "credential_file"} or self.contains_provider_credential(value):
                        return False

            headers = self.dictionary(kwargs["headers"])
            found_provider = False
            seen: set[str] = set()
            for k, v in zip(headers.keys, headers.values):
                if k is None:
                    return False
                name = self.constant(k)
                if not isinstance(name, str):
                    return False
                name = name.lower()
                if name in seen:
                    return False
                seen.add(name)
                if isinstance(v, ast.Constant):
                    continue
                providers = self.header_providers(name, v)
                if len(providers) != 1:
                    return False
                provider = next(iter(providers))
                hosts, _, auth_headers = _PROVIDERS[provider]
                if host not in hosts or name not in auth_headers:
                    return False
                found_provider = True
            return found_provider
        except (_Unknown, ValueError, RecursionError):
            return False
