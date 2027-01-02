"""Recognition of public contact addresses used only in API User-Agent headers."""

from __future__ import annotations

import ast
import re

from .provider_auth import ProviderAnalysis, _Unknown

_CONTACT = re.compile(r"(?:[A-Z0-9]+_)*CONTACT_(?:EMAIL|E_MAIL|MAIL)")
_PRIVATE = re.compile(r"(?:TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|PRIVATE|AUTH|COOKIE|SESSION)")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class ContactAnalysis(ProviderAnalysis):
    def dotted(self, node: ast.AST, seen: int = 0) -> str:
        resolved = super().dotted(node, seen)
        if resolved or not isinstance(node, ast.Attribute):
            return resolved
        # Several submodule imports bind the same top-level package name.
        parts: list[str] = []
        root: ast.AST = node
        while isinstance(root, ast.Attribute):
            parts.append(root.attr)
            root = root.value
        if not isinstance(root, ast.Name) or root.id != "urllib" or root.id in self.changed_attributes:
            return ""
        found = self.lookup(root.id, self.scopes[root])
        if not found or found[0] is not self.tree:
            return ""
        if not all(kind == "import" and value == "urllib" for kind, value in found[1]):
            return ""
        imported = any(
            isinstance(n, ast.Import) and any(a.name == "urllib.request" and a.asname is None for a in n.names)
            for n in self.tree.body
        )
        return "urllib." + ".".join(reversed(parts)) if imported else ""

    def value(self, node: ast.Name) -> ast.AST:
        if node.id in self.mutated:
            raise _Unknown
        value, _ = self.resolve_name(node, None)
        return value

    def contact(self, node: ast.AST, depth: int = 0) -> bool:
        if depth > 12:
            return False
        if isinstance(node, ast.Name):
            return self.contact(self.value(node), depth + 1)
        if isinstance(node, ast.Subscript) and self.dotted(node.value) == "os.environ":
            name = self.constant(node.slice)
        elif isinstance(node, ast.Call) and self.dotted(node.func) in {"os.getenv", "os.environ.get"}:
            if node.keywords or not 1 <= len(node.args) <= 2:
                return False
            name = self.constant(node.args[0])
            if len(node.args) == 2:
                default = node.args[1]
                if not (
                    isinstance(default, ast.Constant)
                    and (default.value in ("", None) or (
                        isinstance(default.value, str) and _EMAIL.fullmatch(default.value)
                    ))
                ):
                    return False
        else:
            return False
        return isinstance(name, str) and bool(_CONTACT.fullmatch(name)) and not _PRIVATE.search(name)

    def user_agent(self, node: ast.AST, depth: int = 0) -> bool:
        if depth > 12:
            return False
        if isinstance(node, ast.Name):
            return self.user_agent(self.value(node), depth + 1)
        if isinstance(node, ast.JoinedStr):
            found = False
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    continue
                if (
                    isinstance(part, ast.FormattedValue)
                    and part.conversion == -1
                    and part.format_spec is None
                    and self.contact(part.value, depth + 1)
                ):
                    found = True
                    continue
                return False
            return found
        return self.contact(node, depth + 1)

    def _headers_safe(self, node: ast.AST, taints) -> bool:
        if not isinstance(node, ast.Dict):
            return False
        found = False
        seen: set[str] = set()
        for key, value in zip(node.keys, node.values):
            if key is None:
                return False
            name = self.constant(key)
            if not isinstance(name, str) or name.lower() in seen:
                return False
            seen.add(name.lower())
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                continue
            if name.lower() == "user-agent" and self.user_agent(value):
                found = True
                continue
            return False
        return found

    def _clean(self, node: ast.AST, taints) -> bool:
        return not (taints(node) & {"env_secret", "credential_file"})

    def _request(self, node: ast.Call, taints) -> bool:
        if self.dotted(node.func) != "urllib.request.Request":
            return False
        kwargs = {}
        for kw in node.keywords:
            if kw.arg not in {"url", "headers", "method"} or kw.arg in kwargs:
                return False
            kwargs[kw.arg] = kw.value
        if len(node.args) > 1 or any(isinstance(a, ast.Starred) for a in node.args):
            return False
        if node.args:
            if "url" in kwargs:
                return False
            url = node.args[0]
        else:
            url = kwargs.get("url")
        if url is None or "headers" not in kwargs or not self._clean(url, taints):
            return False
        if "method" in kwargs and self.constant(kwargs["method"]) not in {"GET", "HEAD"}:
            return False
        return self._headers_safe(kwargs["headers"], taints)

    def _request_uses_safe(self, name: str) -> bool:
        if name in self.mutated:
            return False
        # Reject aliases, mutation, or passing the request object to unknown functions.
        for use in ast.walk(self.tree):
            if isinstance(use, ast.Name) and use.id == name and isinstance(use.ctx, ast.Load):
                parent = self.parents.get(use)
                if not (
                    isinstance(parent, ast.Call)
                    and parent.args
                    and parent.args[0] is use
                    and self.dotted(parent.func) == "urllib.request.urlopen"
                ):
                    return False
        return True

    def allowed_contact(self, node: ast.Call, taints) -> bool:
        try:
            if self.unsafe:
                return False
            dotted = self.dotted(node.func)
            if dotted == "urllib.request.Request":
                if not self._request(node, taints):
                    return False
                parent = self.parents.get(node)
                if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
                    return self._request_uses_safe(parent.targets[0].id)
                return isinstance(parent, ast.Call) and self.dotted(parent.func) == "urllib.request.urlopen" and bool(parent.args) and parent.args[0] is node

            if dotted == "urllib.request.urlopen":
                if not 1 <= len(node.args) <= 3:
                    return False
                if any(kw.arg not in {"url", "timeout"} for kw in node.keywords):
                    return False
                request = node.args[0]
                names = [kw.arg for kw in node.keywords]
                if "url" in names:
                    return False
                for other in [*node.args[1:], *(kw.value for kw in node.keywords)]:
                    if not isinstance(other, ast.Constant) and not (
                        isinstance(other, ast.Name) and self._clean(other, taints)
                    ):
                        return False
                    if not self._clean(other, taints):
                        return False
                if isinstance(request, ast.Name):
                    if not self._request_uses_safe(request.id):
                        return False
                    value = self.value(request)
                else:
                    value = request
                return isinstance(value, ast.Call) and self._request(value, taints)

            if dotted in {"requests.get", "requests.head", "httpx.get", "httpx.head"}:
                kwargs = {}
                for kw in node.keywords:
                    if kw.arg not in {"url", "headers", "timeout"} or kw.arg in kwargs:
                        return False
                    kwargs[kw.arg] = kw.value
                if len(node.args) > 1 or (node.args and "url" in kwargs):
                    return False
                url = node.args[0] if node.args else kwargs.get("url")
                if url is None or "headers" not in kwargs:
                    return False
                if any(not self._clean(v, taints) for k, v in kwargs.items() if k != "headers"):
                    return False
                return self._clean(url, taints) and self._headers_safe(kwargs["headers"], taints)
            return False
        except (_Unknown, ValueError, TypeError, RecursionError, KeyError):
            return False
