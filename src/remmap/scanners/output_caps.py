"""Context checks for LLM output-token limits."""

from __future__ import annotations

import ast
import re

from remmap.scanners.scan_cache import walk_python

_FAKE = re.compile(r"_*(?:Fake|Mock|Stub)(?:[A-Z][A-Za-z0-9_]*)?|_*(?:fake|mock|stub)[A-Z][A-Za-z0-9_]*|MagicMock|AsyncMock")
_CAP_NAMES = ("max_tokens", "maxTokens", "max_completion_tokens", "maxCompletionTokens", "max_output_tokens", "maxOutputTokens")


def _fake_name(name: str) -> bool:
    return bool(_FAKE.fullmatch(name.rsplit(".", 1)[-1]))


def _balanced(text: str, start: int, opening: str = "{", closing: str = "}") -> str:
    if start < 0 or start >= len(text) or text[start] != opening:
        return ""
    depth = 0
    quote = ""
    i = start
    while i < len(text) and i < start + 20000:
        ch = text[i]
        if quote:
            if ch == chr(92):
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in (chr(34), chr(39), chr(96)):
            quote = ch
        elif ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    return ""


def _top_parts(obj: str) -> list[str]:
    """Split an object literal into top-level properties."""
    if not obj.startswith("{") or not obj.endswith("}"):
        return []
    body = obj[1:-1]
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    i = 0
    while i < len(body):
        ch = body[i]
        if quote:
            if ch == chr(92):
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in (chr(34), chr(39), chr(96)):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(body[start:i].strip())
            start = i + 1
        i += 1
    parts.append(body[start:].strip())
    return [part for part in parts if part]


def _object_has_cap(obj: str) -> bool:
    found = False
    for part in _top_parts(obj):
        m = re.match(r"""^["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*:\s*(.*)$""", part, re.S)
        if not m:
            if part.startswith("..."):
                # A later spread could override an earlier limit.
                found = False
            continue
        key, value = m.group(1), m.group(2).strip()
        if key in _CAP_NAMES:
            found = bool(re.fullmatch(r"[1-9][0-9_]*", value))
            if not found and value not in ("", "null", "undefined", "0", "false"):
                found = bool(re.search(r"(?:[??]{2}|[|]{2})\s*[1-9][0-9_]*\s*$", value))
        elif key == "generationConfig" and value.startswith("{"):
            found = _object_has_cap(value)
        elif key == "config" and value.startswith("{"):
            found = _object_has_cap(value)
    return found


def js_builder_has_cap(text: str, block: str) -> bool:
    for part in _top_parts(block):
        m = re.fullmatch(r"(?:config|generationConfig)\s*:\s*(?:this\.)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(\([\s\S]*\))?", part)
        if not m:
            continue
        name = m.group(1)
        is_call = m.group(2) is not None
        esc = re.escape(name)
        bodies: list[list[str]] = []

        if is_call:
            patterns = [
                re.compile(r"\bfunction\s+" + esc + r"\s*\([^)]*\)\s*(?::\s*[^{=]+)?\s*\{"),
                re.compile(r"(?:^|[\n;{}])\s*(?:(?:private|public|protected|static|async)\s+)*" + esc + r"\s*\([^)]*\)\s*(?::\s*[^{=;]+)?\s*\{"),
                re.compile(r"\b(?:const|let|var)\s+" + esc + r"\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=>\s*"),
            ]
            seen: set[int] = set()
            for pattern in patterns:
                for match in pattern.finditer(text):
                    pos = match.end()
                    if match.group(0).endswith("{"):
                        pos -= 1
                    if pos in seen:
                        continue
                    seen.add(pos)
                    if pos < len(text) and text[pos] == "(" and text[pos + 1:pos + 100].lstrip().startswith("{"):
                        obj_start = text.find("{", pos + 1)
                        bodies.append([_balanced(text, obj_start)])
                        continue
                    body = _balanced(text, pos)
                    if not body:
                        continue
                    returns: list[str] = []
                    for ret in re.finditer(r"\breturn\b\s*", body):
                        start = ret.end()
                        if start < len(body) and body[start] == "(":
                            candidate = start + 1
                            while candidate < len(body) and body[candidate].isspace():
                                candidate += 1
                            start = candidate
                        returns.append(_balanced(body, start) if start < len(body) and body[start] == "{" else "")
                    bodies.append(returns)
        else:
            matches = list(re.finditer(r"\bconst\s+" + esc + r"\s*(?::[^=;]+)?=\s*", text))
            for match in matches:
                bodies.append([_balanced(text, match.end())])
        if len(bodies) == 1 and bodies[0] and all(obj and _object_has_cap(obj) for obj in bodies[0]):
            return True
    return False


def python_fake_client(tree: ast.Module | ast.AST, call: ast.Call, cache: dict) -> bool:
    if "bindings" not in cache:
        bindings: dict[str, list[ast.AST | None]] = {}
        nodes = list(walk_python(tree))
        targets: set[int] = set()
        for n in nodes:
            if isinstance(n, ast.Assign):
                for target in n.targets:
                    if isinstance(target, ast.Name):
                        bindings.setdefault(target.id, []).append(n.value)
                        targets.add(id(target))
                    elif isinstance(target, (ast.Tuple, ast.List)):
                        for sub in walk_python(target):
                            if isinstance(sub, ast.Name):
                                bindings.setdefault(sub.id, []).append(None)
                                targets.add(id(sub))
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                bindings.setdefault(n.target.id, []).append(n.value)
                targets.add(id(n.target))
            elif isinstance(n, ast.arg):
                bindings.setdefault(n.arg, []).append(None)
        for n in nodes:
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and id(n) not in targets:
                bindings.setdefault(n.id, []).append(None)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not isinstance(n, ast.ClassDef) or not _fake_name(n.name):
                    bindings.setdefault(n.name, []).append(None)
        cache["bindings"] = bindings
    bindings = cache["bindings"]

    def expression_name(n: ast.AST) -> str:
        if isinstance(n, ast.Name):
            return n.id
        if isinstance(n, ast.Attribute):
            base = expression_name(n.value)
            return (base + "." if base else "") + n.attr
        return ""

    def fake(n: ast.AST | None, seen: frozenset[str]) -> bool:
        if n is None or len(seen) > 8:
            return False
        if isinstance(n, ast.Call):
            return _fake_name(expression_name(n.func))
        if isinstance(n, ast.Attribute):
            return fake(n.value, seen)
        if isinstance(n, ast.Name):
            if n.id in seen:
                return False
            values = bindings.get(n.id, [])
            return bool(values) and all(fake(v, seen | {n.id}) for v in values)
        return False

    return isinstance(call.func, ast.Attribute) and fake(call.func.value, frozenset())


def js_fake_client(text: str, call_start: int, cache: dict | None = None) -> bool:
    # Include the receiver immediately preceding chat.completions.create etc.
    left = call_start
    while left > 0 and (text[left - 1].isalnum() or text[left - 1] in "_.$"):
        left -= 1
    receiver = text[left:call_start].rstrip(".")
    if not receiver:
        return False
    root = receiver.split(".", 1)[0]
    if root == "this":
        return False

    if cache is None:
        cache = {}
    if "bindings" not in cache:
        bindings: dict[str, list[str]] = {}
        for m in re.finditer(r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=(?!=|>)\s*", text):
            start = m.end()
            end = start
            depth = 0
            quote = ""
            while end < len(text) and end < start + 4000:
                ch = text[end]
                if quote:
                    if ch == chr(92):
                        end += 2
                        continue
                    if ch == quote:
                        quote = ""
                elif ch in (chr(34), chr(39), chr(96)):
                    quote = ch
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and ch in ";\n":
                    break
                end += 1
            bindings.setdefault(m.group(1), []).append(text[start:end].strip())
        cache["bindings"] = bindings
    bindings = cache["bindings"]

    def fake(expr: str, seen: frozenset[str]) -> bool:
        expr = expr.strip()
        if len(seen) > 8:
            return False
        m = re.match(r"(?:new\s+)?([A-Za-z_$][A-Za-z0-9_$.]*)\s*", expr)
        if not m:
            return False
        name = m.group(1)
        rest = expr[m.end():]
        if rest.startswith("("):
            args = _balanced(rest, 0, "(", ")")
            if not args:
                return False
            suffix = rest[len(args):].strip()
            if suffix and not re.fullmatch(r"(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+", suffix):
                return False
            if _fake_name(name):
                return True
            if re.fullmatch(r"wrap(?:OpenAI|Anthropic|Gemini|Client|LLM)", name):
                # First argument determines the wrapped client.
                inner = args[1:-1]
                first = _top_parts("{" + inner + "}")
                return bool(first) and fake(first[0], seen)
            return False
        base = name.split(".", 1)[0]
        if rest or base in seen:
            return False
        values = bindings.get(base, [])
        return bool(values) and all(fake(v, seen | {base}) for v in values)

    return fake(root, frozenset())
