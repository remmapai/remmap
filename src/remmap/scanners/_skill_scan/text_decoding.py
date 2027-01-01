"""Identify character decoding in scripts limited to text processing."""

from __future__ import annotations

import ast

TEXT_DECODING_MESSAGE = (
    "Character decoding in a text-processing script; no execution or dynamic import detected."
)

_SAFE_IMPORTS = {
    "__future__", "re", "sys", "json", "base64", "pathlib", "io", "string",
    "codecs", "html", "textwrap", "unicodedata", "typing", "collections",
    "itertools", "math", "argparse", "logging", "csv", "difflib",
    "jsbeautifier", "binascii", "struct", "hashlib", "dataclasses", "enum",
    "datetime", "urllib.parse",
}
_UNSAFE_NAMES = {
    "eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "builtins", "__builtins__", "breakpoint",
    "open", "__loader__", "__spec__",
}
_UNSAFE_ATTRS = {
    "modules", "write", "write_text", "write_bytes", "open", "dump",
    "system", "popen", "run", "exec", "eval", "load", "loads_code",
    "unlink", "rename", "replace_file", "chmod", "touch",
}


def is_text_processing_module(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _SAFE_IMPORTS:
                    return False
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                return False
            for alias in node.names:
                if alias.name == "*" or alias.name.startswith("_"):
                    return False
                if module not in _SAFE_IMPORTS and f"{module}.{alias.name}" not in _SAFE_IMPORTS:
                    return False
                if alias.name in _UNSAFE_NAMES | _UNSAFE_ATTRS:
                    return False
        elif isinstance(node, ast.Name) and node.id in _UNSAFE_NAMES:
            return False
        elif isinstance(node, ast.Attribute):
            if node.attr in _UNSAFE_ATTRS or (node.attr.startswith("__") and node.attr.endswith("__")):
                return False
        elif isinstance(node, ast.ClassDef):
            # Class hooks can make otherwise textual code harder to reason about.
            return False
    return True


def decodes_input_text(node: ast.Call) -> bool:
    """True when decoding transforms input rather than reconstructing a literal payload."""
    if not node.args:
        return False
    arg = node.args[0]
    if isinstance(arg, (ast.List, ast.Tuple)):
        return False
    if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
        iterators = [g.iter for g in arg.generators]
    elif isinstance(arg, ast.Call) and len(arg.args) >= 2:
        iterators = list(arg.args[1:])
    else:
        return False
    for iterator in iterators:
        if not any(isinstance(n, ast.Name) for n in ast.walk(iterator)):
            return False
        if any(
            isinstance(n, (ast.List, ast.Tuple, ast.Set))
            and any(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in n.elts)
            for n in ast.walk(iterator)
        ):
            return False
    return True
