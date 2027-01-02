"""Parse third-party Python source without leaking compiler warnings."""

from __future__ import annotations

import ast
import threading
import warnings
from typing import Any

_lock = threading.RLock()


def parse_source(source: Any, *args: Any, **kwargs: Any) -> ast.AST:
    # warnings filters are process-wide; serialize changes made by RemMap.
    with _lock, warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.filterwarnings("ignore", category=DeprecationWarning, message=".*invalid escape sequence")
        warnings.filterwarnings("ignore", category=DeprecationWarning, message="invalid escape sequence")
        return ast.parse(source, *args, **kwargs)


def literal_source(node_or_string: Any) -> Any:
    with _lock, warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.filterwarnings("ignore", category=DeprecationWarning, message=".*invalid escape sequence")
        warnings.filterwarnings("ignore", category=DeprecationWarning, message="invalid escape sequence")
        return ast.literal_eval(node_or_string)
