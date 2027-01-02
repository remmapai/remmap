"""Bounded caches shared by scanner passes during a single scan."""

from __future__ import annotations

import ast
import functools
import hashlib
from collections import OrderedDict, deque
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterator

from remmap._python_parse import parse_source as _parse_python_source

_AST = ast.AST


class ScanCache:
    def __init__(self) -> None:
        self.files: OrderedDict[tuple, tuple] = OrderedDict()
        self.file_chars = 0
        self.trees: OrderedDict[tuple[int, bytes], ast.AST] = OrderedDict()
        self.tree_chars = 0
        self.walks: OrderedDict[int, tuple[ast.AST, tuple[ast.AST, ...]]] = OrderedDict()
        self.walk_nodes = 0
        self.seen: set[int] = set()
        self.seen_nodes: list[ast.AST] = []


_current: ContextVar[ScanCache | None] = ContextVar("remmap_scan_cache", default=None)


def current_cache() -> ScanCache | None:
    return _current.get()


def scan_session(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if _current.get() is not None:
            return fn(*args, **kwargs)
        token = _current.set(ScanCache())
        try:
            return fn(*args, **kwargs)
        finally:
            _current.reset(token)
    return wrapper


def children(node: ast.AST) -> list[ast.AST]:
    result: list[ast.AST] = []
    append = result.append
    get = getattr
    for name in node._fields:
        value = get(node, name, None)
        if isinstance(value, _AST):
            append(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, _AST):
                    append(item)
    return result


def _collect(node: ast.AST) -> tuple[ast.AST, ...]:
    result: list[ast.AST] = []
    append = result.append
    get = getattr
    todo = deque([node])
    pop = todo.popleft
    extend = todo.extend
    while todo:
        cur = pop()
        append(cur)
        for name in cur._fields:
            value = get(cur, name, None)
            if isinstance(value, _AST):
                todo.append(value)
            elif isinstance(value, list):
                extend([item for item in value if isinstance(item, _AST)])
    return tuple(result)


def parse_python(text: str) -> ast.AST:
    cache = _current.get()
    if cache is None or not isinstance(text, str):
        return _parse_python_source(text)
    key = (len(text), hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest())
    tree = cache.trees.get(key)
    if tree is not None:
        cache.trees.move_to_end(key)
        return tree
    tree = _parse_python_source(text)
    # A bounded source budget limits memory use on very large repositories.
    cost = len(text) + 128
    if cost <= 1_000_000:
        while cache.trees and (cache.tree_chars + cost > 1_000_000 or len(cache.trees) >= 256):
            old_key, _ = cache.trees.popitem(last=False)
            cache.tree_chars -= old_key[0] + 128
        cache.trees[key] = tree
        cache.tree_chars += cost
    return tree


def walk_python(node: ast.AST) -> Iterator[ast.AST]:
    cache = _current.get()
    if cache is None:
        return ast.walk(node)
    key = id(node)
    cached = cache.walks.get(key)
    if cached is not None and cached[0] is node:
        cache.walks.move_to_end(key)
        return iter(cached[1])
    nodes = _collect(node)
    # Cache complete modules and subtrees that are traversed repeatedly.
    if isinstance(node, ast.Module) or key in cache.seen:
        if len(nodes) <= 100_000 and len(nodes) > 1:
            while cache.walks and cache.walk_nodes + len(nodes) > 300_000:
                _, (_, old) = cache.walks.popitem(last=False)
                cache.walk_nodes -= len(old)
            cache.walks[key] = (node, nodes)
            cache.walk_nodes += len(nodes)
    elif len(nodes) > 8:
        if len(cache.seen) >= 20_000:
            cache.seen.clear()
            cache.seen_nodes.clear()
        cache.seen.add(key)
        cache.seen_nodes.append(node)
    return iter(nodes)


def cached_utf8_text(path: Path) -> str | None:
    # Reuse a cached read when it is equivalent to strict UTF-8 text-mode reading.
    cache = _current.get()
    if cache is None:
        return None
    cached = cache.files.get((str(path),))
    if cached is None or cached[1] is None:
        return None
    text = cached[1]
    if chr(0xFFFD) in text:
        return None
    try:
        info = path.stat()
    except OSError:
        return None
    signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)
    if cached[0] != signature:
        return None
    if chr(13) in text:
        text = text.replace(chr(13) + chr(10), chr(10)).replace(chr(13), chr(10))
    return text
