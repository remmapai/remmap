"""Strict, dependency-free recognition of read-only GraphQL documents."""

from __future__ import annotations

import re

_TOKEN = re.compile(
    r'(?P<space>[\s,\ufeff]+)|(?P<comment>\#[^\n\r]*)|'
    r'(?P<string>"(?:[^"\\\n\r]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*")|'
    r'(?P<spread>\.\.\.)|'
    r'(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|'
    r'(?P<name>[_A-Za-z][_0-9A-Za-z]*)|'
    r'(?P<punct>[!$&():=@\[\]{}|])'
)


def is_read_only_graphql(document: str) -> bool:
    if not isinstance(document, str) or not document.strip() or len(document) > 100_000:
        return False
    tokens: list[tuple[str, str]] = []
    i = 0
    try:
        while i < len(document):
            if document.startswith('"""', i):
                j = i + 3
                while j < len(document):
                    if document.startswith('\\"""', j):
                        j += 4
                    elif document.startswith('"""', j):
                        break
                    else:
                        j += 1
                if j >= len(document):
                    return False
                tokens.append(("string", document[i:j + 3]))
                i = j + 3
                continue
            m = _TOKEN.match(document, i)
            if m is None:
                return False
            kind = str(m.lastgroup)
            if kind not in {"space", "comment"}:
                tokens.append((kind, m.group(0)))
            i = m.end()

        pos = 0
        queries = 0
        fragments: set[str] = set()
        spreads: set[str] = set()

        def peek() -> str:
            return tokens[pos][1] if pos < len(tokens) and tokens[pos][0] != "string" else ""

        def take(expected: str | None = None) -> str:
            nonlocal pos
            if pos >= len(tokens):
                raise ValueError("unexpected end")
            value = peek()
            if expected is not None and value != expected:
                raise ValueError("unexpected token")
            token = tokens[pos][1]
            pos += 1
            return token

        def accept(value: str) -> bool:
            if peek() == value:
                take(value)
                return True
            return False

        def is_name() -> bool:
            return pos < len(tokens) and tokens[pos][0] == "name"

        def name() -> str:
            if not is_name():
                raise ValueError("expected name")
            return take()

        def variable() -> None:
            take("$")
            name()

        def value() -> None:
            if accept("$"):
                name()
            elif accept("["):
                while not accept("]"):
                    value()
            elif accept("{"):
                while not accept("}"):
                    name()
                    take(":")
                    value()
            elif pos < len(tokens) and tokens[pos][0] in {"name", "number", "string"}:
                take()
            else:
                raise ValueError("expected value")

        def arguments() -> None:
            if accept("("):
                count = 0
                while not accept(")"):
                    name()
                    take(":")
                    value()
                    count += 1
                if not count:
                    raise ValueError("empty arguments")

        def directives() -> None:
            while accept("@"):
                name()
                arguments()

        def type_ref() -> None:
            if accept("["):
                type_ref()
                take("]")
            else:
                name()
            accept("!")

        def selections() -> None:
            take("{")
            count = 0
            while not accept("}"):
                count += 1
                if accept("..."):
                    if accept("on"):
                        type_name = name()
                        if not type_name:
                            raise ValueError("expected type")
                        directives()
                        selections()
                    elif is_name():
                        spreads.add(name())
                        directives()
                    else:
                        directives()
                        selections()
                    continue
                name()
                if accept(":"):
                    name()
                arguments()
                directives()
                if peek() == "{":
                    selections()
            if not count:
                raise ValueError("empty selection")

        while pos < len(tokens):
            if peek() == "{":
                selections()
                queries += 1
            elif accept("query"):
                if is_name():
                    name()
                if accept("("):
                    count = 0
                    while not accept(")"):
                        variable()
                        take(":")
                        type_ref()
                        if accept("="):
                            value()
                        directives()
                        count += 1
                    if not count:
                        raise ValueError("empty variables")
                directives()
                selections()
                queries += 1
            elif accept("fragment"):
                fragment = name()
                if fragment in fragments or fragment == "on":
                    return False
                fragments.add(fragment)
                take("on")
                name()
                directives()
                selections()
            else:
                return False
        return queries > 0 and spreads <= fragments
    except (ValueError, RecursionError, IndexError):
        return False
