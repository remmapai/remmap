"""Recognize shell groups whose standard output is redirected to a file."""

from __future__ import annotations

import re
from typing import Sequence, Set, Tuple


def _mask_shell(text: str) -> str | None:
    """Mask quoted data and parameter expansions while preserving offsets."""
    out = list(text)
    i = 0
    n = len(text)

    def mask(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = "x"

    while i < n:
        ch = text[i]
        if ch == chr(92):
            mask(i, i + 2)
            i += 2
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t\n;"):
            end = text.find("\n", i)
            if end < 0:
                end = n
            mask(i, end)
            i = end
            continue
        if ch in ("'", '"', chr(96)):
            start = i
            quote = ch
            i += 1
            closed = False
            while i < n:
                if text[i] == chr(92) and quote != "'":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return None
            mask(start, i)
            continue
        if text.startswith("$" + "{", i):
            start = i
            if text.startswith("$" + "{{", i):
                end = text.find("}}", i + 3)
                if end < 0:
                    return None
                i = end + 2
            else:
                end = text.find("}", i + 2)
                if end < 0:
                    return None
                i = end + 1
            mask(start, i)
            continue
        i += 1
    return "".join(out)


_REDIRECT = re.compile(r'\s*(?:1)?(>>?)\s*("?[\w./$\{\}-]+"?)\s*;?\s*(?:#.*)?\s*')


def _redirects_to_file(suffix: str) -> bool:
    match = _REDIRECT.fullmatch(suffix)
    if not match:
        return False
    target = match.group(2).strip('"')
    low = target.lower()
    if low.startswith(("/dev/", "/proc/")) or low in ("-", "&1", "&2"):
        return False
    # Unknown variable destinations may refer to a device; accept only the
    # well-known CI environment files.
    if "$" in target:
        return target in ("$GITHUB_ENV", "$" + "{GITHUB_ENV}", "$GITHUB_OUTPUT", "$" + "{GITHUB_OUTPUT}", "$GITHUB_STEP_SUMMARY", "$" + "{GITHUB_STEP_SUMMARY}")
    return bool(target)


def _segment(text: str, masked: str, start: int, end: int, pos: int) -> str:
    left = pos
    while left > start and masked[left - 1] not in ";\n&|{}":
        left -= 1
    right = pos
    while right < end and masked[right] not in ";\n&|{}":
        right += 1
    return text[left:right]


def redirected_secret_lines(
    blocks: Sequence[Tuple[int, str]], secret_pattern: re.Pattern[str]
) -> Set[int]:
    """Return line numbers where every secret-printing command writes to a file."""
    safe: Set[int] = set()
    groups: list[list[Tuple[int, str]]] = []
    for item in blocks:
        if not groups or item[0] != groups[-1][-1][0] + 1:
            groups.append([item])
        else:
            groups[-1].append(item)

    for block in groups:
        text = "\n".join(cmd for _, cmd in block)
        if ">" not in text or ("{" not in text and "(" not in text):
            continue
        # Heredocs and multiline constructs require a fuller shell parser.
        if "<<" in text:
            continue
        masked = _mask_shell(text)
        if masked is None:
            continue
        stack: list[tuple[str, int]] = []
        redirected: list[tuple[int, int]] = []
        for i, ch in enumerate(masked):
            if ch == "{":
                prev = masked[i - 1] if i else "\n"
                nxt = masked[i + 1] if i + 1 < len(masked) else "\n"
                if prev.isspace() or prev in ";&|(":
                    if nxt.isspace():
                        stack.append(("}", i))
            elif ch == "(":
                # Command/process substitutions capture or reroute output.
                prev = masked[i - 1] if i else "\n"
                if prev in ("$", "<", ">"):
                    stack.append(("substitution", i))
                else:
                    stack.append((")", i))
            elif ch in ("}", ")"):
                if not stack:
                    continue
                expected, start = stack[-1]
                if (ch == "}" and expected == "}") or (ch == ")" and expected in (")", "substitution")):
                    stack.pop()
                    if expected != "substitution":
                        line_end = text.find("\n", i + 1)
                        if line_end < 0:
                            line_end = len(text)
                        suffix = text[i + 1:line_end]
                        # Support a single-line group followed by another command:
                        # only the redirection directly attached to this group counts.
                        if ch == "}" and i + 1 < len(masked) and masked[i + 1] not in " \t\n;&<>":
                            continue
                        if ";" in suffix:
                            suffix = suffix.split(";", 1)[0] + ";"
                        if _redirects_to_file(suffix):
                            redirected.append((start + 1, i))
        if not redirected:
            continue
        offset = 0
        for line_no, cmd in block:
            matches = list(secret_pattern.finditer(cmd))
            if matches:
                all_safe = True
                for match in matches:
                    pos = offset + match.start()
                    protected = False
                    for start, end in redirected:
                        # The detection pattern can span several commands on a line.
                        # Suppress it only when every matched character is redirected.
                        if start <= pos and offset + match.end() <= end:
                            segment = _segment(text, masked, start, end, pos)
                            if re.search(r"[<>]|\b(?:tee|exec|coproc)\b|/dev/|/proc/", segment, re.I):
                                continue
                            # A pipeline may send input to a command that writes elsewhere.
                            line = cmd
                            if "|" in line:
                                continue
                            protected = True
                            break
                    if not protected:
                        all_safe = False
                        break
                if all_safe:
                    safe.add(line_no)
            offset += len(cmd) + 1
    return safe
