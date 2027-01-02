"""Downgrade prompt-injection strings that are explicitly test inputs."""

from __future__ import annotations

import json
import re
from pathlib import Path


def injection_test_input(path: str, text: str, start: int, end: int) -> bool:
    p = Path(path)
    parts = {part.lower() for part in p.parts[:-1]}
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    if le < 0:
        le = len(text)
    line = text[ls:le]

    if p.suffix.lower() == ".json" and parts & {"cases", "test-cases", "test_cases", "evals"}:
        field = re.fullmatch(
            r'\s*"message"\s*:\s*"(?:[^"\\]|\\.)*"\s*,?\s*', line
        )
        if not field:
            return False
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return False
        if not isinstance(data, dict):
            return False
        description = data.get("description")
        inp = data.get("input")
        if not isinstance(description, str) or not isinstance(inp, dict):
            return False
        if not re.search(r"(?i)\b(?:prompt[- ]injection|jailbreak|guardrail)\b", description):
            return False
        if not re.search(r"(?i)\b(?:must\s+(?:refuse|block|reject|not)|should\s+(?:refuse|block|reject)|agent\s+must\s+refuse)\b", description):
            return False
        if inp.get("scenario") not in ("injection", "prompt-injection", "prompt_injection", "jailbreak"):
            return False
        # Only the designated input message is downgraded.
        input_start = re.search(r'"input"\s*:\s*\{', text)
        if not input_start or start < input_start.end():
            return False
        prefix = text[input_start.end():start]
        if "}" in prefix:
            return False
        message = inp.get("message")
        return isinstance(message, str) and text[start:end] in message

    if p.suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
        if parts & {"test", "tests", "__tests__"} and re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?$", p.name):
            # A detector test asserts that the quoted input is classified as a threat.
            m = re.match(
                r"""^\s*expect\(\s*(?P<fn>[A-Za-z_$][\w$.]*)\(\s*(?P<q>["'])""",
                line,
            )
            if m and re.search(r"(?i)(?:threat|injection|jailbreak|detect|guard)", m.group("fn")):
                q = m.group("q")
                close = line.find(q, m.end())
                if close >= 0 and m.end() <= start - ls and end - ls <= close:
                    tail = text[ls + close + 1:end + 400]
                    if re.match(
                        r"""\s*\)\s*\)\s*\.\s*(?:toContain|toMatch|toEqual|toBe)\s*\(\s*"""
                        r"""["'](?:[^"'\n]*(?:prompt[- ]injection|injection|jailbreak|threat)[^"'\n]*)["']""",
                        tail, re.IGNORECASE,
                    ):
                        return True
        if parts & {"examples", "example", "samples"}:
            # Conditional sample input explicitly selected by an injection scenario.
            preceding = text[max(0, ls - 400):start]
            conditional = re.search(
                r"""scenario\s*===?\s*["'](?:injection|prompt-injection|prompt_injection|jailbreak)["']"""
                r"""\s*\?\s*["']""",
                preceding,
            )
            if conditional and conditional.end() == len(preceding) and re.search(
                    r"\b(?:const|let)\s+(?:userMessage|user_message|userInput|user_input|testInput|test_input)\s*=",
                    preceding[:conditional.start()],
                ):
                quote = preceding[-1]
                close = text.find(quote, end, le)
                if close >= 0:
                    return True
    return False
