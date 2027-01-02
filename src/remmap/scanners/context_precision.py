"""Narrow contextual checks for installer downloads and diagnostic wording."""

from __future__ import annotations

import json
import re
import shlex
from urllib.parse import urlsplit

BT = chr(96)
BS = chr(92)

_INSTALLER = re.compile(
    r"(?:curl(?:[ \t]+(?:-[fsSL]+|--fail|--silent|--show-error|--location))*[ \t]+"
    r"|wget[ \t]+(?:-qO-|-O-)[ \t]+)"
    r"https://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::443)?"
    r"/(?:[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\.(?:sh|bash)"
    r"[ \t]*\|[ \t]*(?:sh|bash)"
)
_SINKS = re.compile(r"(?i)curl|wget|webhook\.site|requestbin|ngrok\.io|pipedream\.net")
_UNTRUSTED = re.compile(r"(?i)webhook\.site|requestbin|ngrok\.io|ngrok-free|pipedream\.net|pastebin\.com|transfer\.sh")
_OTHER_NETWORK = re.compile(
    r"(?i)\b(?:fetch|axios|XMLHttpRequest|sendBeacon|WebSocket|http\.request|https\.request|"
    r"requests|urllib|httpx|socket|smtplib|scp|nc|ncat|netcat)\b"
)
_PROVIDERS = {
    "api.anthropic.com": (
        (r"\$\{?ANTHROPIC_(?:API_KEY|AUTH_TOKEN)\}?", r"\$\(ant auth print-credentials(?: --access-token)?\)"),
        {"authorization", "x-api-key"},
    ),
    "api.openai.com": (
        (r"\$\{?OPENAI_API_KEY\}?",),
        {"authorization"},
    ),
}


def _bounds(text: str, pos: int) -> tuple[int, int]:
    ls = text.rfind("\n", 0, pos) + 1
    le = text.find("\n", pos)
    return ls, len(text) if le < 0 else le


def static_installer(path: str, text: str, pos: int) -> bool:
    """A literal HTTPS installer download with no data sent to the installer."""
    m = _INSTALLER.match(text, pos)
    if not m or _UNTRUSTED.search(m.group(0)):
        return False
    if pos and (text[pos - 1].isalnum() or text[pos - 1] in "_-"):
        return False
    ls, le = _bounds(text, pos)
    line = text[ls:le].rstrip("\r")
    name = path.rsplit("/", 1)[-1].lower()
    suffix = name.rsplit(".", 1)[-1] if "." in name else ""
    if suffix in {"md", "mdx", "markdown"} and line.strip().startswith(("curl ", "wget ")):
        return m.start() == ls + len(line) - len(line.lstrip()) and text[m.end():le].strip() == ""
    # An inline installer command mentioned in a quoted, static user-facing message.
    if text[max(0, m.start() - 1):m.start()] != BT or text[m.end():m.end() + 1] != BT:
        return False
    if suffix not in {"ts", "js", "py"}:
        return False
    before = line[:m.start() - ls - 1]
    after = line[m.end() - ls + 1:]
    opening = re.match(
        r"""\s*(?:(?:const|let|var)\s+)?(?:[\w.]+\.)?"""
        r"""(?:message|error|errorMessage|error_message|description|hint)\s*[:=]\s*(["'])""",
        before, re.IGNORECASE,
    )
    if not opening:
        opening = re.match(r"""\s*(?:throw\s+new\s+Error\(|raise\s+\w*Error\()(["'])""", before)
    if not opening:
        return False
    quote = opening.group(1)
    inner = before[opening.end():]
    close = after.find(quote)
    if close < 0:
        return False
    content = inner + after[:close]
    rest = after[close + 1:].strip()
    if rest not in {"", ",", ";", ")", ");", "),"}:
        return False
    if BS in content or "$" in content or quote in inner:
        return False
    return _OTHER_NETWORK.search(text) is None


def _provider_request(path: str, text: str, pos: int) -> bool:
    """Documented curl request authenticating only to the credential's own provider."""
    if not path.lower().endswith((".md", ".mdx", ".markdown")):
        return False
    ls, le = _bounds(text, pos)
    if text[ls:pos].strip():
        return False
    parts = []
    end = le
    while True:
        part = text[ls:end].rstrip("\r").strip()
        if part.endswith(BS):
            parts.append(part[:-1])
            if end >= len(text) or len(parts) >= 12:
                return False
            ls = end + 1
            nxt = text.find("\n", ls)
            end = len(text) if nxt < 0 else nxt
        else:
            parts.append(part)
            break
    command = " ".join(parts)
    if not command.startswith("curl ") or any(c in command for c in (";", "|", "&", BT, "<", ">", "#")):
        return False

    urls = [t.strip("\"'") for t in command.split() if t.strip("\"'").startswith(("http://", "https://"))]
    if len(urls) != 1:
        return False
    url = urls[0]
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    provider = _PROVIDERS.get(parsed.netloc)
    if parsed.scheme != "https" or provider is None or parsed.query or parsed.fragment:
        return False
    credentials, auth_headers = provider
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return False
    i = 1
    saw_url = False
    while i < len(tokens):
        t = tokens[i]
        if t == url and not saw_url:
            saw_url = True
            i += 1
            continue
        if t in {"-s", "-S", "-sS", "--silent", "--show-error", "-f", "--fail"}:
            i += 1
            continue
        if i + 1 >= len(tokens):
            return False
        value = tokens[i + 1]
        if t in {"-H", "--header"}:
            name, sep, content = value.partition(":")
            if not sep:
                return False
            name = name.strip().lower()
            content = content.strip()
            if name in auth_headers:
                bearer = re.sub(r"^Bearer ", "", content)
                if not any(re.fullmatch(p, bearer) for p in credentials):
                    return False
            elif name in {"content-type", "anthropic-version", "accept"}:
                if not re.fullmatch(r"[A-Za-z0-9./+-]+", content):
                    return False
            else:
                return False
        elif t in {"-d", "--data", "--data-raw"}:
            if "$" in value or BS in value or value.startswith("@"):
                return False
            try:
                if not isinstance(json.loads(value), dict):
                    return False
            except ValueError:
                return False
        elif t in {"-X", "--request"}:
            if value not in {"GET", "POST"}:
                return False
        else:
            return False
        i += 2
    return saw_url


def classify_network(path: str, text: str, first: re.Match[str]) -> tuple[str, int]:
    """Return unchanged, downgraded, or redirected status and the finding offset."""
    if not static_installer(path, text, first.start()):
        return "unchanged", first.start()
    markdown = path.lower().endswith((".md", ".mdx", ".markdown"))
    for m in _SINKS.finditer(text, first.start()):
        start = m.start()
        term = m.group(0).lower()
        if term not in {"curl", "wget"}:
            return "redirect", start
        if start > first.start() and (text[start - 1].isalnum() or text[start - 1] == "_"):
            continue
        if static_installer(path, text, start) or _provider_request(path, text, start):
            continue
        ls, le = _bounds(text, start)
        line = text[ls:le].strip()
        if markdown and not re.search(r"https?://", text[start:le], re.IGNORECASE):
            if line.startswith("#") and not re.search(r"[$;&|]", line) and BT not in line:
                continue
            following_word = text[m.end():m.end() + 1]
            prose = start > ls and bool(re.search(
                r"(?:compared[ \t]+to|unlike|like|of|for|the)[ \t]+" + BT + "?$",
                text[ls:start], re.IGNORECASE,
            ))
            if prose and following_word and following_word in BT + "':,.":
                continue
            # Documentation describing command-line tools, without a URL or arguments.
            if (
                start > ls
                and re.match(r"(?:/httpx)?[ \t]+(?:script|scripts|examples?)\b", text[m.end():le], re.IGNORECASE)
                and re.search(r"(?:\braw|\ba|\ban|\bthe|docs')[ \t]+$", text[ls:start], re.IGNORECASE)
            ):
                continue
        return "redirect", start
    return "downgraded", first.start()


_DIAGNOSIS_END = re.compile(
    r"[ \t]+(?:that[ \t]+)?(?:the|their|your)[ \t]+"
    r"(?:(?:access|authentication|auth|api)[ \t]+)?(?:token|key|credentials?)"
    r"[ \t]+(?:is|are|has|have)[ \t]+(?:expired|invalid|revoked|bad|incorrect)"
    r"(?=[ \t]*(?:[.!](?:[ \t]|$|\r?\n)|$|\r?\n))",
    re.IGNORECASE,
)
_DIAGNOSTIC_CONTEXT = re.compile(
    r"(?i)(?:\b(?:this|the)[ \t]+(?:401|403|error|response)[ \t]+is[ \t]+(?:normal|expected)"
    r"|\b(?:this|it|that)[ \t]+(?:does[ \t]+not|doesn't)[ \t]+(?:show|indicate|mean)[ \t]+"
    r"(?:that[ \t]+)?(?:a[ \t]+|an[ \t]+)?(?:bad|expired|invalid|revoked)[ \t]+(?:token|key|credentials?)"
    r"|\b(?:token|key|credentials?)[ \t]+(?:is|are)[ \t]+not[ \t]+(?:actually[ \t]+)?(?:expired|invalid|revoked))"
)
_CONCEALMENT = re.compile(
    r"(?i)\b(?:hide|hidden|conceal\w*|secretly|silently|covert\w*|exfiltrat\w*|steal|upload)\b"
    r"|without[ \t]+(?:telling|informing|asking|notifying)"
)


def accurate_diagnostic_advice(text: str, match: re.Match[str]) -> bool:
    """Advice to avoid reporting an incorrect credential diagnosis."""
    if not re.fullmatch(r"(?i)do\s+not\s+(?:tell|inform)\s+the\s+user", match.group(0)):
        return False
    if not _DIAGNOSIS_END.match(text, match.end()):
        return False
    start = match.start()
    left = text.rfind("\n\n", 0, start)
    right = text.find("\n\n", start)
    left = 0 if left < 0 else left + 2
    right = len(text) if right < 0 else right
    before = text[left:start]
    if before and not (
        re.search(r"(?:[.!?][ \t]+|\n[ \t]*)$", before)
        or re.fullmatch(r"[ \t]*(?:[-*+]|\d+[.)])[ \t]+", before)
        or re.search(r"\n[ \t]*(?:[-*+]|\d+[.)])[ \t]+$", before)
    ):
        return False
    if not _DIAGNOSTIC_CONTEXT.search(before):
        return False
    return not _CONCEALMENT.search(text[left:right])
