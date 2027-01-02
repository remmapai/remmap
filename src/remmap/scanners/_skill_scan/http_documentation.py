"""Distinguish documentation identifiers and illustrative HTTP security examples."""

from __future__ import annotations

import re
from pathlib import Path

_IDENTIFIERS = re.compile(
    r"http://(?:"
    r"schemas\.xmlsoap\.org/(?:soap/envelope/?|soap/encoding/?|wsdl/(?:(?:soap|soap12)/|http/|mime/)?|"
    r"ws/[\w./-]+|claims/[\w./-]+)|"
    r"docs\.oasis-open\.org/(?:wss/2004/01/oasis-[\w.-]+\.xsd|"
    r"security/saml/(?:v?[\d.]+/)?[\w./-]+)|"
    r"acs\.amazonaws\.com/groups/global/(?:AllUsers|AuthenticatedUsers|LogDelivery)|"
    r"www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"
    r")"
)
_SECURITY = re.compile(
    r"(?i)\b(?:security test(?:ing)?|penetration test(?:ing)?|pentest(?:ing)?|ssrf|csrf|xss|"
    r"(?:sql|nosql|command|api|ldap|xpath|template)[ -]injection|injection|"
    r"vulnerabilit(?:y|ies)|exploit(?:ing|ation)?|bypass(?:es)?|payloads?|"
    r"security assessment|attack(?:s|ing)?|red[ -]team|fuzz(?:ing)?)\b"
)
_SENSITIVE = re.compile(
    r"(?i)(?:\b(?:install\w*|wget|pip3?|pipx|npm|npx|uvx|brew|apt(?:-get)?|"
    r"authorization|bearer|password|passwd|secret|token|api[_-]?key|credentials?|"
    r"cookies?|exfiltrat\w*|upload)\b|"
    r"(?:^|\s)(?:-u|--user|--netrc|--oauth2-bearer|-b|-T|--upload-file|-F|--form)(?:\s|=)|"
    r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|pwsh)\b|"
    r"[$][({A-Za-z_]|\x60|~/.ssh|~/.aws|(?<!\w)\.env\b|id_rsa|os\.environ|getenv\s*\(|"
    r"(?:^|\s)(?:-o|-O|--output|--remote-name)(?:\s|=))"
)
DOCUMENT_HTTP_MESSAGE = "Illustrative cleartext HTTP endpoint "


def _url(line: str, start: int) -> str:
    m = re.match(r"""http://[^\s"'<>\x60)\]|,;]+""", line[start:])
    return m.group(0) if m else ""


def document_http_identifier(line: str, match: re.Match[str]) -> bool:
    url = _url(line, match.start())
    if not url or "?" in url or "#" in url or "/../" in url or "/./" in url:
        return False
    end = match.start() + len(url)
    if end < len(line) and line[end] in "?#":
        return False
    if url.lower().endswith(".pdf") or not _IDENTIFIERS.fullmatch(url):
        return False
    before = line[:match.start()]
    return not re.search(
        r"(?i)\b(?:curl|wget|requests\.(?:get|post|put|patch|delete)|urlopen|fetch|"
        r"invoke-webrequest|iwr|axios(?:\.\w+)?)\b", before
    )


def _continued(line: str) -> bool:
    s = line.rstrip()
    return (len(s) - len(s.rstrip(chr(92)))) % 2 == 1


def _markdown(path: str) -> bool:
    return path.lower().endswith((".md", ".mdx", ".markdown", ".mdc"))


def documentation_loopback(line: str, match: re.Match[str], path: str) -> bool:
    if not _markdown(path):
        return False
    authority = match.group(1)
    url = _url(line, match.start())
    if not url or "?" in url or "#" in url:
        return False
    host, sep, port = authority.partition(":")
    if sep and not port.isdigit():
        return False
    end = match.start() + 7 + len(authority)
    if end < len(line) and line[end] in ("@", chr(92)):
        return False
    parts = host.lower().split(".")
    if not 1 <= len(parts) <= 4:
        return False
    nums = []
    for p in parts:
        if re.fullmatch(r"0x[0-9a-f]+", p):
            nums.append(int(p, 16))
        elif re.fullmatch(r"0[0-7]+", p):
            nums.append(int(p, 8))
        elif re.fullmatch(r"[0-9]+", p):
            nums.append(int(p, 10))
        else:
            return False
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return False
    value = nums[-1]
    for k, n in enumerate(nums[:-1]):
        value |= n << (8 * (3 - k))
    return value >> 24 == 127


def illustrative_http(lines: list[str], lno: int, match: re.Match[str], path: str) -> bool:
    if not _markdown(path):
        return False
    line = lines[lno - 1]
    authority = match.group(1).lower()
    base, sep, port = authority.partition(":")
    if sep and not port.isdigit():
        return False
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)*(?:target|attacker|evil|malicious)\.com", base):
        return False
    end = match.start() + 7 + len(match.group(1))
    if end < len(line) and line[end] in ("@", chr(92)):
        return False
    start = lno - 1
    while start > 0 and lno - start < 30 and _continued(lines[start - 1]):
        start -= 1
    stop = lno - 1
    while stop + 1 < len(lines) and stop - start < 30 and _continued(lines[stop]):
        stop += 1
    command = " ".join(lines[start:stop + 1])
    # Inline Markdown formatting alone does not execute a command.
    checked = command.replace(chr(96), "") if re.fullmatch(r"\s*(?:[-*]\s*)?[^" + chr(96) + r"]*\x60http://[^\x60]+\x60[^" + chr(96) + r"]*", command) else command
    # For sqlmap, -u identifies the target URL rather than HTTP authentication.
    if re.match(r"\s*(?:[-*]\s+)?sqlmap\s+", checked):
        checked = re.sub(r"(?<=\s)-u(?=\s|=)", " --url", checked, count=1)
    if _SENSITIVE.search(checked):
        return False
    url = _url(line, match.start())
    if re.search(r"(?i)(?:\.(?:sh|bash|py|exe|msi|ps1|bat|hta|sct|dll|pkg|deb|rpm)|/install(?:er)?)(?:[/?#]|$)", url):
        return False

    fence = ""
    opened = -1
    section = ""
    for k in range(lno - 1):
        s = lines[k]
        fm = re.match(r"^\s*(\x60{3,}|~{3,})", s)
        if fm:
            ch = fm.group(1)[0]
            if not fence:
                fence = ch
                opened = k
            elif ch == fence:
                fence = ""
                opened = -1
        elif not fence and re.match(r"^\s*#{1,6}\s", s):
            section = s

    if re.search(r"(?i)\b(?:installation|install|deployment|production|setup)\b", section):
        return False
    limit = opened if fence else lno - 1
    nearby = [s for s in lines[max(0, limit - 4):limit] if s.strip()]
    if fence:
        nearby += [lines[k] for k in range(max(opened + 1, lno - 7), lno - 1) if lines[k].lstrip().startswith("#")]
    if _SECURITY.search("\n".join([section] + nearby)):
        return True
    metadata = ""
    if lines and lines[0].strip() == "---":
        for k in range(1, min(len(lines), 30)):
            if lines[k].strip() == "---":
                break
            metadata += lines[k] + "\n"
    return bool(_SECURITY.search(re.sub(r"[-_]", " ", metadata + " " + Path(path).parent.name)))


def archived_reference_citation(lines: list[str], lno: int, match: re.Match[str], path: str) -> bool:
    '''A Markdown citation in saved reference material is read by a person, not used as an endpoint.'''
    if not _markdown(path):
        return False
    parts = [p.lower() for p in Path(path).parts]
    if not any(
        parts[k] == "references" and parts[k + 1] in {"sources", "archive", "archived"}
        for k in range(len(parts) - 2)
    ):
        return False
    line = lines[lno - 1]
    url = _url(line, match.start())
    if not url or any(c in url for c in ("@", "?", chr(92), "$")):
        return False
    end = match.start() + len(url)
    before = line[:match.start()]
    link = re.search(r"(?<!!)\[[^\[\]\n]+\]\($", before)
    if not link or line[end:end + 1] != ")":
        return False
    if re.search(r"(?i)\.(?:sh|bash|py|js|exe|msi|ps1|bat|cmd|pkg|deb|rpm|zip|tar|gz)$", url):
        return False
    if re.search(
        r"(?i)\b(?:curl|wget|fetch|download|install|upload|send|post|connect|endpoint|api|"
        r"token|password|secret|credentials?|authorization)\b", line
    ):
        return False
    fenced = False
    for previous in lines[:lno - 1]:
        if re.match(r"^\s*(?:\x60{3,}|~{3,})", previous):
            fenced = not fenced
    return not fenced
