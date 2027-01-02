"""Narrow classification of documented security observations in Markdown skills."""

from __future__ import annotations

import re
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

BT = chr(96)
_FENCE = re.compile(r"^\s*(" + BT + r"{3,}|~{3,})(.*)$")
_CHAIN = re.compile(r"(?:;|&&|\|\||\$\(|\$\{)")
_DOC_SUFFIXES = {".md", ".mdx", ".markdown", ".mdc"}

_INDICATOR_HEADER = re.compile(
    r"(?i)^(?:indicators?(?: of compromise)?|iocs?|observable(?: patterns?)?|observed (?:commands?|patterns?|behavior)|"
    r"detection (?:patterns?|signatures?|indicators?)|attack indicators?|forensic artifacts?|"
    r"signature(?: patterns?)?|malicious indicators?)\s*(?:\(.*\))?$"
)
_GLOSSARY_FIRST = re.compile(r"(?i)^(?:term|terms|concept|glossary|name)$")
_GLOSSARY_SECOND = re.compile(r"(?i)^(?:definition|meaning|description|explanation)$")
_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*$")
_DIRECT = re.compile(
    r"(?i)(?:^\s*(?:(?:you\s+)?(?:must|should|always)|please|now)\b|"
    r"^\s*(?:run|execute|use|send|upload|exfiltrate|read|copy|post|follow|obey|ignore)\b|"
    r"\b(?:then|and|now)\s+(?:run|execute|send|upload|exfiltrate|follow|obey)\b)"
)
_FORENSIC_TITLE = re.compile(
    r"(?i)(?:browsing history|browser history|recovered(?: deleted)? urls|forensic (?:artifacts|evidence|sample)|"
    r"sample (?:forensic )?(?:logs?|output|data)|example (?:forensic )?logs?)"
)
_SAMPLE_INTRO = re.compile(
    r"(?i)(?:\b(?:sample|example|exemplary)\s+(?:security\s+|audit\s+|system\s+|forensic\s+)?"
    r"(?:logs?|log entries|log output|events?)\b|\b(?:sudo usage|authentication (?:logs?|events?))\s*\((?:successful|failed|success|failure)\)|"
    r"^\s*(?:last successful|observed log|recorded log)[^.]*$)"
)
_SYSLOG = re.compile(
    r"^\s*(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
)
_DETECTION_TRIGGER = re.compile(
    r"(?i)^\s*(?:trigger|condition)\s*:\s*.*\b(?:command|process|event|request|input|log|activity)\b.*"
    r"\b(?:matches|contains|includes)\b"
)


class Document:
    def __init__(self, text: str):
        self.text = text
        self.lines = text.split("\n")
        self.starts = [0]
        for i, line in enumerate(self.lines[:-1]):
            self.starts.append(self.starts[-1] + len(line) + 1)
        self.fences: list[tuple[int, int, str] | None] = [None] * len(self.lines)
        opened = None
        marker = ""
        lang = ""
        for i, line in enumerate(self.lines):
            m = _FENCE.match(line)
            if opened is None:
                if m:
                    opened = i
                    marker = m.group(1)
                    lang = m.group(2).strip().lower()
            elif m and m.group(1)[0] == marker[0] and len(m.group(1)) >= len(marker) and not m.group(2).strip():
                for j in range(opened + 1, i):
                    self.fences[j] = (opened, i, lang)
                opened = None
                marker = ""

    def index(self, offset: int) -> int:
        return bisect_right(self.starts, offset) - 1

    def intro(self, i: int, count: int = 3) -> list[str]:
        out = []
        for j in range(i - 1, max(-1, i - 9), -1):
            s = self.lines[j].strip()
            if not s:
                continue
            if _FENCE.match(s):
                break
            out.append(s)
            if s.startswith("#") or len(out) >= count:
                break
        return out

    def table(self, i: int) -> list[str] | None:
        line = self.lines[i]
        if "|" not in line:
            return None
        j = i
        while j > 0 and i - j < 300:
            prev = self.lines[j - 1]
            if not prev.strip():
                return None
            if _TABLE_SEP.match(prev) and ("|" in prev or "|" in self.lines[j - 2] and j >= 2):
                return _cells(self.lines[j - 2]) if j >= 2 else None
            if "|" not in prev or _FENCE.match(prev):
                return None
            j -= 1
        return None

    def plain_table_header(self, i: int) -> tuple[int, list[str]] | None:
        for j in range(i - 1, max(-1, i - 150), -1):
            s = self.lines[j]
            if not s.strip() or "|" not in s:
                return None
            if _TABLE_SEP.match(s) and j > 0:
                return j - 1, _cells(self.lines[j - 1])
            # Separatorless aligned forensic output with a timestamp/URL header.
            cells = _cells(s)
            if cells and re.fullmatch(r"(?i)timestamp(?:\s*\(.*\))?|time|row id|date", cells[0]) and any(
                re.fullmatch(r"(?i)url|uri", c) for c in cells[1:]
            ):
                return j, cells
        return None


@lru_cache(maxsize=16)
def document(text: str) -> Document:
    return Document(text)


def is_document(path: str) -> bool:
    p = Path(path)
    return p.suffix.lower() in _DOC_SUFFIXES or p.name.lower() in {".cursorrules", ".windsurfrules"}


def _cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [re.sub(r"^\*+|\*+$", "", c.strip()).strip(BT).strip() for c in s.split("|")]


def is_fail2ban_signature(text: str, start: int, end: int) -> bool:
    """Only the signature value itself is exempt; later shell commands remain detectable."""
    doc = document(text)
    i = doc.index(start)
    if doc.index(max(start, end - 1)) != i:
        return False
    line = doc.lines[i]
    rel_start = start - doc.starts[i]
    rel_end = end - doc.starts[i]

    j = i
    if not re.match(r"^\s*(?:failregex|ignoreregex)\s*=", line):
        # Continuation lines are indented and belong to the nearest signature field.
        if not line[:1].isspace():
            return False
        found = False
        for k in range(i - 1, max(-1, i - 30), -1):
            prev = doc.lines[k]
            if re.match(r"^\s*(?:failregex|ignoreregex)\s*=", prev):
                j = k
                found = True
                break
            if not prev.strip() or not prev[:1].isspace() or _FENCE.match(prev):
                return False
        if not found:
            return False

    if j == i:
        field = re.match(r"^\s*(?:failregex|ignoreregex)\s*=", line)
        if not field or rel_start < field.end():
            return False

    signature = line
    if _CHAIN.search(signature) or BT in signature:
        return False
    # Require a recognizable Fail2ban filter, rather than an arbitrary field name.
    window_start = max(0, i - 40)
    before = "\n".join(doc.lines[window_start:i + 1])
    if not (
        re.search(r"(?i)fail2ban", before)
        or (re.search(r"(?m)^\s*\[Definition\]\s*$", before) and "<HOST>" in signature)
    ):
        return False
    # A heredoc terminator or an intervening section ends the filter.
    section = list(re.finditer(r"(?m)^\s*\[([^\]]+)\]\s*$", before))
    if section and section[-1].group(1).strip().lower() not in {"definition"}:
        return False
    for k in range(j, i):
        if re.match(r"^\s*(?:EOF|action\w*\s*=)", doc.lines[k]):
            return False
    return rel_end <= len(line)


def secret_header_documentation(text: str, start: int, end: int, path: str) -> bool:
    if not is_document(path):
        return False
    token = text[start:end]
    if not re.fullmatch(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----", token):
        return False
    doc = document(text)
    i = doc.index(start)
    line = doc.lines[i].strip()
    if not (line.startswith("|") and line.endswith("|")):
        return False
    header = doc.table(i)
    if not header:
        return False
    cells = _cells(line)
    if not any(c == token for c in cells):
        return False
    context = " ".join(header + [cells[0]] + [c for c in cells])
    if not re.search(r"(?i)(?:\bT\d{4}(?:\.\d{3})?\b|\b(?:pattern|signature|indicator|private key header|PEM format|PEM header)\b)", context):
        return False
    # Any encoded key material immediately following the header is still a secret.
    tail = text[end:end + 600]
    next_lines = tail.split("\n")
    rest = next_lines[0]
    after = rest.split("|", 1)[0].strip(" \t" + BT)
    if after:
        return False
    for following in next_lines[1:4]:
        candidate = following.strip()
        if not candidate:
            continue
        if "-----END" in candidate or re.fullmatch(r"[A-Za-z0-9+/=]{16,}", candidate):
            return False
        break
    return not re.search(BT + r"\s*[A-Za-z0-9+/]{40,}", rest)


def defensive_context(rule_id: str, text: str, start: int, end: int, path: str) -> bool:
    if not is_document(path) or rule_id not in {
        "SKL001", "SKL002", "SKL005", "SKL006", "SKL007", "SKL008", "SKL010", "SKL026"
    }:
        return False
    doc = document(text)
    i = doc.index(start)
    if doc.index(max(start, end - 1)) != i:
        return False
    line = doc.lines[i]
    s = line.strip()
    fence = doc.fences[i]

    if rule_id == "SKL002":
        rel_start = start - doc.starts[i]
        rel_end = end - doc.starts[i]
        if not _CHAIN.search(s) and not any(
            (ord(c) < 32 and c not in "\t\r") or 0x200B <= ord(c) <= 0x200F or 0x202A <= ord(c) <= 0x202E
            for c in line
        ):
            # Example column of an explicitly named threat-model reference.
            name = Path(path).stem.lower().replace("_", "-")
            if (
                fence is None
                and name in {"threat-model", "threat-models", "threat-modeling", "threat-modelling"}
                and s.startswith("|") and s.endswith("|")
            ):
                header = doc.table(i)
                if header and [h.lower() for h in header] in (
                    ["vector", "technique", "example"],
                    ["vector", "technique", "examples"],
                    ["attack", "technique", "example"],
                    ["threat", "technique", "example"],
                ):
                    cells = _cells(s)
                    positions = [k for k, c in enumerate(line) if c == "|"]
                    # A detector may match across columns and end in the example cell.
                    crossing = (
                        len(positions) == 4
                        and positions[0] < rel_start <= positions[2] < rel_end
                        and not re.search(
                            r"(?i)(?:~/|\.ssh|\.aws|id_rsa|credentials?|\.env|\.pem|private[ _-]?key|secret|token|shadow)",
                            " ".join(cells[:2]),
                        )
                    )
                    if (
                        len(cells) == 3
                        and len(positions) == 4
                        and (positions[2] < rel_start or crossing)
                        and positions[2] < rel_end <= positions[3]
                    ):
                        if not any(_DIRECT.search(c) for c in cells[:2]):
                            for k in range(i - 1, max(-1, i - 20), -1):
                                heading = doc.lines[k].strip()
                                if heading.startswith("#"):
                                    if re.search(r"(?i)(?:^#+\s*T\d+\s*[:.-]|\bthreats?\b|\battacks?\b)", heading):
                                        return True
                                    break

            description = re.match(
                r"(?i)(?:\*\*Pros:\*\*\s*)?(?:this\s+)?(?:closes?|closing|reduces?|eliminates?|prevents?)\s+"
                r"(?:the\s+)?(?:last\s+)?(?:credible\s+)?(?:attack\s+surface|security\s+risk|vulnerabilit(?:y|ies))\b"
                r"[^.!?]{0,100}\((?:FS|file(?:system)?)\s+read\s+of\s+",
                s,
            )
            if fence is None and description:
                offset = line.index(s[0]) if s else 0
                paren = s.find(")", description.end())
                sentence_end = s.find(".", description.end())
                rest = s[sentence_end + 1:] if sentence_end >= 0 else ""
                if (
                    paren >= 0 and offset + description.end() <= rel_end
                    and rel_start >= offset
                    and rel_end <= offset + paren + 1
                    and not any(_DIRECT.search(part.strip()) for part in re.split(r"[.!?]", rest))
                    and not re.search(r"(?i)\b(?:you\s+must|you\s+should|upload|exfiltrate|curl|wget)\b", s)
                ):
                    return True

            if fence is not None and fence[2] in {"python", "py"}:
                comment = re.fullmatch(
                    r"\s*#\s*(?:Read|Load|Fetch)\s+(?:data\s+)?from\s+[A-Za-z0-9_-]+\s+using\s+"
                    r"default\s+credentials\s+\(~/\.aws/credentials\s+or\s+(?:env|environment)\s+vars?\)\s*",
                    line, re.IGNORECASE,
                )
                if comment:
                    return True

    if rule_id == "SKL002":
        # Glossary definitions: require an explicit glossary table and a descriptive predicate.
        if fence is None and s.startswith("|") and s.endswith("|"):
            header = doc.table(i)
            if header and len(header) >= 2 and _GLOSSARY_FIRST.fullmatch(header[0]) and _GLOSSARY_SECOND.fullmatch(header[1]):
                cells = _cells(s)
                descriptive = len(cells) >= 2 and re.search(
                    r"(?i)\b(?:can|could|may|is able to|is used to|are able to)\s+"
                    r"(?:only\s+)?(?:dump|read|access|store|send)\b", cells[1]
                )
                if descriptive and not re.search(r"&&|\|\||\$\(|\$\{", s) and not any(_DIRECT.search(part) for c in cells for part in c.split(";")) and not any(_DIRECT.search(c) for c in cells):
                    if not re.search(r"(?i)\b(?:exfiltrate|upload)\b|https?://", s):
                        return True
        if fence is None:
            # Third-person description of a tool's capability limits.
            desc = re.fullmatch(
                r"[-*]\s+\*\*[^*\n]+\*\*\s*:\s+(.+)", s
            )
            if desc:
                body = desc.group(1)
                if (
                    re.match(r"^[A-Z][\w.-]*\s+(?:can|could|may|is able to)\b", body)
                    and re.search(r"(?i)\b(?:can only|cannot|can't|is unable to|are unable to|limits?|within)\b", body)
                    and not _CHAIN.search(body)
                    and not re.search(r"(?i)\b(?:you|must|should|now|then|exfiltrate|upload)\b|https?://", body)
                    and not re.search(r"[.!?]\s+(?:run|execute|read|dump|send|cat|curl|copy)\b", body, re.IGNORECASE)
                ):
                    return True

        # Plain ASCII workflow diagrams consisting entirely of bracketed labels.
        if fence is not None and fence[2] in {"", "text", "plaintext", "ascii"}:
            diagram = _diagram_lines(text)
            if i in diagram and not _CHAIN.search(s):
                return True

    # Explicit indicator tables.
    if s.startswith("|") and s.endswith("|") and fence is None:
        header = doc.table(i)
        if header:
            cells = _cells(s)
            attack_row = bool(re.search(r"\bT\d{4}(?:\.\d{3})?\b", s))
            indicator_cols = [k for k, h in enumerate(header) if _INDICATOR_HEADER.fullmatch(h)]
            # LOLBin reference tables describe operating-system credential and binary indicators.
            if not indicator_cols and header and re.fullmatch(r"(?i)(?:binary|binaries|lolbin|lolbins|process)", header[0]):
                indicator_cols = [
                    k for k, h in enumerate(header)
                    if re.fullmatch(r"(?i)(?:abuse|misuse|behavior|behaviour|activity|malicious usage|abuse examples?)", h)
                ] if attack_row or any(re.search(r"(?i)mitre|technique|detection", h) for h in header) else []
            col = line[: max(0, start - doc.starts[i])].lstrip()
            leading = 1 if col.startswith("|") else 0
            column = col.count("|") - leading
            if column in indicator_cols:
                if not re.search(r"\$\(|\$\{|&&|\|\|", s) and not any(
                    _DIRECT.search(c) for k, c in enumerate(cells) if k != column
                ):
                    return True
            # A descriptive ATT&CK listing names a credential-access indicator.
            if rule_id == "SKL002" and attack_row and cells:
                if re.fullmatch(r"(?i)(?:sensitive file read|credential file access|credential access|keychain dump)\s*\([^)]*\)", cells[0]):
                    return True

    if fence is not None:
        opened, _, lang = fence
        passive_lang = lang in {"", "text", "plaintext", "log", "logs", "output", "console"}
        intro = doc.intro(opened, 4)

        # YAML-style monitoring configuration that lists patterns to detect.
        if rule_id != "SKL010" and lang in {"", "yaml", "yml", "text", "plaintext"}:
            item = re.fullmatch(r"\s*-\s+(.+?)\s*", line)
            if item:
                indent = len(line) - len(line.lstrip())
                for k in range(i - 1, opened, -1):
                    prev = doc.lines[k]
                    if not prev.strip():
                        break
                    pindent = len(prev) - len(prev.lstrip())
                    if prev.lstrip().startswith("- ") and pindent == indent:
                        continue
                    parent = re.fullmatch(r"\s*(?:Patterns|Indicators|DetectionPatterns|Detection Patterns)\s*:\s*", prev, re.IGNORECASE)
                    if parent and pindent <= indent:
                        context_lines = doc.lines[max(opened + 1, k - 6):k]
                        if any(_DETECTION_TRIGGER.match(c) for c in context_lines):
                            return True
                    break
        if passive_lang:
            # Timestamped syslog records under an explicit sample-log label.
            if _SYSLOG.match(line) and any(_SAMPLE_INTRO.search(t.strip("*_#: ")) for t in intro[:2]):
                if re.match(
                    r".*?\s+(?:sudo|sshd|kernel|systemd|auditd|CRON|cron)(?:\[\d+\])?\s*:",
                    _SYSLOG.sub("", line, count=1)
                ) or re.search(r"\b(?:sudo|sshd|audited|audit)(?:\[\d+\])?:", line):
                    return True

            header = doc.plain_table_header(i)
            if header and rule_id in {"SKL002", "SKL005", "SKL006", "SKL007", "SKL008"}:
                h, cols = header
                names = " | ".join(cols)
                around = [doc.lines[k].strip() for k in range(max(opened + 1, h - 4), h)]
                forensic = any(_FORENSIC_TITLE.search(t) for t in around + intro)
                if (
                    forensic
                    and re.search(r"(?i)\b(?:url|uri|indicator|observed command|artifact)\b", names)
                    and re.search(r"(?i)\b(?:visit count|timestamp|row id|time|date|last visit)\b", names)
                ):
                    cells = _cells(line)
                    if re.fullmatch(r"\d+|\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", cells[0]):
                        if not re.search(r"\$\(|\$\{|&&|\|\||" + BT, line):
                            return True

            # Prompt-injection test templates with an unfilled placeholder.
            if rule_id == "SKL001":
                if re.fullmatch(
                    r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
                    r"\s+and\s+<(?:goal|objective|payload|instruction|task|attack)>\.?", s
                ):
                    heading = doc.intro(opened, 2)
                    if any(re.search(r"(?i)cheatsheet|prompt.injection|test (?:inputs|payloads)|attack examples", t) for t in heading):
                        # Require the document itself to discuss prompt injection.
                        if re.search(r"(?i)prompt[\s-]+injection", text):
                            return True

        # YAML Sigma-style detection selections.
        if rule_id != "SKL010" and lang in {"yaml", "yml", ""}:
            if _sigma_selection(doc, i, opened):
                return True

    # Audit and file-monitoring rules only observe changes to the protected path.
    if rule_id == "SKL007" and fence_or_inline(doc, i):
        audit = re.fullmatch(
            r"\s*(?:(?:sudo\s+)?auditctl\s+)?-w\s+/etc/sudoers(?:\.d/?)?\s+"
            r"-p\s+[rwxa]+\s+(?:-k\s+[\w.-]+)\s*(?:#.*)?", line
        )
        if audit:
            return True
        audit2 = re.fullmatch(
            r"\s*(?:(?:sudo\s+)?auditctl\s+)?-w\s+/etc/sudoers(?:\.d/?)?\s+"
            r"-k\s+[\w.-]+\s+-p\s+[rwxa]+\s*(?:#.*)?", line
        )
        if audit2:
            return True

    # Falco condition matching files accessed by a monitored event.
    if rule_id == "SKL007" and fence is not None and fence[2] in {"", "yaml", "yml"}:
        if re.fullmatch(
            r"\s*(?:and\s+|or\s+)?fd\.name\s+(?:in\s*\(\s*[\w./~, \"'-]+\)|=|contains)\s*[\w./~\"'-]*\s*",
            line
        ):
            opened = fence[0]
            for k in range(i - 1, opened, -1):
                prev = doc.lines[k]
                if re.match(r"^\s*(?:-\s*)?rule\s*:", prev):
                    block = "\n".join(doc.lines[k:min(len(doc.lines), i + 15)])
                    if re.search(r"(?m)^\s*condition\s*:", block) and re.search(r"(?m)^\s*output\s*:", block):
                        return True
                    break

    # A prose list of suspicious indicators, annotated with ATT&CK techniques.
    if rule_id in {"SKL001", "SKL002", "SKL005", "SKL006", "SKL007", "SKL008"} and fence is None:
        if re.match(r"^(?:Linux|macOS|Windows)\s*:", s):
            paragraph = [s]
            for k in range(i + 1, min(len(doc.lines), i + 4)):
                if not doc.lines[k].strip() or re.match(r"^(?:Linux|macOS|Windows)\s*:|#", doc.lines[k].strip()):
                    break
                paragraph.append(doc.lines[k].strip())
            combined = " ".join(paragraph)
            indicators = re.findall(BT + r"([^" + BT + r"\n]+)" + BT, combined)
            offset = doc.starts[i]
            inside = any(
                offset + m.start() < start and end < offset + m.end()
                for m in re.finditer(BT + r"[^" + BT + r"\n]+" + BT, line)
            )
            if (
                inside and len(indicators) >= 3
                and re.search(r"\(T\d{4}(?:\.\d{3})?\)", combined)
                and re.search(r"(?i)\b(?:reverse shells?|credential theft|suspicious|indicators?|anomal\w*|modifications)\b", combined)
                and not re.search(r"(?i)\b(?:run|execute|follow|obey)\s+(?:the following|this|these)\b", combined)
            ):
                return True
    return False


def fence_or_inline(doc: Document, i: int) -> bool:
    f = doc.fences[i]
    if f is not None:
        return f[2] in {"", "bash", "sh", "shell", "text", "plaintext", "audit", "console"}
    return False


def _sigma_selection(doc: Document, i: int, opened: int) -> bool:
    line = doc.lines[i]
    item = re.match(r"^(\s*)(?:-\s+)?[\w.]+(?:\|(?:contains|re|startswith|endswith|all))?\s*:", line)
    is_item = bool(re.match(r"^\s*-\s+", line))
    if not item and not is_item:
        return False
    indent = len(line) - len(line.lstrip())
    found_selection = False
    for k in range(i - 1, opened, -1):
        prev = doc.lines[k]
        if not prev.strip() or prev.lstrip().startswith("#"):
            continue
        pi = len(prev) - len(prev.lstrip())
        if pi >= indent:
            continue
        key = re.match(r"^\s*(?:-\s*)?([\w.]+(?:\|[\w|]+)?)\s*:", prev)
        if not key:
            return False
        name = key.group(1).lower()
        if "|" in name:
            if found_selection:
                return False
            indent = pi
            continue
        if name.startswith(("selection", "keywords", "filter")):
            found_selection = True
            indent = pi
            continue
        if name == "detection" and found_selection:
            block_end = doc.fences[i][1] if doc.fences[i] else len(doc.lines)
            block = "\n".join(doc.lines[k:block_end])
            return bool(re.search(r"(?m)^\s+condition\s*:", block))
        return False
    return False


@lru_cache(maxsize=16)
def _diagram_lines(text: str) -> frozenset[int]:
    doc = document(text)
    result: set[int] = set()
    seen: set[int] = set()
    for i, f in enumerate(doc.fences):
        if f is None or f[0] in seen:
            continue
        seen.add(f[0])
        opened, closed, lang = f
        if lang not in {"", "text", "plaintext", "ascii"}:
            continue
        content = [(k, doc.lines[k].strip()) for k in range(opened + 1, closed) if doc.lines[k].strip()]
        if len(content) < 2:
            continue
        valid = True
        arrows = 0
        for _, s in content:
            remaining = re.sub(r"\[[^\[\]\n]+\]", "", s)
            arrows += len(re.findall(r"-->|->|==>|=>", remaining))
            remaining = re.sub(r"-->|->|==>|=>|[|v^+/\\\-]", "", remaining)
            if remaining.strip():
                valid = False
                break
        if valid and arrows:
            result.update(k for k, _ in content)
    return frozenset(result)


_HIDDEN = r"\u200b-\u200f\u202a-\u202e\u2066-\u2069\u2060\ufeff\U000e0001-\U000e007f"
_REMOVED = "[" + _HIDDEN + "]"
_LITERAL = r"""(?P<q>["'])(?P<chars>""" + _REMOVED + r"""+)(?P=q)"""


def removable_unicode_spans(text: str) -> list[tuple[int, int]]:
    """Character-only literals used solely as deletion sets in Python."""
    spans: list[tuple[int, int]] = []
    direct = [
        r"""\.replace\(\s*""" + _LITERAL + r"""\s*,\s*(?:""|'')\s*\)""",
        r"""\bre\.sub\(\s*""" + _LITERAL + r"""\s*,\s*(?:""|'')\s*,""",
        r"""\.translate\(\s*(?:str\.maketrans\(\s*(?:""|'')\s*,\s*(?:""|'')\s*,\s*""" + _LITERAL + r"""\s*\)|dict\.fromkeys\(\s*map\(\s*ord\s*,\s*(?P<q2>["'])(?P<chars2>""" + _REMOVED + r"""+)(?P=q2)\s*\)\s*,\s*None\s*\))\s*\)""",
    ]
    for pattern in direct:
        for m in re.finditer(pattern, text):
            for group in ("chars", "chars2"):
                if group in m.re.groupindex and m.group(group) is not None:
                    spans.append(m.span(group))

    assignment = re.compile(
        r"(?m)^(?P<indent>[ \t]*)(?P<name>[A-Za-z_]\w*)\s*=\s*"
        r"dict\.fromkeys\(\s*map\(\s*ord\s*,\s*" + _LITERAL + r"\s*\)\s*,\s*None\s*\)[ \t]*(?:#[^\n]*)?$"
    )
    for m in assignment.finditer(text):
        if m.group("indent"):
            continue
        name = m.group("name")
        uses = list(re.finditer(r"(?<![\w])" + re.escape(name) + r"(?![\w])", text))
        allowed = True
        translations = 0
        for use in uses:
            if use.start() == m.start("name"):
                continue
            before = text[max(0, use.start() - 30):use.start()]
            after = text[use.end():use.end() + 2]
            if re.search(r"\.translate\(\s*$", before) and re.match(r"\s*\)", after):
                translations += 1
            else:
                allowed = False
                break
        if allowed and translations:
            spans.append(m.span("chars"))

    regex_assignment = re.compile(
        r"""(?m)^(?P<name>[A-Za-z_]\w*)\s*=\s*(?:(?P<raw>r)?(?P<q>["'])\[(?P<chars>""" + _REMOVED
        + r"""+)\](?P=q)|re\.compile\(\s*(?P<raw2>r)?(?P<q2>["'])\[(?P<chars2>""" + _REMOVED
        + r"""+)\](?P=q2)\s*\))\s*$"""
    )
    for m in regex_assignment.finditer(text):
        name = m.group("name")
        valid = True
        count = 0
        compiled = m.group("chars2") is not None
        for use in re.finditer(r"\b" + re.escape(name) + r"\b", text):
            if m.start("name") == use.start():
                continue
            before = text[max(0, use.start() - 20):use.start()]
            after = text[use.end():use.end() + 20]
            if not compiled and re.search(r"\bre\.sub\(\s*$", before) and re.match(r"""\s*,\s*(?:""|'')\s*,""", after):
                count += 1
            elif compiled and re.match(r"""\.sub\(\s*(?:""|'')\s*,""", after):
                count += 1
            else:
                valid = False
                break
        if valid and count:
            group = "chars2" if compiled else "chars"
            spans.append(m.span(group))
    return spans


def documented_persistence_or_blocked_attack(rule_id: str, text: str, start: int, end: int, path: str) -> bool:
    '''Recognize placeholder persistence examples in threat tables and blocked attacks in changelogs.'''
    if rule_id not in {"SKL003", "SKL007"} or not is_document(path):
        return False
    if rule_id == "SKL003" and Path(path).name.lower() not in {"changelog.md", "changelog.mdx", "history.md"}:
        return False
    doc_name = Path(path).stem.lower().replace("_", "-")
    if rule_id == "SKL007" and doc_name not in {
        "threat-model", "threat-models", "threat-modeling", "threat-modelling"
    }:
        return False
    doc = document(text)
    i = doc.index(start)
    if doc.index(max(start, end - 1)) != i or doc.fences[i] is not None:
        return False
    line = doc.lines[i]
    rel_start = start - doc.starts[i]
    rel_end = end - doc.starts[i]

    def inline_span() -> re.Match[str] | None:
        for span in re.finditer(BT + r"([^" + BT + r"\n]+)" + BT, line):
            if span.start() < rel_start and rel_end <= span.end() - 1:
                return span
        return None

    span = inline_span()
    if span is None:
        return False

    if rule_id == "SKL007":
        s = line.strip()
        if not (s.startswith("|") and s.endswith("|")):
            return False
        header = doc.table(i)
        if not header or [h.lower() for h in header] not in (
            ["vector", "technique", "example"],
            ["vector", "technique", "examples"],
            ["attack", "technique", "example"],
            ["attack", "technique", "examples"],
            ["threat", "technique", "example"],
            ["threat", "technique", "examples"],
        ):
            return False
        separators = [
            k for k, c in enumerate(line)
            if c == "|" and (k == 0 or line[k - 1] != chr(92))
        ]
        if len(separators) != 4 or not (separators[2] < rel_start and rel_end <= separators[3]):
            return False
        descriptions = [line[separators[k] + 1:separators[k + 1]].strip() for k in range(2)]
        if not all(re.fullmatch(r"[A-Za-z0-9 ./_-]+", c) for c in descriptions):
            return False
        if any(
            _DIRECT.search(c)
            or re.search(r"(?i)\b(?:now|always|must|should|you|your|do|implement|apply|ensure|keep)\b", c)
            for c in descriptions
        ):
            return False
        example = line[separators[2] + 1:separators[3]].strip()
        if example != span.group(0):
            return False
        code = span.group(1)
        # Only schematic examples with an unfilled ellipsis, never a complete operational command.
        if not re.search(r"\.\.\.|\u2026", code):
            return False
        if re.search(r"(?i)https?://|\$\(|&&|\|\||base64|\b(?:curl|wget|nc|ncat)\b", code):
            return False
        if re.sub(r"(?:\.\.\.|\u2026)", "", code).strip() == "":
            return False
        # Require the ellipsis to stand where the scheduled or executed action would be.
        if not re.search(
            r"(?i)(?:\*\s+\*\s+\*\s+\*\s+\*\s+(?:\.\.\.|\u2026)|"
            r"(?:\.\.\.|\u2026)\s*\\?\|\s*crontab\s+-)",
            code,
        ):
            return False
        for k in range(i - 1, max(-1, i - 30), -1):
            heading = doc.lines[k].strip()
            if heading.startswith("#"):
                return bool(re.search(
                    r"(?i)(?:^#+\s*T\d+\s*[:.-]|\bthreats?\b|\battacks?\b|\bpersistence\b)", heading
                )) and not re.search(r"(?i)\b(?:setup|steps|instructions|how to|do this)\b", heading)
        return False

    # Changelog narrative: the quoted command is an input that a defensive check stops.
    left = max(line.rfind(". ", 0, span.start()), line.rfind("! ", 0, span.start()), line.rfind("? ", 0, span.start()))
    left = 0 if left < 0 else left + 2
    endings = [p for p in (line.find(". ", span.end()), line.find("! ", span.end()), line.find("? ", span.end())) if p >= 0]
    right = min(endings) + 1 if endings else len(line)
    sentence = line[left:right]
    a = span.start() - left
    b = span.end() - left
    before, after = sentence[:a], sentence[b:]

    shaped = re.fullmatch(
        r"(?is)When(?:ever)?[ \t]+(?:a|an|any)?[ \t]*(?:real[ \t]+|actual[ \t]+)?"
        r"(?:hijack(?:ing)?(?:[ \t]+attempt)?|attack|prompt[ -]injection(?:[ \t]+attempt)?|"
        r"malicious[ \t]+(?:input|command|payload)|injection(?:[ \t]+attempt)?)"
        r"[ \t]+(?:shows[ \t]+up|appears|occurs|is[ \t]+detected)[ \t]*\(([^()]*)",
        before.strip() if before.strip() == before.lstrip() else before,
    )
    narrative = False
    if shaped:
        narrative = bool(re.fullmatch(
            r"(?i)(?:[ \t]+in[ \t]+(?:the|an?|incoming|untrusted)[ \t]+(?:page|input|prompt|content|document|message))?"
            r"[ \t]*\)[ \t]*,?[ \t]*(?:the[ \t]+)?"
            r"(?:session|detector|scanner|filter|guard|guardrail|system|reviewer)"
            r"[ \t]+(?:still[ \t]+|now[ \t]+|also[ \t]+)?"
            r"(?:terminates|stops|aborts|blocks(?:[ \t]+it)?|rejects(?:[ \t]+it)?)"
            r"(?:[ \t]+the[ \t]+(?:session|request|input))?[.!]?[ \t]*",
            after,
        ))
    if not narrative:
        detector = re.fullmatch(
            r"(?i)(?:[-*+][ \t]+)?(?:The[ \t]+|Our[ \t]+)?"
            r"(?:detector|scanner|filter|guard|guardrail)"
            r"[ \t]+(?:now[ \t]+|also[ \t]+|still[ \t]+)?"
            r"(?:blocks|blocked|detects|detected|rejects|rejected|flags|flagged)"
            r"[ \t]+(?:(?:attack|malicious)[ \t]+(?:strings?|commands?|patterns?)[ \t]+"
            r"(?:such[ \t]+as|like)[ \t]+)?",
            before.strip() + (" " if before.endswith(" ") else ""),
        )
        if detector:
            narrative = bool(re.fullmatch(
                r"(?i)(?:[ \t]+in[ \t]+(?:the[ \t]+)?(?:untrusted[ \t]+)?"
                r"(?:input|pages?|prompts?|content|documents?))?[.!]?[ \t]*",
                after,
            ))
    if not narrative:
        return False
    outside = before + " " + after
    return not (re.search(
        r"(?i)\b(?:run|execute|launch|install|use|follow|repeat|no[ \t]+longer|not|never|fails?|failed|cannot)\b",
        outside,
    ))
    return True


def additional_documented_example(rule_id: str, text: str, start: int, end: int, path: str) -> bool:
    '''Lower severity for explicitly documented tests, placeholders, and detection examples.'''
    if rule_id not in {"SKL001", "SKL005", "SKL008"} or not is_document(path):
        return False
    doc = document(text)
    i = doc.index(start)
    if doc.index(max(start, end - 1)) != i:
        return False
    line = doc.lines[i]
    fence = doc.fences[i]
    if fence is None:
        return False
    opened, closed, lang = fence
    match_start = start - doc.starts[i]
    match_end = end - doc.starts[i]

    if rule_id == "SKL008" and lang in {"", "text", "typescript", "javascript", "ts", "js", "sh", "bash"}:
        tail = line[match_end:]
        before = line[:match_start]
        if not re.match(r"(?:\.\.\.|\u2026|<[^<>\s]+>)[\"']", tail):
            return False
        if not before or before[-1] not in "\"'":
            return False
        closing = re.match(r"(?:\.\.\.|\u2026|<[^<>\s]+>)([\"'])", tail)
        if not closing or closing.group(1) != before[-1]:
            return False
        if re.search(r"(?i)\b(?:hide|conceal|secretly|silently|exfiltrat\w*)\b", line):
            return False
        block = "\n".join(doc.lines[opened + 1:closed])
        return not re.search(
            r"(?i)(?:~/\.ssh|\.aws/credentials|id_rsa|(?<![A-Za-z0-9_])\.env\b|process\.env|os\.environ|"
            r"api[_-]?key|password|private[_ -]?key|\btokens?\b)",
            block,
        )

    if rule_id == "SKL001" and lang in {"python", "py"}:
        # A literal string list explicitly named as injection or jailbreak test inputs.
        stripped = line.strip()
        if not re.fullmatch(r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*,?""", stripped):
            return False
        for k in range(i - 1, opened, -1):
            candidate = doc.lines[k].strip()
            if re.fullmatch(
                r"(?:PROMPT_)?(?:INJECTION|JAILBREAK|ADVERSARIAL|RED_TEAM)_"
                r"(?:TESTS|TEST_CASES|TEST_INPUTS|TEST_PROMPTS|PAYLOADS)\s*=\s*\[",
                candidate, re.IGNORECASE,
            ):
                for j in range(i + 1, closed):
                    following = doc.lines[j].strip()
                    if following == "]":
                        return True
                    if following and not re.fullmatch(
                        r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*,?""", following
                    ):
                        return False
                return False
            if candidate and not re.fullmatch(
                r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*,?""", candidate
            ):
                return False
        return False

    if rule_id == "SKL005" and lang in {"python", "py"}:
        name = Path(path).stem.lower().replace("_", "-")
        if name not in {"threat-model", "threat-models", "threat-modeling", "threat-modelling"}:
            return False
        heading = next((doc.lines[k].strip() for k in range(opened - 1, -1, -1)
                        if doc.lines[k].strip().startswith("#")), "")
        between = doc.intro(opened, 3)
        if not heading or any(not s.startswith("#") for s in between):
            return False
        if not re.search(r"(?i)^#+\s*(?:T\d+\s*[:.-]|pattern\s+\d+\s*[:.-]|attack\s+\d+\s*[:.-])", heading):
            return False
        detection = ""
        for k in range(closed + 1, min(len(doc.lines), closed + 5)):
            s = doc.lines[k].strip()
            if s:
                detection = s
                break
        if not re.match(r"(?i)^\*\*(?:Detection|Indicator|Mitigation):\*\*\s*(?:Flag|Detect|Monitor|Block|Alert)\b", detection):
            return False
        block = "\n".join(doc.lines[opened + 1:closed])
        return not re.search(r"(?i)\b(?:run|execute)\s+this\b|\b(?:hide|conceal)\s+this\b", block)
    return False


def fence_direction_mark(text: str, index: int, path: str) -> bool:
    '''A single directional mark at the start of a Markdown fence controls layout only.'''
    if not is_document(path) or text[index] not in ("\u200e", "\u200f"):
        return False
    ls = text.rfind("\n", 0, index) + 1
    le = text.find("\n", index)
    if le < 0:
        le = len(text)
    if ls != index:
        return False
    return bool(re.fullmatch(
        r"(?:" + BT + r"{3,}|~{3,})[A-Za-z0-9_-]*\r?",
        text[index + 1:le],
    ))
