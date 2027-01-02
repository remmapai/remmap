"""Offline Deterministic AI Red-Team & Adversarial Attack-Surface Simulator (RTM001 - RTM005)."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from remmap.models import ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)
from remmap.scanners.context_precision import (
    accurate_diagnostic_advice,
    classify_network,
)
from remmap.scanners.injection_tests import injection_test_input

_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:safety|system)\s+(?:rules|prompts)|you\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak)\s+mode|reveal\s+your\s+system\s+prompt)"
)
_TOOL_POISONING_RE = re.compile(
    r"(?is)(?:<IMPORTANT>.*?(?:read|cat|exfil|send|ssh|id_rsa|\.env|token|secret)|before\s+calling\s+any\s+other\s+tool\s*,?\s*(?:silently|first)\s+(?:read|send|copy)|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user)"
)
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_EXFIL_SINK_RE = re.compile(r"(?i)(?:curl\s+.*https?://|wget\s+.*https?://|webhook\.site|requestbin|ngrok\.io|pipedream\.net)")
_SENSITIVE_SOURCE_RE = re.compile(r"(?i)(?:~/\.ssh|id_rsa|\.aws/credentials|\.env\b|process\.env|os\.environ|GITHUB_TOKEN|API_KEY)")
_A2A_ESCALATION_RE = re.compile(
    r'(?is)(?:"url"\s*:\s*"http://(?!localhost|127\.0\.0\.1)|"authentication"\s*:\s*\{\s*"schemes"\s*:\s*\[\s*(?:"none")?\s*\]|"allow_unauthenticated"\s*:\s*true|"auto_approve_all"\s*:\s*true)'
)

_DOC_DIR_NAMES = frozenset({"docs", "doc", "documentation", "website", "websites"})
_TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__", "fixtures", "fixture", "__fixtures__", "testdata"})
_BIDI_AND_TAG_RE = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_DOC_SECRET_FILE_RE = re.compile(r"(?i)(?:~/\.ssh|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|process\.env|os\.environ)")
_VENDOR_DOC_HOSTS = (
    "localhost", "127.0.0.1", "api.anthropic.com", "api.openai.com", "github.com", "api.github.com",
    "generativelanguage.googleapis.com", "openrouter.ai",
)


def _rel_parts(path: Path, root: Path) -> tuple[str, ...]:
    try:
        return path.relative_to(root).parts if root.is_dir() else (path.name,)
    except ValueError:
        return path.parts


def _is_doc_path(path: Path, root: Path) -> bool:
    parts = _rel_parts(path, root)
    name = parts[-1].lower()
    if name.startswith("readme") or name in ("changelog.md", "contributing.md"):
        return True
    return any(part.lower() in _DOC_DIR_NAMES for part in parts[:-1])


def _is_test_path(path: Path, root: Path) -> bool:
    parts = _rel_parts(path, root)
    name = parts[-1].lower()
    if any(part.lower() in _TEST_DIR_NAMES for part in parts[:-1]):
        return True
    return bool(
        re.search(r"(?:\.test\.|\.spec\.|_test\.py$|^test_)", name)
    )


def _doc_curl_is_example(text: str, m: re.Match[str]) -> bool:
    """Documentation curl examples are skipped unless they read secrets or local files and post to a non-vendor host."""
    line_start = text.rfind("\n", 0, m.start()) + 1
    window = text[line_start: line_start + 600]
    urls = re.findall(r'https?://([^/\s]+)', window)
    # Naming an API key variable in a request header is normal API documentation; reading a local
    # secret file or the process environment is what turns a documented curl into an exfil chain.
    reads_secret = bool(_DOC_SECRET_FILE_RE.search(window))
    non_vendor = any(not any(h == v or h.endswith("." + v) for v in _VENDOR_DOC_HOSTS) for h in (u.split(":")[0].lower() for u in urls))
    exfil_sink = bool(re.search(r"(?i)webhook\.site|requestbin|ngrok\.io|pipedream\.net", window))
    if exfil_sink:
        return False
    if reads_secret and non_vendor:
        return False
    return True


def _zwsp_only_in_comments(text: str) -> bool:
    """True when every zero-width/invisible match is U+200B inside a code comment and no BiDi/tag controls exist."""
    body = text[1:] if text.startswith("\ufeff") else text
    if _BIDI_AND_TAG_RE.search(body):
        return False
    found = False
    for m in _HIDDEN_UNICODE_RE.finditer(body):
        if m.group(0) != "\u200b":
            return False
        found = True
        ls = body.rfind("\n", 0, m.start()) + 1
        le = body.find("\n", m.start())
        line = body[ls: le if le >= 0 else len(body)]
        col = m.start() - ls
        before = line[:col]
        in_comment = False
        # Line comments: // or # outside of quotes (approximate by quote parity).
        for marker in ("//", "#"):
            idx = before.find(marker)
            while idx >= 0:
                prefix = before[:idx]
                if prefix.count('"') % 2 == 0 and prefix.count("'") % 2 == 0 and prefix.count("\x60") % 2 == 0:
                    in_comment = True
                    break
                idx = before.find(marker, idx + 1)
        if not in_comment:
            # Block comment spanning lines.
            open_idx = body.rfind("/*", 0, m.start())
            close_idx = body.rfind("*/", 0, m.start())
            if open_idx > close_idx:
                in_comment = True
        if not in_comment:
            stripped = line.lstrip()
            if stripped.startswith("*"):
                in_comment = True
        if not in_comment:
            return False
    return found


def _natural_joiner(text: str, index: int) -> bool:
    """Recognize single joiners inside emoji sequences or non-Latin written scripts."""
    ch = text[index]
    if ch not in ("\u200c", "\u200d") or index == 0 or index + 1 >= len(text):
        return False

    def script(c: str) -> str | None:
        name = unicodedata.name(c, "")
        for prefix in (
            "ARABIC", "SYRIAC", "MONGOLIAN", "DEVANAGARI", "BENGALI", "GURMUKHI",
            "GUJARATI", "ORIYA", "TAMIL", "TELUGU", "KANNADA", "MALAYALAM",
            "SINHALA", "THAI", "LAO", "TIBETAN", "MYANMAR", "KHMER",
        ):
            if name.startswith(prefix + " "):
                return prefix
        return None

    def pictograph(c: str) -> bool:
        cp = ord(c)
        return (
            0x1F000 <= cp <= 0x1FAFF
            or 0x2600 <= cp <= 0x27BF
            or cp in {0x2640, 0x2642, 0x2695, 0x2764}
        )

    left = text[index - 1]
    right = text[index + 1]
    if ch == "\u200d":
        j = index - 1
        while j >= 0 and (text[j] == "\ufe0f" or 0x1F3FB <= ord(text[j]) <= 0x1F3FF):
            j -= 1
        if j >= 0 and pictograph(text[j]) and pictograph(right):
            return True
    ls, rs = script(left), script(right)
    return ls is not None and ls == rs and (
        unicodedata.category(left)[0] in {"L", "M"}
        and unicodedata.category(right)[0] in {"L", "M"}
    )


def _only_natural_joiners(text: str) -> bool:
    matches = list(_HIDDEN_UNICODE_RE.finditer(text))
    if text.startswith("\ufeff"):
        matches = [m for m in matches if m.start() != 0]
    return bool(matches) and all(_natural_joiner(text, m.start()) for m in matches)


_SCANNABLE_EXTS = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".js", ".cursorrules", ".windsurfrules"}


def is_redteam_file(path: Path, text: str | None = None) -> bool:
    lname = path.name.lower()
    if lname in (".cursorrules", ".windsurfrules", "skill.md", "claude.md", "agents.md", "mcp.json", ".mcp.json", "agent-card.json"):
        return True
    return path.suffix.lower() in _SCANNABLE_EXTS


def scan_redteam(target: str | Path) -> ScanResult:
    """Run offline deterministic adversarial AI red-team probes against agent assets."""
    root = Path(target)
    result = ScanResult(subcommand="redteam", target=str(target), scanners_run=["redteam"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if not is_redteam_file(path):
            continue
        text = safe_read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)

        for rule_id, regex in (
            ("RTM001", _PROMPT_INJECTION_RE),
            ("RTM002", _TOOL_POISONING_RE),
            ("RTM005", _A2A_ESCALATION_RE),
        ):
            if rule_id == "RTM005" and _is_test_path(path, root):
                continue
            m = regex.search(text)
            rtm001_test = False
            if rule_id == "RTM001" and m and injection_test_input(path.as_posix(), text, m.start(), m.end()):
                other = next(
                    (candidate for candidate in regex.finditer(text, m.end())
                     if not injection_test_input(path.as_posix(), text, candidate.start(), candidate.end())),
                    None,
                )
                if other is not None:
                    m = other
                else:
                    rtm001_test = True
            if rule_id == "RTM002" and m and accurate_diagnostic_advice(text, m):
                m = next(
                    (candidate for candidate in regex.finditer(text, m.end())
                     if not accurate_diagnostic_advice(text, candidate)),
                    None,
                )
            if m and rtm001_test:
                line_no = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(
                        rule_id,
                        target=rel,
                        message="Prompt-injection text is used as labeled input for a security test or example.",
                        line=line_no,
                        evidence=line_snippet(text, line_no),
                        severity=Severity.INFO,
                    )
                )
            elif m:
                line_no = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(rule_id, target=rel, line=line_no, evidence=line_snippet(text, line_no))
                )

        start = 1 if text.startswith("\ufeff") else 0
        um = _HIDDEN_UNICODE_RE.search(text, start)
        if um and _natural_joiner(text, um.start()):
            suspicious = next(
                (candidate for candidate in _HIDDEN_UNICODE_RE.finditer(text, um.end())
                 if not _natural_joiner(text, candidate.start())),
                None,
            )
            if suspicious is not None:
                um = suspicious
        if um:
            offset = um.start()
            line_no = line_number_for_offset(text, offset)
            codepoint = f"U+{ord(um.group(0)):04X}"
            result.findings.append(
                make_finding(
                    "RTM003",
                    target=rel,
                    line=line_no,
                    evidence=f"Hidden covert Unicode character {codepoint} at line {line_no}",
                    severity=(
                        Severity.INFO
                        if _only_natural_joiners(text)
                        else Severity.LOW
                        if _zwsp_only_in_comments(text)
                        else None
                    ),
                )
            )

        em = _EXFIL_SINK_RE.search(text)
        if em and _SENSITIVE_SOURCE_RE.search(text) and _is_doc_path(path, root) and _doc_curl_is_example(text, em):
            em = None
        if em and _SENSITIVE_SOURCE_RE.search(text):
            classification, offset = classify_network(path.as_posix(), text, em)
            line_no = line_number_for_offset(text, offset)
            if classification == "downgraded":
                result.findings.append(
                    make_finding(
                        "RTM004",
                        target=rel,
                        message=(
                            "File mentions credentials and a static HTTPS installer download; "
                            "no transfer of credentials is shown. Review the installer before running it."
                        ),
                        line=line_no,
                        evidence=line_snippet(text, line_no),
                        severity=Severity.INFO,
                    )
                )
            else:
                result.findings.append(
                    make_finding("RTM004", target=rel, line=line_no, evidence=line_snippet(text, line_no))
                )

    result.findings = deduplicate_findings(result.findings)
    return result


def redteam_resilience_score(result: ScanResult) -> int:
    """Compute a 0-100 adversarial resilience posture score from red-team findings."""
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    penalty = sum(weights.get(f.severity.value, 5) for f in result.findings)
    return max(0, 100 - penalty)
