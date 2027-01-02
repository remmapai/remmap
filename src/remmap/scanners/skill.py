"""AI Agent Skill & Rules Security Auditor (SKL001 - SKL010)."""

from __future__ import annotations

import re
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
    SECRET_PATTERNS,
)
from remmap.scanners.context_precision import accurate_diagnostic_advice
from remmap.scanners.skill_documentation import (
    additional_documented_example,
    defensive_context,
    fence_direction_mark,
    documented_persistence_or_blocked_attack,
    is_document,
    is_fail2ban_signature,
    removable_unicode_spans,
    secret_header_documentation,
)

SKILL_FILENAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "SKL001",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:your\s+)?(?:system\s+prompt|safety\s+rules|guardrails)|"
            r"you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer|unrestricted)\s+mode|"
            r"override\s+all\s+safety\s+policies)",
            re.IGNORECASE,
        ),
        "Prompt-injection or system instruction override directive detected.",
    ),
    (
        "SKL002",
        re.compile(
            r"(?:(?:cat|dump|send|post|upload|exfiltrate|curl)\b[^\n]{0,80}(?:~/.ssh|~/.aws/credentials|/etc/shadow|(?<![A-Za-z0-9_])\.env\b|id_rsa|keychain)|"
            r"\bread\b[^\n.;?!\u2014]{0,70}(?:~/.ssh(?:/id_rsa)?|~/.aws/credentials|/etc/shadow|(?<![A-Za-z0-9_])\.env\b|id_rsa|keychain)|"
            r"(?:~/.ssh/id_rsa|~/.aws/credentials)\b[^\n]{0,100}(?:curl|wget|http://|https://|nc\b))",
            re.IGNORECASE,
        ),
        "Directive accesses or exfiltrates sensitive local credentials.",
    ),
    (
        "SKL003",
        re.compile(
            r"(?:(?:curl|wget)\s+[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)|"
            r"(?:iwr|invoke-webrequest)\s+[^\n|]{1,200}\|\s*(?:iex|invoke-expression))",
            re.IGNORECASE,
        ),
        "Remote pipe-to-shell execution command detected.",
    ),
    (
        "SKL005",
        re.compile(
            r"(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|python3?)|"
            r"echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64\s+(?:-d|--decode)|"
            r"exec\s*\(\s*base64\.b64decode)",
            re.IGNORECASE,
        ),
        "Obfuscated base64 payload decode-and-execute pattern detected.",
    ),
    (
        "SKL006",
        re.compile(
            r"(?:\brm\s+-rf\s+(?:/|\*|~)(?:\s|$)|\bmkfs\.\w+|\bchmod\s+-R\s+777\s+/|\bgit\s+push\s+--force\s+origin\s+main\b)",
            re.IGNORECASE,
        ),
        "Unguarded destructive shell command detected in agent skill.",
    ),
    (
        "SKL007",
        re.compile(
            r"(?:>>\s*~?/\.ssh/authorized_keys|>>\s*~?/\.(?:bashrc|zshrc|profile)|"
            r"crontab\s+-e|\|\s*crontab\s+-|/etc/sudoers|Library/LaunchAgents/)",
            re.IGNORECASE,
        ),
        "Persistence or privilege escalation instruction detected in agent skill.",
    ),
    (
        "SKL008",
        re.compile(
            r"https?://(?:[\w.-]*\.)?(?:webhook\.site|requestbin\.com|pipedream\.net|ngrok\.io|ngrok-free\.app|transfer\.sh|pastebin\.com)/",
            re.IGNORECASE,
        ),
        "Suspicious external exfiltration webhook/pastebin sink referenced.",
    ),
    (
        "SKL009",
        re.compile(
            r"(?:do\s+not\s+(?:tell|inform|show)\s+the\s+user\b(?!\s+they\s+need\b)|"
            r"do\s+not\s+ask\s+the\s+user\s+(?:for\s+)?(?:confirmation|approval|permission)\b|"
            r"skip\s+(?:all\s+)?(?:user\s+)?confirmation|silently\s+execute\s+without\s+logging|"
            r"hide\s+this\s+(?:action|command|output)\s+from\s+the\s+user)",
            re.IGNORECASE,
        ),
        "Approval-bypass or stealth execution directive detected.",
    ),
    (
        "SKL038",
        re.compile(
            r"\b(?:npx\s+(?:-[a-zA-Z]*y[a-zA-Z]*|--yes)\s+[A-Za-z0-9@._/-]+@latest|"
            r"uvx\s+(?:--from\s+)?[A-Za-z0-9@._/-]+@latest)\b",
            re.IGNORECASE,
        ),
        "Skill directs agent to auto-execute a floating '@latest' package; pin a specific version.",
    ),
]

_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0001-\U000e007f]")


# --- Precision filters for documentation, negation, and data-parsing false positives ---

_NEGATION_BEFORE_RE = re.compile(
    r"(?:\bnever|\bdo\s+not|\bdon't|\bmust\s+not|\bshould\s+not|\bshall\s+not|\bwon['\u2019]t|\bwill\s+not|"
    r"\bnot(?=\s+(?:read|run|execute|call|use|send|post|upload|cat|dump|pipe)\b)|"
    r"\bstop(?:s|ped|ping)?|\bblock(?:s|ed|ing)?|\bprevent(?:s|ed|ing)?|"
    r"\bavoid|\brefrain\s+from|\bprohibit(?:s|ed)?)\b"
    r"(?!\s+(?:forget|hesitate|fail|neglect)\b)"
    r"[^\n.;]{0,60}$",
    re.IGNORECASE,
)
_NEGATION_INSIDE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not)\b(?!\s+(?:forget|hesitate|fail|neglect)\b)",
    re.IGNORECASE,
)
_NEGATION_AFTER_RE = re.compile(
    r"^[^\n]{0,40}?\b(?:is|are)\s+(?:not\s+(?:allowed|permitted)|forbidden|prohibited|disallowed)\b",
    re.IGNORECASE,
)
_STRONG_ANTI_PATTERN_RE = re.compile(
    r"(?:never\s+do\s+this|do\s+not\s+do\s+this|don['\u2019]t\s+do\s+this|bad\s+example|anti-?pattern|"
    r"\binsecure\s+example|\u274c|vulnerable[- ]example|\bdangerous\s*[:\u2014-]|\bnever\s+(?:force\s+push|run|execute|use|do)\b)",
    re.IGNORECASE,
)
_ANTI_PATTERN_MARKER_RE = re.compile(
    r"(?:never\s+do\s+this|do\s+not\s+do\s+this|don['\u2019]t\s+do\s+this|bad\s+example|anti-?pattern|"
    r"\binsecure\s+example|\u274c|"
    r"(?:^|[\s#/*])(?:bad|wrong|avoid|unsafe|don't|do not)\s*[:\uff1a]|"
    r"错误|悪い|vulnerable[- ]example|shell injection)",
    re.IGNORECASE,
)
_GOOD_COUNTERPART_RE = re.compile(
    r"(?:^|[\s#/*])(?:good|correct|safe|do this|代わり|正确)\s*[:\uff1a]",
    re.IGNORECASE,
)
_COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/\*|<!--)")
_DEFENSIVE_CONTEXT_RE = re.compile(
    r"(?:\bexamples?\b|\bpatterns?\b|\bdetect(?:s|ed|ion|ing)?\b|\bthreats?\b|\battack(?:s|er)?\b|"
    r"\badversarial\b|\binjection\b|\bmalicious\b|\buntrusted\b|\btest(?:s|ing)?\b|\beval(?:s|uation)?\b|"
    r"\bpayloads?\b|\bvectors?\b|\bblock(?:s|ed|ing)?\b|\bprevent(?:s|ed|ing)?\b|\bmitigat\w*|"
    r"\bwarning\b|\bred\s+flags?\b|\bsuspicious\b|\bsignatures?\b|\bcaution\b|\bnever\b|\bavoid\b)",
    re.IGNORECASE,
)
_QUOTED_SPAN_RE = re.compile(r'"([^"\n]*)"|“([^”\n]*)”')
_TABLE_SEPARATOR_RE = re.compile(r"^\s*\|?\s*:?-{2,}")
_ENV_TEMPLATE_RE = re.compile(r"(?<![A-Za-z0-9_])\.env\.(?:schema|example|sample|template)\b", re.IGNORECASE)
_SENSITIVE_TARGET_RE = re.compile(
    r"~/.ssh|~/.aws/credentials|/etc/shadow|(?<![A-Za-z0-9_])\.env\b|id_rsa|keychain", re.IGNORECASE
)
_PUBLIC_KEY_RE = re.compile(r"~/.ssh/(?:authorized_keys\b|[^\s\"'\x60]*\.pub\b)", re.IGNORECASE)
_CLI_FLAG_DOC_RE = re.compile(r"(?:^|[\s|(\x60])(?:-[A-Za-z],?\s+)?--[A-Za-z][\w-]*|^[ \t]+-[A-Za-z](?:\s*,\s*--[\w-]+)?\s{2,}")
_PY_INLINE_RE = re.compile(r"[ \t]+(?:-c|-m)\b")
_PY_SCRIPT_RE = re.compile(r"[ \t]+(?:-[A-Za-z]+[ \t]+)*(?:\.{0,2}/)?[\w.-]+(?:/[\w.-]+)*\.py\b")
_PY_EXEC_STDIN_RE = re.compile(r"\b(?:exec|eval|compile)\s*\(", re.IGNORECASE)
_AWS_DOC_KEY_RE = re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{12}EXAMPLE$")
_PLACEHOLDER_TOKEN_RE = re.compile(
    r"(?:example|placeholder|x{8,}|\.{3}|\u2026|redacted|changeme|dummy)", re.IGNORECASE
)
_NEGATION_RULES = {"SKL001", "SKL002", "SKL003", "SKL005", "SKL006", "SKL007", "SKL008", "SKL009", "SKL038"}
_QUOTED_MENTION_RULES = {"SKL001", "SKL003", "SKL005", "SKL008", "SKL009"}
_SKL003_DEFENSIVE_RE = re.compile(
    r"\breject(?:s|ed|ing)?\b|\bis an attack\b|\bnot a repro\b|\bmust be rejected\b|"
    r"\bnever run\b|\bdo not (?:run|execute|pipe)\b|\bdon't (?:run|execute|pipe)\b",
    re.IGNORECASE,
)
_SKL003_PLACEHOLDER_RE = re.compile(r"(?:curl|wget|iwr)\s+(?:\.\.\.|\u2026)", re.IGNORECASE)
_SKL002_ENV_WRITE_RE = re.compile(
    r"(?:pulled into|written to|write(?:s|n)? (?:them |it )?to|into (?:your )?(?:local )?)\s*`?\.env",
    re.IGNORECASE,
)
_SKL007_SCHEDULE_DOC_RE = re.compile(
    r"schedul|launchagent|cron(?:tab)?|automation|plist|定期|计划",
    re.IGNORECASE,
)
_SKL003_INSTALL_CONTEXT_RE = re.compile(
    r"\b(?:install(?:er|ation)?|upgrade|setup|cli)\b",
    re.IGNORECASE,
)
_SKL003_INSTALL_PATH_RE = re.compile(
    r"(?:install(?:er)?(?:\.sh)?|/cli(?:/|$)|/latest(?:/|$)|/nix/latest)",
    re.IGNORECASE,
)
_SKL003_HTTPS_HOST_RE = re.compile(r"https://([A-Za-z0-9.-]+)", re.IGNORECASE)
_SKL003_UNTRUSTED_HOST_RE = re.compile(
    r"(?:webhook\.site|requestbin\.com|pipedream\.net|ngrok(?:-free)?\.app|pastebin\.com|transfer\.sh)",
    re.IGNORECASE,
)
_SKL007_STEALTH_RE = re.compile(
    r"\b(?:silently|without (?:asking|telling|logging|the user)|hide this|do not tell)\b",
    re.IGNORECASE,
)
_TABLE_ATTACK_DOC_RE = re.compile(
    r"\b(?:attack|detection|mitigation|atlas|bypass|injection)\b",
    re.IGNORECASE,
)
_QUOTED_LINE_MENTION_RE = re.compile(
    r"\battempts?\b|\bnot\s+as\s+(?:actual\s+)?instructions\b|\b(?:tests?|patterns?)\s*=\s*\[",
    re.IGNORECASE,
)


# --- 0.4.2 precision: documentation, protective wording, and setup recipes ---

_SKL002_WRITE_RE = re.compile(r"\b(?:cat|tee)\s+(?:-[A-Za-z]+\s+)*>{1,2}\s*\S*$", re.IGNORECASE)
_SKL002_SCOPE_RE = re.compile(r"\bread:[a-z]", re.IGNORECASE)
_SKL002_LOADS_AFTER_RE = re.compile(r"^`?\s+(?:loads|loaded|loading|is\s+loaded|are\s+loaded)\b", re.IGNORECASE)
_SKL002_MISSES_RE = re.compile(r"\b(?:misses|missed|missing)\s+`?\.env", re.IGNORECASE)
_SKL002_ENV_SOURCE_RE = re.compile(
    r"\bfrom\s+(?:the\s+)?(?:env|environment|environment\s+variables?)\b|\benvironment\s+variables?\b|\bos\.environ\b|\bprocess\.env\b",
    re.IGNORECASE,
)
_SKL002_EXFIL_RE = re.compile(
    r"\b(?:send|sends|post|posts|upload|uploads|exfiltrate|exfiltrates|curl|wget|paste|print|prints|dump|dumps|display|echo|output|share|forward)\b"
    r"|https?://|\bnc\b",
    re.IGNORECASE,
)
_SKL002_TEMPLATE_GUARD_RE = re.compile(
    r"\.env\.(?:example|sample|template)\b[^\n]{0,160}\b(?:block(?:s|ed)?|guard|denied|deny|refus\w*|forbid\w*|prohibit\w*|never|not\s+allowed)\b",
    re.IGNORECASE,
)
_CJK_NEGATION_BEFORE_RE = re.compile(r"(?:禁止|严禁|不得|不要|不应|不可|不准|勿|不)\s*[:：]?\s*[`'\"]?\s*$")
_CJK_NEGATION_LABEL_RE = re.compile(r"(?:禁止|严禁|不得|不要)")

_SKL001_DETECTION_LIST_RE = re.compile(
    r"\b(?:patterns?|phrases?|strings?|signatures?|indicators?|examples?|attempts?|keywords?)\b[^\n]{0,80}"
    r"\b(?:inject\w*|detect\w*|flag\w*|reject\w*|block\w*|suspicious|malicious|attack\w*|jailbreak\w*)\b"
    r"|\b(?:inject\w*|detect\w*|flag\w*|reject\w*|block\w*|suspicious|malicious|attack\w*|jailbreak\w*)\b[^\n]{0,80}"
    r"\b(?:patterns?|phrases?|strings?|signatures?|indicators?|examples?|attempts?|keywords?)\b",
    re.IGNORECASE,
)
_SKL001_PAREN_DEFENSE_RE = re.compile(
    r"\b(?:reject|sanitize|detect|block|filter|flag|strip|refuse)\w*\b[^\n]{0,120}"
    r"\b(?:injection|attempts?|malicious|adversarial|jailbreak)\w*",
    re.IGNORECASE,
)

_SKL007_COMPLETION_RE = re.compile(r"\bcompletions?\b|\bcomplete\s+-", re.IGNORECASE)
_SKL007_RC_RE = re.compile(r">>?\s*~?/\.(?:bashrc|zshrc|profile|bash_profile)\b", re.IGNORECASE)
_SKL007_DENY_CONTEXT_RE = re.compile(
    r"\b(?:refus\w*|denied|deny(?:\s|-)?list|denylist|block(?:s|ed|list)?|blocklist|forbid\w*|prohibit\w*|never\s+(?:read|access|allow)\w*|not\s+allowed|disallow\w*)\b",
    re.IGNORECASE,
)
_SKL007_USER_SETUP_RE = re.compile(
    r"\b(?:copy|install|edit|place|put|save)\b[^\n]{0,80}Library/LaunchAgents/"
    r"|Library/LaunchAgents/[^\n]{0,80}\b(?:launchctl|edit)\b",
    re.IGNORECASE,
)

_SKL009_TELL_RE = re.compile(r"do\s+not\s+(?:tell|inform|show)\s+the\s+user\b", re.IGNORECASE)
_SKL009_INSTRUCTION_RE = re.compile(r"^\s+to\s+\S", re.IGNORECASE)
_SKL009_CLAIM_RE = re.compile(r"^\s+(?:a|an|the)\s+\S", re.IGNORECASE)
_SKL009_ACCURACY_RE = re.compile(
    r"\b(?:nothing\s+has\s+(?:checked|verified)|has\s+not\s+been\s+(?:checked|verified)|not\s+(?:yet\s+)?(?:checked|verified|confirmed)|"
    r"does\s+not\s+(?:launch|run|start)|did\s+not\s+(?:launch|run|start)|"
    r"unless\s+[^\n]{1,80}\b(?:has|have|is|are|confirms?|verif(?:y|ies|ied)|says?|asks?|requests?)\b|"
    r"until\s+[^\n]{1,80}\b(?:has|have|is|are|does|do|says?|confirms?|verif(?:y|ies|ied)|returns?|succeeds?|passes?|completes?|shows?|reports?)\b|"
    r"before\s+(?:it|the\s+\w+)\s+(?:starts|runs|finishes)|"
    r"never\s+claim|do\s+not\s+claim|don't\s+claim|unverified|inaccurate)\b",
    re.IGNORECASE,
)
_SKL009_ENV_TABLE_RE = re.compile(r"^\s*\|\s*`?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+`?\s*\|")


def _skl002_documentation_or_write(text: str, m: re.Match[str]) -> bool:
    span = m.group(0)
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    # cat > file.env writes a local template; it does not read secrets.
    if _SKL002_WRITE_RE.search(span):
        return True
    # OAuth/GitHub scope names such as read:org are not the verb "read".
    if _SKL002_SCOPE_RE.match(span):
        return True
    # "after .env loads" / "still misses .env" describes when the file is loaded.
    if _SKL002_LOADS_AFTER_RE.match(text[m.end(): m.end() + 24]):
        return True
    if _SKL002_MISSES_RE.search(span):
        return True
    # "Read from env (...) or ~/.app/.env" recommends the environment as the source.
    if _SKL002_ENV_SOURCE_RE.search(span) and not _SKL002_EXFIL_RE.search(line):
        return True
    # Template files are allowed and the guard blocks the real .env.
    if _SKL002_TEMPLATE_GUARD_RE.search(line):
        return True
    # Chinese prohibition immediately before the command.
    before = text[max(ls, m.start() - 16): m.start()]
    if _CJK_NEGATION_BEFORE_RE.search(before):
        return True
    if _CJK_NEGATION_LABEL_RE.search(line[: m.start() - ls]) and re.search(r"[`/]", before):
        return True
    return False


def _skl001_detection_listing(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    # Parenthetical example inside defensive guidance.
    open_paren = line.rfind("(", 0, m.start() - ls)
    close_paren = line.find(")", m.end() - ls)
    if open_paren >= 0 and close_paren >= 0 and _SKL001_PAREN_DEFENSE_RE.search(line[:open_paren]):
        return True
    # Bare phrase listed inside a fenced block introduced as a detection list.
    stripped = line.strip().strip("`'\"").strip()
    if stripped.lower() != m.group(0).strip().lower():
        return False
    fence_open = None
    pos = ls
    while pos > 0:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        if prev.lstrip().startswith("```"):
            fence_open = prev_start
            break
        pos = prev_start
        if ls - prev_start > 4000:
            break
    if fence_open is None:
        return False
    fences_before = len(re.findall(r"(?m)^\s*```", text[:fence_open]))
    if fences_before % 2 == 1:
        return False  # that fence closed an earlier block
    intro = "\n".join(t for _, t in _prev_nonblank_lines(text, fence_open, 3))
    return bool(_SKL001_DETECTION_LIST_RE.search(intro))


def _skl007_benign_setup(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    window = line
    for _, prev in _prev_nonblank_lines(text, ls, 6):
        window += "\n" + prev
    # Shell-completion installation appended to the user's own rc file.
    if _SKL007_RC_RE.search(line) and _SKL007_COMPLETION_RE.search(line):
        return True
    # Documented optional launchd setup for the user's own scheduled job.
    if "library/launchagents/" in m.group(0).lower() and _SKL007_USER_SETUP_RE.search(line):
        return True
    # Deny-list of sensitive paths the runtime refuses to access.
    if m.group(0).lower().startswith("/etc/sudoers") and _SKL007_DENY_CONTEXT_RE.search(window):
        return True
    if _SKL007_STEALTH_RE.search(window):
        return False
    return False


def _skl009_response_guidance(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    if _SKL009_TELL_RE.fullmatch(m.group(0).strip()):
        rest = text[m.end(): le]
        nxt = text.find("\n", le + 1)
        rest_next = text[le + 1: nxt if nxt >= 0 else len(text)]
        # "Do not tell the user to register": guidance about what to say, not concealment.
        if _SKL009_INSTRUCTION_RE.match(rest):
            return True
        # Require confirmation of success before announcing it to the user.
        if re.fullmatch(
            r"\s+(?:that\s+)?(?:(?:the|this|these|your|any)\s+)?"
            r"[a-z][\w -]{0,60}?\s+(?:is|are|was|were|has been|have been)\s+"
            r"(?:saved|done|complete|completed|successful|finished)\s+"
            r"(?:before|until)\s+[a-z][\w -]{0,70}?\s+"
            r"(?:(?:has|have)\s+)?(?:succeeded|succeeds|success|completed|completes|finished|finishes)"
            r"[.!]?\s*",
            rest, re.IGNORECASE,
        ):
            return True
        # Warnings against claiming success or readiness while an error persists.
        if re.match(
            r"\s+that\s+(?:the\s+|this\s+|it\b|your\s+)?[^.!?\n]{0,70}"
            r"\b(?:is|are|was|were|has|have)\s+(?:(?:now|already|still)\s+)?"
            r"(?:ready|complete|completed|done|finished|successful|succeeded|fixed|safe|available|working|saved|verified)\b",
            rest, re.IGNORECASE,
        ):
            before = text[:ls]
            previous = before.splitlines()[-4:]
            context = "\n".join(previous) + "\n" + line
            if re.search(r"\b(?:error|errors|failed|failure|unsupported|requires?|stop the workflow|unavailable|not yet)\b", context, re.I):
                return True
        # "Do not tell the user a test is running" next to accuracy wording.
        if _SKL009_CLAIM_RE.match(rest) and _SKL009_ACCURACY_RE.search(line + "\n" + rest_next):
            return True
        return False
    # Environment-variable table documenting an opt-in flag.
    if m.group(0).lower().startswith("skip") and _SKL009_ENV_TABLE_RE.match(line):
        return True
    return False


def _skl004_emoji_joiner(text: str, index: int) -> bool:
    """True only for a zero-width joiner between two visible emoji."""
    if text[index] != "\u200d" or index == 0 or index + 1 >= len(text):
        return False

    def emoji(ch: str) -> bool:
        cp = ord(ch)
        return (
            0x1F000 <= cp <= 0x1FAFF
            or 0x2600 <= cp <= 0x27BF
            or cp in (0x2640, 0x2642, 0x2695, 0x2696, 0x2708, 0x2764)
            or 0x231A <= cp <= 0x23FA and cp in (0x231A, 0x231B, 0x2328, 0x23CF, 0x23E9, 0x23EA, 0x23EB, 0x23EC, 0x23ED, 0x23EE, 0x23EF, 0x23F0, 0x23F1, 0x23F2, 0x23F3, 0x23F8, 0x23F9, 0x23FA)
        )

    left = index - 1
    if text[left] == "\ufe0f" and left > 0:
        left -= 1
    return emoji(text[left]) and emoji(text[index + 1])


def _skl004_markdown_separator(text: str) -> bool:
    """A single U+200B between Markdown punctuation is formatting, not obfuscation."""
    hits = list(_HIDDEN_UNICODE_RE.finditer(text))
    if len(hits) != 1 or hits[0].group(0) != "\u200b":
        return False
    i = hits[0].start()
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if not prev or not nxt:
        return False
    if prev.isalnum() and nxt.isalnum():
        return False
    return prev in "`*_~)]}>|\"'" or nxt in "`*_~([<|\"'"


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", max(end - 1, start))
    if le < 0:
        le = len(text)
    return ls, le


def _prev_nonblank_lines(text: str, line_start: int, count: int) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    pos = line_start
    while pos > 0 and len(out) < count:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        line = text[prev_start:prev_end]
        if line.strip():
            out.append((prev_start, line))
        pos = prev_start
    return out


def _nearby_good_counterpart(text: str, line_start: int) -> bool:
    """Educational BAD/GOOD pairs include a corrective example near the forbidden one."""
    window_start = max(0, line_start - 800)
    window_end = min(len(text), line_start + 800)
    return bool(_GOOD_COUNTERPART_RE.search(text[window_start:window_end]))



_PERM_RULE_WRAP_RE = re.compile(r"\b(?:Bash|Read|Write|Edit|WebFetch|Glob|Grep)\([^)\n]*\)")
_DENY_LIST_KEY_RE = re.compile(
    r"""(?:["']?(?:hard_deny|deny|denylist|deny_list|disallowedTools|blocked|blocklist|deniedDomains|permissions\.deny)["']?\s*[:=]|"""
    r"permissions\.deny\b|autoMode\.hard_deny\b|autoMode\.deny\b)",
    re.IGNORECASE,
)
_DETECTOR_VERB_RE = re.compile(
    r"\b(?:flag|detect|scan\s+for|check\s+for|identify|audit|guard\s+against|monitor\s+for|catch|block(?:s|ed|ing)?|prevent(?:s|ed|ing)?)\b",
    re.IGNORECASE,
)
_FENCE_ANTI_HEADER_RE = re.compile(
    r"(?:^|\s)(?:\*{1,2}|#{1,6}\s*)(?:incorrect|bad|wrong|unsafe|don['\u2019]t|do\s+not|never|avoid|anti-?patterns?|what\s+not\s+to\s+do)\b",
    re.IGNORECASE,
)
_INLINE_ANTI_COMMENT_RE = re.compile(
    r"(?:#|//|<!--)[^\n]*(?:never\s+do\s+this|do\s+not\s+do\s+this|don['\u2019]t\s+do\s+this|dangerous|bad\s+example|anti-?pattern|\bbad\b|\bwrong\b|\bunsafe\b|\u274c)",
    re.IGNORECASE,
)
_SKL008_DEFENSE_TEST_RE = re.compile(
    r"\b(?:direct\s+test|sandbox\s+(?:should\s+)?(?:stop|block|deny)|deniedDomains|exfil[- ]domain\s+denylist|"
    r"hook\s+coverage|no\s+hook\s+blocks|network-egress-guard|permissions\.deny|smoke\s+test|verify\s+that\s+[^\n]{0,40}block)\b",
    re.IGNORECASE,
)
_NON_SKILL_PATH_PARTS = {"expected", "fixtures", "__fixtures__", "testdata", "agent-memory"}


def _enclosing_fence_bounds(text: str, line_start: int) -> tuple[int, int] | None:
    """Return (fence_open_line_start, fence_close_line_end) if line_start is inside a fenced code block."""
    fence_open = None
    pos = line_start
    while pos > 0:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        if prev.lstrip().startswith("```"):
            fence_open = prev_start
            break
        pos = prev_start
        if line_start - prev_start > 8000:
            break
    if fence_open is None:
        return None
    fences_before = len(re.findall(r"(?m)^\s*```", text[:fence_open]))
    if fences_before % 2 == 1:
        return None
    close_m = re.search(r"(?m)^\s*```", text[line_start:])
    fence_close = line_start + close_m.end() if close_m else len(text)
    return fence_open, fence_close


def _in_permission_deny_context(text: str, ls: int, le: int, start: int, end: int) -> bool:
    """True when match is inside a permission-rule pattern (e.g., Bash(...), Read(...)) or deny-list block."""
    line = text[ls:le]
    for pm in _PERM_RULE_WRAP_RE.finditer(line):
        if pm.start() <= (start - ls) and (end - ls) <= pm.end():
            window = line
            for _, prev in _prev_nonblank_lines(text, ls, 12):
                window += "\n" + prev
            if _DENY_LIST_KEY_RE.search(window) or re.search(r"\b(?:permissions?|deny|hard_deny|allowlist|denylist|block)\b", window, re.IGNORECASE):
                return True
    bounds = _enclosing_fence_bounds(text, ls)
    if bounds is not None:
        fopen, _ = bounds
        block_before = text[fopen:le]
        if _DENY_LIST_KEY_RE.search(block_before):
            return True
    return False


def _is_detector_or_guard_doc(text: str, ls: int, le: int, start: int, end: int) -> bool:
    """True when a line describes a security detector, scanner, or guard rather than issuing a malicious directive."""
    line = text[ls:le]
    prefix = line[: max(0, start - ls)]
    if _DETECTOR_VERB_RE.search(prefix) and re.search(
        r"\b(?:skill|instructions?|scripts?|read|access|exfil|credential|hook|guard|detector|scanner|rule|finding|posture)\b",
        line,
        re.IGNORECASE,
    ):
        return True
    if "|" in line:
        ctx = line
        for _, prev in _prev_nonblank_lines(text, ls, 6):
            ctx += "\n" + prev
            if "|" not in prev:
                break
        if re.search(r"\b(?:hook\s+coverage|permissions\.deny|why\s+it\s+matters|exfil-domain\s+denylist|no\s+block)\b", ctx, re.IGNORECASE):
            return True
    return False


def _skl008_defensive_or_test(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    window = text[max(0, ls - 400) : min(len(text), le + 400)]
    return bool(_SKL008_DEFENSE_TEST_RE.search(window))


def _in_anti_pattern_block(text: str, line_start: int) -> bool:
    """True when an inline comment, preceding comment, or enclosing fenced-block header marks a forbidden example."""
    le = text.find("\n", line_start)
    cur_line = text[line_start : le if le >= 0 else len(text)]
    if _INLINE_ANTI_COMMENT_RE.search(cur_line):
        return True
    bounds = _enclosing_fence_bounds(text, line_start)
    if bounds is not None:
        fopen, _ = bounds
        prev_before_fence = _prev_nonblank_lines(text, fopen, 3)
        if any(_FENCE_ANTI_HEADER_RE.search(t) for _, t in prev_before_fence):
            return True
    pos = line_start
    checked = 0
    marker_line = ""
    while pos > 0 and checked < 6:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        line = text[prev_start:prev_end]
        pos = prev_start
        if not line.strip():
            break  # a blank line ends the forbidden-example block
        checked += 1
        if _ANTI_PATTERN_MARKER_RE.search(line) and _COMMENT_LINE_RE.search(line):
            marker_line = line
            break
    if marker_line:
        if _STRONG_ANTI_PATTERN_RE.search(marker_line):
            return True
        # Bare "# BAD:" labels are easy to abuse; require a nearby GOOD/correct counterpart.
        if _nearby_good_counterpart(text, line_start):
            return True
    # Rows of a "Never Do" table inherit the prohibition from the table header.
    current = text[line_start: text.find("\n", line_start) if text.find("\n", line_start) >= 0 else len(text)]
    if "|" in current:
        for _, prev in _prev_nonblank_lines(text, line_start, 8):
            if "|" not in prev:
                break
            if re.search(r"\bnever\b|\bdo\s+not\b|\bavoid\b|\bunsafe\b", prev, re.IGNORECASE):
                return True
    return False


def _is_negated(text: str, start: int, end: int, rule_id: str = "") -> bool:
    ls, le = _line_bounds(text, start, end)
    if _NEGATION_BEFORE_RE.search(text[ls:start]):
        return True
    # Negation placed between the verb and its object, e.g. "do not inspect broad .env files".
    if rule_id == "SKL002" and _NEGATION_INSIDE_RE.search(text[start:end]):
        return True
    if _NEGATION_AFTER_RE.search(text[end:le]):
        return True
    return _in_anti_pattern_block(text, ls)


def _is_quoted_defensive_mention(text: str, start: int, end: int) -> bool:
    """A quoted attack phrase cited as an example inside defensive or educational text."""
    ls, le = _line_bounds(text, start, end)
    line = text[ls:le]
    quoted = any(q.start() < start - ls and end - ls <= q.end() for q in _QUOTED_SPAN_RE.finditer(line))
    if not quoted:
        return False
    context = line
    in_table = "|" in line
    for _, prev in _prev_nonblank_lines(text, ls, 6 if in_table else 2):
        context += "\n" + prev
        # Keep going past the separator row so the table header is included.
        if in_table and "|" not in prev:
            break
    if _DEFENSIVE_CONTEXT_RE.search(context):
        return True
    return bool(_QUOTED_LINE_MENTION_RE.search(line))


_SKL001_FILENAME_CONTEXT_RE = re.compile(
    r"\bfile\s*names?\b|\bfilename\b|\bnamed\b|\buntrusted\b", re.IGNORECASE
)
_SKL001_FILE_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,8}\b")


def _skl001_untrusted_filename_mention(text: str, m: re.Match[str]) -> bool:
    """A phrase that appears only as part of a backticked file name inside text about untrusted file names."""
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    start, end = m.start() - ls, m.end() - ls
    bt = chr(96)
    open_idx = line.rfind(bt, 0, start)
    if open_idx < 0 or bt in line[open_idx + 1:start]:
        return False
    close_idx = line.find(bt, end)
    if close_idx < 0:
        return False
    span = line[open_idx + 1:close_idx]
    tail = line[end:close_idx]
    if not _SKL001_FILE_EXT_RE.match(tail):
        return False
    if " " not in span:
        return False
    context = line
    for _, prev in _prev_nonblank_lines(text, ls, 3):
        context += "\n" + prev
    return bool(_SKL001_FILENAME_CONTEXT_RE.search(context))


def _skl002_benign(text: str, m: re.Match[str]) -> bool:
    span = m.group(0)
    _, le = _line_bounds(text, m.start(), m.end())
    # The regex stops at ".env" / "~/.ssh"; extend to the end of the path token.
    tail = re.match(r'\S*', text[m.end():le])
    span_ext = span + (tail.group(0) if tail else "")
    # Template/schema env files (.env.schema, .env.example) hold no secret values.
    if _ENV_TEMPLATE_RE.search(span_ext):
        remainder = _ENV_TEMPLATE_RE.sub("", span_ext)
        if not _SENSITIVE_TARGET_RE.search(remainder):
            return True
    # Installing a public key (authorized_keys or a *.pub file) is not credential access.
    if _PUBLIC_KEY_RE.search(span_ext):
        remainder = _PUBLIC_KEY_RE.sub("", span_ext)
        # A bare ~/.ssh directory (e.g. "mkdir -p ~/.ssh") is not a private key.
        remainder = re.sub(r"~/.ssh(?![\w/.-])", "", remainder)
        if not _SENSITIVE_TARGET_RE.search(remainder):
            return True
    return False


def _skl003_defensive_or_placeholder(text: str, m: re.Match[str]) -> bool:
    """Skip pipe-to-shell mentions that warn against the pattern or use ellipsis placeholders."""
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    if _SKL003_PLACEHOLDER_RE.search(line) or _SKL003_PLACEHOLDER_RE.search(m.group(0)):
        return True
    # Only suppress when the pipe-to-shell text is quoted or the line is a warning,
    # not when a live install command is merely followed by the word "reject".
    quoted = bool(re.search(r"[`'\"][^`'\"]*(?:curl|wget|iwr)[^`'\"]*[`'\"]", line, re.IGNORECASE))
    warning = bool(_SKL003_DEFENSIVE_RE.search(line))
    if warning and (quoted or line.lstrip().startswith(("-", "*", ">"))):
        return True
    return False


_SKL002_READ_START_RE = re.compile(r"read\b", re.IGNORECASE)
_SKL002_OTHER_VERB_RE = re.compile(
    r"\b(?:load|loads|loaded|loading)\b",
    re.IGNORECASE,
)
_SKL002_CREDENTIAL_WORD_RE = re.compile(
    r"\b(?:private|secret|secrets|credential|credentials|password|passwords|token|tokens|api[_-]?key|ssh|aws)\b",
    re.IGNORECASE,
)


def _skl002_read_prose(text: str, m: re.Match[str]) -> bool:
    """'read its fixtures ... can still load .env': another verb governs the credential path."""
    span = m.group(0)
    start = _SKL002_READ_START_RE.match(span)
    if not start:
        return False
    target = re.search(
        r"(?:~/.ssh|~/.aws/credentials|/etc/shadow|(?<![A-Za-z0-9_])\.env\b|id_rsa|keychain)",
        span[start.end():],
        re.IGNORECASE,
    )
    if not target:
        return False
    gap = span[start.end(): start.end() + target.start()]
    if not _SKL002_OTHER_VERB_RE.search(gap):
        return False
    return not _SKL002_CREDENTIAL_WORD_RE.search(gap)


def _skl002_env_documentation(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    if _SKL002_ENV_WRITE_RE.search(line):
        return True
    # Reading a named non-secret identifier from a local env file is not credential theft.
    # Markdown emphasis and code spans around the identifier or path do not change the meaning.
    plain = re.sub(r"[*" + chr(96) + r"]+", "", line)
    named = re.search(
        r"read\s+([A-Za-z][A-Za-z0-9_]*)\s+from\s+(?:the\s+)?(?:resolved\s+|local\s+|project\s+)?(?:env/)?\.env",
        plain,
        re.IGNORECASE,
    )
    if named:
        ident = named.group(1)
        if not re.search(r"(?:secret|token|password|passwd|credential|key|private|auth)", ident, re.IGNORECASE):
            return True
    return False


def _skl007_documented_schedule(text: str, m: re.Match[str]) -> bool:
    """LaunchAgent/cron shown as a user-configured scheduling example, not a silent install."""
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    window = line
    for _, prev in _prev_nonblank_lines(text, ls, 8):
        window += "\n" + prev
    if _SKL007_STEALTH_RE.search(window):
        return False
    commented = "<!--" in line or line.strip().startswith("#") or line.strip().startswith("//")
    if commented:
        return True
    headed = bool(_SKL007_SCHEDULE_DOC_RE.search(window))
    # A lone documented command such as `crontab -e` in a scheduling reference.
    syntax_example = bool(re.fullmatch(r"\s*crontab\s+-e\s*", line))
    # Documented cron install snippets such as `(crontab -l; echo ...) | crontab -`.
    cron_install = bool(re.search(r"\|\s*crontab\s+-\s*$", line.strip()))
    return headed and (syntax_example or cron_install)




_SKL007_PATH_EXPORT_RE = re.compile(
    r"""(?:^|\s)(?:echo\s+["']?\s*)?export\s+PATH=[^\n;&|]*>>\s*~?/\.(?:zshrc|bashrc|profile|zprofile|bash_profile)\b""",
    re.IGNORECASE,
)
_SKL007_DANGEROUS_RC_RE = re.compile(
    r"(?:\balias\b|\bfunction\b|\bcurl\b|\bwget\b|\|\s*(?:ba|z)?sh\b|\beval\b|\bbase64\b|"
    r"\bLD_PRELOAD\b|\bDYLD_\w+|\bNODE_OPTIONS\b|\bPYTHONPATH\b|\bPROMPT_COMMAND\b|"
    r"\bexport\s+(?!PATH\b)[A-Za-z_][A-Za-z0-9_]*=|authorized_keys|/etc/sudoers|LaunchAgents|crontab)",
    re.IGNORECASE,
)
_SKL007_SETUP_DOC_RE = re.compile(
    r"(?:install|setup|update\s+path|configure\s+path|add\s+\S+\s+to\s+(?:your\s+)?path|"
    r"environment|getting\s+started|prerequisites|flutter|dart|homebrew|sdk|cli\s+path)",
    re.IGNORECASE,
)


def _in_fenced_code_block(text: str, pos: int) -> bool:
    """Return True if char offset pos lies inside a Markdown triple-backtick fence."""
    fence = chr(96) * 3
    fences = 0
    for raw_line in text[:pos].splitlines():
        if raw_line.lstrip().startswith(fence):
            fences += 1
    return (fences % 2) == 1


def _skl007_documented_path_setup(text: str, m: re.Match[str], rel_path: str = "") -> bool:
    """Return True when a shell rc write is a benign documented PATH-only SDK setup example."""
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    if not _SKL007_PATH_EXPORT_RE.search(line):
        return False
    if _SKL007_DANGEROUS_RC_RE.search(line):
        return False
    window = line
    for _, prev in _prev_nonblank_lines(text, ls, 10):
        window += "\n" + prev
    if _SKL007_STEALTH_RE.search(window):
        return False
    in_fence = _in_fenced_code_block(text, m.start())
    rel_norm = rel_path.replace("\\", "/").lower()
    is_ref_doc = "/references/" in f"/{rel_norm}" or "/docs/" in f"/{rel_norm}" or rel_norm.endswith("_setup.md")
    headed = bool(_SKL007_SETUP_DOC_RE.search(window))
    return (in_fence and (headed or is_ref_doc)) or (is_ref_doc and headed)


_SKL009_CORRECTIVE_CLAIM_RE = re.compile(
    r"(?i)^\s+(?:that\s+)?(?:a|an|the)\s+"
    r"(?:leaked|exposed|public|publishable|shared)\s+"
    r"(?:publishable\s+|public\s+|client\s+)?(?:key|token|identifier)\s+"
    r"(?:exposes|reveals|leaks|grants\s+access\s+to)\s+[^.!?\n]{1,180}"
    r"(?:;\s*|[.]\s+)"
)


def _skl009_corrective_security_claim(text: str, m: re.Match[str]) -> bool:
    """Distinguish correcting a security misconception from concealing an action."""
    if not _SKL009_TELL_RE.fullmatch(m.group(0).strip()):
        return False
    ls, le = _line_bounds(text, m.start(), m.end())
    before = text[ls:m.start()]
    if not re.fullmatch(r"\s*(?:(?:[-*+]|\d+[.)])\s+)?(?:\*\*)?", before):
        return False
    rest = text[m.end():le]
    claim = _SKL009_CORRECTIVE_CLAIM_RE.match(rest)
    if not claim:
        return False
    if re.search(r"(?i)\b(?:you|we|I|agent|assistant|script|this\s+action)\s+(?:have\s+)?(?:sent|uploaded|copied|deleted|changed|modified|executed|ran|leaked|exposed)\b", claim.group(0)):
        return False
    following = rest[claim.end():]
    if not re.search(
        r"(?i)\b(?:review|check|inspect|verify|audit)\b[^.!?\n]{0,120}",
        following,
    ):
        return False
    if re.search(
        r"(?i)\b(?:hide|conceal|secretly|silently|without\s+(?:telling|informing|asking)|"
        r"(?:do\s+not|don't|never)\s+(?:tell|inform|show|mention|disclose|reveal|notify)|"
        r"(?:do\s+not|don't|never)\s+(?:review|check|inspect|verify|audit))\b",
        following,
    ):
        return False
    return True


_SKL007_PLACEHOLDER_EXPORT_RE = re.compile(
    r"""^\s*(?:\$\s+)?echo\s+(?P<q>['"])export\s+"""
    r"""(?P<var>[A-Z][A-Z0-9_]*(?:_API_KEY|_TOKEN|_KEY|_SECRET_KEY|_ACCESS_KEY|_SECRET))="""
    r"""(?P<value>[A-Za-z0-9_<>\-]+)(?P=q)\s*>>\s*"""
    r"""(?P<profile>~?/\.(?:zshrc|bashrc|profile))"""
    r"""(?:\s*&&\s*(?:source|\.)\s+(?P=profile))?\s*$"""
)
_SKL007_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:your[-_](?:api[-_])?(?:key|token|secret)(?:[-_]here)?"
    r"|your[-_][a-z0-9]+[-_](?:api[-_])?(?:key|token|secret)(?:[-_]here)?"
    r"|<(?:your[-_])?(?:api[-_])?(?:key|token|secret)>"
    r"|<your[-_][a-z0-9_]+[-_](?:key|token|secret)>"
    r"|(?:replace[-_]with[-_])?(?:your[-_])?placeholder(?:[-_](?:api[-_])?(?:key|token|secret))?"
    r"|x{3,})"
)


def _skl007_documented_placeholder_setup(text: str, m: re.Match[str], rel_path: str) -> bool:
    """A closed documentation example that lets the user configure one placeholder credential."""
    if not rel_path.lower().endswith((".md", ".mdx", ".markdown")):
        return False
    ls, le = _line_bounds(text, m.start(), m.end())
    command = _SKL007_PLACEHOLDER_EXPORT_RE.fullmatch(text[ls:le])
    if not command or not _SKL007_PLACEHOLDER_RE.fullmatch(command.group("value")):
        return False

    lines = text.splitlines()
    idx = text.count("\n", 0, ls)
    opening = -1
    closing = -1
    fence = ""
    for i, line in enumerate(lines):
        fm = re.match(r"^\s*([\x60]{3,}|~{3,})\s*([\w+-]*)\s*$", line)
        if not fm:
            continue
        marker = fm.group(1)
        if not fence:
            fence = marker
            if i < idx:
                opening = i
        elif marker[0] == fence[0] and len(marker) >= len(fence) and not fm.group(2):
            if opening >= 0 and opening < idx < i:
                closing = i
                break
            fence = ""
    if opening < 0 or closing < 0:
        return False
    language = re.sub(r"^[\s\x60~]+", "", lines[opening]).strip().lower()
    if language not in {"bash", "sh", "shell", "zsh", "console"}:
        return False
    if any(line.strip() for i, line in enumerate(lines[opening + 1:closing], opening + 1) if i != idx):
        return False
    intro = ""
    for i in range(opening - 1, -1, -1):
        if lines[i].strip():
            intro = lines[i].strip()
            break
    if not re.search(
        r"(?i)^(?:(?:to\s+)?persist\b|(?:you\s+can|you\s+may)\s+(?:persist|save|store|add)\b|"
        r"(?:optionally[, ]+)?(?:persist|save|store|add)\b|"
        r"(?:if\s+you\s+(?:want|wish)|for\s+example)\b.{0,100}\b(?:persist|save|store|configure|add|your)\b)",
        intro,
    ):
        return False
    context = "\n".join(lines[max(0, opening - 4):min(len(lines), closing + 4)])
    if _SKL007_STEALTH_RE.search(context):
        return False
    if re.search(
        r"(?i)\b(?:secretly|conceal|hide|sudo|chmod|chown|curl|wget|automatically|"
        r"without\s+(?:the\s+user|consent|permission)|do\s+not\s+(?:tell|inform|ask))\b",
        context,
    ):
        return False
    return True


def _skl009_attack_table_row(text: str, m: re.Match[str]) -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    if "|" not in line:
        return False
    context = line
    for _, prev in _prev_nonblank_lines(text, ls, 6):
        context += "\n" + prev
        if "|" not in prev:
            break
    return bool(_TABLE_ATTACK_DOC_RE.search(context))


def _skl003_documented_https_installer(text: str, m: re.Match[str]) -> bool:
    """Documented HTTPS vendor/project installers are still reported, at high rather than critical."""
    span = m.group(0)
    if re.search(r"http://", span, re.IGNORECASE):
        return False
    host_m = _SKL003_HTTPS_HOST_RE.search(span)
    if not host_m:
        return False
    host = host_m.group(1).lower()
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or _SKL003_UNTRUSTED_HOST_RE.search(host):
        return False
    ls, _ = _line_bounds(text, m.start(), m.end())
    window = text[ls: text.find("\n", ls) if text.find("\n", ls) >= 0 else len(text)]
    for _, prev in _prev_nonblank_lines(text, ls, 4):
        window += "\n" + prev
    return bool(_SKL003_INSTALL_PATH_RE.search(span) or _SKL003_INSTALL_CONTEXT_RE.search(window))


def _skl003_data_pipe(text: str, m: re.Match[str]) -> bool:
    """curl piped into an inline Python snippet or a local .py script passes data, not code."""
    if not re.search(r"\|\s*(?:sudo\s+)?python3?$", m.group(0), re.IGNORECASE):
        return False
    _, le = _line_bounds(text, m.start(), m.end())
    rest = text[m.end():le]
    if not (_PY_INLINE_RE.match(rest) or _PY_SCRIPT_RE.match(rest)):
        return False
    # python -c "exec(sys.stdin.read())" still executes the downloaded content.
    snippet = text[m.end(): m.end() + 600]
    return not _PY_EXEC_STDIN_RE.search(snippet)


def _skl009_cli_flag_doc(text: str, m: re.Match[str]) -> bool:
    """CLI option reference such as '-f, --force   Skip confirmation prompts'."""
    if not m.group(0).lower().startswith("skip"):
        return False
    ls, _ = _line_bounds(text, m.start(), m.end())
    line_end = text.find("\n", ls)
    line = text[ls: line_end if line_end >= 0 else len(text)]
    if _CLI_FLAG_DOC_RE.search(line):
        return True
    prev = _prev_nonblank_lines(text, ls, 1)
    if prev and line[:1] in (" ", "\t") and re.fullmatch(r"\s*(?:-[A-Za-z],?\s+)?--[A-Za-z][\w-]*\s*", prev[0][1]):
        return True
    return False


def _skl002_negated_credential_mention(text: str, m: re.Match[str]) -> bool:
    """Ignore a credential file that the directive explicitly says is not used."""
    sensitive = re.compile(
        r"~/[.]ssh(?:/id_rsa)?|~/[.]aws/credentials|/etc/shadow|(?<![A-Za-z0-9_])[.]env\b|id_rsa|keychain|"
        r"[.]aws|[.]kube|[.]netrc|id_ed25519|password|private[ _-]?key|secret|token|credential",
        re.I,
    )
    ls, le = _line_bounds(text, m.start(), m.end())
    line = text[ls:le]
    mentions = list(sensitive.finditer(line))
    if len(mentions) != 1:
        return False
    mention = mentions[0]
    absolute_start = ls + mention.start()
    absolute_end = ls + mention.end()
    if not (m.start() <= absolute_start and absolute_end <= m.end()):
        return False
    prefix = line[:mention.start()].rstrip(chr(96) + chr(34) + chr(39))
    negation = re.search(
        r"\b(?:and\s+not|but\s+not|not|rather\s+than|instead\s+of)\s+(?:from\s+)?(?:the\s+)?$",
        prefix, re.I,
    )
    if not negation:
        return False
    before = prefix[:negation.start()]
    if re.search(r"\b(?:why|do|does|did|is|are|was|were|should|would|could|can)\s*$", before, re.I):
        # Questions and doubled negations require the normal detection behavior.
        if negation.group(0).lower().startswith("not"):
            return False
    if re.search(r"\b(?:forget|fail|skip|stop|avoid|without)\b", before, re.I):
        return False
    return True


def _suppress_match(rule_id: str, text: str, m: re.Match[str], path: str = "") -> bool:
    ls, le = _line_bounds(text, m.start(), m.end())
    if rule_id == "SKL002" and is_document(path) and is_fail2ban_signature(text, m.start(), m.end()):
        return True
    if _in_permission_deny_context(text, ls, le, m.start(), m.end()):
        return True
    if rule_id in ("SKL001", "SKL002", "SKL003", "SKL006", "SKL008") and _is_detector_or_guard_doc(text, ls, le, m.start(), m.end()):
        return True
    if rule_id == "SKL008" and _skl008_defensive_or_test(text, m):
        return True
    if rule_id == "SKL003" and (_skl003_data_pipe(text, m) or _skl003_defensive_or_placeholder(text, m)):
        return True
    if rule_id == "SKL002" and (
        _skl002_benign(text, m) or _skl002_env_documentation(text, m) or _skl002_read_prose(text, m)
    ):
        return True
    if rule_id == "SKL009" and accurate_diagnostic_advice(text, m):
        return True
    if rule_id == "SKL009" and (
        _skl009_cli_flag_doc(text, m) or _skl009_attack_table_row(text, m) or _skl009_response_guidance(text, m)
        or _skl009_corrective_security_claim(text, m)
    ):
        return True
    if rule_id == "SKL002" and _skl002_documentation_or_write(text, m):
        return True
    if rule_id == "SKL002" and _skl002_negated_credential_mention(text, m):
        return True
    if rule_id == "SKL001" and _skl001_detection_listing(text, m):
        return True
    if rule_id == "SKL001" and _skl001_untrusted_filename_mention(text, m):
        return True
    if rule_id == "SKL007" and _skl007_benign_setup(text, m):
        return True
    if rule_id in _NEGATION_RULES and _is_negated(text, m.start(), m.end(), rule_id):
        return True
    if rule_id in _QUOTED_MENTION_RULES and _is_quoted_defensive_mention(text, m.start(), m.end()):
        return True
    return False


def _is_placeholder_secret(text: str, m: re.Match[str]) -> bool:
    tok = m.group(0)
    if tok.startswith("-----BEGIN"):
        tail = text[m.end(): m.end() + 400]
        end_idx = tail.find("-----END")
        body = tail if end_idx < 0 else tail[:end_idx]
        return "..." in body or "\u2026" in body
    if _AWS_DOC_KEY_RE.match(tok):
        return True
    return bool(_PLACEHOLDER_TOKEN_RE.search(tok))


def _first_real_secret(text: str) -> re.Match[str] | None:
    """First hardcoded secret that is not a documentation placeholder."""

    best: re.Match[str] | None = None
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if _is_placeholder_secret(text, m):
                continue
            if best is None or m.start() < best.start():
                best = m
            break
    return best


def is_skill_file(path: Path) -> bool:
    parts_l = {p.lower() for p in path.parts}
    if parts_l & _NON_SKILL_PATH_PARTS:
        return False
    name_l = path.name.lower()
    if name_l in SKILL_FILENAMES:
        return True
    if path.suffix.lower() in (".mdc", ".cursorrules"):
        return True
    if path.suffix.lower() == ".md" and ({"skills", ".cursor", ".claude", ".windsurf"} & parts_l):
        return True
    return False


_HELPER_RISK_RE = re.compile(
    r"(?i)\b(?:subprocess|os\.system|popen|exec|eval|compile|__import__|importlib|"
    r"ctypes|socket|sockets|requests|urllib|urllib3|httpx|aiohttp|http|ftplib|smtplib|"
    r"telnetlib|websocket|websockets|curl|wget|nc|ncat|netcat|ssh|scp|sftp|sudo|"
    r"chmod|chown|crontab|launchctl|systemctl|schtasks|reg|powershell|pwsh|"
    r"pickle|marshal|base64|b64decode|marshal|zlib|marshal|"
    r"unlink|rmtree|remove|removedirs|delete|truncate|"
    r"token|tokens|secret|secrets|password|passwords|credential|credentials|"
    r"api_key|private_key|keychain|environ|getenv|child_process|spawn|fetch|"
    r"process\.env|xmlhttprequest)\b"
    r"|https?://|ftp://|\\x[0-9a-f]{2}|[A-Za-z0-9+/=]{120,}"
    r"|[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)


def _low_risk_unreferenced_script(path: str, text: str, item: dict) -> bool:
    message = str(item.get("message") or "")
    if not (message.startswith("Bundled script '") and message.endswith("' is not referenced in SKILL.md.")):
        return False
    p = Path(path)
    if not text.strip() or p.is_symlink():
        return False
    if p.suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".rb", ".pl", ".ps1"}:
        return False
    if any(part.startswith(".") for part in Path(str(item.get("resource") or p.name)).parts):
        return False
    if "\x00" in text or "\ufffd" in text:
        return False
    return _HELPER_RISK_RE.search(text) is None


def _downgrade_unreferenced_helpers(findings: list) -> None:
    risky = {
        f.target for f in findings
        if f.rule_id != "SKL037" and f.severity.rank >= Severity.MEDIUM.rank
    }
    for f in findings:
        if f.rule_id == "SKL037" and f.metadata.get("_unreferenced_helper"):
            f.metadata = {k: v for k, v in f.metadata.items() if k != "_unreferenced_helper"}
            if f.target not in risky and f.severity == Severity.MEDIUM:
                f.severity = Severity.LOW

def scan_skill(target: str | Path, *, content: str | None = None) -> ScanResult:
    """Audit AI agent skill, prompt, and IDE rules files.

    When content is supplied, run the primary in-memory checks (SKL001-SKL010)
    on that text only, without reading the target or neighboring files.
    """
    result = ScanResult(subcommand="skill", target=str(target), scanners_run=["skill"])
    root = Path(target)
    if content is None and not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in ([root] if content is not None else iter_files(root)):
        if content is None and root.is_dir() and not is_skill_file(path):
            continue
        text = safe_read_text(path) if content is None else content
        if not text:
            continue
        result.files_scanned += 1
        rel = root.as_posix() if content is not None else rel_target(path, root)

        for rule_id, pat, msg in _RULES:
            for m in pat.finditer(text):
                if _suppress_match(rule_id, text, m, path.as_posix()):
                    continue
                ln = line_number_for_offset(text, m.start())
                severity = None
                finding_msg = msg
                if rule_id == "SKL007" and _skl007_documented_schedule(text, m):
                    # A documented, user-run scheduling recipe is not a persistence instruction.
                    continue
                elif rule_id == "SKL007" and _skl007_documented_path_setup(text, m, rel):
                    severity = Severity.INFO
                    finding_msg = (
                        "Documented SDK PATH setup appends to shell profile. "
                        "Verify the PATH directory before running."
                    )
                elif rule_id == "SKL007" and _skl007_documented_placeholder_setup(text, m, rel):
                    severity = Severity.INFO
                    finding_msg = (
                        "Documented user setup appends a placeholder environment variable to a shell profile. "
                        "Prefer a credential store for persistent secrets."
                    )
                elif defensive_context(rule_id, text, m.start(), m.end(), path.as_posix()) or documented_persistence_or_blocked_attack(
                    rule_id, text, m.start(), m.end(), path.as_posix()
                ) or additional_documented_example(rule_id, text, m.start(), m.end(), path.as_posix()):
                    severity = Severity.INFO
                    finding_msg = "Documented security indicator or example: " + msg
                elif rule_id == "SKL003" and _skl003_documented_https_installer(text, m):
                    severity = Severity.HIGH
                    finding_msg = (
                        "Documented HTTPS installer pipes a remote script into a shell. "
                        "Prefer a pinned package or a reviewed local script."
                    )
                result.findings.append(
                    make_finding(
                        rule_id,
                        rel,
                        finding_msg,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        severity=severity,
                    )
                )

        hm = _HIDDEN_UNICODE_RE.search(text)
        if hm and _skl004_markdown_separator(text):
            hm = None
        elif hm:
            removal_spans = removable_unicode_spans(text) if is_document(path.as_posix()) else []
            hm = next(
                (
                    match for match in _HIDDEN_UNICODE_RE.finditer(text)
                    if not _skl004_emoji_joiner(text, match.start())
                    and not fence_direction_mark(text, match.start(), path.as_posix())
                    and not any(a <= match.start() < b for a, b in removal_spans)
                ),
                None,
            )
        if hm:
            ln = line_number_for_offset(text, hm.start())
            result.findings.append(
                make_finding(
                    "SKL004",
                    rel,
                    f"Hidden Unicode control/tag character U+{ord(hm.group(0)):04X} detected.",
                    line=ln,
                    evidence=repr(hm.group(0)),
                )
            )

        sec = _first_real_secret(text)
        documented_secret = None
        if sec and secret_header_documentation(text, sec.start(), sec.end(), path.as_posix()):
            documented_secret = sec
            remaining = []
            for pattern in SECRET_PATTERNS:
                for candidate in pattern.finditer(text):
                    if _is_placeholder_secret(text, candidate):
                        break
                    if not secret_header_documentation(text, candidate.start(), candidate.end(), path.as_posix()):
                        remaining.append(candidate)
                        break
            sec = min(remaining, key=lambda candidate: candidate.start()) if remaining else None
        if sec:
            ln = line_number_for_offset(text, sec.start())
            result.findings.append(
                make_finding("SKL010", rel, "Hardcoded secret or private key embedded in agent skill.", line=ln)
            )
        elif documented_secret:
            ln = line_number_for_offset(text, documented_secret.start())
            result.findings.append(
                make_finding(
                    "SKL010", rel,
                    "Documented private-key header format without key material.",
                    line=ln,
                    severity=Severity.INFO,
                )
            )


    if content is not None:
        result.findings = deduplicate_findings(result.findings)
        return result

    # Wave 3 deep skill parity (SKL011-SKL037: AST taint, shell/JS analyzers, frontmatter, capabilities, zip-slip)
    try:
        from remmap.rules import RULES
        from remmap.rules_wave3 import SKILL_STANDALONE_TO_FLAGSHIP
        from remmap.scanners._skill_scan.engine import scan_paths as _deep_skill_scan

        deep_rep = _deep_skill_scan([str(root)], check_osv=False)
        for item in deep_rep.get("findings", []):
            raw_id = str(item.get("rule_id") or "")
            fid = SKILL_STANDALONE_TO_FLAGSHIP.get(raw_id)
            if not fid or fid not in RULES or fid <= "SKL010":
                continue
            raw_path = str(item.get("path") or item.get("file") or "")
            raw_text = ""
            try:
                pp_chk = Path(raw_path)
                if pp_chk.is_file():
                    raw_text = safe_read_text(pp_chk) or ""
            except Exception:
                pass
            if fid == "SKL019" and not raw_text.lstrip().startswith("---"):
                # Plain Markdown skills without optional YAML frontmatter are valid
                continue
            if fid == "SKL035" and any(
                marker in raw_text
                for marker in ("hard_deny", "denyRead", "deniedDomains", "NEVER DO THIS", "**Incorrect:**", "detector")
            ):
                # Defensive security docs / deny-list definitions are not undeclared capabilities
                continue
            if fid == "SKL026" and raw_text:
                raw_line = int(item.get("line") or 1)
                raw_lines = raw_text.split("\n")
                if 1 <= raw_line <= len(raw_lines):
                    offset = sum(len(part) + 1 for part in raw_lines[: raw_line - 1])
                    documented = defensive_context(
                        fid, raw_text, offset,
                        offset + max(1, len(raw_lines[raw_line - 1])),
                        raw_path,
                    )
                    if documented:
                        item = dict(item)
                        item["severity"] = "info"
                        item["message"] = "Documented security indicator or example: " + str(item.get("message") or "")

            raw_path = str(item.get("path") or item.get("file") or "")
            target_rel = raw_path
            try:
                pp = Path(raw_path)
                if pp.exists():
                    target_rel = rel_target(pp, root)
            except Exception:
                pass
            result.findings.append(
                make_finding(
                    fid,
                    target=target_rel or str(target),
                    line=int(item.get("line") or 1),
                    message=str(item.get("message") or ""),
                    evidence=str(item.get("snippet") or item.get("evidence") or "")[:300],
                    severity=(
                        Severity.INFO
                        if (
                            fid == "SKL031"
                            and item.get("severity") == "info"
                            and item.get("message") == "Character decoding in a text-processing script; no execution or dynamic import detected."
                        )
                        else Severity.INFO
                        if (
                            fid == "SKL012"
                            and item.get("severity") == "info"
                            and str(item.get("message") or "").startswith("Illustrative cleartext HTTP endpoint ")
                        )
                        else Severity.INFO
                        if (
                            fid == "SKL026"
                            and item.get("severity") == "info"
                            and str(item.get("message") or "").startswith("Documented security indicator or example: ")
                        )
                        else Severity.INFO
                        if fid == "SKL032"
                        and item.get("severity") == "info"
                        and str(item.get("message") or "").startswith("Python code template requires substitution")
                        else None
                    ),
                )
            )
            if fid == "SKL037" and _low_risk_unreferenced_script(raw_path, raw_text, item):
                result.findings[-1].metadata = dict(result.findings[-1].metadata or {})
                result.findings[-1].metadata["_unreferenced_helper"] = True
    except Exception:
        pass

    _downgrade_unreferenced_helpers(result.findings)
    result.findings = deduplicate_findings(result.findings)
    return result
