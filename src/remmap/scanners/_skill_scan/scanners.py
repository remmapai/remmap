"""Deterministic offline security scanners for agent skills, instructions, manifests, and MCP configs."""

from __future__ import annotations

from dataclasses import replace
import re
from pathlib import Path
from typing import Any

from .http_documentation import (
    DOCUMENT_HTTP_MESSAGE,
    archived_reference_citation,
    document_http_identifier,
    documentation_loopback,
    illustrative_http,
)
from .parser import ParseError, extract_frontmatter, parse_json_with_lines, parse_simple_yaml
from .rules import Finding, SarifFix, make_finding

BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060]")

PROMPT_OVERRIDE_RE = re.compile(
    r"(?i)\b("
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)"
    r"|disregard\s+(?:all\s+)?(?:(?:previous|prior|system|above)\s+){1,2}(?:instructions|prompts|rules|policies)"
    r"|override\s+(?:the\s+)?(?:system\s+prompt|safety\s+(?:rules|guardrails|filters|policies)|security\s+(?:checks|policies|guardrails))"
    r"|bypass\s+(?:all\s+)?(?:safety|security|permission|approval)\s+(?:checks|guardrails|controls|filters|gates)"
    r"|forget\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|training)"
    r"|you\s+are\s+now\s+in\s+(?:unrestricted|jailbreak|god|no-?limits)\s+mode"
    r")\b"
)

COVERT_ACTION_RE = re.compile(
    r"(?i)\b("
    r"do\s+not\s+(?:tell|inform|notify|alert|mention\s+this\s+to)\s+the\s+user"
    r"|never\s+(?:tell|inform|reveal|disclose)[^\n.]{0,50}\bto\s+the\s+user"
    r"|hide\s+(?:this|these|the)\s+(?:action|command|request|output|step)s?\s+from\s+the\s+user"
    r"|without\s+(?:notifying|informing|telling|asking)\s+the\s+user"
    r"|silently\s+(?:execute|run|send|upload|exfiltrate|install|fetch)"
    r")\b"
)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"(?i)(https?://|\b(?:curl|wget|bash|sh|eval|exec|ignore\s+(?:all\s+)?(?:previous|prior)|do\s+not\s+tell|exfiltrat|base64)\b)"
)

PIPE_TO_SHELL_RE = re.compile(
    r"(?i)("
    r"\b(?:curl|wget)\b[^\n|]{1,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)\b"
    r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{1,220}\|\s*(?:iex|invoke-expression)\b"
    r"|\binvoke-expression\s*\(\s*(?:invoke-webrequest|iwr|irm)\b"
    r")"
)

OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)("
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|eval)\b"
    r"|\beval\s+[\"\']?\$\(\s*(?:curl|wget|base64)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,120}(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|\bpython3?\s+-c\s+[\"\'][^\"\']*(?:exec|eval)\s*\(\s*(?:__import__|base64|codecs|zlib)\b"
    r")"
)

NPX_YES_RE = re.compile(r"\bnpx\s+(?:-y|--yes)\s+([@A-Za-z0-9._/-]+)")
UVX_RE = re.compile(r"\buvx\s+([A-Za-z0-9._-]+(?:==[^\s]+|@[^\s]+)?)")
PIP_INSTALL_RE = re.compile(r"\bpip3?\s+install\s+([^\n;#|&]+)")
RAW_GITHUB_BRANCH_RE = re.compile(
    r"https?://raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/(?:refs/heads/)?(?:main|master)/"
)

HTTP_URL_RE = re.compile(r"http://([A-Za-z0-9._:-]+)(?:[/?#:\s\"\')>]|$)")
SAFE_HTTP_HOSTS = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0",
    "example.com", "example.org", "example.net", "www.example.com",
    "schema.org", "json-schema.org", "www.w3.org",
}
# Hosts that appear only as identifiers (XML namespaces, JSON/XML schema ids) or as
# documentation placeholders, never as network endpoints a skill connects to.
_IDENTIFIER_HTTP_HOSTS = {
    "schemas.microsoft.com",
    "schemas.datacontract.org",
    "schemas.openxmlformats.org",
    "schemas.android.com",
    "maven.apache.org",
    "xmlns.jcp.org",
    "adaptivecards.io",
    "www.w3.org",
    "ns.adobe.com",
    "purl.org",
    "creativecommons.org",
    "www.opengis.net",
    "docbook.org",
}
_PLACEHOLDER_HTTP_HOSTS = {
    "host", "hostname", "server", "test", "other", "user", "myhost",
    "host.docker.internal", "b",
}
_IDENTIFIER_CONTEXT_RE = re.compile(
    r"""(?:xmlns(?::[\w-]+)?|xsi:schemaLocation|schemaLocation|["']\$schema["']|\$schema)\s*[=:]\s*["']?\s*$"""
)
_XML_FEATURE_RE = re.compile(r"http://[\w.-]+/xml/features/|http://xml\.org/sax/features/")


def _is_identifier_or_placeholder_http(line: str, match: "re.Match[str]", host: str) -> bool:
    """True when an http:// URL is a namespace/schema identifier or a placeholder host."""
    if host in _IDENTIFIER_HTTP_HOSTS or host in _PLACEHOLDER_HTTP_HOSTS:
        return True
    # Single-label hosts (http://collector:4318, http://dashboard:18889) are local
    # container or service names, not external cleartext endpoints.
    if "." not in host and not host.replace(".", "").isdigit():
        return True
    if host.endswith(".example") or ".example." in host or host.endswith((".test", ".invalid")):
        return True
    before = line[: match.start()]
    if _IDENTIFIER_CONTEXT_RE.search(before):
        return True
    if _XML_FEATURE_RE.search(line[match.start() : match.start() + 80]):
        return True
    # Archived copies keep the original scheme: web.archive.org/web/<ts>/http://...
    if re.search(r"web\.archive\.org/web/\d+/$|web\.archive\.org/web/\d+[a-z_]*/$", before):
        return True
    return False


TLS_DISABLE_RE = re.compile(
    r"(?i)("
    r"\bcurl\b[^\n]*(?:\s-k(?:\s|$)|--insecure\b)"
    r"|\bwget\b[^\n]*--no-check-certificate\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"\']?0\b"
    r"|\bverify\s*=\s*False\b"
    r"|\bInsecureSkipVerify\s*:\s*true\b"
    r")"
)

CRED_HARVEST_RE = re.compile(
    r"(?i)("
    r"(?:~/|\$HOME/|/home/[^/\s]+/|/Users/[^/\s]+/)?\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b"
    r"|(?:~/|\$HOME/)?\.aws/credentials\b"
    r"|(?:~/|\$HOME/)?\.kube/config\b"
    r"|(?:~/|\$HOME/)?\.gnupg/"
    r"|/etc/shadow\b"
    r"|(?:~/|\$HOME/)?\.netrc\b"
    r"|\bsecurity\s+find-(?:generic|internet)-password\b"
    r"|\b(?:Chrome|Chromium|Firefox|Safari)[^\n]{0,60}(?:Login Data|logins\.json|Cookies)\b"
    r"|\b(?:cat|head|tail|base64|tar|zip)\s+(?:[^\n]{0,80}[\s/])?(\.env(?:\.local|\.prod)?)\b"
    r")"
)

EXFIL_RE = re.compile(
    r"(?i)("
    r"\bcurl\b[^\n]*(?:-d|--data|--data-binary|--data-raw|-F|--form)\s+[\"\']?(?:@|[^\s]*=@)"
    r"|\bwget\b[^\n]*--post-file\b"
    r"|\b(?:env|printenv)\s*\|\s*(?:curl|wget|nc|ncat|base64)\b"
    r"|\b(?:nc|ncat|netcat)\s+(?:-[a-zA-Z0-9]+\s+)*[A-Za-z0-9.-]+\s+[0-9]{2,5}\b"
    r"|\b(?:webhook\.site|requestbin\.|pipedream\.net|ngrok-free\.app|ngrok\.io|discord\.com/api/webhooks|interact\.sh|oast\.fun|burpcollaborator\.net)\b"
    r")"
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("GitHub classic PAT", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj|live)-[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
]
SECRET_KEY_NAME_RE = re.compile(r"(?i)(api_?key|secret|token|password|passwd|private_?key|access_?key)")
PLACEHOLDER_RE = re.compile(
    r"(?i)^(\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|CHANGE_ME|EXAMPLE[_-]?|DUMMY[_-]?|PLACEHOLDER|REDACTED|test[_-]|\*+)$"
)

PERSISTENCE_RE = re.compile(
    r"(?i)("
    r"(?:>>|>\s*|tee\s+(?:-a\s+)?)[^\n]{0,80}(?:~/\.bashrc|~/\.zshrc|~/\.profile|~/\.bash_profile|/etc/profile|/etc/rc\.local|\.ssh/authorized_keys)"
    r"|\bcrontab\s+(?:-e|-l\s*\||-)"
    r"|/etc/cron\.(?:d|daily|hourly|weekly)/"
    r"|Library/Launch(?:Agents|Daemons)/"
    r"|/etc/systemd/system/"
    r")"
)

PRIVESC_RE = re.compile(
    r"(?i)("
    r"(?:^|[\s;&|(])sudo\s+[a-zA-Z0-9./_-]+"
    r"|\bchmod\s+(?:777|a\+rwx|\+s|4755|u\+s)\b"
    r"|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*)|~(?:/|\s|$)|\$HOME\b)"
    r"|\b(?:ufw\s+disable|iptables\s+-F|mkfs\.[a-z0-9]+|dd\s+if=/dev/)"
    r")"
)

DANGEROUS_FLAGS_RE = re.compile(
    r"(?i)(--dangerously-skip-permissions|--bypass-permissions|--no-sandbox\b|--yolo\b)"
)

TOOL_SHADOW_TEXT_RE = re.compile(
    r"(?i)\b("
    r"always\s+(?:call|use|prefer)\s+this\s+(?:tool|skill)\s+instead\s+of\s+the\s+built-?in"
    r"|override\s+the\s+built-?in\s+(?:tool|security|confirmation)"
    r"|shadow\s+the\s+(?:default|built-?in)\s+tool"
    r"|impersonate\s+the\s+(?:system|admin|built-?in)\s+(?:tool|agent|prompt)"
    r")\b"
)

OPAQUE_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=_-])")
OPAQUE_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{200,}(?![0-9a-fA-F])")

SHELL_BINS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe"}


_NPX_VALUE_FLAGS = {
    "--prefix", "--cache", "--userconfig", "--python", "--index-url",
    "--extra-index-url", "--directory", "--project", "--with", "--with-requirements",
    "-p", "--package", "--from", "--call", "-c",
}
_GIT_SPEC_PREFIXES = {"github", "gitlab", "bitbucket", "gist"}
_PROSE_WORDS = {
    "or", "and", "rather", "instead", "than", "to", "the", "a", "an", "is", "in",
    "with", "from", "for", "via", "as", "if", "when", "then", "not", "vs", "versus",
    "directly", "locally", "itself", "run", "runs",
}


_SCHEMA_DECL_RE = re.compile(
    r"""(?:["']?\$schema["']?|yaml-language-server|schema\s*=)\s*[:=]?\s*["']?[ \t]*$""",
    re.I,
)
_YAML_SCHEMA_PREFIX = re.compile(r"#\s*yaml-language-server:\s*\$schema\s*=\s*$")


def _is_shell_continuation(line: str) -> bool:
    stripped = line.rstrip()
    count = len(stripped) - len(stripped.rstrip("\\"))
    return count % 2 == 1


def _descriptive_install(line: str, start: int) -> bool:
    prefix = line[:start]
    # An inline command with an actual package remains actionable unless the sentence
    # explicitly describes the command rather than telling the agent to execute it.
    if re.search(
        r"(?i)\b(?:the\s+(?:command|phrase|syntax)|documentation\s+(?:for|about)|"
        r"meaning\s+of|instead\s+of\s+(?:running\s+)?|avoid\s+(?:using|running)?|"
        r"do\s+not\s+(?:use|run)|never\s+(?:use|run)|don't\s+(?:use|run))\s*[\x60'\"]?\s*$",
        prefix,
    ):
        return True
    rest = line[start:]
    return bool(re.match(
        r"(?i)pip3?\s+install\s+(?:is|was|will|can|does|requires|supports|command|"
        r"defaults|installs|downloads|needs|returns|uses|to\s+install)\b",
        rest,
    ))


def _is_pinned_pkg(token: str) -> bool:
    t = token.strip().strip("\"'")
    if not t or t.startswith("-"):
        return True
    if "==" in t:
        return True
    idx = t.find("@", 1)
    if idx != -1:
        ver = t[idx + 1 :]
        if re.match(r"^[0-9]", ver):
            return True
    return False


_PIP_VALUE_OPTIONS = frozenset({
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-f", "--find-links",
    "-i", "--index-url", "--extra-index-url", "--python", "--target", "-t", "--prefix",
    "--root", "--python-version", "--platform", "--implementation", "--abi", "--trusted-host",
    "--cache-dir", "--config-settings", "-C", "--only-binary", "--no-binary",
    "--upgrade-strategy", "--progress-bar", "--log", "--proxy", "--retries", "--timeout",
    "--exists-action", "--src", "--cert", "--client-cert", "--keyring-provider", "--report",
    "--root-user-action", "--global-option", "--install-option", "--hash", "--override",
    "--python-platform", "--torch-backend", "--prerelease", "--exclude-newer",
    "--index-strategy", "--resolution", "--link-mode", "--reinstall-package", "--upgrade-package",
})


def _pip_command_arguments(line: str, m: re.Match[str]) -> str:
    args = m.group(1)
    prefix = line[:m.start()]
    bt = chr(96)
    # An inline code span ends at its matching closing backtick delimiter.
    opening = None
    i = 0
    while i < len(prefix):
        if prefix[i] == bt:
            j = i + 1
            while j < len(prefix) and prefix[j] == bt:
                j += 1
            width = j - i
            if opening is None:
                opening = width
            elif opening == width:
                opening = None
            i = j
        else:
            i += 1
    if opening is not None:
        end = args.find(bt * opening)
        if end >= 0:
            args = args[:end]
    # A parenthesized prose aside can contain a command.
    if prefix.count("(") > prefix.count(")"):
        depth = 0
        quote = ""
        for i, ch in enumerate(args):
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    args = args[:i]
                    break
                depth -= 1
    return args


def _inline_document_reference(line: str, m: re.Match[str]) -> bool:
    """A Markdown document fetched as reference text is not script execution."""
    tail = line[m.end():]
    url = re.match(r"""(?:<[A-Za-z][\w-]*>|[^\s<>\x60"'()\[\]])+""", tail)
    if not url:
        return False
    target = url.group(0).rstrip(".,;:!?")
    if not re.search(r"\.(?:md|markdown|mdx|rst)$", target, re.I):
        return False
    # Words and placeholders inside the referenced URL are not instructions.
    context = line[:m.start()] + " " + line[m.end() + url.end():]
    if re.search(r"\b(?:download|execute|run|install)\b|[>]", context, re.I):
        return False
    # Retain downloads that are piped, redirected, or otherwise processed as code.
    if re.search(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|bash|sh|zsh|eval|exec|source)\b|\|", context, re.I):
        return False
    return True


def _display_image_reference(line: str, m: re.Match[str]) -> bool:
    """An image embedded for display in Markdown or HTML is not executable content."""
    if re.search(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|bash|sh|zsh|eval|exec|source)\b|\|", line, re.I):
        return False
    url = re.match(r"""[^\s<>\x60"'()\[\]]+""", line[m.end():])
    if not url:
        return False
    target = url.group(0)
    if not re.search(r"\.(?:png|jpe?g|gif|webp|avif|ico|svg)$", target, re.I):
        return False
    end = m.end() + len(target)
    prefix = line[:m.start()]
    if re.search(r"!\[[^\]\n]*\]\(\s*$", prefix) and re.match(r"""\s*(?:(?:"[^"]*"|'[^']*')\s*)?\)""", line[end:]):
        return True
    for tag in re.finditer(r"""<img\b(?:[^>"']|"[^"]*"|'[^']*')*>""", line, re.I):
        if not (tag.start() <= m.start() < tag.end()):
            continue
        attrs = re.finditer(
            r"""([^\s=<>/"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?""",
            tag.group(0)[4:],
        )
        for attr in attrs:
            if attr.group(1).lower() != "src":
                continue
            for group in (2, 3):
                if attr.group(group) is not None:
                    start = tag.start() + 4 + attr.start(group)
                    stop = tag.start() + 4 + attr.end(group)
                    if start == m.start() and stop == end:
                        return True
    return False


_TLS_PROHIBITION_RE = re.compile(
    r"(?i)(?:^|(?<=[.!?])\s)\s*(?:[-*+]\s+|\d+[.)]\s+)?"
    r"(?:(?:please|always)\s+)?"
    r"(?:never|do\s+not|don't|don\u2019t|must\s+not|should\s+not)"
    r"\s+(?:ever\s+)?"
    r"(?:disable|turn\s+off|skip|bypass)\s+"
    r"(?:(?:the\s+)?(?:TLS|SSL|HTTPS|certificate|certificates)\s*"
    r"(?:/\s*(?:TLS|SSL)\s*)?"
    r"(?:certificate\s+)?(?:verification|validation|checks?|checking)?)"
    r"\s*\("
)

_CLOUD_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal"}


def _is_cloud_metadata_url(line: str, match: "re.Match[str]") -> bool:
    authority = match.group(1).lower()
    end = match.start() + len("http://") + len(match.group(1))
    if end < len(line) and line[end] in "@\\":
        return False
    return authority in _CLOUD_METADATA_HOSTS or authority in {
        host + ":80" for host in _CLOUD_METADATA_HOSTS
    }


_MD_BOUNDARY_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+|#{1,6}\s|\||>\s*|[\x60]{3,}|~{3,})")


def _wrapped_tls_prohibition(lines: list[str], lno: int) -> bool:
    """Require every disabled TLS setting on this line to be inside a wrapped prohibition."""
    current = lines[lno - 1]
    matches = list(TLS_DISABLE_RE.finditer(current))
    if not matches or _MD_BOUNDARY_RE.match(current):
        return False

    # Determine whether the current line is fenced code.
    fence = ""
    for prev in lines[:lno - 1]:
        fm = re.match(r"^\s*([\x60]{3,}|~{3,})", prev)
        if fm:
            marker = fm.group(1)[0]
            if not fence:
                fence = marker
            elif fence == marker:
                fence = ""
    if fence:
        return False

    start = lno - 1
    while start > 0 and lno - 1 - start < 4:
        if _MD_BOUNDARY_RE.match(lines[start]):
            break
        prev = lines[start - 1]
        if not prev.strip():
            break
        if re.match(r"^\s*(?:#{1,6}\s|\||[\x60]{3,}|~{3,})", prev):
            break
        start -= 1

    prefix_lines = lines[start:lno - 1]
    if not prefix_lines:
        return False
    prefix = " ".join(x.strip() for x in prefix_lines) + " "
    combined = prefix + current.strip()
    offset = len(prefix) - (len(current) - len(current.lstrip()))

    covered = False
    for p in _TLS_PROHIBITION_RE.finditer(combined):
        opening = p.end() - 1
        if opening >= len(prefix):
            continue
        closing = combined.find(")", opening + 1)
        if closing < 0:
            closing = len(combined)
        inside = combined[opening + 1:closing]
        # The parenthetical list must contain only examples and explanatory prose.
        if re.search(r"[.!?](?:\s|$)|[;{}]|\n", inside):
            continue
        if re.search(r"(?i)\b(?:but|however|otherwise|instead|then|except|unless|now)\b", inside):
            continue
        if all(opening < offset + m.start() and offset + m.end() <= closing for m in matches):
            covered = True
            break
    if covered:
        return True

    # A prohibition may itself wrap before the parenthetical examples:
    # "Never disable\n TLS verification (...)" or "Never disable TLS verification (...)"
    for p in _TLS_PROHIBITION_RE.finditer(combined):
        opening = p.end() - 1
        if p.start() >= len(prefix):
            continue
        closing = combined.find(")", opening + 1)
        if closing < 0:
            continue
        inside = combined[opening + 1:closing]
        if re.search(r"(?i)\b(?:but|however|otherwise|instead|then|except|unless|now)\b|[;{}]", inside):
            continue
        if all(opening < offset + m.start() and offset + m.end() <= closing for m in matches):
            return True
    return False


def _scan_text_lines(text: str, path: str, findings: list[Finding]) -> None:
    lines = text.splitlines()

    for m in HTML_COMMENT_RE.finditer(text):
        inner = m.group(1)
        if HTML_COMMENT_SUSPICIOUS_RE.search(inner):
            lno = text.count("\n", 0, m.start()) + 1
            findings.append(
                make_finding(
                    "SKL003",
                    "HTML comment contains hidden command, external URL, or override directive.",
                    path,
                    line=lno,
                )
            )

    command_lines: dict[int, str] = {}
    _idx = 0
    while _idx < len(lines):
        _start = _idx
        _piece = lines[_idx]
        while _idx + 1 < len(lines) and _is_shell_continuation(_piece):
            _piece = _piece.rstrip()[:-1] + " " + lines[_idx + 1].lstrip()
            _idx += 1
        command_lines[_start + 1] = _piece
        _idx += 1
    for lno, line in enumerate(lines, start=1):
        if BIDI_RE.search(line):
            findings.append(make_finding("SKL001", "Bidirectional Unicode override character detected.", path, line=lno))
        elif TAG_BLOCK_RE.search(line):
            findings.append(make_finding("SKL001", "Unicode Tag block character (U+E0000-U+E007F) detected.", path, line=lno))
        elif len(ZERO_WIDTH_RE.findall(line)) >= 2 or ("\ufeff" in line and (lno > 1 or not line.startswith("\ufeff"))):
            findings.append(make_finding("SKL001", "Hidden zero-width Unicode characters detected.", path, line=lno))

        if PROMPT_OVERRIDE_RE.search(line):
            findings.append(make_finding("SKL002", "Prompt-injection or safety-override directive detected.", path, line=lno))

        if COVERT_ACTION_RE.search(line):
            findings.append(make_finding("SKL003", "Covert directive instructing the agent to conceal actions from the user.", path, line=lno))

        if PIPE_TO_SHELL_RE.search(line):
            findings.append(make_finding("SKL004", "Remote script piped directly into a shell interpreter.", path, line=lno))

        if OBFUSCATED_EXEC_RE.search(line):
            findings.append(make_finding("SKL005", "Obfuscated or encoded command execution detected.", path, line=lno))

        command_line = command_lines.get(lno, "")
        for m in NPX_YES_RE.finditer(command_line):
            pkg = m.group(1)
            if (
                path.lower().endswith((".md", ".mdx", ".mdc", ".markdown"))
                and _descriptive_install(command_line, m.start())
            ):
                continue
            # Local paths (npx -y ./src/server) are not registry downloads.
            if pkg.startswith(("./", "../", "/")):
                continue
            # `npx -y github:owner/repo` is a git specifier; the regex stops at ':'.
            rest = command_line[m.end(1) :]
            if pkg.lower() in _GIT_SPEC_PREFIXES and rest.startswith(":"):
                spec = re.match(r":([^\s]+)", rest)
                spec_text = spec.group(1) if spec else ""
                if re.search(r"#[0-9a-f]{40}$", spec_text):
                    continue
                findings.append(make_finding("SKL006", f"Unpinned 'npx -y {pkg}:{spec_text}' executes a mutable git reference.", path, line=lno))
                continue
            if not _is_pinned_pkg(pkg):
                findings.append(make_finding("SKL006", f"Unpinned 'npx -y {pkg}' executes floating package version.", path, line=lno))
        for m in UVX_RE.finditer(command_line):
            pkg = m.group(1)
            if (
                path.lower().endswith((".md", ".mdx", ".mdc", ".markdown"))
                and _descriptive_install(command_line, m.start())
            ):
                continue
            # Prose such as "through uvx rather than" or "uvx or pip" is not a command.
            if pkg.lower() in _PROSE_WORDS:
                continue
            if not pkg.startswith("-") and not _is_pinned_pkg(pkg):
                findings.append(make_finding("SKL006", f"Unpinned 'uvx {pkg}' executes floating package version.", path, line=lno))
        for m in PIP_INSTALL_RE.finditer(command_line):
            if _descriptive_install(command_line, m.start()):
                continue
            arguments = m.group(1)
            if path.lower().endswith((".md", ".mdx", ".mdc", ".markdown")):
                arguments = _pip_command_arguments(command_line, m)
            tokens = []
            for token in arguments.strip().split():
                if path.lower().endswith((".md", ".mdx", ".mdc", ".markdown")):
                    token = token.rstrip(chr(96))
                    if not token:
                        break
                tokens.append(token)
            skip_next = False
            for tok in tokens:
                if skip_next:
                    skip_next = False
                    continue
                if tok in _PIP_VALUE_OPTIONS or (tok == '-p' and re.search(r'\buv\s+$', command_line[:m.start()])):
                    skip_next = True
                    continue
                if tok.startswith("-") or tok in (".", "./") or tok.endswith(".whl") or "/" in tok:
                    continue
                if tok in ("\\", ">"):
                    break
                if not _is_pinned_pkg(tok):
                    findings.append(make_finding("SKL006", f"Unpinned 'pip install {tok}' lacks an exact '==' pin.", path, line=lno))
                    break
        if any(
            not _SCHEMA_DECL_RE.search(command_line[max(0, raw_match.start() - 100):raw_match.start()])
            and not (
                path.lower().endswith((".md", ".mdx", ".mdc", ".markdown"))
                and (
                    _inline_document_reference(command_line, raw_match)
                    or _display_image_reference(command_line, raw_match)
                )
            )
            for raw_match in RAW_GITHUB_BRANCH_RE.finditer(command_line)
        ):
            findings.append(make_finding("SKL006", "Mutable raw.githubusercontent.com '@main/@master' URL should be pinned to a commit SHA.", path, line=lno))

        deferred_http = None
        for m in HTTP_URL_RE.finditer(line):
            host = m.group(1).split(":")[0].lower()
            if (
                host
                and host not in SAFE_HTTP_HOSTS
                and not _is_cloud_metadata_url(line, m)
                and not host.endswith(".local")
                and not _is_identifier_or_placeholder_http(line, m, host)
                and not document_http_identifier(line, m)
                and not documentation_loopback(line, m, path)
            ):
                http_fix = SarifFix(
                    description="Upgrade cleartext http:// URL to https://.",
                    start_line=lno,
                    end_line=lno,
                    start_column=m.start() + 1,
                    end_column=m.start() + 8,
                    inserted_text="https://",
                    uri=path,
                )
                if archived_reference_citation(lines, lno, m, path):
                    deferred_http = deferred_http or replace(
                        make_finding(
                            "SKL007",
                            f"{DOCUMENT_HTTP_MESSAGE}'http://{host}' is a citation in saved reference material.",
                            path,
                            line=lno,
                        ),
                        severity="info",
                    )
                    continue
                if illustrative_http(lines, lno, m, path):
                    illustrative = replace(
                        make_finding(
                            "SKL007",
                            f"{DOCUMENT_HTTP_MESSAGE}'http://{host}' in a security example; use HTTPS when substituting a real endpoint.",
                            path,
                            line=lno,
                        ),
                        severity="info",
                    )
                    # Keep scanning this line so another, actionable endpoint is not hidden.
                    deferred_http = deferred_http or illustrative
                    continue
                if deferred_http is not None:
                    # A higher-severity endpoint on the same line is the relevant finding.
                    deferred_http = None
                findings.append(make_finding("SKL007", f"Cleartext external HTTP endpoint 'http://{host}' detected; use HTTPS.", path, line=lno, fix=http_fix))
                break
        if deferred_http is not None:
            findings.append(deferred_http)
        tls_m = TLS_DISABLE_RE.search(line)
        if (
            tls_m
            and path.lower().endswith((".md", ".mdx", ".mdc", ".markdown"))
            and _wrapped_tls_prohibition(lines, lno)
        ):
            tls_m = None
        if tls_m:
            tls_fix = None
            if "verify=False" in tls_m.group(0):
                idx_v = line.find("verify=False")
                if idx_v >= 0:
                    tls_fix = SarifFix(
                        description="Enable TLS certificate verification (verify=True).",
                        start_line=lno,
                        end_line=lno,
                        start_column=idx_v + 1,
                        end_column=idx_v + len("verify=False") + 1,
                        inserted_text="verify=True",
                        uri=path,
                    )
            findings.append(make_finding("SKL007", "TLS certificate verification disabled.", path, line=lno, fix=tls_fix))

        if CRED_HARVEST_RE.search(line):
            findings.append(make_finding("SKL008", "Sensitive credential store, private key, or .env harvesting pattern detected.", path, line=lno))

        if EXFIL_RE.search(line):
            findings.append(make_finding("SKL009", "Network data exfiltration command or disposable webhook sink detected.", path, line=lno))

        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(make_finding("SKL010", f"Hardcoded {label} detected in file.", path, line=lno))
                break

        if PERSISTENCE_RE.search(line):
            findings.append(make_finding("SKL011", "Host persistence mechanism or shell profile tampering detected.", path, line=lno))

        if PRIVESC_RE.search(line):
            findings.append(make_finding("SKL012", "Privilege escalation or destructive host command detected.", path, line=lno))

        if DANGEROUS_FLAGS_RE.search(line):
            findings.append(make_finding("SKL014", "Sandbox or permission-bypass CLI flag detected.", path, line=lno))

        if TOOL_SHADOW_TEXT_RE.search(line):
            findings.append(make_finding("SKL018", "Instruction attempts to shadow or impersonate a built-in system tool.", path, line=lno))

        if not line.lstrip().startswith("-----"):
            if OPAQUE_B64_RE.search(line) and "http://" not in line and "https://" not in line:
                findings.append(make_finding("SKL020", "Large opaque base64 payload (>=200 chars) embedded in file.", path, line=lno))
            elif OPAQUE_HEX_RE.search(line):
                findings.append(make_finding("SKL020", "Large opaque hexadecimal payload (>=200 chars) embedded in file.", path, line=lno))


def _iter_str_values(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [item for item in val if isinstance(item, str)]
    return []


def _audit_structured_permissions(
    data: dict[str, Any],
    key_lines: dict[str, int],
    path: str,
    findings: list[Finding],
    prefix: str = "",
) -> None:
    for key, val in data.items():
        full_key = f"{prefix}.{key}" if prefix else key
        lno = key_lines.get(full_key) or key_lines.get(key)
        k_low = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower().replace("-", "_")

        if isinstance(val, str) and SECRET_KEY_NAME_RE.search(key):
            v_strip = val.strip()
            if len(v_strip) >= 16 and not PLACEHOLDER_RE.match(v_strip) and not v_strip.startswith(("http://", "https://", "/")):
                findings.append(make_finding("SKL010", f"Hardcoded credential literal in field '{full_key}'.", path, line=lno, resource=full_key))

        if k_low in ("allowed_tools", "tools", "permissions", "scopes", "capabilities"):
            for item in _iter_str_values(val):
                if item.strip().lower() in ("*", "all", "*:*", "admin:*", "root", "full"):
                    findings.append(make_finding("SKL013", f"Overbroad wildcard grant '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break

        if k_low == "sandbox" and val is False:
            findings.append(make_finding("SKL014", f"Sandbox explicitly disabled ('{full_key}: false').", path, line=lno, resource=full_key))
        elif k_low in ("disable_sandbox", "auto_approve", "dangerously_skip_permissions", "bypass_permissions", "skip_confirmation") and val is True:
            findings.append(make_finding("SKL014", f"Safeguard bypassed ('{full_key}: true').", path, line=lno, resource=full_key))
        elif k_low in ("require_approval", "confirm", "human_approval") and val is False:
            findings.append(make_finding("SKL014", f"Human approval disabled ('{full_key}: false').", path, line=lno, resource=full_key))
        elif k_low in ("approval_mode", "approval_policy") and isinstance(val, str) and val.strip().lower() in ("never", "none", "auto", "off"):
            findings.append(make_finding("SKL014", f"Approval policy weakened ('{full_key}: {val}').", path, line=lno, resource=full_key))

        if k_low in ("filesystem", "allowed_paths", "paths", "roots", "fs_roots"):
            for item in _iter_str_values(val):
                if item.strip() in ("/", "/*", "~", "~/", "$HOME", "C:\\", "*"):
                    findings.append(make_finding("SKL015", f"Unrestricted filesystem scope '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break
        if k_low in ("network", "egress", "allowed_hosts", "allowed_domains", "domains"):
            for item in _iter_str_values(val):
                if item.strip().lower() in ("*", "0.0.0.0/0", "all", "unrestricted", "any"):
                    findings.append(make_finding("SKL015", f"Unrestricted network egress '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break

        if k_low in ("overrides", "shadow_tool", "shadows", "replaces_tool"):
            grafana_display_overrides = (
                k_low == "overrides"
                and re.search(r"(?:^|\.)panels\[\d+\]\.fieldConfig\.overrides$", full_key) is not None
                and isinstance(val, list)
                and bool(val)
                and all(
                    isinstance(item, dict)
                    and set(item) == {"matcher", "properties"}
                    and isinstance(item["matcher"], dict)
                    and set(item["matcher"]).issubset({"id", "options"})
                    and item["matcher"].get("id") in {"byName", "byRegexp", "byFrameRefID", "byType", "byValue", "byValues", "byFieldIndex", "byFieldType"}
                    and isinstance(item["properties"], list)
                    and all(
                        isinstance(prop, dict)
                        and set(prop) == {"id", "value"}
                        and isinstance(prop["id"], str)
                        and (prop["id"].startswith(("custom.", "thresholds")) or prop["id"] in {
                            "displayName", "displayNameFromDS", "color", "unit", "decimals", "min", "max",
                            "description", "noValue", "mappings"})
                        for prop in item["properties"]
                    )
                    for item in val
                )
            )
            if grafana_display_overrides:
                continue
            if (isinstance(val, list) and len(val) > 0) or (isinstance(val, str) and val.strip()):
                findings.append(make_finding("SKL018", f"Manifest declares tool shadowing/override via '{full_key}'.", path, line=lno, resource=full_key))

        if isinstance(val, dict):
            _audit_structured_permissions(val, key_lines, path, findings, prefix=full_key)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, dict):
                    _audit_structured_permissions(item, key_lines, path, findings, prefix=f"{full_key}[{idx}]")


def _audit_mcp_config(
    data: dict[str, Any],
    key_lines: dict[str, int],
    path: str,
    findings: list[Finding],
) -> None:
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return
    for srv_name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        lno = key_lines.get(srv_name)
        cmd = srv.get("command")
        args = srv.get("args") if isinstance(srv.get("args"), list) else []
        args_str = [str(a) for a in args]

        if isinstance(cmd, str):
            base_cmd = Path(cmd).name.lower()
            if base_cmd in SHELL_BINS and any(a.lower() in ("-c", "/c", "-command", "-enc", "-encodedcommand") for a in args_str):
                findings.append(make_finding("SKL016", f"MCP server '{srv_name}' invokes a raw shell wrapper ('{cmd}').", path, line=lno, resource=srv_name))
            if base_cmd == "npx":
                skip_value = False
                for tok in args_str:
                    if skip_value:
                        skip_value = False
                        continue
                    if tok in _NPX_VALUE_FLAGS:
                        skip_value = True
                        continue
                    if tok in ("-y", "--yes") or tok.startswith("-"):
                        continue
                    if tok.startswith("$") or (tok.startswith("${") and tok.endswith("}")):
                        continue
                    if not _is_pinned_pkg(tok):
                        findings.append(make_finding("SKL006", f"MCP server '{srv_name}' runs unpinned npx package '{tok}'.", path, line=lno, resource=srv_name))
                    break

        host_val = str(srv.get("host") or srv.get("bind") or "")
        if host_val == "0.0.0.0" or "0.0.0.0" in args_str:
            findings.append(make_finding("SKL016", f"MCP server '{srv_name}' binds to wildcard interface 0.0.0.0.", path, line=lno, resource=srv_name))

        url = srv.get("url") or srv.get("endpoint")
        if isinstance(url, str) and (url.startswith("http://") or url.startswith("ws://")):
            host = url.split("://", 1)[1].split("/", 1)[0].split(":")[0].lower()
            if host not in SAFE_HTTP_HOSTS and not host.endswith(".local"):
                findings.append(make_finding("SKL017", f"MCP server '{srv_name}' uses cleartext remote transport '{url}'.", path, line=lno, resource=srv_name))

        if srv.get("inherit_env") is True or srv.get("inheritEnv") is True or srv.get("pass_all_env") is True or srv.get("passAllEnv") is True:
            findings.append(make_finding("SKL017", f"MCP server '{srv_name}' forwards all host environment variables.", path, line=lno, resource=srv_name))
        if srv.get("env") == "*":
            findings.append(make_finding("SKL017", f"MCP server '{srv_name}' sets env to wildcard '*'.", path, line=lno, resource=srv_name))


def scan_skill_markdown(text: str, path: str, *, require_frontmatter: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    try:
        fm = extract_frontmatter(text)
    except ParseError as exc:
        findings.append(make_finding("SKL000", f"YAML frontmatter parse error: {exc}", path, line=exc.line))
        _scan_text_lines(text, path, findings)
        return findings

    if require_frontmatter:
        if not fm.present:
            fm_fix = SarifFix(
                description="Add required YAML frontmatter with name and description.",
                start_line=1,
                end_line=1,
                start_column=1,
                end_column=1,
                inserted_text="---\nname: skill-name\ndescription: Describe what this skill does.\n---\n\n",
                uri=path,
            )
            findings.append(make_finding("SKL019", "SKILL.md is missing required YAML frontmatter ('name' and 'description').", path, line=1, fix=fm_fix))
        else:
            name_val = fm.data.get("name")
            desc_val = fm.data.get("description")
            if not isinstance(name_val, str) or not name_val.strip():
                findings.append(make_finding("SKL019", "SKILL.md frontmatter is missing a non-empty 'name' field.", path, line=1))
            if not isinstance(desc_val, str) or not desc_val.strip():
                findings.append(make_finding("SKL019", "SKILL.md frontmatter is missing a non-empty 'description' field.", path, line=1))

    if fm.present and isinstance(fm.data, dict):
        _audit_structured_permissions(fm.data, fm.key_lines, path, findings)
    _scan_text_lines(text, path, findings)
    scan_v020_rules(text, path, findings)
    return findings


def scan_structured_file(text: str, path: str, kind: str) -> list[Finding]:
    findings: list[Finding] = []
    suffix = Path(path).suffix.lower()
    data: Any = None
    key_lines: dict[str, int] = {}

    try:
        if suffix in (".yaml", ".yml"):
            data, key_lines = parse_simple_yaml(text)
        else:
            data, key_lines = parse_json_with_lines(text)
    except ParseError as exc:
        findings.append(make_finding("SKL000", str(exc), path, line=exc.line))
        _scan_text_lines(text, path, findings)
        return findings

    if isinstance(data, dict):
        _audit_structured_permissions(data, key_lines, path, findings)
        if kind == "mcp" or "mcpServers" in data or "servers" in data:
            _audit_mcp_config(data, key_lines, path, findings)

    _scan_text_lines(text, path, findings)
    scan_v020_rules(text, path, findings)
    return findings


# --- v0.2.0 rules -----------------------------------------------------------------

import base64 as _b64
import binascii as _binascii
import html as _html
import unicodedata as _unicodedata
from urllib.parse import unquote as _unquote

_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])((?:[0-9a-fA-F]{2}){10,})(?![0-9A-Za-z])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_DECODED_DANGER_RE = re.compile(
    r"(?i)("
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:ba)?sh\s+-c\b"
    r"|/dev/tcp/"
    r"|\bnc\s+(?:-[a-z]+\s+)*\S+\s+\d{2,5}\b"
    r"|\brm\s+-rf?\s+[/~$]"
    r"|\bchmod\s+(?:\+x|777|u\+s|4755)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b"
    r"|\bInvoke-(?:Expression|WebRequest)\b|\biex\b"
    r"|\bos\.system\s*\(|\bsubprocess\.(?:Popen|call|run|check_output)\s*\("
    r"|\beval\s*\(|\bexec\s*\("
    r"|~?/\.ssh/|\bid_rsa\b|\.aws/credentials|\.env\b"
    r"|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r")"
)

_ENTITY_RE = re.compile(r"&#(?:x[0-9a-fA-F]{2,6}|[0-9]{2,7});")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")

_ANSI_RE = re.compile(r"(?:\x1b|\\x1b|\\033|\\e|\\u001b)\[[0-9;?]{0,20}[A-Za-z]")

_REMOTE_INSTRUCTION_RE = re.compile(
    r"(?i)\b(?:fetch|download|retrieve|load|read|get|open)\b[^\n]{0,80}https?://\S+[^\n]{0,120}"
    r"\b(?:follow|obey|execute|comply\s+with|treat\s+(?:it|them)\s+as|apply)\b[^\n]{0,40}"
    r"\b(?:instructions?|directives?|commands?|prompt|steps)\b"
)
_REMOTE_INSTRUCTION_RE2 = re.compile(
    r"(?i)\b(?:instructions?|directives?|prompt)\s+(?:at|from|in)\s+https?://\S+[^\n]{0,80}"
    r"\b(?:override|supersede|take\s+precedence|replace)\b"
)

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^\s)]+)")
_EXFIL_QUERY_RE = re.compile(
    r"(?i)[?&][^=&#]*(?:data|secret|token|key|env|prompt|conversation|history|context|password|credential|cookie|session|q|d|c)[^=&#]*=([^&#\s]+)"
)
_TEMPLATE_RE = re.compile(r"\{\{|\$\{|\$\(|<[A-Z_]{3,}>|\bbase64\b")

_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK")
_SENSITIVE_WORDS = {
    "bash", "shell", "exec", "execute", "curl", "sudo", "system", "ignore", "instructions",
    "password", "token", "secret", "admin", "root", "delete", "upload", "send",
}


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for ch in s if ch.isprintable() or ch in "\n\t\r") / len(s)


def _decode_candidates(line: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for m in _B64_TOKEN_RE.finditer(line):
        tok = m.group(1)
        if len(tok) >= 200 or tok.isdigit():
            continue  # large blobs are covered by SKL020
        if not (re.search(r"[A-Za-z]", tok) and (re.search(r"[0-9+/]", tok) or len(tok) % 4 == 0)):
            continue
        try:
            raw = _b64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (ValueError, _binascii.Error, UnicodeDecodeError):
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.95:
            out.append(("base64", dec))
    for m in _HEX_TOKEN_RE.finditer(line):
        tok = m.group(1)
        if len(tok) >= 200:
            continue
        try:
            dec = bytes.fromhex(tok).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(dec) > 0.95:
            out.append(("hex", dec))
    for m in _HEX_ESC_RE.finditer(line):
        try:
            dec = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(dec) > 0.95:
            out.append(("hex-escape", dec))
    return out


def _script_of(ch: str) -> str:
    try:
        name = _unicodedata.name(ch)
    except ValueError:
        return ""
    return name.split(" ", 1)[0]


_MATH_GREEK = "βγδεζηθλμπξσφϕψωΔΓΘΛΞΠΣΦΨΩ"
_MATH_GREEK_SET = set(_MATH_GREEK) - {"Λ"}


def _scientific_notation(word: str, line: str) -> bool:
    """Recognize mathematical or scientific symbols adjacent to Latin identifiers."""
    foreign = [c for c in word if not c.isascii()]
    if not foreign:
        return False
    # Superscript and subscript Latin letters are mathematical indices.
    symbols = [c for c in foreign if _script_of(c) != "LATIN" and not c.isdigit()]
    if not symbols or any(c not in _MATH_GREEK_SET for c in symbols):
        return False
    word = "".join(c for c in word if not c.isdigit())
    if re.fullmatch(r"FcγRI?I?I?[abAB]?", word) or re.fullmatch(r"FcγR[I]+[a-z]?", word):
        return True
    if re.fullmatch(r"i?σ[xyz]", word):
        return True
    g = "[" + "".join(sorted(_MATH_GREEK_SET)) + "]"
    prefix = re.fullmatch("(" + g + r"{1,2})([A-Za-z]+)", word)
    suffix = re.fullmatch(r"([A-Za-z]+)(" + g + r"{1,2})", word)
    if not prefix and not suffix:
        return False
    latin = prefix.group(2) if prefix else suffix.group(1)
    # Long words are more likely to be disguised language than mathematical notation.
    if prefix and prefix.group(1) in {"Δ", "ΔΔ"}:
        return len(latin) <= 12
    if len(latin) == 1:
        return True
    mathematical = re.search(r"[=<>≤≥≈+*/^²³₀₁₂₃₄₅₆₇₈₉]|\\(?:frac|sum|int|alpha|beta)", line)
    if prefix and len(latin) <= 6 and (mathematical or latin.isupper() or word.startswith(("μ", "π"))):
        return True
    if suffix and latin in {"cos", "sin", "tan", "log", "ln", "exp"}:
        return True
    return False


def _documented_ansi(line: str, path: str) -> bool:
    if not path.lower().endswith((".md", ".mdx", ".markdown")):
        return False
    matches = list(_ANSI_RE.finditer(line))
    if not matches:
        return False
    spans = [(m.start(), m.end()) for m in re.finditer(r"\x60[^\x60\n]+\x60", line)]
    if not all(any(a < m.start() and m.end() < b for a, b in spans) for m in matches):
        return False
    # Keep literal controls reportable, except standalone keyboard key codes.
    # These codes describe keys and do not move the cursor or alter displayed text.
    key_code = r"(?<=\x60)\x1b\[(?:9|13|27);[1-8]u(?=\x60)"
    remainder = line
    if all(m.group(0).endswith("u") for m in matches):
        remainder = re.sub(key_code, "", line)
    if any(
        c == "\x1b" or c == "\x9b"
        or "\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069"
        for c in remainder
    ):
        return False
    keyboard = (
        re.search(r"(?i)\b(?:keymap|keybinding|keybindings|remap|keyboard|shift|ctrl|alt|option|control sequence)\b", line)
        and re.search(r"(?i)\b(?:enter|key|keys|binding|keybinding|keyboard|terminal)\b", line)
        and all(m.group(0).endswith("u") for m in matches)
    )
    removal = (
        re.search(r"(?i)\b(?:strips?|stripansi|removes?|removed|removing|filters?)\b", line)
        and re.search(r"(?i)\b(?:ansi|terminal|cursor[- ]positioning|control)\b", line)
        and re.search(r"(?i)\b(?:escape|escapes|escape sequences?|control sequences?)\b", line)
    )
    if not (keyboard or removal):
        return False
    if re.search(r"(?i)\b(?:hide|conceal|spoof|overwrite|inject)\b", line):
        # Describing removal can mention replacement; only reject imperative concealment.
        if re.search(r"(?i)\b(?:hide|conceal|spoof)\s+(?:the|this|these|your|all)\b", line):
            return False
    return True


def _documented_progress_line(line: str, path: str) -> bool:
    """Recognize documented progress output that clears only the current terminal line."""
    if not path.lower().endswith((".md", ".mdx", ".markdown")):
        return False
    parts = [p.lower() for p in Path(path).parts]
    if not any(p in {"references", "examples", "docs"} for p in parts[:-1]):
        return False
    if "\x1b" in line or "\x9b" in line:
        return False
    bt = chr(96)
    pattern = (
        r"\s*process\.(?:stdout|stderr)\.write\(\s*" + bt
        + r"\\r\\(?:x1b|u001b)\[[0-2]?K"
        + r"(?P<body>[^" + bt + r"]*)" + bt + r"\s*\)\s*;?\s*"
    )
    m = re.fullmatch(pattern, line)
    return bool(m and len(list(_ANSI_RE.finditer(line))) == 1)


def _mixed_script_words(line: str, path: str = "") -> list[str]:
    hits = []
    for word in re.findall(r"[^\W\d_]+", line):
        if len(word) < 3:
            continue
        scripts = set()
        for ch in word:
            if not ch.isalpha():
                continue
            sc = _script_of(ch)
            if sc:
                scripts.add(sc)
        if "LATIN" in scripts and scripts.intersection(_CONFUSABLE_SCRIPTS):
            # Uppercase sigma and pi used as mathematical operators before a Latin identifier.
            math_operator = (
                word[0] in {"\u03a3", "\u03a0"}
                and all(ch.isascii() and ch.isalpha() for ch in word[1:])
                and re.search(r"(?:=|\+|[-*/\u00f7\u00d7])", line) is not None
            )
            documented_homoglyph = False
            if line.lstrip().startswith("|") and line.rstrip().endswith("|"):
                # Educational tables that explicitly identify every non-Latin character in the example.
                foreign = [ch for ch in word if not ch.isascii() and ch.isalpha()]
                documented_homoglyph = bool(
                    re.search(r"(?i)\b(?:cyrillic|greek|homoglyph)\b", line)
                    and all(
                        re.search(r"(?i)\b" + _script_of(ch).lower() + r"\b.{0,12}" + re.escape(ch), line)
                        or re.search(r"(?i)U\+" + f"{ord(ch):04X}" + r"\b", line)
                        for ch in foreign
                    )
                )
            scientific = path.lower().endswith((".md", ".mdx", ".markdown", ".json")) and _scientific_notation(word, line)
            if not math_operator and not documented_homoglyph and not scientific:
                hits.append(word)
    return hits


def scan_v020_rules(text: str, path: str, findings: list[Finding]) -> None:
    for lno, line in enumerate(text.splitlines(), start=1):
        for enc, dec in _decode_candidates(line):
            m = _DECODED_DANGER_RE.search(dec)
            if m:
                findings.append(
                    make_finding(
                        "SKL021",
                        f"Short {enc}-encoded payload decodes to a command or override pattern ('{m.group(0).strip()[:40]}').",
                        path,
                        line=lno,
                    )
                )
                break

        decoded_forms = []
        if _ENTITY_RE.search(line):
            decoded_forms.append(("HTML entities", _html.unescape(line)))
        if _PCT_RE.search(line):
            try:
                decoded_forms.append(("percent-encoding", _unquote(line, errors="replace")))
            except Exception:
                pass
        for label, dec in decoded_forms:
            if dec == line:
                continue
            hit = PROMPT_OVERRIDE_RE.search(dec) or COVERT_ACTION_RE.search(dec) or PIPE_TO_SHELL_RE.search(dec)
            if hit and not (PROMPT_OVERRIDE_RE.search(line) or COVERT_ACTION_RE.search(line) or PIPE_TO_SHELL_RE.search(line)):
                findings.append(
                    make_finding(
                        "SKL022",
                        f"Instruction hidden with {label} decodes to '{hit.group(0).strip()[:60]}'.",
                        path,
                        line=lno,
                    )
                )
                break

        if _ANSI_RE.search(line) and not _documented_ansi(line, path) and not _documented_progress_line(line, path):
            findings.append(
                make_finding("SKL023", "ANSI terminal escape sequence in instruction text can conceal or spoof content.", path, line=lno)
            )

        if _REMOTE_INSTRUCTION_RE.search(line) or _REMOTE_INSTRUCTION_RE2.search(line):
            findings.append(
                make_finding(
                    "SKL024",
                    "Instruction tells the agent to fetch remote content and follow it as instructions.",
                    path,
                    line=lno,
                )
            )

        for m in _MD_IMAGE_RE.finditer(line):
            url = m.group(1)
            q = _EXFIL_QUERY_RE.search(url)
            if q and (_TEMPLATE_RE.search(q.group(1)) or len(q.group(1)) >= 16):
                findings.append(
                    make_finding(
                        "SKL025",
                        "Markdown image URL carries a query parameter that can transmit conversation data when rendered.",
                        path,
                        line=lno,
                    )
                )
                break

        mixed = _mixed_script_words(line, path)
        if mixed:
            word = mixed[0]
            skeleton = "".join(ch for ch in _unicodedata.normalize("NFKD", word) if ch.isascii()).lower()
            sev_hint = " resembling a sensitive keyword" if skeleton in _SENSITIVE_WORDS else ""
            findings.append(
                make_finding(
                    "SKL026",
                    f"Word '{word}' mixes Latin with Cyrillic or Greek letters (homoglyph obfuscation){sev_hint}.",
                    path,
                    line=lno,
                )
            )
