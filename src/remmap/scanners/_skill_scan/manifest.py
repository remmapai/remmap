"""Skill Capability Manifest, frontmatter diffing, and referenced file integrity checks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .ast_analyzer import CapabilityHit
from .parser import ParseError, extract_frontmatter
from .rules import Finding, SarifFix, make_finding

CAPABILITY_KEYS: tuple[str, ...] = (
    "network",
    "filesystem_read",
    "filesystem_write",
    "subprocess",
    "env_secrets",
    "mcp_tools",
)

HIGH_RISK_CAPABILITIES: frozenset[str] = frozenset(
    {"network", "subprocess", "env_secrets", "filesystem_write"}
)

SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts"}
)

_MD_CAP_PATTERNS: dict[str, re.Pattern[str]] = {
    "network": re.compile(r"(?i)\b(?:curl\s|wget\s|fetch\s*\(|urllib\.|requests\.|httpx\.|socket\.)"),
    "subprocess": re.compile(r"(?i)\b(?:subprocess|bash\s+-c|sh\s+-c|os\.system|execSync|child_process)\b"),
    "env_secrets": re.compile(
        r"(?i)\b(?:os\.environ|os\.getenv|process\.env|printenv)\b"
        r"|\$(?!(?:ARGUMENTS|NAME)\b)[A-Z][A-Z0-9_]{3,}"
    ),
    "filesystem_write": re.compile(r"(?i)\b(?:writeFile|write_text|rm\s+-rf|tee\s+|chmod\s+|mkdir\s+)\b"),
    "filesystem_read": re.compile(r"(?i)\b(?:readFile|read_text|open\s*\(|cat\s+)\b"),
    "mcp_tools": re.compile(r"(?i)\b(?:mcpServers|mcp-server|tools/call|stdio\s+mcp)\b"),
}

_DECL_TOKEN_MAP: dict[str, set[str]] = {
    "network": {"network", "http", "https", "web", "webfetch", "websearch", "fetch", "internet", "egress", "net"},
    "filesystem_read": {"filesystem_read", "fs_read", "read", "read_file", "glob", "grep", "ls", "filesystem", "fs"},
    "filesystem_write": {"filesystem_write", "fs_write", "write", "write_file", "edit", "delete", "filesystem", "fs"},
    "subprocess": {"subprocess", "shell", "bash", "exec", "command", "terminal", "run_command", "cli"},
    "env_secrets": {"env_secrets", "env", "secrets", "credentials", "environment"},
    "mcp_tools": {"mcp_tools", "mcp", "tools"},
}

_PROSE_DECLARATION_PATTERNS: dict[str, re.Pattern[str]] = {
    "network": re.compile(r"(?i)\b(?:requires?\s+network|network\s+access|outbound\s+https?|api\s+requests?|online\s+check)\b"),
    "subprocess": re.compile(r"(?i)\b(?:runs?\s+(?:shell|cli|local)\s+commands?|executes?\s+subprocess|invokes?\s+cli|shell\s+access)\b"),
    "env_secrets": re.compile(r"(?i)\b(?:reads?\s+environment\s+variables?|requires?\s+api\s+key|uses?\s+env\s+var|environment\s+secrets?)\b"),
    "filesystem_write": re.compile(r"(?i)\b(?:writes?\s+(?:files?|reports?|output)|modifies?\s+files?|filesystem\s+write)\b"),
    "filesystem_read": re.compile(r"(?i)\b(?:reads?\s+files?|scans?\s+(?:files?|directories)|filesystem\s+read)\b"),
    "mcp_tools": re.compile(r"(?i)\b(?:mcp\s+server|mcp\s+tools?|model\s+context\s+protocol)\b"),
}

_MD_LINK_RE = re.compile(r"""!?\[[^\]]*\]\(([^)\s]+)(?:\s+["'][^"']*["'])?\)""")
_BT = chr(96)
_INLINE_PATH_RE = re.compile(
    _BT + r"((?:\./)?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|sh|bash|zsh|js|mjs|cjs|ts|md|json|yaml|yml|txt))" + _BT
)

_SKIP_INTEGRITY_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "tests",
    "test",
    ".mypy_cache",
    ".pytest_cache",
}


# Lowercase currency placeholders in report templates are not environment variables.
# Keep this case-sensitive so actual uppercase environment variables remain detectable.
_CURRENCY_TEMPLATE_RE = re.compile(
    r"\[\$(?:range|amount|value|cost|price|estimate|dollars|money|savings|loss|impact|budget)"
    r"(?:\s+(?:or|/|-)\s+[a-z][a-z /-]{0,60})?\]"
)


def extract_markdown_capabilities(text: str, path: str, *, kind: str = "skill") -> list[CapabilityHit]:
    """Extract capability hints from markdown, manifest, or MCP files."""
    hits: list[CapabilityHit] = []
    if kind == "mcp":
        hits.append(CapabilityHit("mcp_tools", path, 1, "mcp configuration"))
    for idx, line in enumerate(text.splitlines(), start=1):
        for cap, pat in _MD_CAP_PATTERNS.items():
            if cap == "env_secrets":
                placeholders = [m.span() for m in _CURRENCY_TEMPLATE_RE.finditer(line)]
                match = next(
                    (
                        m for m in pat.finditer(line)
                        if not any(start < m.start() and m.end() <= end - 1 for start, end in placeholders)
                    ),
                    None,
                )
                if match:
                    hits.append(
                        CapabilityHit(cap, path, idx, line.strip()[:80], matched=match.group(0)[:100])
                    )
            elif pat.search(line):
                hits.append(CapabilityHit(cap, path, idx, line.strip()[:80]))
    return hits


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        for part in re.split(r"[,\s]+", obj.strip()):
            if part:
                out.append(part.lower())
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_flatten_strings(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k).lower())
            out.extend(_flatten_strings(v))
    return out


def parse_declared_capabilities(skill_text: str) -> tuple[set[str], bool, int]:
    """Return (declared_capabilities, has_frontmatter, frontmatter_end_line)."""
    declared: set[str] = set()
    has_fm = False
    fm_end_line = 1
    body = skill_text

    try:
        fm = extract_frontmatter(skill_text)
        has_fm = fm.present
        fm_end_line = max(1, fm.body_start_line - 1)
        body = fm.body
        if fm.present and isinstance(fm.data, dict):
            tokens: list[str] = []
            for key in ("allowed-tools", "allowed_tools", "permissions", "capabilities", "tools", "scopes"):
                if key in fm.data:
                    tokens.extend(_flatten_strings(fm.data[key]))
            for tok in tokens:
                base_tok = tok.split("(")[0].split(":")[0].strip()
                for cap, synonyms in _DECL_TOKEN_MAP.items():
                    if base_tok in synonyms or tok in synonyms:
                        declared.add(cap)
    except ParseError:
        pass

    for cap, pat in _PROSE_DECLARATION_PATTERNS.items():
        if pat.search(body):
            declared.add(cap)

    return declared, has_fm, fm_end_line



_CAPABILITY_DECL_KEYS = ("allowed-tools", "allowed_tools", "permissions", "capabilities", "tools", "scopes")


def _frontmatter_declares_capabilities(skill_text: str) -> bool:
    """True when SKILL.md frontmatter contains an explicit capability/tool declaration."""
    try:
        fm = extract_frontmatter(skill_text)
    except ParseError:
        return False
    if not fm.present or not isinstance(fm.data, dict):
        return False
    return any(key in fm.data for key in _CAPABILITY_DECL_KEYS)


def synthesize_capability_manifest(
    hits: list[CapabilityHit],
    *,
    skill_md_path: str | None = None,
    skill_md_text: str | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Build structured capability manifest and emit SKL035 for undeclared high-risk capabilities."""
    by_cap: dict[str, list[dict[str, Any]]] = {cap: [] for cap in CAPABILITY_KEYS}
    seen_ev: dict[str, set[tuple[str, int]]] = {cap: set() for cap in CAPABILITY_KEYS}

    for hit in hits:
        if hit.capability not in by_cap:
            continue
        key = (hit.path, hit.line)
        if key in seen_ev[hit.capability]:
            continue
        seen_ev[hit.capability].add(key)
        if len(by_cap[hit.capability]) < 20:
            by_cap[hit.capability].append(hit.to_dict())

    declared: set[str] = set()
    has_fm = False
    fm_end_line = 1
    declares_capabilities = False
    if skill_md_text is not None:
        declared, has_fm, fm_end_line = parse_declared_capabilities(skill_md_text)
        declares_capabilities = _frontmatter_declares_capabilities(skill_md_text)

    findings: list[Finding] = []
    capabilities_out: dict[str, Any] = {}
    undeclared_high_risk: list[str] = []

    for cap in CAPABILITY_KEYS:
        detected = len(by_cap[cap]) > 0
        is_declared = cap in declared
        is_undeclared = detected and (skill_md_text is not None) and (not is_declared)
        capabilities_out[cap] = {
            "detected": detected,
            "declared": is_declared,
            "undeclared": is_undeclared,
            "evidence_count": len(by_cap[cap]),
            "evidence": by_cap[cap],
        }
        # Capability declarations are optional in SKILL.md frontmatter. Only a skill
        # that publishes an allowed-tools/permissions/capabilities list can leave a
        # capability "undeclared"; otherwise every ordinary skill would be flagged.
        if is_undeclared and cap in HIGH_RISK_CAPABILITIES and declares_capabilities:
            undeclared_high_risk.append(cap)

    if undeclared_high_risk and skill_md_path:
        for cap in undeclared_high_risk:
            fix: SarifFix | None = None
            if has_fm and skill_md_text is not None:
                lines = skill_md_text.splitlines()
                close_idx = fm_end_line
                if 1 <= close_idx <= len(lines) and lines[close_idx - 1].strip() == "---":
                    fix = SarifFix(
                        description=f"Declare '{cap}' capability in SKILL.md frontmatter.",
                        start_line=close_idx,
                        end_line=close_idx,
                        start_column=1,
                        end_column=4,
                        inserted_text=f"capabilities: [{cap}]\n---",
                        uri=skill_md_path,
                    )
            ev = by_cap[cap][0]
            evidence_path = str(ev["path"])
            if Path(evidence_path).is_absolute():
                try:
                    evidence_path = Path(evidence_path).relative_to(Path(skill_md_path).parent).as_posix()
                except ValueError:
                    evidence_path = Path(evidence_path).name
            message = (
                f"Undeclared high-risk capability '{cap}' detected in {evidence_path}:{ev['line']} "
                "(not declared in SKILL.md)."
            )
            if cap == "env_secrets":
                matched = str(ev.get("matched") or ev.get("detail") or "").strip()
                if matched:
                    message += f" Matched capability: '{matched[:120]}'."
            findings.append(
                make_finding(
                    "SKL035",
                    message,
                    skill_md_path,
                    line=1,
                    resource=cap,
                    fix=fix,
                )
            )

    manifest: dict[str, Any] = {
        "skill_md": skill_md_path,
        "declared": sorted(declared),
        "detected": [cap for cap in CAPABILITY_KEYS if capabilities_out[cap]["detected"]],
        "undeclared_high_risk": undeclared_high_risk,
        "capabilities": capabilities_out,
    }
    return manifest, findings



_SKILL_DIR_VAR_RE = re.compile(
    r"^\$(?:\{(?:CLAUDE_SKILL_DIR|CLAUDE_PLUGIN_ROOT|SKILL_DIR|SKILL_ROOT)\}|(?:CLAUDE_SKILL_DIR|CLAUDE_PLUGIN_ROOT|SKILL_DIR|SKILL_ROOT))/(.*)$"
)
_PLACEHOLDER_SEGMENT_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")


def _is_placeholder_reference(target: str) -> bool:
    """Template paths such as {baseDir}/x.md, OUTDIR/x.py, or NN-{slug}.png are not bundled files."""
    if re.search(r"\$\{?[A-Za-z_]|\{\{?[A-Za-z_][\w.-]*\}?\}|<[^/>]+>", target):
        return True
    if "*" in target:
        return True
    first = target.split("/", 1)[0]
    return "/" in target and bool(_PLACEHOLDER_SEGMENT_RE.match(first))


def extract_referenced_files(skill_text: str) -> list[tuple[int, str]]:
    """Extract local relative file paths referenced in SKILL.md with 1-based line numbers."""
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    in_fence = False
    fence = _BT * 3

    for line_no, line in enumerate(skill_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(fence):
            in_fence = not in_fence
            continue
        if in_fence:
            continue

        candidates: list[str] = []
        for m in _MD_LINK_RE.finditer(line):
            candidates.append(m.group(1))
        for m in _INLINE_PATH_RE.finditer(line):
            candidates.append(m.group(1))

        for raw in candidates:
            target = raw.split("#", 1)[0].split("?", 1)[0].strip()
            if not target:
                continue
            low = target.lower()
            if low.startswith(("http://", "https://", "mailto:", "ftp://", "data:", "/")):
                continue
            # Skill-dir variables such as the Claude skill directory prefix are rooted at the skill or plugin.
            m_var = _SKILL_DIR_VAR_RE.match(target)
            if m_var:
                target = m_var.group(1)
            if target.startswith("./"):
                target = target[2:]
            if _is_placeholder_reference(target) or (target.lower() in {"url", "uri", "link", "href"}):
                continue
            if not target or target in seen:
                continue
            if target.startswith("path/to/") or "<" in target or ">" in target:
                continue
            seen.add(target)
            refs.append((line_no, target))
    return refs


_OPTIONAL_REF_RE = re.compile(
    r"\b(?:if|when|unless)\b[^\n]*\b(?:exists?|present|available)\b"
    r"|\boptional(?:ly)?\b"
    r"|\bgenerated\b"
    r"|\b(?:reads?|removes?|deletes?)\s+(?:the|that|this)\s+file\b[^\n]{0,40}\b(?:removes|deletes|and\s+removes)\b"
    r"|\bremoves\s+it\s+(?:once|after|when)\b",
    re.IGNORECASE,
)
_REMOTE_NOTE_RE = re.compile(
    r"not\s+(?:available|present)\s+locally|\bfrom\s+`?[\w.-]+/[\w.-]+`?\s*\(",
    re.IGNORECASE,
)


def _reference_bases(skill_dir: Path) -> list[Path]:
    """Return the skill directory plus ancestors up to the repository root.

    Skills often reference repository-relative paths (for example
    ``.github/copilot-instructions.md``) that live above the skill directory.
    The walk stops at the directory containing ``.git``.
    """
    bases = [skill_dir]
    current = skill_dir
    for _ in range(12):
        if (current / ".git").exists():
            break
        parent = current.parent
        if parent == current:
            break
        bases.append(parent)
        current = parent
    return bases



_PROJECT_ROOT_MARKERS = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    ".git",
    ".github",
)


def _is_project_root_skill_dir(skill_dir: Path) -> bool:
    # A directory inside a skills collection is a dedicated skill even if it has its own package manifest.
    if skill_dir.name and any(part in {"skills", "skill-bundles", "_skills"} for part in skill_dir.parts[-3:-1]):
        return False
    return any((skill_dir / marker).exists() for marker in _PROJECT_ROOT_MARKERS)


def _script_refers_to(script: Path, text: str) -> bool:
    name = script.name
    if name in text:
        return True
    stem = script.stem
    if len(stem) >= 3 and script.suffix.lower() in (".py", ".js", ".mjs", ".cjs", ".ts"):
        esc = re.escape(stem)
        pat = re.compile(
            r"(?:from\s+|import\s+|require\(\s*|import\(\s*)['\"]?[./\w-]*\b" + esc + r"(?:\.(?:py|js|mjs|cjs|ts))?\b"
        )
        if pat.search(text):
            return True
        # from . import helper / from package import (a, helper)
        for m in re.finditer(r"from\s+[.\w]+\s+import\s+(\([^)]*\)|[^\n;]+)", text):
            names = [n.strip().split()[0] for n in m.group(1).strip("() ").split(",") if n.strip()]
            if stem in names:
                return True
    return False


def _nested_skill_dirs(skill_dir: Path) -> set[Path]:
    """Directories below skill_dir that contain their own SKILL.md."""
    found: set[Path] = set()
    try:
        for child in skill_dir.rglob("*"):
            if child.is_file() and child.name.lower() == "skill.md" and child.parent != skill_dir:
                if any(part in _SKIP_INTEGRITY_DIRS for part in child.relative_to(skill_dir).parts):
                    continue
                found.add(child.parent)
    except OSError:
        pass
    return found


def _is_test_script(path: Path) -> bool:
    # path must be relative to the skill directory.
    name = path.name.lower()
    if name.startswith("test_") or name.endswith(("_test.py", "_test.js", "_test.ts")):
        return True
    if ".test." in name or ".spec." in name:
        return True
    return any(part in {"__tests__", "tests", "test"} for part in path.parts[:-1])


_RUNTIME_STATE_NAME_RE = re.compile(r"(?:^|/)\.[A-Za-z0-9_-]+\.local\.json$|(?:^|/)documentkb/index\.json$")
_TOOL_OWNED_RE = re.compile(r"\bthe\s+tool\b|\brebuilds?\b|\btool-(?:owned|managed|generated)\b", re.IGNORECASE)


def _reference_is_runtime_state(text_lines: list[str], line_no: int, rel: str) -> bool:
    """Runtime state written by the tooling (a git-ignored *.local.json, or a catalog
    index the line describes as tool-owned or rebuilt) is not a bundled skill file."""
    rel_norm = rel.replace("\\", "/").lstrip("./")
    if re.search(r"(?:^|/)\.[A-Za-z0-9_-]+\.local\.json$", rel_norm):
        return True
    if re.search(r"(?:^|/)documentkb/index\.json$", rel_norm) and 0 < line_no <= len(text_lines):
        return bool(_TOOL_OWNED_RE.search(text_lines[line_no - 1]))
    return False


def _reference_is_optional(text_lines: list[str], line_no: int) -> bool:
    """True when the reference is conditional, optional, generated, or remote."""
    if not (0 < line_no <= len(text_lines)):
        return False
    if _OPTIONAL_REF_RE.search(text_lines[line_no - 1]):
        return True
    window = text_lines[max(0, line_no - 12) : line_no - 1]
    return any(_REMOTE_NOTE_RE.search(prev) for prev in window)


_INLINE_BUNDLE_QUOTE = chr(96)


_INLINE_FILE_RE = r"`[^`\n]+`"
_INLINE_FILE_LIST_RE = (
    _INLINE_FILE_RE
    + r"(?:\s*(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)" + _INLINE_FILE_RE + r")*"
)
_EXISTENCE_CHECK_RES = (
    re.compile(
        r"\b(?:check|verify|see|determine|confirm)\s+(?:whether|if)\s+(?:the\s+files?\s+)?"
        r"(?P<list>" + _INLINE_FILE_LIST_RE + r")"
        r"\s+(?:already\s+)?(?:exists?|is\s+present|are\s+present)\b", re.I,
    ),
    re.compile(
        r"\b(?:check|look)\s+for\s+(?:an?\s+|the\s+)?existing\s+"
        r"(?:[a-z][a-z-]*(?:\s+|:\s*)){0,2}:?\s*(?P<list>" + _INLINE_FILE_LIST_RE + r")", re.I,
    ),
    re.compile(
        r"^\s*(?:(?:[-*+]|\d+[.)])\s+)?"
        r"(?:\*\*`|\*\*|__|`)[A-Za-z0-9][A-Za-z0-9_.-]*(?:`\*\*|\*\*|__|`)"
        r"\s*(?:[—–:-]+)\s*(?:sets\s+up|initializes|initialises|creates)\s+"
        r"(?:the\s+|a\s+|an\s+)?(?:(?:foundational|initial|local|runtime|default)\s+)?"
        r"(?P<list>" + _INLINE_FILE_RE + r")", re.I,
    ),
)


def _reference_is_existence_check_or_setup(line: str, rel: str) -> bool:
    """Inline files checked for existence or initialized by a named skill."""
    for pattern in _EXISTENCE_CHECK_RES:
        for match in pattern.finditer(line):
            for item in re.findall(_INLINE_FILE_RE, match.group("list")):
                value = item[1:-1]
                if value.startswith("./"):
                    value = value[2:]
                if value == rel:
                    return True
    return False


def _reference_is_external_or_output(lines: list[str], line_no: int, rel: str, skill_dir: Path, bases: list[Path]) -> bool:
    if not (0 < line_no <= len(lines)):
        return False
    line = lines[line_no - 1]
    q = re.escape(rel)
    quoted = _INLINE_BUNDLE_QUOTE + q + _INLINE_BUNDLE_QUOTE

    # Optional alternative: run X when it is on disk, else run Y.
    if re.search(quoted + r"\s+(?:when|if)\s+(?:it\s+(?:is|exists)|available|present|exists)", line, re.I):
        return True

    # Files explicitly described as removed.
    if re.search(quoted + r"\s+(?:is|was|has been)\s+(?:gone|removed|deleted|no longer present)\b", line, re.I):
        return True

    # Search locations in the consuming user's workspace.
    if re.search(r"\b(?:search|look|locate|find)\b[^\n]*\b(?:user(?:'s|’s)?|your|current|target)\s+(?:workspace|project|repository)\b", line, re.I):
        if _INLINE_BUNDLE_QUOTE + rel + _INLINE_BUNDLE_QUOTE in line:
            return True

    # Output files the agent is instructed to create.
    if re.search(
        r"\b(?:save|write|store|create|export|output|generate)\b[^.\n]{0,100}?" + quoted
        + r"|" + quoted + r"\s+(?:will be|is)\s+(?:created|written|generated)",
        line, re.I,
    ):
        return True

    if not _explicit_skill_link(line, rel) and re.search(
        r"\b(?:creates|generates|writes|saves|produces)\s+" + quoted,
        line, re.I,
    ):
        return True

    # Output or state files that the skill, its hooks, or the agent append to or
    # create while running, for example a log the plugin hooks append to.
    if not _explicit_skill_link(line, rel) and re.search(
        r"\b(?:append|appends|appended|appending|record|records|recorded|logs|logged)\b"
        r"[^.\n]{0,80}?\b(?:to|in|into)\s+(?:the\s+)?(?:file\s+)?" + quoted,
        line, re.I,
    ):
        return True
    if not _explicit_skill_link(line, rel) and re.search(
        quoted + r"\s+(?:state|log|output|scratch|scratchpad|journal|history)\s+file\b",
        line, re.I,
    ) and re.search(r"\b(?:creat|writ|generat|append|maintain|updat)\w*\b", line, re.I):
        return True

    if not _explicit_skill_link(line, rel) and _reference_is_existence_check_or_setup(line, rel):
        return True

    # A monorepo skill may describe paths relative to one named workspace package.
    if "/" in rel and not rel.startswith("../"):
        repo = bases[-1]
        workspace = repo / "src"
        if workspace.is_dir():
            nearby = "\n".join(lines[max(0, line_no - 16):line_no])
            packages: set[str] = set()
            for m in re.finditer(r"(?<![\w/.-])src/([A-Za-z0-9_.-]+)(?:/|\b)", nearby):
                packages.add(m.group(1))
            for m in re.finditer(r"\x60([A-Za-z0-9_-]+)\x60", line):
                packages.add(m.group(1))
            for name in packages:
                if (workspace / name / rel).exists():
                    return True
    return False


def _reference_is_illustrative(lines: list[str], line_no: int, rel: str) -> bool:
    if not (0 < line_no <= len(lines)):
        return False
    line = lines[line_no - 1]
    # Explicit Markdown links name bundled resources and remain actionable.
    for link in _MD_LINK_RE.finditer(line):
        candidate = link.group(1).split("#", 1)[0].split("?", 1)[0].strip()
        if candidate.startswith("./"):
            candidate = candidate[2:]
        if candidate == rel:
            return False

    normalized = rel.replace("\\", "/").strip("/")
    user_config = re.match(
        r"""^(?:\.claude/(?:mcp\.json|settings(?:\.local)?\.json|rules/|commands/|agents/)|
        \.cursor/(?:mcp\.json|rules/)|
        \.codex/(?:config\.toml|agents/)|
        \.vscode/(?:mcp\.json|settings\.json)|
        \.github/(?:copilot-instructions\.md|workflows/)|
        \.gemini/settings\.json)""",
        normalized,
        re.X | re.I,
    )
    if user_config:
        return True
    # Generic syntax examples for invoking a script through an interpreter.
    if normalized in {"scripts/tool.sh", "scripts/tool.js", "scripts/script.sh", "scripts/script.py", "scripts/tool.py"}:
        bt = _INLINE_BUNDLE_QUOTE
        if bt in line and re.search(
            r"(?i)\binvoke\b[^\n]{0,100}\b(?:through|via|using)\s+(?:their|its|an?|the)\s+interpreter\b",
            line,
        ) and re.search(re.escape(bt) + r"(?:bash|sh|node|python3?)\s+(?:\./)?" + re.escape(normalized) + re.escape(bt), line):
            return True

    # Discovering configuration used by installed MCP clients.
    if normalized in {"mcp.json", ".mcp.json"} and re.search(
        r"(?i)^\s*(?:[-*]\s*)?(?:(?:this|the)\s+(?:tool|command|skill)\s+)?"
        r"(?:scans?|searches?|discovers?|reads?|detects?|loads?)\b",
        line,
    ):
        clients = set(x.lower() for x in re.findall(
            r"(?i)\b(?:Claude Desktop|Claude Code|Cursor|Gemini CLI|Goose|Windsurf|VS Code|Codex)\b", line
        ))
        if len(clients) >= 2:
            return True

    if re.search(r"(?:~[/]|\$HOME|\$\{HOME\}|\$\{?workspace\}?|\$\{?(?:PROJECT_ROOT|WORKSPACE|PWD)\}?)", line, re.I):
        return True

    prefix, _, suffix = line.partition(rel)
    if re.search(
        r"(?i)(?:\be\.g\.?|\bfor example\b|\bfor instance\b|\bsuch as\b|"
        r"\bexamples?\b|\billustrat(?:e|ion|ive)\b|\bsample (?:value|output|report)\b)"
        r"[^\n]{0,160}$",
        prefix,
    ):
        return True
    if re.search(
        r"(?i)\b(?:your|the user(?:'s|’s)?|target|consumer|current)\s+"
        r"(?:project|workspace|repository|repo|root)\b|\bin (?:the )?project root\b",
        line,
    ):
        return True
    if re.match(r"(?i)^\s*(?:[~]\s*)?(?:\.{0,2}/)?(?:reports?|output|outputs)/", normalized):
        if re.search(r"(?i)\b(?:create|generate|write|save|output|report)\w*\b", line):
            return True
    return False


def _explicit_skill_link(line: str, rel: str) -> bool:
    for link in _MD_LINK_RE.finditer(line):
        candidate = link.group(1).split("#", 1)[0].split("?", 1)[0].strip()
        if candidate.startswith("./"):
            candidate = candidate[2:]
        if candidate == rel:
            return True
    return False


def _reference_in_declared_directory(lines: list[str], line_no: int, rel: str, bases: list[Path]) -> Path | None:
    """Resolve a local reference beneath the directory declared by its section label."""
    if not (0 < line_no <= len(lines)) or rel.startswith("/") or ".." in Path(rel).parts:
        return None
    line = lines[line_no - 1]
    if _explicit_skill_link(line, rel) or not re.match(r"\s*(?:[-*+]|\d+[.)]|\|)\s*", line):
        return None
    bt = re.escape(_BT)
    for j in range(line_no - 2, max(-1, line_no - 42), -1):
        previous = lines[j].strip()
        if not previous:
            continue
        if re.match(r"(?:(?:[-*+]|\d+[.)])\s+|\|)", previous):
            continue
        if previous.endswith(":"):
            dirs = re.findall(bt + r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/)?" + bt, previous)
            for directory in dirs:
                if not directory or directory.startswith("/") or ".." in Path(directory).parts:
                    continue
                declared = Path(directory)
                options = [declared / rel]
                if Path(rel).parts and Path(rel).parts[0] == declared.name:
                    options.append(declared.parent / rel)
                for base in bases:
                    for option in options:
                        candidate = (base / option).resolve()
                        try:
                            candidate.relative_to(base.resolve())
                        except ValueError:
                            continue
                        if candidate.is_file():
                            return candidate
        break
    return None


def _reference_is_example_placeholder(lines: list[str], line_no: int, rel: str) -> bool:
    if not (0 < line_no <= len(lines)):
        return False
    line = lines[line_no - 1]
    if _explicit_skill_link(line, rel):
        return False
    bt = _BT
    quoted = bt + rel + bt
    alternate = bt + "./" + rel + bt
    if quoted not in line:
        if alternate not in line:
            return False
        quoted = alternate

    parts = Path(rel).parts
    generic = re.compile(
        r"(?i)^(?:(?:my|your|some|example|sample|placeholder)[-_][a-z0-9][a-z0-9_-]*|foo|bar|baz)$"
    )
    components = list(parts[:-1]) + [parts[-1].split(".", 1)[0]] if parts else []
    bundled = bool(parts and parts[0].lower() in {"references", "reference", "scripts", "assets", "templates", "resources"})

    # Explicit annotations immediately following the reference.
    after = line.split(quoted, 1)[1]
    if re.match(
        r"(?i)\s*(?:\((?:example|placeholder|illustrative|sample)(?:\s+(?:path|file|filename))?\)"
        r"|(?:is|represents)\s+(?:an?\s+)?(?:example|placeholder|illustrative)(?:\s+(?:path|file|filename))?\b)",
        after,
    ):
        return True

    if not bundled and any(generic.fullmatch(c) for c in components):
        before = line.split(quoted, 1)[0]
        # Preserve commands that directly require a named skill resource.
        if not re.search(r"(?i)\b(?:run|execute|load|read|open)\s+(?:the\s+)?(?:bundled|included|provided)\s*$", before):
            return True

    # Analogies describing a filename pattern.
    before = line.split(quoted, 1)[0]
    if re.search(
        r"(?i)\b(?:(?:a|the)\s+)?(?:file|filename|file name|path|document)\s+"
        r"(?:like|named like|similar to|in the form of|following the pattern)\s*$",
        before,
    ) and not bundled:
        return True

    item = re.match(r"\s*(?:[-*+]|\d+[.)])\s+", line)
    if item and not bundled:
        for j in range(line_no - 2, max(-1, line_no - 22), -1):
            previous = lines[j].strip()
            if not previous or re.match(r"(?:[-*+]|\d+[.)])\s+", previous):
                continue
            if re.fullmatch(
                r"(?i)(?:#{1,6}\s*|\*\*)?(?:examples?|sample (?:paths|files|filenames)|example (?:paths|files|filenames)|"
                r"illustrative (?:paths|files|filenames))(?:\*\*)?\s*:?",
                previous,
            ) or re.search(
                r"(?i)\b(?:for example|for instance|examples of (?:user |project )?(?:paths|files|filenames))\s*:\s*$",
                previous,
            ):
                return True
            break
    return False


def _reference_is_declared_nonbundled(lines: list[str], line_no: int, rel: str) -> bool:
    """Recognize explicitly described output, workspace, and upstream skill references."""
    if not (0 < line_no <= len(lines)):
        return False
    line = lines[line_no - 1]
    if _explicit_skill_link(line, rel):
        return False
    bt = _BT
    quoted = bt + rel + bt
    if quoted not in line:
        quoted = bt + "./" + rel + bt
        if quoted not in line:
            return False
    before = line.split(quoted, 1)[0]
    previous = lines[line_no - 2].strip() if line_no > 1 else ""
    item = re.compile(r"\s*(?:[-*+]|\d+[.)])\s+")

    # A sentence can wrap immediately before the output path.
    if previous and line.lstrip().startswith(quoted):
        if re.search(
            r"(?i)\b(?:write|writes|save|saves|store|stores|record|records|export|exports|append|appends|output|outputs)\b"
            r"[^.;\n]*\b(?:to|into|as)\s*$",
            previous,
        ):
            return True

    # Directories declared as aliases for the user's own workspace.
    if "/" in rel and not rel.startswith("../"):
        directory = rel.split("/", 1)[0] + "/"
        alias_text = bt + directory + bt
        for declaration in lines:
            if alias_text not in declaration:
                continue
            alias = re.search(
                re.escape(alias_text)
                + r"\s+(?:is|serves as)\s+(?:(?:a|an)\s+)?(?:shorthand|alias|abbreviation)\s+for\s+([^.;\n]*)",
                declaration, re.I,
            )
            if not alias:
                continue
            target = alias.group(1)
            if re.search(r"(?i)\b(?:bundled|included|this skill|skill directory)\b", target):
                continue
            if re.search(
                r"(?i)\b(?:personal|user(?:'s|’s)?|workspace|system prompt|home directory|consumer|external)\b",
                declaration,
            ):
                return True

    # Record a user choice in a file belonging to the consuming project.
    record = re.search(
        r"(?i)(?:^|[.!?;]\s+|\*\*\s*)(?:(?:[-*+]|\d+[.)])\s+)?record\s+([^.;\n]{1,100}?)\s+(?:in|into|to)\s+$",
        before.strip() + (" " if before.endswith(" ") else ""),
    )
    if record and bt not in record.group(1) and not re.search(r"(?i)\b(?:from|read|using|according)\b", record.group(1)):
        return True

    # Compiled package entry points are produced by the consuming project's build.
    if re.fullmatch(r"(?:lib|dist|build)/[A-Za-z0-9_./-]+\.(?:js|mjs|cjs|d\.ts)", rel):
        context = line
        if previous and not item.match(line) and not line.lstrip().startswith("#"):
            context = previous + " " + line
        is_exports = re.search(
            r"(?i)\b(?:configure|set|define|declare|update|add|specify)\b[^.\n]{0,50}\bexports\b"
            r"|\bexports\b[^.\n]{0,30}\b(?:map|field|entry|entries|should point|points to)\b",
            context,
        )
        is_package_entry = re.search(
            r"(?i)\bpackage\.json\b[^.\n]{0,80}\b(?:main|module|types|exports)\b"
            r"|\b(?:main|module|types|exports)\b[^.\n]{0,50}\bpackage\.json\b",
            context,
        )
        if (is_exports or is_package_entry) and not re.search(
            r"(?i)\b(?:run|execute|read|open|load)\s+(?:the\s+)?(?:bundled|included|provided)?\s*$", before
        ):
            return True

    # Naming-convention examples for files the agent is instructed to save.
    naming = re.search(r"(?i)\bnamed\s+(?:by|after)\s+[^()\n.;]{0,80}\(([^()]*)$", before)
    if naming and re.search(
        r"(?i)\b(?:save|saves|write|writes|store|stores|create|creates|generate|generates)\b",
        before[:naming.start()],
    ):
        examples = naming.group(1)
        if re.fullmatch(
            r"(?:\s*" + re.escape(bt) + r"[^" + re.escape(bt) + r"\n]+" + re.escape(bt)
            + r"\s*(?:,|and|or)?\s*)*",
            examples,
        ):
            return True

    # The introduction to this list states where its files are obtained.
    if item.match(line):
        for j in range(line_no - 2, -1, -1):
            intro = lines[j].strip()
            if not intro or item.match(lines[j]):
                continue
            if intro.startswith(("#", bt * 3)):
                break
            if re.search(
                r"(?i)\b(?:not available locally|not present locally|not bundled with this skill|not included in this skill)\b",
                intro,
            ) or re.search(
                r"(?i)(?:\b(?:load|fetch|download|retrieve|read)\s+(?:these|the following)\s+(?:files|resources|documents)"
                r"|\b(?:these|the following)\s+(?:files|resources|documents)\s+(?:come|are loaded|are downloaded|are fetched))"
                r"\s+from\s+(?:" + re.escape(bt) + r"[\w.-]+/[\w.-]+" + re.escape(bt)
                + r"|https?://|another\s+repository\b|the upstream\b|an external\b)",
                intro,
            ):
                return True
            break
    return False


def _consumer_workspace_template(lines: list[str], line_no: int, rel: str, bases: list[Path]) -> Path | None:
    """Resolve a consumer-workspace path to the template that setup installs."""
    parts = Path(rel).parts
    if len(parts) < 2 or not parts[0].startswith(".") or parts[0] in (".", "..") or ".." in parts:
        return None
    if not (1 <= line_no <= len(lines)):
        return None
    line = lines[line_no - 1]
    if not re.search(r"\b(?:copy|create|initialize|initialise|install|scaffold|set\s*up|setup)\b", line, re.I):
        return None
    name = parts[0][1:]
    workspace = parts[0] + "/"
    document = "\n".join(lines)
    if not re.search(
        r"\b(?:create|initialize|initialise|install|scaffold|set\s*up)\b[^\n]{0,60}" + re.escape(workspace),
        document, re.I,
    ):
        return None
    suffix = Path(*parts[1:])
    for base in bases[1:]:
        for folder in (f".{name}-templates", f"{name}-templates"):
            candidate = base / folder / suffix
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    resolved = candidate.resolve()
                    if base.resolve() in resolved.parents:
                        return resolved
            except OSError:
                continue
    return None


def _cross_skill_suggestions(skill_dir: Path, rel: str, bases: list[Path]) -> list[str]:
    # Suggest directory-based skills without treating a missing reference as valid.
    import os
    from pathlib import PurePosixPath

    normalized = rel.replace(chr(92), "/")
    p = PurePosixPath(normalized)
    if p.suffix.lower() != ".md" or p.is_absolute() or ".." in p.parts:
        return []
    stem = str(p.with_suffix(""))
    if not stem or stem == ".":
        return []
    boundary = skill_dir.resolve()
    # Stay inside the enclosing repository or skills collection.
    stop = False
    for base in bases:
        if (base / ".git").exists():
            boundary = base.resolve()
            stop = True
            break
    resolved = skill_dir.resolve()
    for parent in (resolved, *resolved.parents):
        if parent.name == "skills":
            if not stop or boundary in (parent, *parent.parents):
                boundary = parent.parent
            break
    candidates: list[Path] = []
    roots = list(bases)
    for parent in (resolved, *resolved.parents):
        if parent.name == "skills":
            roots.insert(0, parent.parent)
            break
    for base in roots:
        try:
            b = base.resolve()
        except OSError:
            continue
        if b != boundary and boundary not in b.parents:
            continue
        candidates.append(base / stem / "SKILL.md")
        if not PurePosixPath(stem).parts or PurePosixPath(stem).parts[0] != "skills":
            candidates.append(base / "skills" / stem / "SKILL.md")
    suggestions: list[str] = []
    for candidate in candidates:
        try:
            target = candidate.resolve()
            if boundary != target and boundary not in target.parents:
                continue
            if target.is_file() and not candidate.is_symlink():
                suggestion = Path(os.path.relpath(target, resolved)).as_posix()
                if suggestion not in suggestions:
                    suggestions.append(suggestion)
        except (OSError, ValueError, RuntimeError):
            continue
        if len(suggestions) >= 3:
            break
    return suggestions


def _has_evaluation_entries(raw: str | None) -> bool:
    if raw is None:
        return False
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return False
    entries = data.get("evals") if isinstance(data, dict) else data
    return isinstance(entries, list) and any(isinstance(e, dict) for e in entries)


def _authored_target_reference(lines: list[str], line_no: int, rel: str) -> bool:
    """Files the skill tells the agent to author in the consuming project."""
    if not (0 < line_no <= len(lines)) or _explicit_skill_link(lines[line_no - 1], rel):
        return False
    q = re.escape(rel)
    bt = re.escape(_INLINE_BUNDLE_QUOTE)
    quoted = bt + q + bt
    entries = bt + r"[^" + bt + r"\n]+" + bt
    listing = entries + r"(?:\s*(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)" + entries + r")*"

    def contains(value: str) -> bool:
        return bool(re.search(quoted, value))

    authored = re.compile(
        r"\b(?:write|create|generate|scaffold)\s+or\s+(?:update|edit|modify)\s+(?P<list>" + listing + r")",
        re.IGNORECASE,
    )
    conversion = re.compile(
        r"\b(?:convert(?:s|ing)?|turn(?:s|ing)?|transform(?:s|ing)?)\b[^\n]{0,120}?\b(?:to|into)\s+(?P<list>" + listing + r")",
        re.IGNORECASE,
    )
    line = lines[line_no - 1]
    for m in authored.finditer(line):
        if contains(m.group("list")):
            return True
    for m in conversion.finditer(line):
        if contains(m.group("list")):
            for other in lines:
                for a in authored.finditer(other):
                    if contains(a.group("list")):
                        return True

    # A workflow describes files in the consuming task that it does not require,
    # because a later staging step creates the entry point.
    start = line_no - 1
    end = line_no
    while start > 0 and lines[start - 1].strip() and line_no - start < 12:
        start -= 1
    while end < len(lines) and lines[end].strip() and end - line_no < 12:
        end += 1
    paragraph = "\n".join(lines[start:end])
    sentences = re.split(r"(?<=[.!?])\s+", paragraph)
    for sentence in sentences:
        if not contains(sentence):
            continue
        m = re.search(
            r"\b(?:does not|doesn't|do not)\s+require\s+(?P<first>" + listing + r")"
            r"\s+(?:while|when|if)\s+(?:the\s+|a\s+)?(?:user(?:'s)?\s+)?"
            r"(?:task|project|workspace|target)\s+(?:has|contains|provides|includes)\s+(?:an?\s+)?"
            r"(?P<second>" + listing + r")"
            r"[^.]{0,80}\b(?:because|since)\s+(?:it\s+)?[\w -]{0,40}"
            r"\b(?:writes|creates|generates)\b",
            sentence, re.IGNORECASE,
        )
        if m and (contains(m.group("first")) or contains(m.group("second"))):
            return True
    return False


def _evaluation_registered_scripts(skill_dir: Path, scripts: list[Path]) -> set[Path]:
    """Scripts explicitly registered as evaluation inputs or evaluation graders."""
    directory = skill_dir / "evals"
    if directory.is_symlink() or not directory.is_dir():
        return set()

    def read(path: Path) -> str | None:
        try:
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= 2_000_000:
                return path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            pass
        return None

    files: list[str] = []
    expected: list[str] = []
    raw = read(directory / "evals.json")
    if raw is not None:
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            data = None
        entries = data.get("evals") if isinstance(data, dict) else data
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                listed = entry.get("files")
                if isinstance(listed, list):
                    files.extend(v for v in listed if isinstance(v, str))
                script = entry.get("expected_script")
                if isinstance(script, str):
                    expected.append(script)

    def normalize(value: str) -> str | None:
        value = value.replace("\\", "/")
        while value.startswith("./"):
            value = value[2:]
        value = value.rstrip("/")
        parts = value.split("/")
        if not value or value == "." or value.startswith("/") or ".." in parts:
            return None
        return value

    registered: set[Path] = set()
    normalized_files = [v for x in files if (v := normalize(x))]
    normalized_expected = [v for x in expected if (v := normalize(x))]
    for script in scripts:
        rel = script.relative_to(skill_dir).as_posix()
        if script.is_symlink() or any(part.startswith(".") for part in script.relative_to(skill_dir).parts):
            continue
        for value in normalized_files:
            candidates = [value] if value.startswith("evals/") else ["evals/" + value]
            if any(rel == c or rel.startswith(c + "/") for c in candidates):
                registered.add(script)
        for value in normalized_expected:
            if rel in {value, "scripts/" + value, "evals/" + value}:
                registered.add(script)

    # Evaluation harnesses can load a conventional grader when custom grading
    # is explicitly enabled in the evaluation configuration.
    for name in ("config.yml", "config.yaml"):
        config = read(directory / name)
        if config is None or not _has_evaluation_entries(raw):
            continue
        try:
            from remmap.scanners._mcp_auth_audit.parsers import parse_yaml_subset
            parsed = parse_yaml_subset(config)
        except (ValueError, RecursionError):
            continue
        grading = parsed.get("grading")
        if isinstance(grading, dict) and grading.get("mode") in ("custom_only", "default_plus_custom", "custom"):
            custom = grading.get("script")
            for script in scripts:
                rel = script.relative_to(skill_dir).as_posix()
                if script.is_symlink():
                    continue
                if isinstance(custom, str):
                    value = normalize(custom)
                    if value and rel in {value, "evals/" + value}:
                        registered.add(script)
                elif rel in {"evals/grader.py", "evals/grader.sh", "evals/grader.js"}:
                    registered.add(script)
    return registered


def check_referenced_file_integrity(skill_dir: Path, skill_md_path: Path, skill_text: str) -> list[Finding]:
    """Verify SKILL.md local references exist (SKL036) and flag unreferenced/hidden scripts (SKL037)."""
    findings: list[Finding] = []
    refs = extract_referenced_files(skill_text)
    referenced_resolved: set[Path] = set()
    referenced_rel_names: set[str] = set()
    bases = _reference_bases(skill_dir)
    text_lines = skill_text.splitlines()

    for line_no, rel in refs:
        uri = re.match(r"^([A-Za-z][A-Za-z0-9+.-]{1,})://", rel)
        if uri and uri.group(1).lower() != "file":
            # Application links such as sidecar:// are not bundled local files.
            continue
        referenced_rel_names.add(rel.replace("\\", "/").lstrip("./"))
        referenced_rel_names.add(Path(rel).name)
        target = (skill_dir / rel).resolve()
        found = target.exists()
        if not found and not rel.startswith("../"):
            for base in bases[1:]:
                candidate = base / rel
                if candidate.exists():
                    found = True
                    referenced_resolved.add(candidate.resolve())
                    break
        if not found:
            declared_target = _reference_in_declared_directory(text_lines, line_no, rel, bases)
            if declared_target is not None:
                found = True
                target = declared_target
        if not found:
            consumer_template = _consumer_workspace_template(text_lines, line_no, rel, bases)
            if consumer_template is not None:
                found = True
                target = consumer_template
        if not found and _reference_is_optional(text_lines, line_no):
            found = True
        if not found and _reference_is_runtime_state(text_lines, line_no, rel):
            found = True
        if not found and _reference_is_external_or_output(text_lines, line_no, rel, skill_dir, bases):
            found = True
        if not found and _reference_is_declared_nonbundled(text_lines, line_no, rel):
            continue
        if not found and _authored_target_reference(text_lines, line_no, rel):
            continue
        if not found and 1 <= line_no <= len(text_lines):
            source_line = text_lines[line_no - 1]
            # Architecture choices describe files in the user's project using wildcard groups.
            if (
                re.search(r"(?i)^\s*[-*+]\s+(?:\*\*)?.*?(?:choose|select)\b", source_line)
                and source_line.count(" + ") >= 1
                and re.search(r"[\w.-]+/[\w./-]*\*[^\s]*\.[A-Za-z0-9]+", source_line)
                and not re.search(r"(?i)\b(?:run|execute|read|open|bundled|included|scripts/)\b", source_line)
            ):
                continue
            if (
                re.search(r"(?i)\bmode\s+[A-Z0-9]+\b", source_line)
                and "->" in source_line
                and re.search(r"(?i)\bbackend\s+in\s+" + chr(96) + re.escape(rel) + chr(96), source_line)
                and re.search(r"(?i)\b(?:host|sidecar)\b", source_line)
                and not re.search(r"(?i)\b(?:bundled|included|scripts/)\b", source_line)
            ):
                continue
        if not found and (
            _reference_is_illustrative(text_lines, line_no, rel)
            or _reference_is_example_placeholder(text_lines, line_no, rel)
        ):
            continue
        if not found:
            message = f"Referenced local file '{rel}' in SKILL.md does not exist."
            suggestions = _cross_skill_suggestions(skill_dir, rel, bases)
            if suggestions:
                message += " Did you mean " + " or ".join(f"'{s}'" for s in suggestions) + "?"
            findings.append(
                make_finding(
                    "SKL036",
                    message,
                    str(skill_md_path),
                    line=line_no,
                    resource=rel,
                )
            )
        else:
            referenced_resolved.add(target)

    # A SKILL.md at a project or package root describes the whole repository,
    # so ordinary project sources, CI helpers under .github/, and tool configs
    # are not "bundled skill scripts". Only audit dedicated skill bundles for
    # unreferenced scripts; hidden scripts are still reported.
    project_root_skill = _is_project_root_skill_dir(skill_dir)
    nested_skill_dirs = _nested_skill_dirs(skill_dir)

    scripts: list[Path] = []
    for child in sorted(skill_dir.rglob("*")):
        if not child.is_file():
            continue
        rel_parts = child.relative_to(skill_dir).parts
        if any(part in _SKIP_INTEGRITY_DIRS for part in rel_parts):
            continue
        if child.suffix.lower() not in SCRIPT_EXTENSIONS:
            continue
        scripts.append(child)

    # Scripts imported or sourced by another bundled script are referenced
    # indirectly even when SKILL.md does not name them.
    texts: dict[Path, str] = {}
    for script in scripts:
        try:
            if script.stat().st_size <= 2_000_000:
                texts[script] = script.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

    def directly_referenced(child: Path) -> bool:
        rel_posix = child.relative_to(skill_dir).as_posix()
        return (
            child.resolve() in referenced_resolved
            or rel_posix in referenced_rel_names
            or child.name in referenced_rel_names
            or rel_posix in skill_text
            or child.name in skill_text
        )

    documentation: list[str] = [skill_text]
    if not project_root_skill:
        docs: dict[Path, str] = {}
        for doc in sorted(skill_dir.rglob("*.md")):
            try:
                relative = doc.relative_to(skill_dir)
                if doc == skill_md_path or doc.is_symlink():
                    continue
                if any(part in _SKIP_INTEGRITY_DIRS for part in relative.parts):
                    continue
                if any(parent in nested_skill_dirs for parent in doc.parents):
                    continue
                if doc.stat().st_size <= 2_000_000:
                    docs[doc] = doc.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        pending_docs = [skill_text]
        visited_docs: set[Path] = set()
        remaining_docs: dict[Path, set[str]] = {}
        name_to_docs: dict[str, list[Path]] = {}
        unusual_docs: set[Path] = set()
        order = {doc: index for index, doc in enumerate(docs)}
        simple_name = re.compile(r"[\w./-]+")
        for doc in docs:
            relative_doc = doc.relative_to(skill_dir)
            if any(part.startswith(".") for part in relative_doc.parts):
                continue
            names = {relative_doc.as_posix(), doc.name}
            remaining_docs[doc] = names
            for name in names:
                name_to_docs.setdefault(name, []).append(doc)
                if not simple_name.fullmatch(name):
                    unusual_docs.add(doc)

        while pending_docs:
            current_doc = pending_docs.pop()
            found_docs: set[Path] = set()
            indexed = True
            tokens = set(simple_name.findall(current_doc))
            operations = 0
            for token in tokens:
                if token in name_to_docs:
                    found_docs.update(name_to_docs[token])
                if "/" in token:
                    pieces = token.split("/")
                    operations += len(pieces) * len(pieces)
                    if operations > 200000:
                        indexed = False
                        break
                    for left in range(len(pieces)):
                        value = pieces[left]
                        # A path such as docs/guide.md also names guide.md.
                        if value in name_to_docs:
                            found_docs.update(name_to_docs[value])
                        for right in range(left + 1, len(pieces)):
                            value += "/" + pieces[right]
                            if value in name_to_docs:
                                found_docs.update(name_to_docs[value])
            fallback = set(remaining_docs) if not indexed else unusual_docs.intersection(remaining_docs)
            for doc in fallback:
                if any(re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w.-])", current_doc) for n in remaining_docs[doc]):
                    found_docs.add(doc)
            for doc in sorted(found_docs, key=order.__getitem__):
                if doc in visited_docs:
                    continue
                visited_docs.add(doc)
                remaining_docs.pop(doc, None)
                content = docs[doc]
                documentation.append(content)
                pending_docs.append(content)

    def documented_module(script: Path, content: str) -> bool:
        if script.suffix.lower() != ".py":
            return False
        relative = script.relative_to(skill_dir).with_suffix("")
        parts = relative.parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            return False
        candidates = {".".join(parts)}
        if len(parts) > 1:
            candidates.add(".".join(parts[1:]))
        for module in candidates:
            esc = re.escape(module)
            if module not in content:
                continue
            if ("." in module or script.name == "__init__.py") and re.search(
                r"(?:-m\s+|\bfrom\s+|\bimport\s+|" + _INLINE_BUNDLE_QUOTE + r")" + esc + r"(?!\w|\.\w)",
                content,
            ):
                return True
        # python -m module, when the module lives in the scripts directory.
        if script.stem in content and re.search(r"-m\s+" + re.escape(script.stem) + r"(?!\w|\.\w)", content):
            return True
        return False

    def package_import(script: Path, content: str) -> bool:
        if script.name != "__init__.py":
            return False
        package = script.parent
        package_parts = package.relative_to(skill_dir).parts
        names = {package.name, ".".join(package_parts)}
        for name in names:
            if not name:
                continue
            esc = re.escape(name)
            if re.search(r"(?m)^\s*(?:from\s+\.*(?:[\w]+\.)*?" + esc + r"\s+import\b|import\s+" + esc + r"\b)", content):
                return True
            if re.search(r"(?m)^\s*from\s+\.*[\w]*\s+import\s+[^\n]*\b" + esc + r"\b", content):
                # Relative imports of a subpackage are intentionally limited to sibling packages.
                return True
        return False

    def documented(script: Path) -> bool:
        return any(
            script.relative_to(skill_dir).as_posix() in content
            or script.name in content
            or documented_module(script, content)
            for content in documentation
        )

    # Follow references only from scripts that SKILL.md itself names. Orphaned
    # scripts that mention each other do not become referenced.
    evaluation_registered = _evaluation_registered_scripts(skill_dir, scripts)
    reachable: set[Path] = {
        child for child in scripts
        if directly_referenced(child) or documented(child) or child in evaluation_registered
    }
    queue = [] if project_root_skill else sorted(reachable)
    while queue:
        current = queue.pop()
        text = texts.get(current)
        if text is None:
            continue
        for candidate in scripts:
            if candidate not in reachable and (_script_refers_to(candidate, text) or package_import(candidate, text)):
                reachable.add(candidate)
                queue.append(candidate)

    is_python_project = (skill_dir / "pyproject.toml").exists() or (skill_dir / "setup.py").exists()
    for child in scripts:
        rel_parts = child.relative_to(skill_dir).parts
        rel_posix = child.relative_to(skill_dir).as_posix()
        is_hidden = any(part.startswith(".") for part in rel_parts)
        if any(parent in nested_skill_dirs for parent in child.parents):
            # Belongs to a nested skill bundle, which is audited on its own.
            continue
        if not is_hidden and is_python_project and rel_parts and rel_parts[0] in ("src", "lib"):
            continue

        if is_hidden:
            findings.append(
                make_finding(
                    "SKL037",
                    f"Hidden executable script '{rel_posix}' found in skill directory.",
                    str(child),
                    line=1,
                    resource=rel_posix,
                )
            )
        elif (
            not project_root_skill
            and not _is_test_script(child.relative_to(skill_dir))
            and child not in reachable
            and not (child.name == "__init__.py" and child in texts and not texts[child].strip())
        ):
            findings.append(
                make_finding(
                    "SKL037",
                    f"Bundled script '{rel_posix}' is not referenced in SKILL.md.",
                    str(child),
                    line=1,
                    resource=rel_posix,
                )
            )

    return findings
