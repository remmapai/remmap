"""Offline, deterministic analysis of prompt and context compression opportunities."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

from remmap.models import Finding, Severity
from remmap.rules import make_finding
from remmap.scanners.distribution_bundles import distribution
from remmap.scanners.optimization_precision import instructions_coloaded, is_citation
from remmap.tokens import estimate_tokens

COMPRESSION_RULES = ("OPT029", "OPT030", "OPT031", "OPT032")

_NAMES = {
    "agents.md", "claude.md", "gemini.md", "skill.md", ".cursorrules",
    ".windsurfrules", ".clinerules", "system.md", "prompt.md", "prompt.txt",
    "instructions.md", "instructions.txt",
}
_NAMED_PROMPT = re.compile(
    r"(?:^|[-_.])(?:system[-_]?prompt|agent[-_]?prompt|developer[-_]?prompt|prompt[-_]?template|instructions)\.(?:md|txt)$"
)
_FENCE = re.compile(r"^ {0,3}(" + chr(96) + r"{3,}|~{3,})(.*)$")
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_BULLET = re.compile(r"^ {0,3}[-*+][ \t]+(.*)$")
_ORDERED = re.compile(r"^ {0,3}\d+[.)][ \t]+")
_SEPARATOR = re.compile(r"^ {0,3}([=\-*_~])\1{19,}[ \t]*$")
_TIMESTAMP = r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
_LEVEL = r"TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL"
_LOG = re.compile(
    rf"^(?:(?:\[{_TIMESTAMP}\]|{_TIMESTAMP})[ \t]+)?"
    rf"(?:\[(?P<bracket>{_LEVEL})\]|(?P<plain>{_LEVEL})(?=:|[ \t])):?[ \t]+\S"
)
_DIRECTIVE = re.compile(
    r"^(?:always|never|do not|don't|use|ensure|make sure|avoid|check|keep|return|"
    r"respond|write|read|run|follow|include|provide|ask|verify|validate|report|"
    r"consider|remember|prefer|store|send|limit|treat|answer|preserve|review|"
    r"confirm|remove|format|list|explain|summarize|summarise)\b",
    re.IGNORECASE,
)
_SCOPED_HEADING = re.compile(
    r"^(?:examples?|samples?|scenarios?|if|when|unless|for|before|after|during|"
    r"references?|bibliography|citations?|changelog|appendix|quotations?|"
    r"expected output|required output|output format|response format|test cases?)\b",
    re.IGNORECASE,
)
_EXAMPLE_HEADING = re.compile(
    r"^(?:examples?|samples?|quotations?|expected output|required output|"
    r"output format|response format|test cases?)\b",
    re.IGNORECASE,
)
_LOG_EXACT = re.compile(
    r"(?i)\b(?:count|preserve|retain|reproduce|transcribe|copy|compare|list)\b[^\n.]{0,60}"
    r"\b(?:logs?|log entries|every line|each line|all lines)\b"
    r"|\b(?:verbatim|exact copy|every log|each log|all log entries|full logs?)\b"
)
_SPACE_EXACT = re.compile(
    r"(?i)\b(?:preserve|retain|keep|count|reproduce|copy)\b[^\n.]{0,60}"
    r"\b(?:whitespace|white space|spaces|spacing|formatting|indentation|blank lines)\b"
    r"|\b(?:verbatim|exact copy)\b"
)
_INTERNAL_SPACES = re.compile(r"(?<=[A-Za-z0-9,.!?])[ \t]{8,}(?=[A-Za-z0-9])")
_INLINE_CODE = re.compile("(" + chr(96) + r"+.*?" + chr(96) + r"+)")


def is_context_file(rel: str) -> bool:
    """Recognize prompt, skill, and agent instruction text files."""
    p = PurePosixPath(rel.replace("\\", "/"))
    name = p.name.lower()
    suffix = p.suffix.lower()
    parts = [part.lower() for part in p.parts[:-1]]
    if name == "copilot-instructions.md":
        return ".github" in parts
    if name in _NAMES or name.endswith(".skill.md"):
        return True
    if name.endswith((".prompt", ".prompt.md", ".prompt.txt", ".instructions.md")):
        return True
    if _NAMED_PROMPT.search(name):
        return True
    if suffix == ".mdc" and ".cursor" in parts and "rules" in parts:
        return True
    return suffix in (".md", ".txt") and any(part in ("prompts", "skills") for part in parts)


@dataclass
class _Doc:
    lines: list[str]
    # prose, log candidate, or protected
    kinds: list[str] = field(default_factory=list)
    contexts: list[tuple[str, ...]] = field(default_factory=list)
    scoped: list[bool] = field(default_factory=list)
    removed: set[int] = field(default_factory=set)


@dataclass
class _Unit:
    indices: tuple[int, ...]
    key: str
    context: tuple[str, ...]
    block: str


def _parse(text: str) -> _Doc:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    doc = _Doc(lines=lines, kinds=["prose"] * len(lines), contexts=[()] * len(lines), scoped=[False] * len(lines))
    start = 0
    if lines and lines[0].lstrip("\ufeff") == "---":
        # Protect an unterminated frontmatter block as well.
        end = len(lines)
        for j in range(1, len(lines)):
            if lines[j].strip() in ("---", "..."):
                end = j + 1
                break
        for j in range(end):
            doc.kinds[j] = "protected"
        start = end

    fence: tuple[str, int, str] | None = None
    fence_start = 0
    headings: list[tuple[int, str]] = []
    comment = False
    for i in range(start, len(lines)):
        line = lines[i]
        s = line.strip()
        m = _FENCE.match(line)
        if fence is not None:
            char, length, lang = fence
            if m and m.group(1)[0] == char and len(m.group(1)) >= length and not m.group(2).strip():
                body = lines[fence_start + 1 : i]
                if len(body) > 40 and sum(len(x) + 1 for x in body) // 4 >= 400:
                    for j in range(fence_start + 1, i):
                        doc.kinds[j] = "protected"
                fence = None
                doc.kinds[i] = "protected"
            else:
                in_example = any(_EXAMPLE_HEADING.match(h) for _, h in headings)
                doc.kinds[i] = "log" if lang in ("", "log", "logs") and not in_example else "protected"
            continue
        if comment or "<!--" in line:
            doc.kinds[i] = "protected"
            if "<!--" in line:
                comment = "-->" not in line.split("<!--", 1)[1]
            elif "-->" in line:
                comment = False
            continue
        if m:
            char = m.group(1)[0]
            lang = m.group(2).strip().lower().split(maxsplit=1)
            fence = (char, len(m.group(1)), lang[0] if lang else "")
            fence_start = i
            doc.kinds[i] = "protected"
            continue
        h = _HEADING.match(line)
        if h:
            level = len(h.group(1))
            while headings and headings[-1][0] >= level:
                headings.pop()
            headings.append((level, h.group(2).strip()))
            doc.kinds[i] = "heading"
            doc.contexts[i] = tuple(title.casefold() for _, title in headings)
            continue
        doc.contexts[i] = tuple(title.casefold() for _, title in headings)
        doc.scoped[i] = any(_SCOPED_HEADING.match(title) for _, title in headings)
        if (
            any(_EXAMPLE_HEADING.match(title) for _, title in headings)
            or line.startswith(("    ", "\t"))
            or s.startswith((">", "<", "|"))
            or ("|" in s and s.endswith("|"))
        ):
            doc.kinds[i] = "protected"
    return doc


def _normalize(text: str) -> str:
    collapsed = " ".join(text.split())
    parts = _INLINE_CODE.split(collapsed)
    return "".join(part if i % 2 else part.casefold() for i, part in enumerate(parts))


def _units(doc: _Doc) -> list[_Unit]:
    units: list[_Unit] = []
    lines = doc.lines
    i = 0
    while i < len(lines):
        if not lines[i].strip():
            i += 1
            continue
        start = i
        while i < len(lines) and lines[i].strip():
            i += 1
        block_indices = list(range(start, i))
        block = " ".join(" ".join(lines[j].split()) for j in block_indices).lower()

        groups: list[list[int]] = []
        for j in block_indices:
            line = lines[j]
            if doc.kinds[j] != "prose" or _LOG.match(line) or _SEPARATOR.match(line) or _ORDERED.match(line):
                groups.append([])
                continue
            if _BULLET.match(line) or not groups or not groups[-1]:
                groups.append([j])
            else:
                groups[-1].append(j)

        for group in groups:
            if not group:
                continue
            first = lines[group[0]]
            bullet = _BULLET.match(first)
            # Nested or indented continuations can give a list item additional meaning.
            last = group[-1] + 1
            has_children = last < len(lines) and lines[last].startswith(("    ", "\t"))
            if bullet and (len(group) > 1 or has_children):
                continue
            if not bullet and has_children:
                continue
            body = bullet.group(1) if bullet else " ".join(lines[j].strip() for j in group)
            normalized = " ".join(body.split())
            if len(normalized) < 40 or len(normalized.split()) < 6:
                continue
            if not _DIRECTIVE.match(normalized) or is_citation(normalized):
                continue
            if doc.scoped[group[0]] or any(j in doc.removed for j in group):
                continue
            units.append(_Unit(tuple(group), _normalize(normalized), doc.contexts[group[0]], block))
    return units


_SELF_NAVIGATION = re.compile(
    r"^(?:read|use|review|consult|refer to|keep)\s+(?:this|the current)\s+"
    r"(?:reference|document|guide|file|page|skill|section)\b",
    re.IGNORECASE,
)
_MD_LINK = re.compile(r"!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|[^\s)]+)(?:\s+[^)\n]*)?\)")


def _contextual_cross_file_unit(doc: _Doc, unit: _Unit) -> bool:
    if _SELF_NAVIGATION.match(unit.key):
        return True
    if not unit.key.rstrip("*_ ").endswith(":"):
        return False
    j = unit.indices[-1] + 1
    while j < len(doc.lines) and not doc.lines[j].strip():
        j += 1
    if j >= len(doc.lines):
        return False
    line = doc.lines[j]
    return bool(
        _FENCE.match(line) or _BULLET.match(line) or _ORDERED.match(line)
        or line.lstrip().startswith("|") or line.startswith(("    ", "\t"))
    )


def _relative_links(rel: str, unit: _Unit) -> tuple[str, ...]:
    targets: list[str] = []
    for match in _MD_LINK.finditer(unit.key):
        target = match.group(1).strip("<>")
        try:
            parsed = urlsplit(target)
        except ValueError:
            targets.append(target)
            continue
        if parsed.scheme or parsed.netloc or target.startswith("/"):
            targets.append(target)
            continue
        if not parsed.path and not (parsed.fragment or parsed.query):
            targets.append(target)
            continue
        if parsed.path:
            resolved = posixpath.normpath(posixpath.join(
                posixpath.dirname(rel.replace("\\", "/")), unquote(parsed.path)
            ))
        else:
            resolved = posixpath.normpath(rel.replace("\\", "/"))
        targets.append(resolved + ("?" + parsed.query if parsed.query else "")
                       + ("#" + parsed.fragment if parsed.fragment else ""))
    return tuple(targets)


def _numbered_listing_lines(lines: list[str]) -> set[int]:
    """Recognize converted code listings with consecutive line-number prefixes."""
    protected: set[int] = set()
    run: list[int] = []
    previous: tuple[int, str] | None = None

    def finish() -> None:
        if len(run) >= 3:
            protected.update(run)

    for i, line in enumerate(lines):
        m = re.match(r"^ {0,3}(\d+)(.*)$", line)
        current = None
        if m:
            rest = m.group(2)
            if rest.startswith((":", "|")):
                current = (int(m.group(1)), rest[0])
            elif not re.match(r"[.)](?:\s|$)", rest):
                current = (int(m.group(1)), "")
        if current is not None and previous is not None and current == (previous[0] + 1, previous[1]):
            run.append(i)
        else:
            finish()
            run = [i] if current is not None else []
        previous = current
    finish()
    return protected


def _char_count(lines: list[str]) -> int:
    return sum(len(line) + 1 for line in lines)


def _finding(
    rule: str,
    target: str,
    indices: list[int],
    saved: int,
    chars: int,
    description: str,
    advice: str,
    *,
    conditional: bool = False,
    extra: dict[str, Any] | None = None,
) -> Finding:
    locations = sorted({i + 1 for i in indices})
    kind = "conditional" if conditional else "estimated"
    metadata: dict[str, Any] = {
        "pillar": "optimization",
        "optimization_category": "context-compression",
        "estimated_tokens_saved": saved,
        "estimated_tokens_saved_per_turn": 0 if conditional else saved,
        "estimated_characters_saved": chars,
        "token_estimate_method": "deterministic-heuristic",
        "savings_kind": kind,
        "locations": locations[:50],
        "location_count": len(locations),
    }
    if conditional:
        metadata["estimated_conditional_tokens_saved"] = saved
        metadata["estimated_monthly_savings_note"] = f"~{saved:,} tokens only when these files are loaded together"
    else:
        metadata["estimated_monthly_savings_note"] = f"~{saved:,} tokens per load of this context"
    if extra:
        metadata.update(extra)
    shown = ", ".join(str(n) for n in locations[:10])
    if len(locations) > 10:
        shown += ", ..."
    suffix = " if these files are loaded together" if conditional else ""
    return make_finding(
        rule,
        target=target,
        line=locations[0],
        message=f"{description}; estimated savings ~{saved:,} tokens{suffix}. {advice}",
        evidence=f"lines={shown}; estimated_tokens_saved={saved}; characters_saved={chars}",
        metadata=metadata,
        severity=Severity.INFO,
    )


def _logs(doc: _Doc, rel: str, text: str) -> list[Finding]:
    if _LOG_EXACT.search(text):
        return []
    removed_lines: list[int] = []
    summaries: list[str] = []
    starts: list[int] = []
    i = 0
    lines = doc.lines
    while i < len(lines):
        if doc.kinds[i] not in ("prose", "log") or not _LOG.match(lines[i]):
            i += 1
            continue
        start = i
        while i < len(lines) and doc.kinds[i] in ("prose", "log") and _LOG.match(lines[i]):
            i += 1
        end = i
        if end - start < 8:
            continue
        local_removed: list[int] = []
        local_summaries: list[str] = []
        j = start + 1
        while j < end - 1:
            match = _LOG.match(lines[j])
            level = (match.group("bracket") or match.group("plain")) if match else ""
            if level not in ("INFO", "DEBUG", "TRACE"):
                j += 1
                continue
            run = j
            while j < end - 1:
                mm = _LOG.match(lines[j])
                lv = (mm.group("bracket") or mm.group("plain")) if mm else ""
                if lv not in ("INFO", "DEBUG", "TRACE"):
                    break
                j += 1
            span = list(range(run, j))
            summary = f"[{len(span)} routine log entries omitted]"
            original = "\n".join(lines[k] for k in span)
            if estimate_tokens(original) > estimate_tokens(summary) and _char_count([lines[k] for k in span]) > len(summary) + 1:
                local_removed.extend(span)
                local_summaries.append(summary)
        if local_removed:
            before = estimate_tokens("\n".join(lines[k] for k in local_removed))
            after = estimate_tokens("\n".join(local_summaries))
            if before - after >= 30:
                removed_lines.extend(local_removed)
                summaries.extend(local_summaries)
                starts.append(start)
    if not removed_lines:
        return []
    removed = [lines[k] for k in removed_lines]
    saved = estimate_tokens("\n".join(removed)) - estimate_tokens("\n".join(summaries))
    if saved < 30:
        return []
    # Protect all recognized log content from overlapping whitespace findings.
    for k, line in enumerate(lines):
        if doc.kinds[k] in ("prose", "log") and _LOG.match(line):
            doc.kinds[k] = "log"
    doc.removed.update(removed_lines)
    chars = _char_count(removed) - _char_count(summaries)
    return [
        _finding(
            "OPT030", rel, starts, saved, chars,
            f"Pasted logs contain {len(removed_lines)} routine entries that can be summarized",
            "Keep warning and error entries and summarize routine progress.",
            extra={"routine_log_lines": len(removed_lines)},
        )
    ]


def _internal(doc: _Doc, rel: str, units: list[_Unit]) -> tuple[list[Finding], set[int]]:
    seen: dict[tuple[tuple[str, ...], str], _Unit] = {}
    duplicates: list[int] = []
    first_lines: list[int] = []
    for unit in units:
        key = (unit.context, unit.key)
        if key in seen:
            duplicates.extend(unit.indices)
            first_lines.append(seen[key].indices[0])
        else:
            seen[key] = unit

    separators: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for i, line in enumerate(doc.lines):
        # Short Markdown horizontal rules can intentionally separate sections.
        if (
            doc.kinds[i] == "prose" and not doc.scoped[i] and _SEPARATOR.match(line)
            and line.strip()[0] in "=~"
        ):
            separators[(line.strip(), *doc.contexts[i])].append(i)
    for key, indices in separators.items():
        if len(indices) >= 3:
            duplicates.extend(indices[1:])
            first_lines.extend([indices[0]] * (len(indices) - 1))

    removed = set(duplicates)
    if not duplicates:
        return [], removed
    ordered = sorted(removed)
    text = [doc.lines[i].strip() for i in ordered]
    saved = estimate_tokens("\n".join(text))
    return [
        _finding(
            "OPT029", rel, ordered, saved,
            _char_count([doc.lines[i] for i in ordered]),
            f"Prompt contains repeated instructions or decorative text on {len(ordered)} lines",
            "Keep one copy within the same section after reviewing the context.",
            extra={"first_occurrence_lines": sorted({i + 1 for i in first_lines})[:50]},
        )
    ], removed


def _whitespace(doc: _Doc, rel: str, text: str) -> list[Finding]:
    if _SPACE_EXACT.search(text):
        return []
    lines = doc.lines
    numbered = _numbered_listing_lines(lines)
    horizontal = 0
    newlines = 0
    locations: list[int] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if i in doc.removed:
            i += 1
            continue
        if not line.strip() and doc.kinds[i] == "prose":
            start = i
            while i < len(lines) and not lines[i].strip() and doc.kinds[i] == "prose" and i not in doc.removed:
                i += 1
            count = i - start
            before_ok = start == 0 or (doc.kinds[start - 1] in ("prose", "heading") and start - 1 not in doc.removed)
            # A final split element represents the newline at end of file.
            eof = i >= len(lines) or (i == len(lines) - 1 and lines[i] == "")
            after_ok = eof or (doc.kinds[i] in ("prose", "heading") and i not in doc.removed)
            if count >= 4 and before_ok and after_ok:
                excess = count - 1
                newlines += excess
                horizontal += sum(len(lines[j]) for j in range(start, start + excess))
                locations.append(start)
            continue
        if doc.kinds[i] == "prose" and i not in numbered:
            backtick = chr(96)
            if not any(marker in line for marker in (backtick, "://", "<", ">", "{{", "}}", "|")):
                trailing_body = line.rstrip(" \t")
                trailing = len(line) - len(trailing_body)
                excess = trailing - 2 if trailing >= 8 else 0
                excess += sum(len(m.group(0)) - 1 for m in _INTERNAL_SPACES.finditer(trailing_body))
                if excess:
                    horizontal += excess
                    locations.append(i)
        i += 1
    # Existing prose estimator ignores horizontal whitespace and merges newline runs.
    saved = (horizontal + 2 * newlines + 2) // 4
    if saved < 10 or not locations:
        return []
    return [
        _finding(
            "OPT031", rel, locations, saved, horizontal + newlines,
            f"Prompt prose contains {horizontal + newlines} excess whitespace characters",
            "Reduce repeated blank lines and padding while preserving intentional formatting.",
            extra={"excess_horizontal_characters": horizontal, "excess_blank_lines": newlines},
        )
    ]


def scan_context_compression(
    root: Path,
    documents: dict[str, str],
) -> list[Finding]:
    """Analyze previously collected prompt documents without modifying them."""
    findings: list[Finding] = []
    docs: dict[str, _Doc] = {}
    active: dict[str, list[_Unit]] = {}

    for rel in sorted(documents):
        text = documents[rel]
        doc = _parse(text)
        docs[rel] = doc
        findings.extend(_logs(doc, rel, text))
        units = _units(doc)
        internal, removed = _internal(doc, rel, units)
        findings.extend(internal)
        doc.removed.update(removed)
        active[rel] = [unit for unit in units if not any(i in doc.removed for i in unit.indices)]
        findings.extend(_whitespace(doc, rel, text))

    # Long identical paragraphs are already reported by OPT006.
    long_blocks: dict[str, set[str]] = defaultdict(set)
    for rel in sorted(docs):
        for unit in active[rel]:
            if len(unit.block) > 200 and not is_citation(unit.block):
                long_blocks[unit.block].add(rel)

    index: dict[str, list[tuple[str, _Unit]]] = defaultdict(list)
    bundles: dict[str, tuple[str, str] | None] = {}
    for rel in sorted(docs):
        bundles[rel] = distribution(root, rel)
        pending: dict[bool, list[tuple[_Unit, str, _Unit]]] = {True: [], False: []}
        for unit in active[rel]:
            if len(" ".join(unit.key.split())) > 200 or _contextual_cross_file_unit(docs[rel], unit):
                continue
            links = _relative_links(rel, unit)
            candidates = [
                (source, previous)
                for source, previous in index.get(unit.key, [])
                if source != rel and bundles[source] == bundles[rel]
                and (not links or links == _relative_links(source, previous))
            ]
            if not candidates:
                continue
            source, previous = candidates[0]
            coloaded = False
            for candidate, candidate_unit in candidates:
                if instructions_coloaded(candidate, rel, documents):
                    source, previous = candidate, candidate_unit
                    coloaded = True
                    break
            if len(unit.block) > 200 and any(
                other != rel and bundles.get(other) == bundles[rel]
                for other in long_blocks.get(unit.block, set())
            ):
                continue
            pending[coloaded].append((unit, source, previous))

        for is_coloaded in (True, False):
            entries = pending[is_coloaded]
            if not entries:
                continue
            indices = sorted({i for unit, _, _ in entries for i in unit.indices})
            content = [docs[rel].lines[i] for i in indices]
            saved = estimate_tokens("\n".join(line.strip() for line in content))
            sources = sorted({source for _, source, _ in entries})
            on_demand = PurePosixPath(rel).name.lower() == "skill.md"
            conditional = not is_coloaded or on_demand
            findings.append(
                _finding(
                    "OPT032", rel, indices, saved, _char_count(content),
                    f"Prompt shares {len(entries)} short instruction(s) with other prompt or instruction files",
                    "Move shared instructions to a common file only if each file can reference it; keep standalone prompts independent.",
                    conditional=conditional,
                    extra={"duplicated_from": sources[:20], "co_loaded": is_coloaded},
                )
            )
        local_keys: set[str] = set()
        for unit in active[rel]:
            if _contextual_cross_file_unit(docs[rel], unit):
                continue
            if unit.key not in local_keys:
                index[unit.key].append((rel, unit))
                local_keys.add(unit.key)

    findings.sort(key=lambda f: (f.target, f.line, f.rule_id))
    return findings
