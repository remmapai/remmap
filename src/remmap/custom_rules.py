"""Declarative custom organization rules (.remmap-rules.toml).

Zero code execution: rules are purely declarative regex + glob patterns with
validation and length/complexity guards.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from remmap._python_parse import literal_source as _literal_python_source
from remmap.models import Finding, RuleMetadata, ScanResult, Severity
from remmap.scanners.common import iter_files

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None  # type: ignore[assignment]

DEFAULT_CUSTOM_RULES_NAMES = (".remmap-rules.toml", "remmap-rules.toml")
MAX_CUSTOM_RULES = 200
MAX_PATTERN_LENGTH = 512
_RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{1,31}$")
_DANGEROUS_REGEX_RE = re.compile(r"(\([^)]*[+*][^)]*\)[+*])")


@dataclass(frozen=True)
class CustomRule:
    metadata: RuleMetadata
    pattern: re.Pattern[str]
    raw_pattern: str
    file_globs: tuple[str, ...] = ()


def _parse_rules_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal zero-dependency parser for [[rules]] TOML arrays on Python 3.10."""

    rules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line == "[[rules]]":
            current = {}
            rules.append(current)
            continue
        if line.startswith("["):
            current = None
            continue
        if current is not None and "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip('"').strip("'")
            val_s = v.strip()
            try:
                current[key] = _literal_python_source(val_s)
            except (SyntaxError, ValueError):
                current[key] = val_s.strip('"').strip("'")
    return {"rules": rules}


def discover_custom_rules_path(target: str | Path, explicit_path: str | None = None) -> Path | None:
    if explicit_path:
        p = Path(explicit_path)
        if not p.is_file():
            raise FileNotFoundError(f"Custom rules file not found: {explicit_path}")
        return p.resolve()
    t = Path(target)
    root = t.parent.resolve() if t.is_file() else (t.resolve() if t.exists() else Path.cwd().resolve())
    for name in DEFAULT_CUSTOM_RULES_NAMES:
        cand = root / name
        if cand.is_file():
            return cand.resolve()
    return None


def _as_str_tuple(val: Any) -> tuple[str, ...]:
    if isinstance(val, str) and val.strip():
        return (val.strip(),)
    if isinstance(val, list):
        return tuple(str(x).strip() for x in val if str(x).strip())
    return ()


def load_custom_rules(path: str | Path) -> list[CustomRule]:
    """Load and validate declarative custom rules from a TOML file."""
    p = Path(path)
    raw_text = p.read_text(encoding="utf-8")
    data = tomllib.loads(raw_text) if tomllib is not None else _parse_rules_toml_fallback(raw_text)
    raw_rules = data.get("rules")
    if raw_rules is None:
        return []
    if not isinstance(raw_rules, list):
        raise ValueError(f"{p}: 'rules' must be an array of [[rules]] tables.")
    if len(raw_rules) > MAX_CUSTOM_RULES:
        raise ValueError(f"{p}: exceeds maximum of {MAX_CUSTOM_RULES} custom rules.")

    seen_ids: set[str] = set()
    compiled: list[CustomRule] = []
    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"{p}: rule #{idx} must be a TOML table.")
        rid = str(entry.get("id", "")).strip().upper()
        if not _RULE_ID_RE.match(rid):
            raise ValueError(f"{p}: rule #{idx} has invalid id {rid!r} (expected e.g. ORG-001).")
        if rid in seen_ids:
            raise ValueError(f"{p}: duplicate custom rule id {rid!r}.")
        seen_ids.add(rid)

        title = str(entry.get("title", "")).strip()
        if not title:
            raise ValueError(f"{p}: rule {rid} is missing 'title'.")

        sev_raw = str(entry.get("severity", "medium")).strip().lower()
        try:
            severity = Severity(sev_raw)
        except ValueError as exc:
            raise ValueError(f"{p}: rule {rid} has invalid severity {sev_raw!r}.") from exc

        pat_raw = str(entry.get("pattern", "")).strip()
        if not pat_raw:
            raise ValueError(f"{p}: rule {rid} is missing 'pattern'.")
        if len(pat_raw) > MAX_PATTERN_LENGTH:
            raise ValueError(f"{p}: rule {rid} pattern exceeds {MAX_PATTERN_LENGTH} chars.")
        if _DANGEROUS_REGEX_RE.search(pat_raw):
            raise ValueError(f"{p}: rule {rid} pattern contains nested quantifiers (ReDoS risk).")

        flags = re.IGNORECASE if bool(entry.get("ignore_case", False)) else 0
        try:
            pat = re.compile(pat_raw, flags)
        except re.error as exc:
            raise ValueError(f"{p}: rule {rid} has invalid regex: {exc}") from exc

        detail = str(entry.get("detail") or entry.get("description") or title).strip()
        remediation = str(entry.get("remediation") or "Review and remediate according to organization security policy.").strip()
        scanner_name = str(entry.get("category") or "custom").strip() or "custom"
        file_globs = _as_str_tuple(entry.get("file_globs"))
        owasp = _as_str_tuple(entry.get("owasp"))
        cwe = _as_str_tuple(entry.get("cwe"))

        meta = RuleMetadata(
            rule_id=rid,
            scanner=scanner_name,
            title=title,
            description=detail,
            severity=severity,
            remediation=remediation,
            cwe=cwe,
            owasp_agentic=owasp,
        )
        compiled.append(CustomRule(metadata=meta, pattern=pat, raw_pattern=pat_raw, file_globs=file_globs))
    return compiled


def _file_matches_globs(rel_posix: str, globs: tuple[str, ...]) -> bool:
    if not globs:
        return True
    name = Path(rel_posix).name
    return any(fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(name, g) for g in globs)


def run_custom_rules_on_path(target: str | Path, rules: list[CustomRule], result: ScanResult) -> int:
    """Evaluate custom rules across files under target and append findings to result."""
    if not rules:
        return 0
    root = Path(target)
    if not root.exists():
        return 0
    base = root.parent.resolve() if root.is_file() else root.resolve()
    files = [root] if root.is_file() else iter_files(root)
    added = 0
    for fpath in files:
        if fpath.name in DEFAULT_CUSTOM_RULES_NAMES:
            continue
        try:
            rel = fpath.resolve().relative_to(base).as_posix()
        except ValueError:
            rel = fpath.name
        applicable = [r for r in rules if _file_matches_globs(rel, r.file_globs)]
        if not applicable:
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for rule in applicable:
            for lineno, line_text in enumerate(lines, start=1):
                m = rule.pattern.search(line_text)
                if m:
                    snippet = m.group(0)[:120]
                    result.findings.append(
                        Finding(
                            rule_id=rule.metadata.rule_id,
                            scanner=rule.metadata.scanner,
                            title=rule.metadata.title,
                            message=rule.metadata.description,
                            severity=rule.metadata.severity,
                            target=rel,
                            line=lineno,
                            evidence=snippet,
                            remediation=rule.metadata.remediation,
                            cwe=rule.metadata.cwe,
                            owasp_agentic=rule.metadata.owasp_agentic,
                            help_uri=rule.metadata.help_uri,
                        )
                    )
                    added += 1
                    break
    if added and "custom" not in result.scanners_run:
        result.scanners_run.append("custom")
    return added


def run_custom_rules_on_text(text: str, filename: str, rules: list[CustomRule], result: ScanResult) -> int:
    """Evaluate custom rules on an in-memory snippet."""
    if not rules:
        return 0
    added = 0
    lines = text.splitlines()
    for rule in rules:
        if not _file_matches_globs(filename, rule.file_globs):
            continue
        for lineno, line_text in enumerate(lines, start=1):
            m = rule.pattern.search(line_text)
            if m:
                result.findings.append(
                    Finding(
                        rule_id=rule.metadata.rule_id,
                        scanner=rule.metadata.scanner,
                        title=rule.metadata.title,
                        message=rule.metadata.description,
                        severity=rule.metadata.severity,
                        target=filename,
                        line=lineno,
                        evidence=m.group(0)[:120],
                        remediation=rule.metadata.remediation,
                        cwe=rule.metadata.cwe,
                        owasp_agentic=rule.metadata.owasp_agentic,
                        help_uri=rule.metadata.help_uri,
                    )
                )
                added += 1
                break
    if added and "custom" not in result.scanners_run:
        result.scanners_run.append("custom")
    return added
