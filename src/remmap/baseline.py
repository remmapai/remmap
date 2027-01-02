"""Line-shift-resilient baseline diffing for RemMap findings.

Fingerprints combine the rule ID, the normalized relative path, and normalized
code/snippet context (evidence, message, or title). Line numbers are never part
of a fingerprint, and whitespace is collapsed, so inserting blank lines or
re-indenting elsewhere in a file does not invalidate a baseline.

Baseline files use the existing remmap-baseline-v1 schema and stay readable by
older RemMap versions. Each entry additionally stores a context fingerprint and
an occurrence count so repeated identical findings are tracked precisely.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from remmap import __version__
from remmap.models import Finding, ScanResult
from remmap.policy import BASELINE_SCHEMA, finding_fingerprint

BASELINE_FINGERPRINT_VERSION = 2
MAX_BASELINE_BYTES = 20 * 1024 * 1024
LEGACY_UNBOUNDED = 1_000_000
_WS_RE = re.compile(r"\s+")
_DRIVE_RE = re.compile(r"^[A-Za-z]:/")


def normalize_rel_path(target: str, root: str | Path | None = None) -> str:
    """Return a stable POSIX relative path for fingerprinting."""
    raw = str(target or "").strip().replace("\\", "/")
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return raw
    if root is not None and (os.path.isabs(raw) or _DRIVE_RE.match(raw)):
        try:
            root_abs = os.path.realpath(str(root))
            cand = os.path.realpath(raw)
            rel = os.path.relpath(cand, root_abs)
            if not rel.startswith(".."):
                raw = rel
        except (OSError, ValueError):
            pass
    parts = [p for p in PurePosixPath(raw).parts if p not in ("", ".", "/")]
    return "/".join(parts)


def normalize_context(text: str) -> str:
    """Collapse whitespace so indentation-only edits keep the same fingerprint."""
    return _WS_RE.sub(" ", str(text or "")).strip()


def _anchor(finding: Finding) -> str:
    return (
        normalize_context(finding.evidence)
        or normalize_context(finding.message)
        or normalize_context(finding.title)
    )


def context_fingerprint(finding: Finding, root: str | Path | None = None) -> str:
    """SHA-256 fingerprint of rule ID + normalized path + normalized context."""
    symbol = ""
    if isinstance(finding.metadata, dict):
        symbol = normalize_context(str(finding.metadata.get("symbol") or ""))
    raw = "\x1f".join(
        (
            f"remmap-baseline-v{BASELINE_FINGERPRINT_VERSION}",
            finding.rule_id.upper(),
            normalize_rel_path(finding.target, root),
            _anchor(finding),
            symbol,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _legacy_fingerprints(finding: Finding, root: str | Path | None = None) -> set[str]:
    out = {finding_fingerprint(finding)}
    if root is not None:
        rel = normalize_rel_path(finding.target, root)
        anchor = (finding.evidence or finding.message or finding.title).strip()
        raw = f"{finding.rule_id.upper()}|{rel}|{anchor}"
        out.add(hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16])
    return out


@dataclass
class BaselineEntry:
    fingerprint: str
    legacy: str
    rule_id: str
    severity: str
    target: str
    title: str
    count: int = 1
    context: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "fingerprint": self.legacy,
            "context_fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "target": self.target,
            "title": self.title,
            "count": self.count,
        }
        if self.context:
            data["context"] = self.context
        return data


@dataclass
class Baseline:
    path: str
    entries: list[BaselineEntry] = field(default_factory=list)
    legacy_only: bool = False

    @property
    def total(self) -> int:
        return sum(max(1, e.count) for e in self.entries)


def load_baseline_file(path: str | Path) -> Baseline:
    """Load and validate a RemMap baseline JSON file."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    if p.stat().st_size > MAX_BASELINE_BYTES:
        raise ValueError(f"Baseline file exceeds {MAX_BASELINE_BYTES} bytes: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Baseline file is not valid JSON ({path}): {exc}") from exc
    entries: list[BaselineEntry] = []
    legacy_only = False
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        for idx, e in enumerate(data["entries"], start=1):
            if not isinstance(e, dict):
                raise ValueError(f"Baseline entry #{idx} in {path} must be an object.")
            legacy = str(e.get("fingerprint") or "")
            ctx = str(e.get("context_fingerprint") or "")
            if not legacy and not ctx:
                raise ValueError(f"Baseline entry #{idx} in {path} has no fingerprint.")
            if not ctx:
                legacy_only = True
            try:
                # Older baselines stored one entry per fingerprint and suppressed every
                # identical finding, so a missing count means "any number of matches".
                count = int(e["count"]) if "count" in e else (1 if ctx else LEGACY_UNBOUNDED)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Baseline entry #{idx} in {path} has an invalid count.") from exc
            entries.append(
                BaselineEntry(
                    fingerprint=ctx,
                    legacy=legacy,
                    rule_id=str(e.get("rule_id") or ""),
                    severity=str(e.get("severity") or ""),
                    target=str(e.get("target") or ""),
                    title=str(e.get("title") or ""),
                    count=max(1, count),
                    context=str(e.get("context") or ""),
                )
            )
    elif isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        legacy_only = True
        for fp in data["fingerprints"]:
            if fp:
                entries.append(BaselineEntry(fingerprint="", legacy=str(fp), rule_id="", severity="", target="", title="", count=LEGACY_UNBOUNDED))
    else:
        raise ValueError(f"Unrecognized RemMap baseline format in {path}")
    return Baseline(path=str(path), entries=entries, legacy_only=legacy_only)


def build_entries(findings: Iterable[Finding], root: str | Path | None = None) -> list[BaselineEntry]:
    from remmap.scanners.api_context import expand_api_specification_findings

    findings = expand_api_specification_findings(list(findings))
    grouped: dict[str, BaselineEntry] = {}
    for f in findings:
        fp = context_fingerprint(f, root)
        if fp in grouped:
            grouped[fp].count += 1
            continue
        grouped[fp] = BaselineEntry(
            fingerprint=fp,
            legacy=finding_fingerprint(f),
            rule_id=f.rule_id,
            severity=f.severity.value,
            target=normalize_rel_path(f.target, root),
            title=f.title,
            count=1,
            context=_anchor(f)[:200],
        )
    return sorted(grouped.values(), key=lambda e: (e.rule_id, e.target, e.fingerprint))


def save_baseline(findings: Iterable[Finding], path: str | Path, root: str | Path | None = None) -> int:
    """Write a deterministic baseline file; returns the number of findings recorded."""
    entries = build_entries(findings, root)
    total = sum(e.count for e in entries)
    payload = {
        "schema": BASELINE_SCHEMA,
        "tool": "remmap",
        "version": __version__,
        "fingerprint_version": BASELINE_FINGERPRINT_VERSION,
        "count": total,
        "entries": [e.to_dict() for e in entries],
    }
    p = Path(path)
    if str(p.parent) not in ("", "."):
        p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)
    return total


@dataclass
class BaselineDiff:
    new: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)
    resolved: list[tuple[BaselineEntry, int]] = field(default_factory=list)

    @property
    def resolved_count(self) -> int:
        return sum(n for _, n in self.resolved)

    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "unchanged": len(self.unchanged),
            "resolved": self.resolved_count,
        }


def diff_findings(findings: list[Finding], baseline: Baseline, root: str | Path | None = None) -> BaselineDiff:
    """Compare individual occurrences so existing per-field baselines remain valid."""
    from remmap.scanners.api_context import (
        expand_api_specification_findings,
        group_api_specification_findings,
    )

    expanded = expand_api_specification_findings(findings)
    if expanded is findings:
        return _diff_findings(findings, baseline, root)
    diff = _diff_findings(expanded, baseline, root)
    diff.new = group_api_specification_findings(diff.new)
    diff.unchanged = group_api_specification_findings(diff.unchanged)
    return diff


def _diff_findings(findings: list[Finding], baseline: Baseline, root: str | Path | None = None) -> BaselineDiff:
    """Classify current findings as new or unchanged and list resolved baseline entries."""
    diff = BaselineDiff()
    if baseline.legacy_only:
        budget: Counter[str] = Counter()
        owner: dict[str, BaselineEntry] = {}
        for e in baseline.entries:
            budget[e.legacy] += max(1, e.count)
            owner.setdefault(e.legacy, e)
        used: Counter[str] = Counter()
        for f in findings:
            hit = next((k for k in sorted(_legacy_fingerprints(f, root)) if used[k] < budget[k]), None)
            if hit is None:
                diff.new.append(f)
            else:
                used[hit] += 1
                diff.unchanged.append(f)
        for key, total in budget.items():
            remaining = total - used[key]
            if remaining > 0:
                diff.resolved.append((owner[key], remaining))
        return diff

    budget = Counter()
    by_fp: dict[str, BaselineEntry] = {}
    for e in baseline.entries:
        budget[e.fingerprint] += max(1, e.count)
        by_fp.setdefault(e.fingerprint, e)
    matched: Counter[str] = Counter()
    for f in findings:
        fp = context_fingerprint(f, root)
        if matched[fp] < budget[fp]:
            matched[fp] += 1
            diff.unchanged.append(f)
        else:
            diff.new.append(f)
    for fp, total in budget.items():
        remaining = total - matched[fp]
        if remaining > 0:
            diff.resolved.append((by_fp[fp], remaining))
    diff.resolved.sort(key=lambda t: (t[0].rule_id, t[0].target, t[0].fingerprint))
    return diff


def apply_baseline_to_result(
    result: ScanResult,
    baseline: Baseline,
    *,
    root: str | Path | None = None,
    include_baselined: bool = False,
) -> BaselineDiff:
    """Exclude baselined findings from gating and record a transparent summary."""
    from remmap.scanners.api_context import (
        expand_api_specification_findings,
        group_api_specification_findings,
    )

    expanded = expand_api_specification_findings(result.findings)
    regroup = expanded is not result.findings
    result.findings = expanded
    diff = _diff_findings(list(result.findings), baseline, root)
    unchanged_ids = {id(f) for f in diff.unchanged}
    for f in diff.unchanged:
        if isinstance(f.metadata, dict):
            f.metadata["baselined"] = True
    if not include_baselined:
        result.findings = [f for f in result.findings if id(f) not in unchanged_ids]
        result.suppressed += len(diff.unchanged)
    returned_diff = diff
    if regroup:
        result.findings = group_api_specification_findings(result.findings)
        returned_diff = BaselineDiff(
            new=group_api_specification_findings(diff.new),
            unchanged=group_api_specification_findings(diff.unchanged),
            resolved=diff.resolved,
        )
    result.baseline = {
        "path": baseline.path,
        "suppressed": 0 if include_baselined else len(diff.unchanged),
        "baselined": len(diff.unchanged),
        "new": len(diff.new),
        "resolved": diff.resolved_count,
        "included": bool(include_baselined),
        "resolved_findings": [
            {"rule_id": e.rule_id, "target": e.target, "severity": e.severity, "title": e.title, "count": n}
            for e, n in diff.resolved
        ],
    }
    return returned_diff


def is_baselined(finding: Finding) -> bool:
    return isinstance(finding.metadata, dict) and bool(finding.metadata.get("baselined"))


def baseline_summary_line(info: dict[str, Any]) -> str:
    verb = "shown" if info.get("included") else "suppressed"
    return (
        f"Baseline: {info.get('baselined', 0)} baselined finding(s) {verb}, "
        f"{info.get('new', 0)} new, {info.get('resolved', 0)} resolved ({info.get('path', '')})"
    )
