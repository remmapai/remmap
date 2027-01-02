"""Group repeated API findings and classify explicit reference-only skill assets."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

from remmap.models import Finding, Severity
from remmap.scanners.common import safe_read_text

SHARED_RULES = {"API011", "API016", "API030"}
REFERENCE_RULES = {"API002", "API014", "API032"}


def _message_suffix(message: str) -> str:
    _, sep, rest = message.partition(": ")
    return rest if sep else message


def group_shared_findings(findings: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    groups: dict[tuple[str, str, str, str, Severity], Finding] = {}
    for f in findings:
        shared = str(f.metadata.get("shared_component") or "")
        if f.rule_id not in SHARED_RULES or not shared:
            out.append(f)
            continue
        key = (f.target, f.rule_id, shared, _message_suffix(f.message), f.severity)
        primary = groups.get(key)
        if primary is None:
            groups[key] = f
            out.append(f)
            continue
        operation = f.message.partition(": ")[0]
        additional = primary.metadata.setdefault("additional_locations", [])
        location = {"target": f.target, "line": f.line, "operation": operation, "pointer": f.evidence}
        if location not in additional:
            additional.append(location)
    return out


def generated_variant(rel: str) -> tuple[str, str, bool] | None:
    path = PurePosixPath(rel.replace("\\", "/"))
    m = re.fullmatch(
        r"(.+?)(?:\.(public|private|internal|external))?\.(ya?ml|json)",
        path.name,
        re.I,
    )
    if not m:
        return None
    base, variant, ext = m.groups()
    generated_dir = any(
        p.lower() in {"tsp-output", "generated", "openapi-output", "dist-openapi"}
        or p.lower().endswith("-generated")
        for p in path.parts[:-1]
    )
    # Canonical files pair with explicitly named sibling variants.
    if not variant and not generated_dir and base.lower() not in {"openapi", "swagger", "api"}:
        return None
    return path.parent.as_posix(), base.lower(), bool(variant)


def group_generated_variants(
    findings: list[Finding],
    variants: dict[str, tuple[str, str, str, str, bool]],
) -> list[Finding]:
    """Merge identical shared-component findings from sibling generated variants."""
    if len(variants) < 2:
        return findings

    # Prefer the canonical document over a named public/internal variant.
    order = sorted(variants, key=lambda r: (variants[r][4], r))
    rank = {r: i for i, r in enumerate(order)}
    groups: dict[tuple[Any, ...], list[int]] = {}
    for i, f in enumerate(findings):
        v = variants.get(f.target)
        shared = str(f.metadata.get("shared_component") or "")
        if not v or not shared or f.rule_id not in SHARED_RULES:
            continue
        key = (v[0], v[1], v[2], v[3], f.rule_id, shared, f.message, f.severity)
        groups.setdefault(key, []).append(i)

    removed: set[int] = set()
    for indices in groups.values():
        if len({findings[i].target for i in indices}) < 2:
            continue
        indices.sort(key=lambda i: rank[findings[i].target])
        primary_index = indices[0]
        primary = findings[primary_index]
        for i in indices[1:]:
            f = findings[i]
            if f.target == primary.target:
                continue
            additional = primary.metadata.setdefault("additional_locations", [])
            additional.append({
                "target": f.target,
                "line": f.line,
                "operation": f.message.partition(": ")[0],
                "pointer": f.evidence,
            })
            additional.extend(f.metadata.get("additional_locations", []))
            removed.add(i)
    return [f for i, f in enumerate(findings) if i not in removed]


_REFERENCE_USE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:reference|default|bundled|sample)\s+(?:openapi\s+|api\s+)?(?:schema|specification|spec|definition)\b"
    r"|\b(?:external|third[- ]party|upstream)\s+(?:api|service)\b"
    r"|\b(?:generate|generates|generating|create|creating|write|writing|author|authoring)\b"
    r"[^\n]{0,160}\b(?:polic(?:y|ies)|cedar)\b"
    r"|\bas\s+(?:a\s+|the\s+)?(?:reference|input)\b"
    r")"
)


def skill_reference_source(root: Path, path: Path, spec: dict[str, Any] | None) -> str | None:
    """Return the skill document only when it explicitly uses this asset as reference input."""
    if not root.is_dir() or not isinstance(spec, dict):
        return None
    root_abs = root.resolve()
    skill_dir = None
    current = path.parent
    while True:
        doc = current / "SKILL.md"
        if doc.is_file() and not doc.is_symlink():
            skill_dir = current
            break
        if current.resolve() == root_abs or current == current.parent:
            return None
        current = current.parent
    try:
        relative = path.relative_to(skill_dir)
    except ValueError:
        return None
    if len(relative.parts) < 2 or relative.parts[0].lower() not in {
        "assets", "references", "reference", "resources", "schemas"
    }:
        return None

    doc = skill_dir / "SKILL.md"
    text = safe_read_text(doc) or ""
    name = re.escape(path.name)
    mention = re.compile(r"(?<![\w.-])" + name + r"(?![\w.-])")
    if not mention.search(text):
        return None

    paragraphs = re.split(r"\n\s*\n", text)
    deployment = re.compile(
        r"(?i)\b(?:deploy|deploys|deployment|serve|serves|host|hosts|implement|implements)\b"
    )
    relevant: list[str] = []
    for i, paragraph in enumerate(paragraphs):
        if mention.search(paragraph):
            if deployment.search(paragraph):
                return None
            context = paragraph
            # Code examples often follow a separate introductory sentence.
            if paragraph.lstrip().startswith(("\x60\x60\x60", "~~~")) and i > 0:
                context = paragraphs[i - 1] + "\n" + paragraph
                if deployment.search(paragraphs[i - 1]):
                    return None
            relevant.append(context)

    if any(_REFERENCE_USE_RE.search(context) for context in relevant):
        return doc.relative_to(root).as_posix()

    info = spec.get("info")
    if isinstance(info, dict):
        description = " ".join(str(info.get(k) or "") for k in ("title", "description"))
        if re.search(
            r"(?i)\b(?:default|reference|bundled)\s+(?:openapi\s+)?(?:schema|specification)\s+"
            r"(?:for|of|describing)\b",
            description,
        ) and re.search(r"(?i)\bpolic(?:y|ies)\b", text):
            return doc.relative_to(root).as_posix()
    return None


def group_reference_findings(findings: list[Finding], sources: dict[str, str]) -> list[Finding]:
    if not sources:
        return findings
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if f.target in sources and f.rule_id in REFERENCE_RULES:
            groups.setdefault((f.target, f.rule_id), []).append(f)

    out: list[Finding] = []
    emitted: set[tuple[str, str]] = set()
    for f in findings:
        key = (f.target, f.rule_id)
        if key not in groups or f.target not in sources or f.rule_id not in REFERENCE_RULES:
            out.append(f)
            continue
        if key in emitted:
            continue
        emitted.add(key)
        items = groups[key]
        locations = []
        for item in items:
            locations.append({
                "target": item.target,
                "line": item.line,
                "message": item.message,
                "pointer": item.evidence,
            })
            locations.extend(item.metadata.get("additional_locations", []))
        metadata = dict(f.metadata)
        metadata.update({
            "reference_skill": sources[f.target],
            "occurrence_count": len(items),
            "reference_findings": locations,
        })
        count = len(items)
        message = (
            f"Reference API specification bundled for skill input: {count} "
            f"{'finding' if count == 1 else 'findings'} grouped. "
            f"First finding: {f.message}"
        )
        out.append(replace(f, severity=Severity.INFO, message=message, metadata=metadata))
    return out


# Repeated input-bound and documentation advisories. Distinct security issues,
# such as unconstrained URLs and disabled authentication, remain separate.
SPECIFICATION_GROUP_RULES = {
    "API011": "API path identifier constraints",
    "API016": "String input length limits",
    "API017": "Array input size limits",
    "API018": "Numeric input limits",
    "API020": "Rate-limit responses",
    "API021": "Authentication error responses",
    "API022": "Validation error responses",
    "API030": "Input descriptions",
    "API031": "Request and response examples",
}


def _is_specification_group(f: Finding) -> bool:
    return isinstance(f.metadata, dict) and bool(f.metadata.get("api_specification_group"))


def expand_api_specification_findings(findings: list[Finding]) -> list[Finding]:
    """Restore individual occurrences before applying suppression or baselines."""
    import copy

    if not any(_is_specification_group(f) for f in findings):
        return findings
    out: list[Finding] = []
    for f in findings:
        if not _is_specification_group(f):
            out.append(f)
            continue
        for item in f.metadata["merged_findings"]:
            metadata = copy.deepcopy(item.get("metadata") or {})
            for flag in ("original_severity", "baselined"):
                if flag in f.metadata:
                    metadata[flag] = f.metadata[flag]
            out.append(replace(
                f,
                target=item["file"],
                line=item["line"],
                message=item["message"],
                evidence=item["evidence"],
                metadata=metadata,
            ))
    return out


def group_api_specification_findings(findings: list[Finding]) -> list[Finding]:
    """Return one advisory per specification, rule, severity, and remediation."""
    import copy

    findings = expand_api_specification_findings(findings)
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    eligible: set[int] = set()

    def key_of(f: Finding) -> tuple[Any, ...]:
        return (
            f.target, f.rule_id, f.severity, f.remediation,
            bool((f.metadata or {}).get("baselined")),
        )

    for f in findings:
        metadata = f.metadata or {}
        if (
            f.rule_id not in SPECIFICATION_GROUP_RULES
            or metadata.get("reference_skill")
            or metadata.get("merged_findings")
        ):
            continue
        groups.setdefault(key_of(f), []).append(f)
        eligible.add(id(f))

    out: list[Finding] = []
    emitted: set[tuple[Any, ...]] = set()
    for f in findings:
        key = key_of(f)
        items = groups.get(key)
        if id(f) not in eligible or not items or len(items) == 1:
            out.append(f)
            continue
        if key in emitted:
            continue
        emitted.add(key)
        records = [
            {
                "rule": item.rule_id,
                "file": item.target,
                "line": item.line,
                "message": item.message,
                "evidence": item.evidence,
                "metadata": copy.deepcopy(item.metadata or {}),
            }
            for item in items
        ]
        count = sum(
            1 + len((item.metadata or {}).get("additional_locations", []) or [])
            for item in items
        )
        metadata = copy.deepcopy(f.metadata or {})
        metadata.update({
            "api_specification_group": True,
            "occurrence_count": count,
            "merged_findings": records,
        })
        out.append(replace(
            f,
            message=(
                f"{SPECIFICATION_GROUP_RULES[f.rule_id]}: {count} occurrences in this API specification. "
                f"First finding: {f.message}"
            ),
            metadata=metadata,
        ))
    return out
