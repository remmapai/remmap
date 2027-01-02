"""Consolidate findings that describe the same issue."""

from __future__ import annotations

from collections import defaultdict

from remmap.models import Finding, Severity


def _target(f: Finding) -> str:
    value = f.target.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def _merge(primary: Finding, secondary: Finding, *, preserve_advice: bool = False) -> None:
    primary.metadata = dict(primary.metadata or {})
    if primary.rule_id != secondary.rule_id:
        aliases = list(primary.metadata.get("aliases", []))
        if secondary.rule_id not in aliases:
            aliases.append(secondary.rule_id)
        primary.metadata["aliases"] = aliases
    else:
        lines = list(primary.metadata.get("additional_lines", []))
        for line in [secondary.line, *secondary.metadata.get("additional_lines", [])]:
            if line != primary.line and line not in lines:
                lines.append(line)
        primary.metadata["additional_lines"] = lines
    if secondary.severity.rank > primary.severity.rank:
        primary.severity = secondary.severity
    if preserve_advice and secondary.remediation and secondary.remediation not in primary.remediation:
        primary.remediation = (primary.remediation.rstrip() + " " + secondary.remediation).strip()


def _primary_for(f: Finding, candidates: list[Finding]) -> Finding | None:
    if f.rule_id == "SKL038":
        for other in candidates:
            if (
                other.rule_id == "SKL011"
                and other.message.startswith("Unpinned '")
                and "@latest" in other.message.lower()
                and "executes floating package version" in other.message
            ):
                return other
        return None
    if f.rule_id != "PRO002" or " has no integrity hash, signature, or attestation reference" not in f.message:
        return None
    meta = f.metadata or {}
    component = str(meta.get("component") or "")
    kind = str(meta.get("component_type") or "")
    source = str(meta.get("source") or "")
    if not component:
        return None
    for rule in ("MCP007", "PLG002", "PRO001"):
        for other in candidates:
            if other.rule_id != rule:
                continue
            if rule == "PRO001":
                om = other.metadata or {}
                if (
                    om.get("component") == component
                    and om.get("component_type") == kind
                    and str(om.get("source") or "") == source
                    and " uses an unpinned or mutable source" in other.message
                ):
                    return other
            elif kind == "MCP server" and "plaintext" not in other.message.lower():
                if rule == "MCP007" and f"MCP server '{component}' runs unpinned package" in other.message:
                    return other
                if rule == "PLG002" and f"MCP server '{component}' runs unpinned package" in other.message:
                    return other
    return None


def _consolidate_same_location(findings: list[Finding], *, repeated_documentation: bool = False) -> list[Finding]:
    """Keep the stronger finding and record secondary rules and locations in metadata."""
    locations: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.rule_id in {"SKL011", "MCP007", "PLG002", "PRO001"} and f.line:
            locations[(_target(f), f.line)].append(f)

    result: list[Finding] = []
    for f in findings:
        if f.rule_id in {"SKL038", "PRO002"}:
            primary = _primary_for(f, locations.get((_target(f), f.line), []))
            if primary is not None:
                _merge(primary, f, preserve_advice=f.rule_id == "PRO002")
                continue
        result.append(f)

    # Plugin and generic MCP checks can report the same unpinned server.
    # Keep the generic finding and retain the plugin rule and advice.
    merged_plugins: list[Finding] = []
    surviving_ids = {id(f) for f in result}
    for f in result:
        if f.rule_id == "PLG002" and f.line:
            marker = f.message.find("MCP server '")
            if marker > 0 and f.message.startswith("Plugin '") and " runs unpinned package '" in f.message:
                suffix = f.message[marker:]
                primary = next(
                    (
                        other
                        for other in locations.get((_target(f), f.line), [])
                        if other.rule_id == "MCP007"
                        and id(other) in surviving_ids
                        and other.message == suffix
                    ),
                    None,
                )
                if primary is not None:
                    _merge(primary, f, preserve_advice=True)
                    aliases = list(primary.metadata.get("aliases", []))
                    for alias in (f.metadata or {}).get("aliases", []):
                        if alias != primary.rule_id and alias not in aliases:
                            aliases.append(alias)
                    primary.metadata["aliases"] = aliases
                    continue
        merged_plugins.append(f)
    result = merged_plugins

    if not repeated_documentation:
        return result

    # The same floating dependency mentioned repeatedly in one instruction
    # document is one remediation item. Preserve every occurrence in metadata.
    documents: dict[tuple[str, str, str, str], Finding] = {}
    for f in result:
        target = _target(f)
        if not target.lower().endswith((".md", ".mdx", ".markdown")):
            continue
        eligible = (
            f.rule_id == "SKL011"
            and f.message.startswith("Unpinned '")
            and f.message.endswith(" executes floating package version.")
        ) or (
            f.rule_id == "SKL038"
            and f.message.startswith("Skill directs agent to auto-execute a floating ")
        )
        if eligible:
            key = (target, f.rule_id, f.message, f.severity.value)
            previous = documents.get(key)
            if previous is None or f.line < previous.line:
                documents[key] = f

    consolidated: list[Finding] = []
    for f in result:
        key = (_target(f), f.rule_id, f.message, f.severity.value)
        primary = documents.get(key)
        if primary is not None and primary is not f:
            # Only merge findings that were themselves eligible.
            eligible = (
                f.rule_id == "SKL011"
                and f.message.startswith("Unpinned '")
                and f.message.endswith(" executes floating package version.")
            ) or (
                f.rule_id == "SKL038"
                and f.message.startswith("Skill directs agent to auto-execute a floating ")
            )
            if eligible:
                _merge(primary, f)
                aliases = list(primary.metadata.get("aliases", []))
                for alias in f.metadata.get("aliases", []):
                    if alias not in aliases:
                        aliases.append(alias)
                if aliases:
                    primary.metadata["aliases"] = aliases
                continue
        consolidated.append(f)
    return consolidated


def _documentation_installation(f: Finding) -> bool:
    if f.rule_id != "SKL011" or not _target(f).lower().endswith((".md", ".mdx", ".markdown")):
        return False
    m = f.message
    if not m.startswith("Unpinned '"):
        return False
    lowered = m.lower()
    if any(x in lowered for x in ("curl ", "wget ", "| sh", "|sh", "| bash", "|bash", "http://")):
        return False
    return (
        m.endswith((
            " lacks an exact '==' pin.",
            " executes floating package version.",
            " executes a mutable git reference.",
        ))
    )


def _group_across_files(f: Finding) -> tuple[str, str, str] | None:
    if _documentation_installation(f):
        return (f.rule_id, f.message, f.severity.value)
    if (
        f.rule_id == "PRO002"
        and " has no integrity hash, signature, or attestation reference" in f.message
        and f.metadata.get("component")
        and f.metadata.get("source")
    ):
        meta = f.metadata
        key = (str(meta.get("component_type", "")), str(meta["component"]), str(meta["source"]))
        return (f.rule_id, repr(key), f.severity.value)
    return None


def consolidate_overlapping_findings(findings: list[Finding], *, repeated_documentation: bool = False) -> list[Finding]:
    """Consolidate overlaps and repeated advisory findings with recorded locations."""
    result = _consolidate_same_location(findings, repeated_documentation=repeated_documentation)

    for f in result:
        if (
            f.rule_id == "PRO002"
            and " has no integrity hash, signature, or attestation reference" in f.message
            and f.severity == Severity.LOW
        ):
            # Absence alone is informational; malformed integrity references keep
            # their original severity.
            f.severity = Severity.INFO
        elif (
            _documentation_installation(f)
            and f.severity == Severity.MEDIUM
            and f.message.endswith(" lacks an exact '==' pin.")
        ):
            # Installation advice in documentation is not an automatically launched server.
            f.severity = Severity.LOW

    if not repeated_documentation:
        return result

    primaries: dict[tuple[str, str, str], Finding] = {}
    for f in result:
        key = _group_across_files(f)
        if key is not None and f.line:
            previous = primaries.get(key)
            if previous is None or (_target(f), f.line) < (_target(previous), previous.line):
                primaries[key] = f

    output: list[Finding] = []
    for f in result:
        key = _group_across_files(f)
        primary = primaries.get(key) if key is not None and f.line else None
        if primary is None or primary is f:
            output.append(f)
            continue
        primary.metadata = dict(primary.metadata or {})
        locations = list(primary.metadata.get("additional_locations", []))
        candidates = [(_target(f), f.line)]
        candidates.extend((_target(f), int(line)) for line in (f.metadata or {}).get("additional_lines", []))
        candidates.extend(
            (str(loc["file"]), int(loc["line"]))
            for loc in (f.metadata or {}).get("additional_locations", [])
            if isinstance(loc, dict) and "file" in loc and "line" in loc
        )
        for file, line in candidates:
            location = {"file": file, "line": line}
            if (file, line) != (_target(primary), primary.line) and location not in locations:
                locations.append(location)
        primary.metadata["additional_locations"] = locations
        aliases = list(primary.metadata.get("aliases", []))
        for alias in (f.metadata or {}).get("aliases", []):
            if alias not in aliases:
                aliases.append(alias)
        if aliases:
            primary.metadata["aliases"] = aliases
        if f.remediation and f.remediation not in primary.remediation:
            primary.remediation = (primary.remediation.rstrip() + " " + f.remediation).strip()
    return output
