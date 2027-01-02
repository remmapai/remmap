"""Extract explicit tool grants from reviewed skill and subagent definitions."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from remmap.middleware.policy_generation import read_input
from remmap.scanners.common import SKIP_DIRS, has_hardcoded_secret
from remmap.scanners.trace_tool_usage import literal_tool, strict_json, valid_name

_ALLOW = ("tools", "allowed-tools", "allowed_tools", "allowedTools")
_DENY = ("disallowedTools", "disallowed-tools", "disallowed_tools", "deny_tools")


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "grants",
        help="Extract explicit per-agent tool grants from reviewed skill and subagent definitions (offline).",
        description=(
            "Extract explicit tool grants as JSON mapping agents to tools. "
            "Use only reviewed definitions. The result can be passed to "
            "'remmap middleware policy --grants' or 'remmap behavior-baseline learn --grants'."
        ),
    )
    p.add_argument("definitions", nargs="+", help="SKILL.md, subagent Markdown, JSON, or TOML files, or directories.")
    p.add_argument("--output", "-o", default=None, help="Write a new file; existing files are not overwritten.")


def _toml(text: str) -> Any:
    try:
        import tomllib  # type: ignore[import-not-found]
    except ImportError:
        from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]
    try:
        return tomllib.loads(text)
    except ValueError as exc:
        raise ValueError("invalid TOML") from exc


def _document(path: Path) -> Any:
    text = read_input(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        return strict_json(text)
    if suffix == ".toml":
        return _toml(text)
    if suffix != ".md":
        raise ValueError(f"{path}: supported definitions are .md, .json, and .toml")
    text = text.replace("\r\n", "\n")
    if not text.startswith("---\n"):
        return {}
    end = re.search(r"(?m)^---[ \t]*$", text[4:])
    if end is None:
        raise ValueError(f"{path}: unterminated frontmatter")
    front = text[4 : 4 + end.start()]
    relevant = set(_ALLOW) | set(_DENY) | {"name", "permission"}
    seen: set[str] = set()
    for line in front.splitlines():
        m = re.match(r"^([^\s:#][^:]*)\s*:", line)
        if m:
            key = m.group(1).strip().strip("'\"")
            if key in relevant:
                if key in seen:
                    raise ValueError(f"{path}: duplicate frontmatter field {key}")
                seen.add(key)
    from remmap.scanners._mcp_auth_audit.parsers import ParseError, parse_yaml_subset

    try:
        return parse_yaml_subset(front)
    except ParseError as exc:
        raise ValueError(f"{path}: invalid frontmatter") from exc


_INVALID_DECLARATION = "tool declaration must be a list or a string of tool names"


def _invalid_declaration() -> ValueError:
    return ValueError(_INVALID_DECLARATION)


def _tokens(value: Any, *, skill: bool) -> list[str]:
    if value is None:
        raise _invalid_declaration()
    if isinstance(value, list):
        if not all(isinstance(v, str) and v for v in value):
            raise ValueError("tool declarations must contain only non-empty tool names")
        return list(value)
    if not isinstance(value, str):
        raise _invalid_declaration()
    if not value.strip():
        return []
    # Keep parentheses together, e.g. Bash(git status *), so restricted
    # command grants can be recognized and omitted rather than broadened.
    if "," in value or "\n" in value:
        parts: list[str] = []
        depth = 0
        current = ""
        for ch in value:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if depth < 0:
                raise ValueError("unbalanced parentheses in tool declaration")
            if ch in ",\n" and depth == 0:
                parts.append(current.strip())
                current = ""
            else:
                current += ch
        parts.append(current.strip())
        if depth:
            raise ValueError("unbalanced parentheses in tool declaration")
        return [p for p in parts if p]
    if not skill and " " not in value.strip():
        return [value.strip()]
    tokens: list[str] = []
    depth = 0
    current = ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if depth < 0:
            raise ValueError("unbalanced parentheses in tool declaration")
        if ch.isspace() and depth == 0:
            if current:
                tokens.append(current)
                current = ""
        else:
            current += ch
    if depth:
        raise ValueError("unbalanced parentheses in tool declaration")
    if current:
        tokens.append(current)
    return tokens


def extract_definition(path: Path) -> tuple[str, list[str], int] | None:
    doc = _document(path)
    if not isinstance(doc, dict):
        error = ValueError(f"{path}: expected a definition object")
        raise error
    declared = False
    tokens: list[str] = []
    denied: list[str] = []
    skill = path.name == "SKILL.md"
    for key in _ALLOW:
        if key in doc:
            declared = True
            tokens.extend(_tokens(doc[key], skill=skill))
    for key in _DENY:
        if key in doc:
            denied.extend(_tokens(doc[key], skill=skill))
    permissions = doc.get("permission")
    permission_denies: list[str] = []
    if isinstance(permissions, dict):
        declared = True
        for tool, setting in permissions.items():
            if setting == "allow":
                tokens.append(str(tool))
            elif setting in ("deny", "ask"):
                permission_denies.append(str(tool))
            elif isinstance(setting, dict):
                # Conditional permissions cannot be represented as unrestricted tool grants.
                permission_denies.append(str(tool))
            else:
                raise ValueError(f"{path}: invalid permission declaration")
    elif permissions is not None:
        if permissions in ("deny", "ask"):
            declared = True
            permission_denies.append("*")
        else:
            raise ValueError(f"{path}: unsupported permission declaration")
    if not declared:
        return None

    default = path.parent.name if skill else path.stem
    name = doc.get("name", default)
    if not valid_name(name):
        raise ValueError(f"{path}: invalid agent or skill name")
    import fnmatch

    out: list[str] = []
    omitted = 0
    for token in tokens:
        token = token.strip()
        # Wildcards and command-restricted grants are not exact tool grants.
        if not literal_tool(token) or any(c in token for c in "()"):
            omitted += 1
            continue
        if any(
            fnmatch.fnmatchcase(token.lower(), d.strip().lower())
            for d in [*denied, *permission_denies]
        ):
            continue
        if has_hardcoded_secret(token):
            raise ValueError(f"{path}: tool declaration contains credential-like data")
        if token not in out:
            out.append(token)
    if has_hardcoded_secret(name):
        raise ValueError(f"{path}: agent or skill name contains credential-like data")
    return name, sorted(out), omitted


def discover_definitions(inputs: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            found.append(path)

    def fail(error: OSError) -> None:
        raise error

    for value in inputs:
        path = Path(value)
        if path.is_symlink():
            raise ValueError(f"{path}: symbolic links are not supported")
        if path.is_file():
            add(path)
        elif path.is_dir():
            for directory, dirs, files in os.walk(path, onerror=fail, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in SKIP_DIRS and not (Path(directory) / d).is_symlink()
                )
                base = Path(directory)
                relative = Path(path.name) if base == path else Path(path.name) / base.relative_to(path)
                in_agents = any(part.lower() in {"agents", "subagents"} for part in relative.parts)
                for filename in sorted(files):
                    candidate = base / filename
                    if candidate.is_symlink():
                        continue
                    subagent = (
                        in_agents
                        and candidate.suffix.lower() in {".md", ".json", ".toml"}
                        and filename.lower() not in {"readme.md", "index.md", "agents.md"}
                    )
                    if filename == "SKILL.md" or subagent:
                        add(candidate)
        else:
            raise ValueError(f"{path}: input does not exist")
    return found


def extract_grants(inputs: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    grants: dict[str, list[str]] = {}
    warnings: list[str] = []
    for path in discover_definitions(inputs):
        result = extract_definition(path)
        if result is None:
            warnings.append(f"{path}: no explicit tool declaration; omitted")
            continue
        name, tools, omitted = result
        if name in grants and grants[name] != tools:
            raise ValueError(f"{path}: conflicting tool grants for {name}")
        grants[name] = tools
        if omitted:
            warnings.append(
                f"{path}: omitted {omitted} wildcard, pattern, or command-restricted tool grant(s)"
            )
    if not grants:
        raise ValueError("no explicit tool grants found in the supplied definitions")
    return dict(sorted(grants.items())), warnings


def run(args: argparse.Namespace) -> int:
    try:
        grants, warnings = extract_grants(args.definitions)
        text = json.dumps(grants, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        else:
            sys.stdout.write(text)
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"remmap middleware grants: {exc}", file=sys.stderr)
        return 2

