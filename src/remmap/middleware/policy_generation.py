"""Generate least-privilege per-agent GuardPolicy documents from recorded traces."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from remmap.middleware.policy import GuardPolicy
from remmap.scanners.common import MAX_TEXT_BYTES, SKIP_DIRS
from remmap.scanners.trace_tool_usage import (
    Usage,
    analyze,
    findings_for,
    matches,
    strict_json,
    valid_name,
)


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "policy",
        help="Generate per-agent least-privilege tool policies from recorded traces (offline).",
    )
    p.add_argument(
        "traces", nargs="+", help="JSON, JSONL, or NDJSON trace files or directories."
    )
    p.add_argument(
        "--agent", default=None, help="Emit one GuardPolicy object for this agent."
    )
    p.add_argument(
        "--default-agent",
        default=None,
        help="Assign this agent to events that do not record an agent identifier.",
    )
    p.add_argument("--mode", choices=("enforce", "audit"), default="enforce")
    p.add_argument(
        "--min-calls",
        type=int,
        default=1,
        help="Minimum number of recorded calls per agent required to include a tool (default: 1).",
    )
    p.add_argument(
        "--exclude-tools",
        nargs="+",
        default=[],
        metavar="PATTERN",
        help="Exclude matching tools from every generated policy.",
    )
    p.add_argument(
        "--grants",
        default=None,
        help="JSON file mapping each agent to its current tool grants; never generate access beyond them.",
    )
    p.add_argument(
        "--format",
        choices=("json", "toml"),
        default="json",
        help="TOML requires --agent.",
    )
    p.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write a new file; existing files are not overwritten.",
    )


def read_input(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"{path}: symbolic links are not supported")
    if not path.is_file():
        raise ValueError(f"{path}: expected a regular file")
    with path.open("rb") as handle:
        raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError(f"{path}: file exceeds {MAX_TEXT_BYTES} bytes")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(f"{path}: file is not valid UTF-8") from None


def _direct_agent_trace(path: Path, text: str) -> bool:
    """Recognize minimal agent events and middleware audit records."""
    suffix = path.suffix.lower()
    rows: list[Any] = []
    if suffix in (".jsonl", ".ndjson"):
        for line in text.splitlines()[:50]:
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except (ValueError, RecursionError):
                continue
    elif suffix == ".json":
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            return False
        if isinstance(obj, list):
            rows = obj[:50]
        elif isinstance(obj, dict):
            rows = [obj]
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("schema") == "remmap.middleware.audit.v1":
            return True
        if (row.get("type") == "tool_call" or row.get("event") == "tool_call") and (
            isinstance(row.get("tool"), str) or isinstance(row.get("tool_name"), str)
        ):
            return True
    return False


def discover(inputs: list[str]) -> list[Path]:
    from remmap.scanners.trace import is_trace_file

    found: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            found.append(path)

    def walk_error(error: OSError) -> None:
        raise error

    for value in inputs:
        path = Path(value)
        if path.is_symlink():
            raise ValueError(f"{path}: symbolic links are not supported")
        if path.is_dir():
            for directory, dirs, files in os.walk(
                path, onerror=walk_error, followlinks=False
            ):
                dirs[:] = sorted(
                    d
                    for d in dirs
                    if d not in SKIP_DIRS and not (Path(directory) / d).is_symlink()
                )
                for name in sorted(files):
                    candidate = Path(directory) / name
                    if candidate.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
                        continue
                    if candidate.is_symlink():
                        continue
                    text = read_input(candidate)
                    # Classify relative paths so parent directories do not hide the input.
                    relative = candidate.relative_to(path)
                    if is_trace_file(relative, text) or _direct_agent_trace(
                        relative, text
                    ):
                        add(candidate)
        elif path.is_file():
            if path.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
                raise ValueError(
                    f"{path}: supported formats are .json, .jsonl, and .ndjson"
                )
            add(path)
        else:
            raise ValueError(f"{path}: input does not exist")
    if not found:
        raise ValueError("no supported trace files found")
    return found


def load_grants(path: str) -> dict[str, list[str]]:
    data = strict_json(read_input(Path(path)))
    if not isinstance(data, dict):
        raise ValueError(  # noqa: TRY004 - consistent input error
            "grants must be a JSON object mapping agents to lists of tools"
        )
    result: dict[str, list[str]] = {}
    for agent, patterns in data.items():
        if not valid_name(agent):
            raise ValueError("grants contain an invalid agent identifier")
        if not isinstance(patterns, list) or not all(valid_name(p) for p in patterns):
            raise ValueError(
                "grants must map each agent to a list of tool names or patterns"
            )
        result[agent] = list(dict.fromkeys(patterns))
    return result


def generate(
    usage: Usage,
    *,
    mode: str = "enforce",
    min_calls: int = 1,
    exclude_tools: list[str] | None = None,
    grants: dict[str, list[str]] | None = None,
    allowed_calls: dict[str, Counter] | None = None,
) -> dict[str, GuardPolicy]:
    if min_calls < 1:
        raise ValueError("--min-calls must be at least 1")
    if mode not in ("enforce", "audit"):
        raise ValueError("mode must be 'enforce' or 'audit'")
    agents = set(usage.calls) | set(usage.grants)
    if grants is not None:
        agents.update(grants)
    policies: dict[str, GuardPolicy] = {}
    for agent in sorted(agents):
        counts = (allowed_calls if allowed_calls is not None else usage.calls).get(
            agent, Counter()
        )
        tools = []
        for tool, count in sorted(counts.items()):
            if count < min_calls:
                continue
            if any(matches(tool, pattern) for pattern in (exclude_tools or [])):
                continue
            if grants is not None and not any(
                matches(tool, pattern) for pattern in grants.get(agent, [])
            ):
                continue
            tools.append(tool)
        # An empty allow_tools list is unrestricted in GuardPolicy.
        policies[agent] = GuardPolicy(
            mode=mode,
            allow_tools=tools,
            deny_tools=[] if tools else ["*"],
            on_error="deny",
        )
    return policies


def policy_dict(policy: GuardPolicy) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in vars(policy).items():
        if isinstance(value, (set, frozenset)):
            result[key] = sorted(value)
        elif isinstance(value, tuple):
            result[key] = list(value)
        else:
            result[key] = value
    return result


def collect(
    paths: list[Path], default_agent: str | None = None
) -> tuple[Usage, dict[str, Counter]]:
    from remmap.scanners.common import has_hardcoded_secret

    total = Usage()
    allowed: dict[str, Counter] = {}
    for path in paths:
        try:
            usage = analyze(
                read_input(path),
                path.suffix.lower(),
                strict=True,
                default_agent=default_agent,
            )
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from None
        for agent, counts in usage.calls.items():
            dest = allowed.setdefault(agent, Counter())
            for tool, count in counts.items():
                if has_hardcoded_secret(tool) or has_hardcoded_secret(agent):
                    raise ValueError(
                        f"{path}: an agent or tool identifier contains credential-like data"
                    )
                grants = usage.grants.get(agent)
                if grants is not None and not any(matches(tool, p) for p in grants):
                    continue
                dest[tool] += count
        total.add(usage)
    return total, allowed


def run(args: argparse.Namespace) -> int:
    try:
        if args.min_calls < 1:
            raise ValueError("--min-calls must be at least 1")
        for value in (args.agent, args.default_agent):
            if value is not None and not valid_name(value):
                raise ValueError("invalid agent identifier")
        if not all(valid_name(p) for p in args.exclude_tools):
            raise ValueError("invalid excluded tool pattern")
        if args.format == "toml" and args.agent is None:
            raise ValueError("--format toml requires --agent")

        grants = load_grants(args.grants) if args.grants else None
        usage, allowed = collect(discover(args.traces), args.default_agent)
        if not usage.calls and not usage.grants and grants is None:
            raise ValueError("no agent tool calls or tool grants found in the input")
        policies = generate(
            usage,
            mode=args.mode,
            min_calls=args.min_calls,
            exclude_tools=args.exclude_tools,
            grants=grants,
            allowed_calls=allowed,
        )
        from remmap.scanners.common import has_hardcoded_secret

        for agent in policies:
            if has_hardcoded_secret(agent):
                raise ValueError("an agent identifier contains credential-like data")

        if args.agent is not None:
            if args.agent not in policies:
                raise ValueError("the requested agent was not found")
            selected = policy_dict(policies[args.agent])
            document: Any = selected
        else:
            selected = {}
            document = {
                "agents": {
                    agent: policy_dict(policy) for agent, policy in policies.items()
                }
            }

        if args.format == "toml":
            lines = ["[runtime]"]
            for key in ("mode", "allow_tools", "deny_tools", "on_error"):
                lines.append(f"{key} = {json.dumps(selected[key], ensure_ascii=False)}")
            output = "\n".join(lines) + "\n"
        else:
            output = json.dumps(document, indent=2, ensure_ascii=False) + "\n"

        report = usage
        report_grants = grants
        if args.agent is not None:
            report = Usage()
            report.calls[args.agent] = usage.calls.get(args.agent, Counter())
            if args.agent in usage.grants:
                report.grants[args.agent] = usage.grants[args.agent]
            if grants is not None:
                report_grants = (
                    {args.agent: grants[args.agent]} if args.agent in grants else {}
                )
        findings = findings_for(
            report,
            str(args.grants or args.traces[0]),
            grants=report_grants,
        )

        if args.output:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(output)
        else:
            sys.stdout.write(output)
        for finding in findings:
            print(f"{finding.rule_id}: {finding.message}", file=sys.stderr)
        return 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"remmap middleware policy: {exc}", file=sys.stderr)
        return 2
