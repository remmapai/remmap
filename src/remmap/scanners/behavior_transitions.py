"""Optional learned tool transitions and combination of session fragments."""

from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

from remmap.models import Finding
from remmap.rules import make_finding

TRANSITION = "BHV005"


@dataclass
class Fragment:
    session: str
    descriptor: tuple[str, str]
    data: Any
    path: str
    profile_id: str = ""


def _time(value: Any, *, nanoseconds: bool = False) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        if nanoseconds and isinstance(value, str):
            if not (value.isascii() and value.isdigit() and len(value) <= 30):
                return None
            value = int(value)
        if isinstance(value, (int, float)):
            number = float(value)
            if not math.isfinite(number) or number < 0:
                return None
            if nanoseconds:
                return number / 1e9
            if number >= 1e17:
                return number / 1e9
            if number >= 1e14:
                return number / 1e6
            if number >= 1e11:
                return number / 1e3
            return number
        if isinstance(value, str) and len(value) <= 64:
            text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                return None
            number = parsed.astimezone(timezone.utc).timestamp()
            return number if math.isfinite(number) and number >= 0 else None
    except (ValueError, OverflowError, OSError):
        return None
    return None


def parse_time(event: dict[str, Any]) -> float | None:
    """Read a recorded event time without traversing tool arguments."""
    for key in ("startTimeUnixNano", "timestamp", "start_time", "startTime"):
        if key in event:
            value = _time(event[key], nanoseconds=key == "startTimeUnixNano")
            if value is not None:
                return value
    return None


def pairs(calls: list[Any]):
    """Yield transitions between successive steps, excluding repeated polling."""
    steps: list[dict[str, Any]] = []
    previous_event: tuple[str, int] | None = None
    for call in calls:
        event = (call.target, call.index)
        if steps and event == previous_event:
            steps[-1].setdefault(call.tool, call)
        else:
            # Separate the current event from the previous collapsed step until complete.
            steps.append({call.tool: call})
        previous_event = event

    previous: dict[str, Any] | None = None
    for step in steps:
        if previous is not None and previous.keys() != step.keys():
            # Bound work for exceptionally large parallel tool batches.
            left = list(previous.values())
            right = list(step.values())
            if len(left) * len(right) > 4096:
                left, right = left[:64], right[:64]
            for a in left:
                for b in right:
                    if a.tool != b.tool:
                        yield a, b
        previous = step


def learn(
    sequences: list[tuple[str, list[Any]]],
    salt: str,
    manual_tools: list[str] | set[str],
) -> dict[str, Any]:
    from remmap.scanners import behavior_baseline as bb

    cache: dict[str, str] = {}

    def hashed(name: str) -> str:
        if name not in cache:
            cache[name] = bb._digest(salt, "tool", name)
        return cache[name]

    edges: set[tuple[str, str]] = set()
    support: dict[str, set[str]] = defaultdict(set)
    successors: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    observed = set()
    for session, calls in sequences:
        observed.update(hashed(call.tool) for call in calls)
        for previous, following in pairs(calls):
            a, b = hashed(previous.tool), hashed(following.tool)
            edges.add((a, b))
            support[a].add(session)
            successors[a][b].add(session)

    flexible = []
    for source, outgoing in successors.items():
        # A source whose reference sessions branch to many different tools, most
        # of them in only one session, does not establish a stable next-tool pattern.
        once = sum(len(sessions) == 1 for sessions in outgoing.values())
        if len(outgoing) >= 4 and once * 2 >= len(outgoing):
            flexible.append(source)

    return {
        "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
        "sources": sorted(a for a, sessions in support.items() if len(sessions) >= 2),
        "flexible_sources": sorted(flexible),
        "unrestricted": sorted({hashed(name) for name in manual_tools} - observed),
    }


def validate(value: Any, tools: dict[str, Any]) -> bool:
    from remmap.scanners import behavior_baseline as bb

    if not isinstance(value, dict) or set(value) != {
        "edges",
        "sources",
        "flexible_sources",
        "unrestricted",
    }:
        return False

    def known(item: Any) -> bool:
        return bb._hash(item) and item in tools

    if not isinstance(value["edges"], list):
        return False
    edges: set[tuple[str, str]] = set()
    for edge in value["edges"]:
        if not isinstance(edge, dict) or set(edge) != {"from", "to"}:
            return False
        if not known(edge["from"]) or not known(edge["to"]):
            return False
        pair = (edge["from"], edge["to"])
        if pair in edges or pair[0] == pair[1]:
            return False
        edges.add(pair)
    for key in ("sources", "flexible_sources", "unrestricted"):
        items = value[key]
        if not isinstance(items, list) or not all(known(item) for item in items):
            return False
        if len(set(items)) != len(items):
            return False
    return True


def compare(session: Any, profile: dict[str, Any], salt: str) -> list[Finding]:
    model = profile.get("transitions")
    if model is None:
        return []
    from remmap.scanners import behavior_baseline as bb

    edges = {(e["from"], e["to"]) for e in model["edges"]}
    sources = set(model["sources"]) - set(model["flexible_sources"])
    unrestricted = set(model["unrestricted"])
    tools = profile["tools"]
    cache: dict[str, str] = {}

    def hashed(name: str) -> str:
        if name not in cache:
            cache[name] = bb._digest(salt, "tool", name)
        return cache[name]

    found: dict[tuple[str, str], dict[str, Any]] = {}
    for previous, following in pairs(session.calls):
        a, b = hashed(previous.tool), hashed(following.tool)
        if a not in tools or b not in tools or a in unrestricted or b in unrestricted:
            continue
        if a not in sources or (a, b) in edges:
            continue
        key = (a, b)
        if key in found:
            found[key]["count"] += 1
        else:
            found[key] = {"previous": previous, "following": following, "count": 1}

    findings = []
    for info in found.values():
        previous, following = info["previous"], info["following"]
        count = info["count"]
        before = bb._label(following.tool)
        next_label = (
            "tool " + before[5:] if before.startswith("Tool '") else "another tool call"
        )
        crossing = previous.target != following.target
        findings.append(
            make_finding(
                TRANSITION,
                following.target,
                f"{bb._label(previous.tool)} was followed by {next_label}, "
                f"a transition absent from the learned behavior baseline "
                f"({count} transition{'s' if count != 1 else ''}; "
                f"baseline of {profile['sessions']} sessions).",
                line=following.line,
                metadata={
                    "transition_count": count,
                    "first_event": following.index,
                    "baseline_sessions": profile["sessions"],
                    "cross_file": crossing,
                },
            )
        )
    return findings


def explicit(session: str) -> bool:
    return json.loads(session)[0] in ("session", "trace")


def _natural(path: str) -> tuple[Any, ...]:
    parts = re.split(r"([0-9]+)", path)
    return tuple(
        (0, int(part), "") if i % 2 else (1, 0, part) for i, part in enumerate(parts)
    ) + ((2, 0, path),)


class Context:
    """Exclusion metadata shared by fragments with explicit identifiers."""

    def __init__(self) -> None:
        self.excluded: set[str] = set()

    def add(self, excluded: set[str]) -> None:
        self.excluded.update(key for key in excluded if explicit(key))

    def resolve(self, fragment: Fragment) -> Fragment:
        if fragment.session in self.excluded:
            return replace(fragment, data=replace(fragment.data, excluded=True))
        return replace(fragment)


def merge(fragments: list[Fragment]) -> list[Fragment]:
    """Combine explicit sessions; never combine calls that lack session identifiers."""
    groups: dict[Any, list[Fragment]] = {}
    for i, fragment in enumerate(fragments):
        key: Any = (
            (fragment.session, fragment.profile_id)
            if explicit(fragment.session)
            else ("individual", i)
        )
        groups.setdefault(key, []).append(fragment)

    merged: list[Fragment] = []
    for group in groups.values():
        if len(group) == 1:
            merged.append(group[0])
            continue
        ordered = sorted(group, key=lambda f: _natural(f.path))
        calls = [call for fragment in ordered for call in fragment.data.calls]
        if calls and all(call.time is not None for call in calls):
            calls = sorted(calls, key=lambda call: call.time)
        seen: dict[tuple[str, str], set[str]] = defaultdict(set)
        unique = []
        for call in calls:
            if call.cid is not None:
                identity = (call.cid, call.tool)
                origins = seen[identity]
                if origins and call.target not in origins:
                    continue
                origins.add(call.target)
            unique.append(call)
        first = ordered[0]
        if unique:
            first_call = unique[0]
            first = next((f for f in ordered if f.path == first_call.target), first)
        data = replace(
            first.data,
            calls=unique,
            excluded=any(f.data.excluded for f in ordered),
        )
        merged.append(replace(first, data=data))
    return merged
