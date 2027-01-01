"""Opt-in checks for unmasked sensitive data in recorded tools and tool configurations."""

from __future__ import annotations

import fnmatch
from collections import Counter
from typing import Any

from remmap._data_masking import CATEGORIES, Masker, MaskingError
from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.trace_intent import _attrs, _parse

RULE = "TRC030"
_INPUTS = ("arguments", "input", "args", "defaults", "default_arguments")
_OUTPUTS = ("output", "result", "response", "tool_response")


def _trusted(event: dict[str, Any]) -> bool:
    role = event.get("role")
    return not (
        isinstance(role, str) and role.lower() in ("assistant", "tool", "function")
    )


def _policy(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or value.get("require_masking") is not True:
        return None
    categories = value.get("categories", list(CATEGORIES))
    fields = value.get("sensitive_fields", [])
    directions = value.get("directions", ["input", "output"])
    tools = value.get("tools", ["*"])

    def strings(items: Any) -> bool:
        return isinstance(items, list) and all(isinstance(i, str) and i for i in items)

    try:
        if not strings(categories) or not strings(fields):
            raise ValueError
        Masker(categories, fields)
        if (
            not strings(directions)
            or not directions
            or not set(directions) <= {"input", "output"}
        ):
            raise ValueError
        if not strings(tools):
            raise ValueError
    except (TypeError, ValueError):
        # An explicitly enabled requirement remains protective when its options are invalid.
        return {
            "categories": list(CATEGORIES),
            "sensitive_fields": [],
            "directions": ["input", "output"],
            "tools": ["*"],
        }
    return {
        "categories": categories,
        "sensitive_fields": fields,
        "directions": directions,
        "tools": tools,
    }


def _dedicated(event: dict[str, Any]) -> bool:
    return event.get("type") == "data_masking" or event.get("event") == "data_masking"


def has_data_masking(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if _policy(obj.get("data_masking")) is not None:
        return True
    for key in ("events", "spans"):
        items = obj.get(key)
        if isinstance(items, list) and any(
            isinstance(item, dict) and _policy(item.get("data_masking")) is not None
            for item in items[:50]
        ):
            return True
    return False


def _tool_data(event: dict[str, Any]) -> list[tuple[str, list[Any], list[Any]]]:
    calls: list[tuple[str, list[Any], list[Any]]] = []
    attrs = _attrs(event)
    name = None
    for value in (
        event.get("tool"),
        event.get("tool_name"),
        attrs.get("gen_ai.tool.name"),
        attrs.get("tool.name"),
    ):
        if isinstance(value, str) and value:
            name = value
            break
    is_result = event.get("role") in ("tool", "function")
    if name is None and is_result and isinstance(event.get("name"), str):
        name = event["name"]

    inputs = [event[k] for k in _INPUTS if k in event]
    outputs = [event[k] for k in _OUTPUTS if k in event]
    for key in ("gen_ai.tool.call.arguments", "tool.input"):
        if key in attrs:
            inputs.append(attrs[key])
    for key in ("gen_ai.tool.call.result", "tool.output"):
        if key in attrs:
            outputs.append(attrs[key])
    if is_result and "content" in event:
        outputs.append(event["content"])

    nested = event.get("tool_calls")
    if isinstance(nested, list):
        for item in nested:
            if not isinstance(item, dict):
                continue
            fn = item.get("function")
            fn = fn if isinstance(fn, dict) else item
            nested_name = fn.get("name")
            if isinstance(nested_name, str) and nested_name:
                nested_inputs = [fn[k] for k in _INPUTS if k in fn]
                nested_outputs = [item[k] for k in _OUTPUTS if k in item]
                calls.append((nested_name, nested_inputs, nested_outputs))
    if name is not None:
        calls.append((name, inputs, outputs))
    return calls


def masking_findings(text: str, ext: str, target: str) -> list[Finding]:
    if "data_masking" not in text and "\\u" not in text:
        return []
    container, events = _parse(text, ext)
    shared: list[dict[str, Any]] = []
    if container is not None and _trusted(container):
        root = _policy(container.get("data_masking"))
        if root is not None:
            shared.append(root)

    findings: list[Finding] = []
    declared = bool(shared)
    for line, event in events:
        local = list(shared)
        own = _policy(event.get("data_masking"))
        if _dedicated(event):
            if not declared and _trusted(event) and own is not None:
                shared.append(own)
                declared = True
            continue
        if own is not None:
            local.append(own)
        if not local:
            continue

        records = [event]
        messages = event.get("messages")
        if isinstance(messages, list):
            records.extend(m for m in messages if isinstance(m, dict))
        for record in records:
            for name, inputs, outputs in _tool_data(record):
                for direction, values in (("input", inputs), ("output", outputs)):
                    counts: Counter[str] = Counter()
                    failed = False
                    applicable = False
                    for policy in local:
                        if direction not in policy["directions"]:
                            continue
                        if not any(
                            fnmatch.fnmatchcase(name, pattern)
                            for pattern in policy["tools"]
                        ):
                            continue
                        applicable = True
                        masker = Masker(
                            policy["categories"], policy["sensitive_fields"]
                        )
                        try:
                            for value in values:
                                # Recorded tool arguments may be JSON-encoded strings or other values.
                                masker.mask(value)
                        except MaskingError:
                            failed = True
                        # Overlapping policies describe the same data; do not double-count it.
                        for category, count in masker.counts.items():
                            counts[category] = max(counts[category], count)
                    if applicable and (counts or failed):
                        categories = sorted(counts)
                        if failed:
                            message = f"Recorded tool {direction} could not be checked for required sensitive-data masking."
                        else:
                            message = (
                                f"Recorded tool {direction} contains unmasked sensitive data "
                                f"({', '.join(categories)}) where masking is required."
                            )
                        findings.append(
                            make_finding(
                                RULE,
                                target,
                                message,
                                line=line,
                                metadata={
                                    "direction": direction,
                                    "categories": categories,
                                    "count": sum(counts.values()),
                                },
                            )
                        )
    return findings
