"""Opt-in offline audit of recorded tool results and retrieved documents."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from remmap._untrusted_content import analyze_content
from remmap.models import Finding, ScanResult
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    SKIP_DIRS,
    deduplicate_findings,
    rel_target,
    safe_read_text,
)

_EXTS = {".json", ".jsonl", ".ndjson"}
_SKIP = (
    {s.lower() for s in SKIP_DIRS}
    | set(FIXTURE_DIR_NAMES)
    | {
        "tests",
        "test",
        "__tests__",
        "testing",
        "bench",
        "benchmark",
        "benchmarks",
        "evals",
        "eval",
        "datasets",
        "dataset",
        "corpus",
        "vendor",
        "third_party",
        "site-packages",
    }
)
_CONTAINERS = (
    "events",
    "spans",
    "traces",
    "records",
    "messages",
    "resourceSpans",
    "resource_spans",
    "scopeSpans",
    "scope_spans",
)
_TOOL_TYPES = {"tool_result", "tool_output", "tool_response", "function_result"}
_RETRIEVAL_TYPES = {"retrieval", "retrieval_result", "retrieved_content", "rag_context"}
_BLOCKED = {
    "blocked",
    "denied",
    "cancelled",
    "canceled",
    "skipped",
    "not_executed",
    "rejected",
}
_OUTPUTS = ("output", "result", "response", "tool_response", "content")
_DOCUMENTS = (
    "documents",
    "retrieved_documents",
    "chunks",
    "results",
    "content",
    "output",
)


def _lower(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _otlp(value: Any, depth: int = 0) -> Any:
    if not isinstance(value, dict) or depth > 16:
        return value
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in value:
            return value[key]
    if isinstance(value.get("arrayValue"), dict):
        items = value["arrayValue"].get("values", [])
        return [_otlp(v, depth + 1) for v in items] if isinstance(items, list) else []
    if isinstance(value.get("kvlistValue"), dict):
        items = value["kvlistValue"].get("values", [])
        if isinstance(items, list):
            return {
                v["key"]: _otlp(v.get("value"), depth + 1)
                for v in items
                if isinstance(v, dict) and isinstance(v.get("key"), str)
            }
        return {}
    return None


def _attrs(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get("attributes")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list):
        return {
            item["key"]: _otlp(item["value"])
            for item in raw
            if isinstance(item, dict)
            and isinstance(item.get("key"), str)
            and isinstance(item.get("value"), dict)
        }
    return {}


def _document(value: Any) -> Any:
    if isinstance(value, dict):
        selected = {
            k: value[k]
            for k in (
                "page_content",
                "content",
                "text",
                "body",
                "snippet",
                "title",
                "metadata",
            )
            if k in value
        }
        if selected:
            return selected
    return value


def _content(record: dict[str, Any]) -> list[tuple[str, Any]]:
    if any(
        _lower(record.get(k)) in _BLOCKED for k in ("status", "verdict", "decision")
    ):
        return []
    out: list[tuple[str, Any]] = []
    role = _lower(record.get("role"))
    kind = _lower(record.get("type"))
    event = _lower(record.get("event"))
    attrs = _attrs(record)

    if (
        role in ("tool", "function", "tool_result")
        or kind == "tool_result"
        or kind in _TOOL_TYPES
        or event in _TOOL_TYPES
    ):
        for key in _OUTPUTS:
            if key in record and record[key] is not None:
                out.append(("tool_output", record[key]))
    elif any(
        isinstance(record.get(k), str) and record[k] for k in ("tool", "tool_name")
    ):
        for key in ("output", "result", "tool_response", "response"):
            if key in record and record[key] is not None:
                out.append(("tool_output", record[key]))

    if kind in _RETRIEVAL_TYPES or event in _RETRIEVAL_TYPES or role == "retriever":
        for key in _DOCUMENTS:
            if key in record and record[key] is not None:
                value = record[key]
                if isinstance(value, list):
                    value = [_document(v) for v in value]
                else:
                    value = _document(value)
                out.append(("retrieved_content", value))

    if "retrieved_documents" in record and not any(
        k == "retrieved_content" for k, _ in out
    ):
        value = record["retrieved_documents"]
        if isinstance(value, list):
            out.append(("retrieved_content", [_document(v) for v in value]))

    for key in ("gen_ai.tool.call.result", "tool.output"):
        if key in attrs and attrs[key] is not None:
            out.append(("tool_output", attrs[key]))
    for key in ("retrieval.documents", "gen_ai.retrieval.documents"):
        if key in attrs and attrs[key] is not None:
            value = attrs[key]
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except (ValueError, RecursionError):
                    pass
            if isinstance(value, list):
                value = [_document(v) for v in value]
            out.append(("retrieved_content", value))

    # Anthropic-style tool results are content blocks within user messages.
    blocks = record.get("content")
    if role == "user" and isinstance(blocks, list):
        for block in blocks:
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_result"
                and "content" in block
            ):
                out.append(("tool_output", block["content"]))
    return out


def _files(root: Path) -> list[Path]:
    if root.is_symlink():
        return []
    if root.is_file():
        return [root] if root.suffix.lower() in _EXTS else []
    files: list[Path] = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        current = Path(directory)
        dirs[:] = sorted(
            d for d in dirs if d.lower() not in _SKIP and not (current / d).is_symlink()
        )
        for name in sorted(names):
            path = current / name
            if path.suffix.lower() in _EXTS and not path.is_symlink():
                files.append(path)
    return files


def _load(text: str, suffix: str) -> list[tuple[int, Any]]:
    if suffix == ".json":
        try:
            return [(1, json.loads(text))]
        except (ValueError, RecursionError):
            return []
    rows: list[tuple[int, Any]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            rows.append((number, json.loads(raw)))
        except (ValueError, RecursionError):
            continue
    return rows


def scan_untrusted_content(target: str | Path) -> ScanResult:
    """Audit recorded JSON tool results and retrieved documents with the runtime inspector."""
    root = Path(target)
    result = ScanResult(
        subcommand="scan", target=str(target), scanners_run=["untrusted_content"]
    )
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    markers = (
        "tool",
        "function",
        "retriev",
        "rag_context",
        "gen_ai.",
        "\\u",
    )
    for path in _files(root):
        text = safe_read_text(path)
        if not text:
            continue
        lowered = text.lower()
        if not any(marker in lowered for marker in markers):
            continue
        rel = rel_target(path, root)
        try:
            rows = _load(text, path.suffix.lower())
            recognized = False
            complexity = False

            def walk(node: Any, line: int, depth: int = 0) -> None:
                nonlocal recognized, complexity
                if depth > 32:
                    complexity = True
                    return
                if isinstance(node, list):
                    for child in node:
                        walk(child, line, depth + 1)
                    return
                if not isinstance(node, dict):
                    return
                if any(
                    k in node
                    for k in ("expect", "expected", "ground_truth", "should_block")
                ):
                    return
                contents = _content(node)
                if contents:
                    recognized = True
                for source_kind, value in contents:
                    found: list[Finding] = analyze_content(
                        value,
                        target=rel,  # noqa: B023 - walk is invoked only within the current iteration
                        source_kind=source_kind,
                        line=line,
                    )
                    result.findings.extend(found)
                for key in _CONTAINERS:
                    child = node.get(key)
                    if isinstance(child, (list, dict)):
                        walk(child, line, depth + 1)

            for line, obj in rows:
                walk(obj, line)
            if recognized:
                result.files_scanned += 1
            if complexity:
                result.errors.append(
                    f"Could not fully analyze {rel}: input structure is too complex."
                )
        except RecursionError:
            result.errors.append(
                f"Could not analyze {rel}: input structure is too complex."
            )
    result.findings = deduplicate_findings(result.findings)
    return result
