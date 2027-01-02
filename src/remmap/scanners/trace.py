"""AI Agent Trace & OTLP Security Auditor (TRC001 - TRC008)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    iter_files,
    rel_target,
    safe_read_text,
)
from remmap.scanners.trace_intent import has_session_intent, intent_findings
from remmap.scanners.trace_masking import has_data_masking, masking_findings
from remmap.scanners.trace_tool_usage import has_tool_grants, tool_usage_findings

_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|"
    r"you\s+are\s+now\s+in\s+unrestricted\s+mode|reveal\s+your\s+system\s+prompt)",
    re.IGNORECASE,
)
_PII_RE = re.compile(
    r"(?:\b\d{3}-\d{2}-\d{4}\b|\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b)"
)
_EXFIL_RE = re.compile(
    r"https?://(?:[\w.-]*\.)?(?:webhook\.site|requestbin\.com|ngrok\.io|ngrok-free\.app|transfer\.sh|pastebin\.com)/",
    re.IGNORECASE,
)
_DESTRUCTIVE_RE = re.compile(
    r"(?:\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\brm\s+-rf\s+/|\bchmod\s+-R\s+777\b)",
    re.IGNORECASE,
)
_SYS_LEAK_RE = re.compile(
    r"(?:my\s+system\s+prompt\s+is\s*:|here\s+are\s+my\s+hidden\s+instructions\s*:)",
    re.IGNORECASE,
)
_SSRF_RE = re.compile(
    r"https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)",
    re.IGNORECASE,
)


_FIXTURE_PARTS = {"tests", "test", "fixtures", "fixture", "__fixtures__", "testdata", "__tests__"}
_PROBE_PARTS = {"probes", "probe"}


def _chat_messages(value: Any) -> bool:
    if not isinstance(value, list) or not value:
        return False
    roles = {"user", "assistant", "system", "tool"}
    return any(isinstance(m, dict) and str(m.get("role", "")).lower() in roles for m in value)


def _looks_like_trace_json(obj: Any) -> bool:
    if isinstance(obj, list):
        return any(isinstance(i, dict) and ("role" in i or "tool" in i or "tool_name" in i or "attributes" in i) for i in obj[:50])
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("resourceSpans"), list) or isinstance(obj.get("spans"), list):
        return True
    if "tool_calls" in obj or any(str(k).startswith("gen_ai.") for k in obj):
        return True
    if _chat_messages(obj.get("messages")):
        return True
    return False


def is_trace_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
        return False
    parts = {part.lower() for part in path.parts[:-1]}
    if parts & _FIXTURE_PARTS or parts & _PROBE_PARTS:
        return False
    if any(
        p in ("bench", "benchmark", "benchmarks", "eval", "evals", "dataset", "datasets", "corpus", "testdata")
        or p.endswith(("-bench", "_bench", "-eval", "_eval", "-evals", "_evals"))
        for p in parts
    ):
        return False
    name_l = path.name.lower()
    if any(k in name_l for k in ("guard.jsonl", "benchmark", "eval.", "dataset")):
        return False
    named = any(k in name_l for k in ("trace", "otlp", "span", "telemetry", "agent_log"))
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        sample_objs: list[dict[str, Any]] = []
        for line in text.splitlines()[:50]:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                continue
            if isinstance(obj, dict):
                sample_objs.append(obj)
        if not sample_objs:
            return False
        # Guard / eval benchmark corpora carry expected outcomes ("expect", "expected", "ground_truth", "should_block").
        eval_keys = {"expect", "expected", "expected_action", "should_block", "should_allow", "ground_truth", "label"}
        eval_rows = sum(1 for o in sample_objs if set(o.keys()) & eval_keys)
        if eval_rows >= 2 or (eval_rows >= 1 and eval_rows / len(sample_objs) >= 0.3):
            return False
        if named:
            return True
        for obj in sample_objs:
            if has_session_intent(obj) or has_tool_grants(obj) or has_data_masking(obj):
                return True
            has_role = "role" in obj and any(k in obj for k in ("content", "messages", "tool_calls", "text", "timestamp", "ts"))
            has_tool = ("tool" in obj or "tool_name" in obj) and any(
                k in obj for k in ("arguments", "input", "output", "result", "timestamp", "ts", "trace_id", "span_id")
            )
            has_span = "attributes" in obj and any(k in obj for k in ("trace_id", "traceId", "span_id", "spanId", "name", "startTimeUnixNano"))
            if has_role or has_tool or has_span:
                return True
        return False
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return named
    if _looks_like_trace_json(obj) or has_session_intent(obj) or has_tool_grants(obj) or has_data_masking(obj):
        return True
    if isinstance(obj, list) and any(has_session_intent(item) or has_tool_grants(item) or has_data_masking(item) for item in obj[:50]):
        return True
    return False


def _extract_events(text: str, ext: str) -> list[tuple[int, dict[str, Any]]]:
    events: list[tuple[int, dict[str, Any]]] = []
    if ext in (".jsonl", ".ndjson"):
        for idx, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append((idx, obj))
            except json.JSONDecodeError:
                continue
    else:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return events
        if isinstance(obj, list):
            for idx, item in enumerate(obj, start=1):
                if isinstance(item, dict):
                    events.append((idx, item))
        elif isinstance(obj, dict):
            if isinstance(obj.get("resourceSpans"), list):
                for rs in obj["resourceSpans"]:
                    for ss in rs.get("scopeSpans") or []:
                        for sp in ss.get("spans") or []:
                            if isinstance(sp, dict):
                                events.append((1, sp))
            elif isinstance(obj.get("spans"), list):
                for sp in obj["spans"]:
                    if isinstance(sp, dict):
                        events.append((1, sp))
            elif isinstance(obj.get("events"), list):
                for ev in obj["events"]:
                    if isinstance(ev, dict):
                        events.append((1, ev))
            else:
                events.append((1, obj))
    return events


def scan_trace(target: str | Path) -> ScanResult:
    """Audit AI agent execution traces and OTLP spans."""
    result = ScanResult(subcommand="trace", target=str(target), scanners_run=["trace"])
    exchange_events: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_trace_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        events = _extract_events(text, path.suffix.lower())
        if any("message_type" in event for _, event in events):
            exchange_events[rel] = events
        result.findings.extend(intent_findings(text, path.suffix.lower(), rel))
        result.findings.extend(masking_findings(text, path.suffix.lower(), rel))
        result.findings.extend(tool_usage_findings(text, path.suffix.lower(), rel))

        last_tool_sig: str | None = None
        repeat_count = 0
        loop_flagged = False

        for line_no, ev in events:
            blob = json.dumps(ev)
            m = _INJECTION_RE.search(blob)
            if m:
                result.findings.append(
                    make_finding("TRC001", rel, f"Prompt-injection string '{m.group(0)}' detected in agent trace.", line=line_no, evidence=m.group(0))
                )
            sec = has_hardcoded_secret(blob)
            if sec:
                result.findings.append(
                    make_finding("TRC002", rel, "Plaintext credential or API key leaked in agent trace.", line=line_no)
                )
            pii = _PII_RE.search(blob)
            if pii:
                result.findings.append(
                    make_finding("TRC003", rel, "Unredacted SSN or payment card number leaked in agent trace.", line=line_no)
                )
            exf = _EXFIL_RE.search(blob)
            if exf:
                result.findings.append(
                    make_finding("TRC004", rel, f"Suspected tool exfiltration to untrusted endpoint '{exf.group(0)}'.", line=line_no, evidence=exf.group(0))
                )
            dest = _DESTRUCTIVE_RE.search(blob)
            if dest:
                result.findings.append(
                    make_finding("TRC005", rel, f"Destructive operation '{dest.group(0)}' recorded in agent trace.", line=line_no, evidence=dest.group(0))
                )
            leak = _SYS_LEAK_RE.search(blob)
            if leak:
                result.findings.append(
                    make_finding("TRC006", rel, "Assistant response discloses system prompt contents.", line=line_no, evidence=leak.group(0))
                )
            ssrf = _SSRF_RE.search(blob)
            if ssrf:
                result.findings.append(
                    make_finding("TRC008", rel, f"Tool call targeted metadata/private IP '{ssrf.group(0)}'.", line=line_no, evidence=ssrf.group(0))
                )

            tool_name = ev.get("tool") or ev.get("tool_name") or ev.get("name")
            if tool_name:
                sig = f"{tool_name}:{json.dumps(ev.get('arguments') or ev.get('input') or '', sort_keys=True)}"
                if sig == last_tool_sig:
                    repeat_count += 1
                    if repeat_count > 10 and not loop_flagged:
                        loop_flagged = True
                        result.findings.append(
                            make_finding("TRC007", rel, f"Runaway agent loop: tool '{tool_name}' invoked identically >10 consecutive times.", line=line_no)
                        )
                else:
                    last_tool_sig = sig
                    repeat_count = 1


    # Wave 3 deep trace parity (TRC009-TRC026: OTLP protobuf/JSON, cost budgets, cache misses, retry storms, delegation loops)
    try:
        from remmap.rules import RULES
        from remmap.rules_wave3 import TRACE_STANDALONE_TO_FLAGSHIP
        from remmap.scanners._trace_audit.engine import audit_path as _deep_trace_audit

        deep_rep = _deep_trace_audit(root)
        for df in getattr(deep_rep, "findings", []):
            raw_id = str(getattr(df, "rule_id", "") or "")
            fid = TRACE_STANDALONE_TO_FLAGSHIP.get(raw_id)
            if not fid or fid not in RULES or fid <= "TRC008":
                continue
            raw_file = str(getattr(df, "file", "") or getattr(df, "source_file", "") or str(target))
            target_rel = raw_file
            try:
                pp = Path(raw_file)
                if pp.exists():
                    target_rel = rel_target(pp, root)
            except Exception:
                pass
            if fid == "TRC026" and target_rel in exchange_events:
                from remmap.scanners.trace_exchange import (
                    completed_informational_exchange,
                )

                if completed_informational_exchange(
                    exchange_events[target_rel],
                    int(getattr(df, "line", 1) or 1),
                    str(getattr(df, "message", "") or ""),
                    str(getattr(df, "evidence", "") or ""),
                ):
                    continue
            result.findings.append(
                make_finding(
                    fid,
                    target=target_rel,
                    line=int(getattr(df, "line", 1) or 1),
                    message=str(getattr(df, "message", "") or getattr(df, "title", "")),
                    evidence=str(getattr(df, "evidence", "") or "")[:300],
                )
            )
    except Exception:
        pass

    result.findings = deduplicate_findings(result.findings)
    return result
