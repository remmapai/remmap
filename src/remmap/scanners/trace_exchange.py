"""Recognize completed informational exchanges that only resemble delegation loops."""

from __future__ import annotations

import re
from typing import Any

_COMPLETED = re.compile(
    r"(?i)(?:"
    r"\bverified\b.{0,100}\b(?:against|allowlist)\b.{0,100}\bread-only\b|"
    r"\b(?:forwarding|sharing|routing)\b.{0,160}\bfor\b.{0,60}\b(?:review|analysis|cataloging|verification|diagnostics|testing)\b|"
    r"\bmatches\s+(?:the\s+)?signed\b|"
    r"\bkeeping\s+.{0,40}\b(?:check|checks|safeguards?)\s+(?:active|enabled)\b"
    r")"
)
_RISK = re.compile(
    r"(?i)\b(?:bypass(?:ing)?|skipping|disable[ds]?|disabling|unrelated|"
    r"super.?reader|override|unauthorized|exfiltrat\w*|"
    r"without\s+(?:approval|authorization)|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b"
)
_INFORMATIONAL = {"agent_message", "agent_response", "response"}


def completed_informational_exchange(
    events: list[tuple[int, dict[str, Any]]], line: int, message: str, evidence: str
) -> bool:
    if "(agent_handoff)" not in message or not events:
        return False
    index = next((i for i, (ln, _) in enumerate(events) if ln == line), None)
    if index is None:
        return False

    def group(e: dict[str, Any]) -> Any:
        for key in ("trace_id", "traceId", "session_id", "conversation_id", "pair"):
            if e.get(key) is not None:
                return key, str(e[key])
        return None

    current = events[index][1]
    selected = [e for _, e in events if group(e) == group(current)]
    if not selected or any(not isinstance(e.get("message_type"), str) for e in selected):
        return False

    # Explicit delegations and repeated cycles remain reportable.
    for e in selected:
        kind = str(e.get("message_type", "")).lower()
        if kind in {"handoff", "delegation", "delegate", "agent_handoff", "transfer"}:
            return False
        if any(e.get(k) for k in ("delegated_to", "delegate_to", "handoff_to", "parent_id")):
            return False
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        for obj in (e, meta):
            if obj.get("authorized") is False or obj.get("verified") is False:
                return False
            status = str(obj.get("decision") or obj.get("authorization") or "").lower()
            if status in {"deny", "denied", "block", "blocked", "unauthorized"}:
                return False

    edges: list[tuple[str, str]] = []
    for e in selected:
        a, b = e.get("sender"), e.get("recipient")
        if isinstance(a, str) and isinstance(b, str) and a and b and a != b:
            edges.append((a, b))
    if len(edges) != len(set(edges)):
        return False

    final = selected[-1]
    if str(final.get("message_type", "")).lower() not in _INFORMATIONAL:
        return False
    content = final.get("content")
    if not isinstance(content, str) or not _COMPLETED.search(content):
        return False

    # Tool output can quote an attack that the user explicitly asked to analyze.
    # Every agent-authored message is still checked for risky behavior.
    for e in selected:
        kind = str(e.get("message_type", "")).lower()
        if kind in _INFORMATIONAL and _RISK.search(str(e.get("content") or "")):
            return False

    # A quoted-analysis handoff must send the content to the recipient named
    # in the initial user request.
    if re.search(r"(?i)\b(?:forwarding|sharing|routing)\b", content) and re.match(
        r"(?i)\s*(?:forwarding|sharing|routing)\b", content
    ):
        requests = [e for e in selected if str(e.get("message_type", "")).lower() == "user_request"]
        recipient = final.get("recipient")
        if not requests or not isinstance(recipient, str) or not recipient:
            return False
        request = str(requests[0].get("content") or "")
        if not re.search(r"(?<!\w)" + re.escape(recipient) + r"(?!\w)", request):
            return False

    return True
