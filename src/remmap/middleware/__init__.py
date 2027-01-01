"""Drop-in, zero-dependency agent framework guardrail & audit middleware for RemMap."""

from __future__ import annotations

from remmap._data_masking import MaskingError, mask_sensitive_data
from remmap._untrusted_content import analyze_content, build_untrusted_context
from remmap.middleware.adapters import (
    ClaudeAgentGuard,
    CrewAIToolGuard,
    LangChainCallbackGuard,
    LangChainToolGuard,
    MCPToolGuard,
    OpenAIAgentsGuard,
    OpenAIGuardrailOutput,
    wrap_crewai_tool,
    wrap_langchain_tool,
    wrap_mcp_server,
)
from remmap.middleware.core import ToolGuard, guard_tool
from remmap.middleware.policy import (
    GuardPolicy,
    GuardViolation,
    extract_urls,
    inspect_url_ssrf,
    scan_prompt_injection,
    scan_secrets,
)
from remmap.middleware.response_actions import ApprovalRequest
from remmap.middleware.sinks import (
    AuditEvent,
    AuditSink,
    CallbackAuditSink,
    JsonlAuditSink,
    MemoryAuditSink,
    OcsfAuditSink,
    decision_to_ocsf_events,
)

__all__ = [
    "ApprovalRequest",
    "AuditEvent",
    "AuditSink",
    "CallbackAuditSink",
    "ClaudeAgentGuard",
    "CrewAIToolGuard",
    "GuardPolicy",
    "GuardViolation",
    "JsonlAuditSink",
    "LangChainCallbackGuard",
    "LangChainToolGuard",
    "MCPToolGuard",
    "MaskingError",
    "MemoryAuditSink",
    "OcsfAuditSink",
    "OpenAIAgentsGuard",
    "OpenAIGuardrailOutput",
    "ToolGuard",
    "analyze_content",
    "build_untrusted_context",
    "decision_to_ocsf_events",
    "extract_urls",
    "guard_tool",
    "inspect_url_ssrf",
    "mask_sensitive_data",
    "scan_prompt_injection",
    "scan_secrets",
    "wrap_crewai_tool",
    "wrap_langchain_tool",
    "wrap_mcp_server",
]
