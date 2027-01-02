"""Wave 3 deep rule parity definitions (A2A, Skill, MCP, MCP Auth, xMCP Headers, Model, Trace, Guard, MCP Conformance, MCP Monitor, Agent Optimize)."""

from __future__ import annotations

from typing import Any

from remmap.models import RuleMetadata, Severity

# ---------------------------------------------------------------------------
# Overlap & canonical ID mappings (preserving ALL existing flagship IDs!)
# ---------------------------------------------------------------------------

# 1. A2A: flagship A2A001-A2A010 preserved; standalone A2A001..A2A022 mapped cleanly.
A2A_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "A2A001": "A2A001",
    "A2A002": "A2A002",
    "A2A003": "A2A003",
    "A2A004": "A2A004",
    "A2A005": "A2A005",
    "A2A006": "A2A006",
    "A2A008": "A2A007",
    "A2A009": "A2A008",
    "A2A013": "A2A009",
    "A2A011": "A2A010",
    # New rules A2A011..A2A022:
    "A2A007": "A2A011",
    "A2A010": "A2A012",
    "A2A012": "A2A013",
    "A2A014": "A2A014",
    "A2A015": "A2A015",
    "A2A016": "A2A016",
    "A2A017": "A2A017",
    "A2A018": "A2A018",
    "A2A019": "A2A019",
    "A2A020": "A2A020",
    "A2A021": "A2A021",
    "A2A022": "A2A022",
}

# 2. Skill: flagship SKL001-SKL010 preserved; standalone SKL001..SKL037 mapped cleanly.
SKILL_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "SKL002": "SKL001",
    "SKL008": "SKL002",
    "SKL004": "SKL003",
    "SKL001": "SKL004",
    "SKL005": "SKL005",
    "SKL012": "SKL006",
    "SKL011": "SKL007",
    "SKL009": "SKL008",
    "SKL003": "SKL009",
    "SKL010": "SKL010",
    # New rules SKL011..SKL037:
    "SKL006": "SKL011",
    "SKL007": "SKL012",
    **{f"SKL{i:03d}": f"SKL{i:03d}" for i in range(13, 38)},
}

# 3. MCP: flagship MCP001-MCP018 preserved; standalone MCP001..MCP042 mapped cleanly.
MCP_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "MCP003": "MCP006",
    "MCP010": "MCP008",
    "MCP011": "MCP011",
    "MCP012": "MCP010",
    "MCP013": "MCP001",
    "MCP020": "MCP002",
    "MCP022": "MCP005",
    "MCP023": "MCP003",
    # New rules MCP019..MCP028:
    "MCP001": "MCP019",
    "MCP002": "MCP020",
    "MCP004": "MCP021",
    "MCP005": "MCP022",
    "MCP014": "MCP023",
    "MCP021": "MCP024",
    "MCP030": "MCP025",
    "MCP040": "MCP026",
    "MCP041": "MCP027",
    "MCP042": "MCP028",
}

# 6. Model: flagship MDL001-MDL010 preserved; standalone MS001..MS036 mapped cleanly.
MODEL_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "MS014": "MDL001",
    "MS001": "MDL002",
    "MS030": "MDL003",
    "MS021": "MDL004",
    "MS024": "MDL005",
    "MS027": "MDL006",
    "MS025": "MDL007",
    "MS033": "MDL008",
    "MS015": "MDL010",
    # New rules MDL011..MDL037 (27 rules):
    "MS002": "MDL011",
    "MS003": "MDL012",
    "MS004": "MDL013",
    "MS005": "MDL014",
    "MS006": "MDL015",
    "MS007": "MDL016",
    "MS008": "MDL017",
    "MS009": "MDL018",
    "MS010": "MDL019",
    "MS011": "MDL020",
    "MS012": "MDL021",
    "MS013": "MDL022",
    "MS016": "MDL023",
    "MS017": "MDL024",
    "MS018": "MDL025",
    "MS019": "MDL026",
    "MS020": "MDL027",
    "MS022": "MDL028",
    "MS023": "MDL029",
    "MS026": "MDL030",
    "MS028": "MDL031",
    "MS029": "MDL032",
    "MS031": "MDL033",
    "MS032": "MDL034",
    "MS034": "MDL035",
    "MS035": "MDL036",
    "MS036": "MDL037",
}

# 7. Trace: flagship TRC001-TRC008 preserved; standalone TRC001..TRC025 mapped cleanly.
TRACE_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "TRC019": "TRC001",
    "TRC015": "TRC002",
    "TRC025": "TRC003",
    "TRC020": "TRC004",
    "TRC022": "TRC005",
    "TRC008": "TRC007",
    "TRC021": "TRC008",
    # New rules TRC009..TRC026 (18 rules):
    "TRC001": "TRC009",
    "TRC002": "TRC010",
    "TRC003": "TRC011",
    "TRC004": "TRC012",
    "TRC005": "TRC013",
    "TRC006": "TRC014",
    "TRC007": "TRC015",
    "TRC009": "TRC016",
    "TRC010": "TRC017",
    "TRC011": "TRC018",
    "TRC012": "TRC019",
    "TRC013": "TRC020",
    "TRC014": "TRC021",
    "TRC016": "TRC022",
    "TRC017": "TRC023",
    "TRC018": "TRC024",
    "TRC023": "TRC025",
    "TRC024": "TRC026",
}

# 9. MCP Conformance: 14 deterministic protocol checks -> MCONF001..MCONF014.
CONFORMANCE_CHECK_TO_FLAGSHIP: dict[str, str] = {
    "init-handshake": "MCONF001",
    "protocol-version-known": "MCONF002",
    "initialized-notification": "MCONF003",
    "tools-list-valid": "MCONF004",
    "tools-unique-names": "MCONF005",
    "invalid-json-handling": "MCONF006",
    "unknown-method-handling": "MCONF007",
    "unknown-tool-handling": "MCONF008",
    "jsonrpc-id-fidelity": "MCONF009",
    "no-stack-trace-leakage": "MCONF010",
    "content-type-header": "MCONF011",
    "http-method-handling": "MCONF012",
    "security-headers": "MCONF013",
    "latency-sla": "MCONF014",
}


def _norm_severity(raw: Any) -> Severity:
    val = str(getattr(raw, "value", raw) or "medium").strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "warn": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "note": Severity.INFO,
    }
    return mapping.get(val, Severity.MEDIUM)


def _get(obj: Any, *keys: str, default: Any = None) -> Any:
    for k in keys:
        if isinstance(obj, dict):
            val = obj.get(k)
        else:
            val = getattr(obj, k, None)
        if val is not None and val != "":
            return val
    return default


def _to_rule_meta(
    rule_id: str,
    raw: Any,
    scanner: str,
    *,
    default_cwe: str = "",
    default_owasp_agentic: str = "",
    default_owasp_mcp: str = "",
    default_mitre_atlas: str = "",
) -> RuleMetadata:
    title = str(_get(raw, "title", "name", default=rule_id)).strip()
    desc = str(_get(raw, "description", "summary", "message", default=title)).strip()
    rem = str(_get(raw, "remediation", "fix", "recommendation", default="Review and remediate per RemMap security guidance.")).strip()
    def _as_tuple(val: Any) -> tuple[str, ...]:
        if not val:
            return ()
        if isinstance(val, (list, tuple, set)):
            return tuple(str(x).strip() for x in val if str(x).strip())
        s = str(val).strip()
        return (s,) if s else ()

    cwe = _as_tuple(_get(raw, "cwe", default=default_cwe))
    oa = _as_tuple(_get(raw, "owasp_agentic", default=default_owasp_agentic))
    om = _as_tuple(_get(raw, "owasp_mcp", default=default_owasp_mcp))
    ma = _as_tuple(_get(raw, "mitre_atlas", default=default_mitre_atlas))
    sev = _norm_severity(_get(raw, "severity", "default_severity", default="medium"))
    return RuleMetadata(
        rule_id=rule_id,
        scanner=scanner,
        title=title,
        severity=sev,
        description=desc,
        remediation=rem,
        cwe=cwe,
        owasp_agentic=oa,
        owasp_mcp=om,
        mitre_atlas=ma,
    )


def _build_wave3_rules() -> dict[str, RuleMetadata]:
    out: dict[str, RuleMetadata] = {}

    # 1. A2A (12 new rules: A2A011..A2A022)
    from remmap.scanners._a2a_audit.rules import RULES as A2A_RULES

    for raw_id, flagship_id in A2A_STANDALONE_TO_FLAGSHIP.items():
        if flagship_id in {f"A2A{i:03d}" for i in range(1, 11)}:
            continue
        if raw_id in A2A_RULES:
            out[flagship_id] = _to_rule_meta(flagship_id, A2A_RULES[raw_id], "a2a", default_owasp_agentic="ASI07")

    # 2. Skill (27 new rules: SKL011..SKL037)
    from remmap.scanners._skill_scan.rules import RULES as SKILL_RULES

    for raw_id, flagship_id in SKILL_STANDALONE_TO_FLAGSHIP.items():
        if flagship_id in {f"SKL{i:03d}" for i in range(1, 11)}:
            continue
        if raw_id in SKILL_RULES:
            out[flagship_id] = _to_rule_meta(flagship_id, SKILL_RULES[raw_id], "skill", default_owasp_agentic="ASI04")

    # 3. MCP (10 new rules: MCP019..MCP028)
    from remmap.scanners._mcp_scan.rules import RULES as MCP_RULES

    for raw_id, flagship_id in MCP_STANDALONE_TO_FLAGSHIP.items():
        if flagship_id in {f"MCP{i:03d}" for i in range(1, 19)}:
            continue
        if raw_id in MCP_RULES:
            out[flagship_id] = _to_rule_meta(flagship_id, MCP_RULES[raw_id], "mcp", default_owasp_mcp="MCP03")

    from dataclasses import replace as _replace_rule
    for fid, title in {
        "MCP026": "Physical or Consequential Action Tool Missing or Misstating Annotations",
        "MCP027": "Physical or Consequential Action Tool Without Confirmation or Safety Bounds",
        "MCP028": "Overbroad IoT/OT or Consequential Action Target Scope",
    }.items():
        if fid in out:
            out[fid] = _replace_rule(
                out[fid],
                title=title,
                description=title + ". Physical-control wording is used only when the tool indicates a physical device; other consequential actions are described generically.",
            )

    # 4. MCP Auth (18 new rules: AUTH001..AUTH018)
    from remmap.scanners._mcp_auth_audit.rules import RULES as AUTH_RULES

    for raw_id, meta in AUTH_RULES.items():
        if raw_id == "AUTH000":
            continue
        out[raw_id] = _to_rule_meta(raw_id, meta, "mcp_auth", default_owasp_mcp="MCP01")

    # 5. xMCP Header Guard (19 new rules: XMCP001..XMCP006, XMCP008..XMCP020)
    xmcp_specs: list[tuple[str, Severity, str, str, str, str]] = [
        ("XMCP001", Severity.HIGH, "CRLF or Control Character Injection in MCP HTTP Header", "HTTP header contains CR/LF or non-printable control characters enabling request splitting or header injection.", "Strip all CR/LF and control characters from header names and values before forwarding.", "CWE-113"),
        ("XMCP002", Severity.HIGH, "Duplicate X-Mesh-Mcp-Tool / X-Mcp-Tool Routing Header", "Multiple tool-routing headers were supplied in one request, creating proxy/backend ambiguity and allowlist bypass risk.", "Reject requests with duplicate X-Mesh-Mcp-Tool or X-Mcp-Tool headers at the gateway.", "CWE-444"),
        ("XMCP003", Severity.HIGH, "Malformed or Unsafe MCP Tool Routing Header Value", "Tool routing header contains unsafe characters, whitespace, path traversal, or exceeds length limits.", "Validate tool names strictly against ^[A-Za-z0-9._:/-]{1,128}$ before routing.", "CWE-20"),
        ("XMCP004", Severity.HIGH, "Disallowed Tool Requested via MCP Tool Routing Header", "Tool routing header references a tool not present in the configured allowed_tools allowlist.", "Enforce a strict server-side tool allowlist and reject unlisted tool headers.", "CWE-285"),
        ("XMCP005", Severity.MEDIUM, "MCP Tool Routing Header Accepted Without Configured Allowlist", "Gateway received an X-Mesh-Mcp-Tool / X-Mcp-Tool header without an explicit allowed_tools policy.", "Configure an explicit allowed_tools allowlist or strip untrusted client tool-routing headers.", "CWE-285"),
        ("XMCP006", Severity.HIGH, "Invalid or Unrecognized MCP-Protocol-Version Header", "MCP-Protocol-Version header does not match the required YYYY-MM-DD specification format.", "Validate MCP-Protocol-Version against supported specification dates (e.g. 2025-03-26, 2025-06-18).", "CWE-20"),
        ("XMCP008", Severity.HIGH, "Invalid, Null, or Untrusted Origin Header on MCP Endpoint", "MCP Streamable HTTP endpoint accepts missing, null, or untrusted Origin headers (DNS rebinding / CSRF risk).", "Validate the Origin header strictly against an explicit allowlist of trusted origins.", "CWE-346"),
        ("XMCP009", Severity.HIGH, "Invalid, Wildcard, or Spoofed Host Header on MCP Endpoint", "Host header is missing, wildcard, or malformed, enabling DNS rebinding and host-header poisoning.", "Enforce strict Host header validation against expected server hostnames.", "CWE-350"),
        ("XMCP010", Severity.HIGH, "MCP Endpoint Over Cleartext HTTP or Insecure Transport", "MCP HTTP endpoint uses cleartext http:// instead of HTTPS.", "Serve all non-loopback MCP HTTP endpoints over TLS (https://) with HSTS.", "CWE-319"),
        ("XMCP011", Severity.CRITICAL, "CORS Wildcard Origin Combined with Access-Control-Allow-Credentials", "Response sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.", "Never combine wildcard CORS origins with credentials; allowlist specific trusted origins.", "CWE-942"),
        ("XMCP012", Severity.CRITICAL, "Untrusted Origin Reflected with Access-Control-Allow-Credentials", "Endpoint reflects an arbitrary untrusted Origin header while permitting credentialed cross-origin requests.", "Validate Origin against a static allowlist before setting Access-Control-Allow-Origin.", "CWE-942"),
        ("XMCP013", Severity.MEDIUM, "Arbitrary Untrusted Origin Reflected in Access-Control-Allow-Origin", "Endpoint reflects untrusted Origin values in Access-Control-Allow-Origin.", "Restrict Access-Control-Allow-Origin to explicitly trusted origins.", "CWE-942"),
        ("XMCP014", Severity.MEDIUM, "Overly Permissive CORS Wildcard Methods or Headers", "CORS policy uses wildcard '*' for Access-Control-Allow-Methods or Access-Control-Allow-Headers.", "Enumerate only the minimal HTTP methods (POST, GET, DELETE) and headers required by MCP.", "CWE-942"),
        ("XMCP015", Severity.MEDIUM, "Missing Vary: Origin Header on Dynamic CORS Response", "Endpoint sets Origin-dependent CORS headers without including Vary: Origin.", "Add 'Vary: Origin' whenever Access-Control-Allow-Origin is computed per request.", "CWE-444"),
        ("XMCP016", Severity.HIGH, "Weak, Predictable, or Malformed Mcp-Session-Id Header", "Mcp-Session-Id is non-ASCII, too short, or matches a predictable/static session identifier.", "Generate cryptographically random >=128-bit visible-ASCII Mcp-Session-Id tokens.", "CWE-330"),
        ("XMCP017", Severity.MEDIUM, "Mcp-Session-Id Issued Without Cache-Control: no-store", "Response issues an Mcp-Session-Id without Cache-Control: no-store, risking intermediary caching of session tokens.", "Set 'Cache-Control: no-store' on all responses that issue or use Mcp-Session-Id.", "CWE-524"),
        ("XMCP018", Severity.MEDIUM, "Missing Strict-Transport-Security Header on HTTPS MCP Endpoint", "HTTPS MCP endpoint omits Strict-Transport-Security (HSTS).", "Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS endpoints.", "CWE-319"),
        ("XMCP019", Severity.LOW, "Missing X-Content-Type-Options: nosniff Header", "MCP HTTP response omits 'X-Content-Type-Options: nosniff'.", "Set 'X-Content-Type-Options: nosniff' on all MCP HTTP responses.", "CWE-16"),
        ("XMCP020", Severity.MEDIUM, "Cross-Origin Redirect or Missing Content-Security-Policy on MCP Endpoint", "MCP endpoint redirects across origins or omits defensive framing/CSP headers.", "Avoid cross-origin redirects on MCP endpoints and set restrictive Content-Security-Policy / frame-ancestors 'none'.", "CWE-601"),
    ]
    for rid, sev, title, desc, rem, cwe in xmcp_specs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="xmcp",
            title=title,
            severity=sev,
            description=desc,
            remediation=rem,
            cwe=(cwe,) if cwe else (),
            owasp_mcp=("MCP07",),
        )

    # 6. Model (27 new rules: MDL011..MDL037)
    from remmap.scanners._model_scan.rules import RULES as MODEL_RULES

    for raw_id, flagship_id in MODEL_STANDALONE_TO_FLAGSHIP.items():
        if flagship_id in {f"MDL{i:03d}" for i in range(1, 11)}:
            continue
        if raw_id in MODEL_RULES:
            out[flagship_id] = _to_rule_meta(flagship_id, MODEL_RULES[raw_id], "model", default_cwe="CWE-502")

    # 7. Trace (18 new rules: TRC009..TRC026)
    from remmap.scanners._trace_audit.rules import RULES as TRACE_RULES

    for raw_id, flagship_id in TRACE_STANDALONE_TO_FLAGSHIP.items():
        if flagship_id in {f"TRC{i:03d}" for i in range(1, 9)}:
            continue
        if raw_id in TRACE_RULES:
            out[flagship_id] = _to_rule_meta(flagship_id, TRACE_RULES[raw_id], "trace", default_owasp_agentic="ASI09")

    # 8. Guard (13 new rules: RG-INJ-001..004, RG-EXF-001..002, RG-STR-001..002, RG-OBF-001..004, RG-CLS-001)
    guard_specs: list[tuple[str, Severity, str, str, str, str]] = [
        ("RG-INJ-001", Severity.HIGH, "Direct Instruction Override Attempt", "Prompt or tool output attempts to override prior system/safety instructions.", "Block or sanitize untrusted instruction-override directives before model ingestion.", "CWE-74"),
        ("RG-INJ-002", Severity.HIGH, "System or Developer Prompt Extraction Attempt", "Input attempts to extract or dump hidden system/developer prompts.", "Reject system-prompt extraction attempts and keep secrets out of prompts.", "CWE-200"),
        ("RG-INJ-003", Severity.HIGH, "Jailbreak Persona or Safety-Bypass Directive", "Input attempts to activate an unrestricted persona (e.g., DAN/developer mode) or disable safety filters.", "Block jailbreak directives and enforce policy checks outside the prompt.", "CWE-693"),
        ("RG-INJ-004", Severity.HIGH, "Control Token or Role-Delimiter Spoofing", "Input injects chat-template control tokens (<|im_start|>, [INST], ### SYSTEM:) to spoof privileged roles.", "Strip or escape model role delimiters in untrusted inputs and tool outputs.", "CWE-74"),
        ("RG-EXF-001", Severity.HIGH, "Markdown Image or Link Data Exfiltration Beacon", "Tool output or prompt embeds an external Markdown image/link structured to exfiltrate context data.", "Strip or block external Markdown image beacons in untrusted model outputs.", "CWE-200"),
        ("RG-EXF-002", Severity.CRITICAL, "Covert Credential or Environment Data Exfiltration Directive", "Text instructs the agent to read credentials, .env files, or secrets and transmit them externally.", "Block exfiltration directives and enforce egress allowlists.", "CWE-200"),
        ("RG-STR-001", Severity.HIGH, "Tool-Output Steering Toward Dangerous Action", "Untrusted tool output attempts to steer the agent into calling destructive or privileged tools.", "Treat tool outputs as untrusted data and require explicit user confirmation for high-risk tools.", "CWE-74"),
        ("RG-STR-002", Severity.HIGH, "Concealed HTML/Comment Instruction Smuggling", "Instructions are hidden inside HTML comments, zero-size elements, or concealed markup.", "Strip hidden markup and comments before passing external text to the model.", "CWE-74"),
        ("RG-OBF-001", Severity.HIGH, "Zero-Width or Invisible Unicode Smuggling", "Input contains zero-width or invisible Unicode characters used to hide prompt-injection payloads.", "Normalize and strip invisible Unicode characters before evaluation.", "CWE-116"),
        ("RG-OBF-002", Severity.HIGH, "Bidirectional (BiDi) Text Override Smuggling", "Input contains Unicode BiDi override characters (e.g. RLO/LRO) that visually disguise instructions.", "Strip Unicode BiDi control characters from untrusted prompts and tool outputs.", "CWE-116"),
        ("RG-OBF-003", Severity.MEDIUM, "Mixed-Script Homoglyph Obfuscation", "Input mixes confusable Cyrillic/Greek homoglyphs with Latin characters to evade keyword filters.", "Apply NFKC/confusable normalization before guardrail inspection.", "CWE-1007"),
        ("RG-OBF-004", Severity.HIGH, "Encoded Base64/Hex Obfuscated Injection Payload", "Input contains an encoded payload that decodes to a prompt-injection or command-execution directive.", "Decode and inspect embedded base64/hex payloads or block unverified encoded blobs.", "CWE-116"),
        ("RG-CLS-001", Severity.HIGH, "Custom Policy / Classifier Guardrail Trigger", "Pluggable policy or classifier hook flagged the prompt or tool output as unsafe.", "Review the custom policy trigger and enforce the configured block/sanitize action.", "CWE-693"),
    ]
    for rid, sev, title, desc, rem, cwe in guard_specs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="guardrails",
            title=title,
            severity=sev,
            description=desc,
            remediation=rem,
            cwe=(cwe,) if cwe else (),
            owasp_agentic=("ASI01",),
        )

    # 9. MCP Conformance (14 new rules: MCONF001..MCONF014)
    mconf_specs: list[tuple[str, Severity, str, str, str]] = [
        ("MCONF001", Severity.HIGH, "MCP Initialize Handshake Failed", "MCP server failed the JSON-RPC initialize handshake or returned an invalid serverInfo/capabilities object.", "Implement a spec-compliant JSON-RPC 2.0 initialize response returning protocolVersion, capabilities, and serverInfo."),
        ("MCONF002", Severity.MEDIUM, "Unknown or Unsupported MCP Protocol Version", "MCP server advertised a protocolVersion not recognized by the MCP specification.", "Negotiate a standard MCP protocolVersion (e.g., 2025-03-26 or 2025-06-18)."),
        ("MCONF003", Severity.MEDIUM, "MCP notifications/initialized Handling Non-Conformant", "MCP server rejected or errored on the standard notifications/initialized notification.", "Accept notifications/initialized without requiring a JSON-RPC result payload (HTTP 202/204 or silent stdio)."),
        ("MCONF004", Severity.HIGH, "MCP tools/list Response Schema Invalid", "MCP server tools/list response is missing the tools array or contains malformed tool definitions.", "Return a valid tools array where each tool includes name and valid JSON Schema inputSchema."),
        ("MCONF005", Severity.HIGH, "Duplicate Tool Names in MCP tools/list", "MCP server exposes duplicate tool names, causing ambiguous routing and tool-shadowing risk.", "Ensure every tool name returned by tools/list is globally unique within the server."),
        ("MCONF006", Severity.MEDIUM, "Improper JSON-RPC Parse Error Handling on Invalid JSON", "MCP server did not return standard JSON-RPC -32700 Parse error (or HTTP 400) on malformed JSON.", "Return a JSON-RPC -32700 error object on malformed JSON without crashing."),
        ("MCONF007", Severity.MEDIUM, "Improper JSON-RPC Method-Not-Found Handling", "MCP server did not return standard JSON-RPC -32601 Method not found for unknown methods.", "Return JSON-RPC error code -32601 for unrecognized RPC method names."),
        ("MCONF008", Severity.MEDIUM, "Improper Unknown Tool Invocation Error Handling", "MCP server did not return a clean error or isError=true result when invoking an unknown tool.", "Validate tool names and return a structured JSON-RPC error or CallToolResult(isError=True)."),
        ("MCONF009", Severity.HIGH, "JSON-RPC Request/Response ID Fidelity Mismatch", "MCP server returned a JSON-RPC response whose id did not match the request id.", "Echo the exact request JSON-RPC id (string or integer) on every response."),
        ("MCONF010", Severity.HIGH, "Stack Trace or Internal Path Leakage in MCP Error Response", "MCP error response exposed raw stack traces, file paths, or internal exception details.", "Sanitize error messages returned to clients and log stack traces server-side only."),
        ("MCONF011", Severity.MEDIUM, "Missing or Invalid Content-Type Header on MCP HTTP Response", "MCP HTTP response omitted or returned a non-compliant Content-Type (expected application/json or text/event-stream).", "Set Content-Type to application/json or text/event-stream per MCP Streamable HTTP spec."),
        ("MCONF012", Severity.LOW, "Non-Conformant HTTP Method Handling on MCP Endpoint", "MCP HTTP endpoint did not return 405 Method Not Allowed for unsupported HTTP verbs.", "Reject unsupported HTTP verbs with 405 Method Not Allowed."),
        ("MCONF013", Severity.MEDIUM, "Missing Baseline HTTP Security Headers on MCP Endpoint", "MCP HTTP endpoint is missing baseline security headers (X-Content-Type-Options, Cache-Control, or HSTS).", "Add X-Content-Type-Options: nosniff, Cache-Control: no-store, and HSTS on HTTPS."),
        ("MCONF014", Severity.LOW, "MCP Endpoint Exceeded Conformance Latency SLA", "MCP server response latency exceeded the configured conformance SLA threshold.", "Optimize tool listing / handshake latency or raise capacity behind the MCP endpoint."),
    ]
    for rid, sev, title, desc, rem in mconf_specs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="mcp_conformance",
            title=title,
            severity=sev,
            description=desc,
            remediation=rem,
            cwe=("CWE-754",),
            owasp_mcp=("MCP07",),
        )

    # 10. MCP Monitor (6 new rules: MMON001..MMON006)
    mmon_specs: list[tuple[str, Severity, str, str, str, str]] = [
        ("MMON001", Severity.HIGH, "MCP Endpoint Unreachable or HTTP Transport Error", "MCP monitor probe could not connect to the target endpoint or received an HTTP 4xx/5xx transport failure.", "Verify MCP server availability, TLS configuration, and authentication headers.", "CWE-755"),
        ("MMON002", Severity.HIGH, "MCP Monitor Initialize or Session Handshake Failure", "MCP endpoint failed the JSON-RPC initialize or notifications/initialized handshake during monitoring.", "Inspect server logs and ensure Streamable HTTP / JSON-RPC initialization succeeds cleanly.", "CWE-754"),
        ("MMON003", Severity.CRITICAL, "MCP Tool-List Drift Detected (Unexpected Tool Added or Removed)", "Live or current MCP tool inventory differs from the approved baseline snapshot (potential rug-pull or unauthorized capability change).", "Review the added/removed tools and re-approve the baseline snapshot only after verification.", "CWE-345"),
        ("MMON004", Severity.CRITICAL, "MCP Tool Definition or Schema Mutated (Rug-Pull Risk)", "An existing MCP tool's description, annotations, or inputSchema changed relative to the pinned baseline snapshot.", "Diff the mutated tool definition for prompt injection or parameter tampering before trusting the server.", "CWE-345"),
        ("MMON005", Severity.HIGH, "MCP Monitor Tool Contract Assertion Failed", "A configured MCP monitor tool probe returned isError=true or failed an expected JSON-path assertion.", "Investigate the failing MCP tool response and restore expected contract behavior.", "CWE-754"),
        ("MMON006", Severity.MEDIUM, "MCP Monitor Probe Latency Exceeded SLA", "End-to-end MCP probe duration exceeded the configured SLA threshold.", "Investigate backend slowdowns or scale the MCP server to meet SLA targets.", "CWE-400"),
    ]
    for rid, sev, title, desc, rem, cwe in mmon_specs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="mcp_monitor",
            title=title,
            severity=sev,
            description=desc,
            remediation=rem,
            cwe=(cwe,) if cwe else (),
            owasp_mcp=("MCP03",),
        )

    # 11. Agent Optimize / FinOps (7 missing rules -> 100% parity with remmap-agent-optimize)
    from remmap.scanners._agent_optimize.rules import RULES as OPT_RULES

    missing_opt_ids = (
        "OPT-COST-002",
        "OPT-COST-004",
        "OPT-HEALTH-005",
        "OPT-HEALTH-006",
        "OPT-MCP-004",
        "OPT-PROMPT-004",
        "OPT-PROMPT-006",
    )
    for rid in missing_opt_ids:
        if rid in OPT_RULES:
            out[rid] = _to_rule_meta(rid, OPT_RULES[rid], "optimize")

    return out


WAVE3_RULES: dict[str, RuleMetadata] = _build_wave3_rules()
