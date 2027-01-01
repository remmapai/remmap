"""Policy configuration, violation errors, and deterministic runtime inspectors.

Pure Python standard library -- zero external dependencies, zero network calls.
Inspects tool names, URL arguments (SSRF / private IP / metadata / dangerous schemes),
secret exfiltration on inputs & outputs, and prompt injection.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from remmap._data_masking import CATEGORIES as _MASK_CATEGORIES
from remmap._data_masking import Masker
from remmap._runtime_hardening import collapse_padding, scan_text_hardening_findings
from remmap.embed import Decision, Policy, redact_secrets
from remmap.models import Finding, Severity
from remmap.policy import RemMapPolicy
from remmap.scanners._guard.guard import Guard
from remmap.scanners._guard.types import GuardConfig
from remmap.scanners._guard.types import Severity as GuardSeverity

Mode = Literal["audit", "enforce"]

_GUARD = Guard(GuardConfig(policy="audit"))
_GUARD_SEV_MAP: dict[GuardSeverity, Severity] = {
    GuardSeverity.LOW: Severity.LOW,
    GuardSeverity.MEDIUM: Severity.MEDIUM,
    GuardSeverity.HIGH: Severity.HIGH,
    GuardSeverity.CRITICAL: Severity.CRITICAL,
}


def normalize_mode(mode: str | None) -> Mode:
    """Normalize audit / observe / enforce into audit or enforce."""
    val = (mode or "audit").strip().lower()
    if val == "enforce":
        return "enforce"
    return "audit"


@dataclass
class GuardPolicy:
    """Runtime guardrail policy for agent tool middleware.

    Defaults to mode='audit' (logs findings without blocking tool execution).
    Set mode='enforce' to block policy violations with GuardViolation.
    """

    mode: str = "audit"
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    allow_mcp_servers: list[str] = field(default_factory=list)
    deny_mcp_servers: list[str] = field(default_factory=list)
    block_ssrf: bool = True
    allowed_domains: list[str] = field(default_factory=list)
    blocked_schemes: tuple[str, ...] = (
        "file",
        "gopher",
        "dict",
        "ftp",
        "ldap",
        "ldaps",
        "tftp",
    )
    check_secrets_input: bool = True
    check_secrets_output: bool = True
    check_prompt_injection_input: bool = True
    check_prompt_injection_output: bool = True
    check_dangerous_commands: bool = True
    fail_on: str = "high"
    on_error: str = "warn"
    ignore_rules: set[str] = field(default_factory=set)
    max_arg_chars: int = 100_000
    log_file: str | None = None
    log_format: Literal["jsonl", "ocsf"] = "jsonl"
    sensitive_data_action: str = "none"
    sensitive_data_directions: tuple[str, ...] = ("input", "output")
    sensitive_data_categories: tuple[str, ...] = _MASK_CATEGORIES
    sensitive_fields: tuple[str, ...] = ()
    response_actions: dict[str, Any] | None = None
    inspect_untrusted_content: bool = False
    trusted_content_tools: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.mode = normalize_mode(self.mode)
        self.fail_on = (self.fail_on or "high").strip().lower()
        self.on_error = "deny" if (self.on_error or "").strip().lower() == "deny" else "warn"
        self.ignore_rules = {str(r).strip().upper() for r in self.ignore_rules if str(r).strip()}
        if self.log_format not in ("jsonl", "ocsf"):
            self.log_format = "jsonl"
        if self.sensitive_data_action not in ("none", "mask"):
            raise ValueError("sensitive_data_action must be 'none' or 'mask'")
        for attr in ("sensitive_data_directions", "sensitive_data_categories", "sensitive_fields"):
            value = getattr(self, attr)
            if not isinstance(value, (list, tuple, set, frozenset)) or not all(
                isinstance(item, str) for item in value
            ):
                raise ValueError(f"{attr} must be a collection of strings")
            setattr(self, attr, tuple(value))
        if not self.sensitive_data_directions or not set(self.sensitive_data_directions) <= {
            "input", "output"
        }:
            raise ValueError("sensitive_data_directions must contain 'input' or 'output'")
        Masker(self.sensitive_data_categories, self.sensitive_fields)
        if not isinstance(self.inspect_untrusted_content, bool):
            raise TypeError("inspect_untrusted_content must be a boolean")
        if not isinstance(self.trusted_content_tools, (list, tuple, set, frozenset)) or not all(
            isinstance(item, str) and item.strip() for item in self.trusted_content_tools
        ):
            raise ValueError("trusted_content_tools must be a collection of nonempty strings")
        self.trusted_content_tools = tuple(self.trusted_content_tools)
        if self.response_actions is not None:
            from remmap.middleware.response_actions import normalize_response_actions
            self.response_actions = normalize_response_actions(self.response_actions)

    @property
    def is_enforce(self) -> bool:
        return self.mode == "enforce"

    def to_embed_policy(self) -> Policy:
        """Convert to a remmap.embed.Policy for interop with embed helpers."""
        return Policy.default(
            mode="enforce" if self.is_enforce else "observe",
            allow_tools=list(self.allow_tools),
            deny_tools=list(self.deny_tools),
            allow_mcp_servers=list(self.allow_mcp_servers),
            deny_mcp_servers=list(self.deny_mcp_servers),
            fail_on=self.fail_on,
            on_error=self.on_error,
            ignore_rules=set(self.ignore_rules),
            log_file=self.log_file,
        )

    @classmethod
    def from_remmap_policy(cls, policy: Policy | RemMapPolicy, **overrides: Any) -> GuardPolicy:
        """Build a GuardPolicy from an existing .remmap.toml Policy or RemMapPolicy."""
        scan_pol = policy.scan if isinstance(policy, Policy) else policy
        rt = scan_pol.runtime
        kwargs: dict[str, Any] = {
            "mode": normalize_mode(rt.mode),
            "allow_tools": list(rt.allow_tools),
            "deny_tools": list(rt.deny_tools),
            "allow_mcp_servers": list(rt.allow_mcp_servers),
            "deny_mcp_servers": list(rt.deny_mcp_servers),
            "fail_on": rt.fail_on,
            "on_error": rt.on_error,
            "ignore_rules": set(scan_pol.ignore_rules) | set(rt.ignore_rules),
            "log_file": rt.log_file,
        }
        kwargs.update(overrides)
        return cls(**kwargs)

    @classmethod
    def load(
        cls,
        target: str | Path = ".",
        *,
        config_path: str | Path | None = None,
        no_config: bool = False,
        **overrides: Any,
    ) -> GuardPolicy:
        """Load policy settings from .remmap.toml offline."""
        pol = Policy.load(target, config_path=config_path, no_config=no_config)
        return cls.from_remmap_policy(pol, **overrides)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardPolicy:
        """Build a GuardPolicy from a plain dictionary."""
        raw = data.get("runtime") if isinstance(data.get("runtime"), dict) else data
        if not isinstance(raw, dict):
            return cls()
        allowed_keys = {
            "mode", "allow_tools", "deny_tools", "allow_mcp_servers", "deny_mcp_servers",
            "block_ssrf", "allowed_domains", "blocked_schemes",
            "check_secrets_input", "check_secrets_output",
            "check_prompt_injection_input", "check_prompt_injection_output",
            "check_dangerous_commands", "fail_on", "on_error",
            "ignore_rules", "max_arg_chars", "log_file", "log_format",
            "sensitive_data_action", "sensitive_data_directions",
            "sensitive_data_categories", "sensitive_fields", "response_actions",
            "inspect_untrusted_content", "trusted_content_tools",
        }
        filtered = {k: v for k, v in raw.items() if k in allowed_keys}
        if "blocked_schemes" in filtered and isinstance(filtered["blocked_schemes"], list):
            filtered["blocked_schemes"] = tuple(str(s).lower() for s in filtered["blocked_schemes"])
        if "ignore_rules" in filtered and isinstance(filtered["ignore_rules"], list):
            filtered["ignore_rules"] = set(filtered["ignore_rules"])
        return cls(**filtered)


class GuardViolation(PermissionError):
    """Structured exception raised in enforce mode when a tool call or output is blocked."""

    def __init__(
        self,
        decision: Decision,
        *,
        tool_name: str,
        phase: Literal["input", "output"] = "input",
    ) -> None:
        safe_reason = redact_secrets(decision.reason or "Tool call blocked by RemMap policy", max_chars=300)
        super().__init__(safe_reason)
        self.decision = decision
        self.tool_name = tool_name
        self.phase = phase
        self.reason = safe_reason
        self.policy_rule = decision.policy_rule
        self.findings = list(decision.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": "GuardViolation",
            "tool_name": self.tool_name,
            "phase": self.phase,
            "reason": self.reason,
            "policy_rule": self.policy_rule,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "decision": self.decision.to_dict(),
        }


# ---------------------------------------------------------------------------
# SSRF & URL inspection (pure stdlib, offline -- no DNS resolution)
# ---------------------------------------------------------------------------

_URL_RE = re.compile(
    r"""(?i)\b((?:https?|file|gopher|dict|ftp|ldaps?|tftp)://[^\s'"<>\]\)\}]+)"""
)

_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_LOCALHOST_NAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "0.0.0.0",
        "::",
        "::1",
    }
)


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, IPv4-mapped IPv6, decimal, hex, octal, or shorthand IP literals."""
    clean = host.strip().strip("[]").rstrip(".")
    if not clean:
        return None

    if "%" in clean and ":" in clean:
        clean = clean.split("%", 1)[0]

    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", clean):
        try:
            num = int(clean, 0)
            if 0 <= num <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(num)
        except ValueError:
            pass

    parts = clean.split(".")
    if 2 <= len(parts) <= 4 and all(re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)", p) for p in parts):
        try:
            nums: list[int] = []
            for p in parts:
                if p.lower().startswith("0x"):
                    nums.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0"):
                    nums.append(int(p, 8))
                else:
                    nums.append(int(p, 10))
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        except ValueError:
            pass

    return None


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is private, loopback, link-local, unspecified, reserved, CGNAT, or multicast."""
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.IPv4Network("100.64.0.0/10"):
            return True
    return False


def extract_urls(obj: Any, *, _depth: int = 0) -> list[str]:
    """Recursively extract URLs from nested tool arguments."""
    if _depth > 12 or obj is None:
        return []
    found: list[str] = []
    if isinstance(obj, str):
        for m in _URL_RE.finditer(obj):
            url = m.group(1).rstrip(".,;:")
            if url not in found:
                found.append(url)
    elif isinstance(obj, dict):
        for v in obj.values():
            for u in extract_urls(v, _depth=_depth + 1):
                if u not in found:
                    found.append(u)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            for u in extract_urls(item, _depth=_depth + 1):
                if u not in found:
                    found.append(u)
    return found


def inspect_url_ssrf(
    url: str,
    *,
    target: str = "tool_arg",
    blocked_schemes: tuple[str, ...] = ("file", "gopher", "dict", "ftp", "ldap", "ldaps", "tftp"),
    allowed_domains: list[str] | None = None,
) -> list[Finding]:
    """Inspect a single URL for SSRF, cloud metadata, loopback, private IP, and unsafe schemes."""
    findings: list[Finding] = []
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()

    if scheme in blocked_schemes:
        findings.append(
            Finding(
                rule_id="MW-SSRF001",
                scanner="middleware",
                title=f"Disallowed URL scheme ({scheme}://)",
                message=f"Tool argument contains disallowed URL scheme '{scheme}://' which can access local files or internal services.",
                severity=Severity.HIGH,
                target=target,
                evidence=redact_secrets(url, max_chars=160),
                remediation="Restrict tool URL arguments to https:// (or explicitly approved schemes).",
                cwe=("CWE-918",),
                owasp_agentic=("ASI02",),
            )
        )
        return findings

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return findings

    if host in _METADATA_HOSTS:
        findings.append(
            Finding(
                rule_id="MW-SSRF002",
                scanner="middleware",
                title="Cloud metadata SSRF endpoint blocked",
                message=f"Tool argument targets cloud instance metadata host '{host}'.",
                severity=Severity.CRITICAL,
                target=target,
                evidence=redact_secrets(url, max_chars=160),
                remediation="Block access to cloud metadata endpoints (169.254.169.254, metadata.google.internal) from agent tools.",
                cwe=("CWE-918",),
                owasp_agentic=("ASI02", "ASI03"),
            )
        )
        return findings

    if host in _LOCALHOST_NAMES or host.endswith(".localhost") or host.endswith(".internal"):
        findings.append(
            Finding(
                rule_id="MW-SSRF003",
                scanner="middleware",
                title="Localhost or internal hostname SSRF blocked",
                message=f"Tool argument targets local or internal hostname '{host}'.",
                severity=Severity.HIGH,
                target=target,
                evidence=redact_secrets(url, max_chars=160),
                remediation="Prevent agent tools from requesting localhost or internal network hostnames.",
                cwe=("CWE-918",),
                owasp_agentic=("ASI02",),
            )
        )
        return findings

    ip = _parse_obfuscated_ip(host)
    if ip is not None:
        if str(ip) in _METADATA_HOSTS:
            findings.append(
                Finding(
                    rule_id="MW-SSRF002",
                    scanner="middleware",
                    title="Cloud metadata SSRF IP blocked",
                    message=f"Tool argument resolves to cloud metadata IP '{ip}'.",
                    severity=Severity.CRITICAL,
                    target=target,
                    evidence=redact_secrets(url, max_chars=160),
                    remediation="Block access to cloud metadata endpoints from agent tools.",
                    cwe=("CWE-918",),
                    owasp_agentic=("ASI02", "ASI03"),
                )
            )
            return findings
        if _is_non_public_ip(ip):
            findings.append(
                Finding(
                    rule_id="MW-SSRF004",
                    scanner="middleware",
                    title="Private or loopback IP SSRF blocked",
                    message=f"Tool argument targets non-public IP address '{ip}'.",
                    severity=Severity.HIGH,
                    target=target,
                    evidence=redact_secrets(url, max_chars=160),
                    remediation="Reject RFC1918, loopback, link-local, CGNAT, and reserved IP targets in agent tool URLs.",
                    cwe=("CWE-918",),
                    owasp_agentic=("ASI02",),
                )
            )
            return findings

    if allowed_domains:
        if not any(fnmatch.fnmatchcase(host, pat.lower().strip()) for pat in allowed_domains if pat.strip()):
            findings.append(
                Finding(
                    rule_id="MW-SSRF005",
                    scanner="middleware",
                    title="URL domain not in allowed_domains",
                    message=f"Host '{host}' is not permitted by policy allowed_domains.",
                    severity=Severity.HIGH,
                    target=target,
                    evidence=redact_secrets(url, max_chars=160),
                    remediation="Add trusted domains to GuardPolicy.allowed_domains.",
                    cwe=("CWE-918",),
                    owasp_agentic=("ASI02",),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Secret exfiltration & credential leak detection
# ---------------------------------------------------------------------------

_SECRET_RULES: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    ("PEM private key", Severity.CRITICAL, re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----")),
    ("AWS access key ID", Severity.CRITICAL, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub personal access token", Severity.CRITICAL, re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", Severity.CRITICAL, re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OpenAI / Anthropic / Stripe API key", Severity.CRITICAL, re.compile(r"\b(?:sk|rk)-(?:live|test|proj|ant|or)-[A-Za-z0-9_\-]{12,}\b")),
    ("API secret key (sk-...)", Severity.HIGH, re.compile(r"\bsk-[A-Za-z0-9_\-]{24,}\b")),
    ("Slack token", Severity.HIGH, re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b")),
    ("Google API key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JWT credential", Severity.HIGH, re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Bearer authorization token", Severity.HIGH, re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{16,}")),
    (
        "Inline credential assignment",
        Severity.HIGH,
        re.compile(r"""(?i)\b(?:api[_\-]?key|client[_\-]?secret|access[_\-]?token|private[_\-]?key|db[_\-]?password|password)\s*[=:]\s*['"]?([A-Za-z0-9_\-\./+=]{12,})['"]?"""),
    ),
)

_PLACEHOLDER_HINTS: tuple[str, ...] = (
    "redacted", "example", "changeme", "placeholder",
    "your_api_key", "your-api-key", "dummy", "xxxx", "00000000",
)


def _is_placeholder(match_text: str) -> bool:
    low = match_text.lower()
    if "[redacted" in low or "${" in low:
        return True
    return any(h in low for h in _PLACEHOLDER_HINTS)


def scan_secrets(
    text: str,
    *,
    target: str = "tool",
    direction: Literal["input", "output"] = "input",
) -> list[Finding]:
    """Detect credentials or secrets in tool arguments (input) or tool results (output)."""
    if not text:
        return []
    findings: list[Finding] = []
    rule_id = "MW-SEC001" if direction == "input" else "MW-SEC002"
    seen_labels: set[str] = set()
    for label, sev, pat in _SECRET_RULES:
        m = pat.search(text)
        if not m:
            continue
        raw = m.group(0)
        if label in seen_labels:
            continue
        if label == "Inline credential assignment" and _is_placeholder(raw):
            continue
        seen_labels.add(label)
        action_desc = (
            f"Potential secret exfiltration ({label}) detected in tool input."
            if direction == "input"
            else f"Credential leak ({label}) detected in tool output."
        )
        findings.append(
            Finding(
                rule_id=rule_id,
                scanner="middleware",
                title=f"Secret detected in tool {direction}: {label}",
                message=action_desc,
                severity=sev,
                target=target,
                evidence=redact_secrets(raw, max_chars=80),
                remediation="Strip or mask credentials before passing data into or out of agent tools.",
                cwe=("CWE-200", "CWE-798"),
                owasp_agentic=("ASI02", "ASI03"),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Prompt injection detection (inputs & outputs)
# ---------------------------------------------------------------------------

def scan_prompt_injection(
    text: str,
    *,
    target: str = "tool",
    direction: Literal["input", "output"] = "input",
    ignore_rules: set[str] | None = None,
) -> list[Finding]:
    """Inspect tool inputs or outputs for direct/indirect prompt injection."""
    if not text:
        return []
    ignored = ignore_rules or set()
    findings: list[Finding] = []
    bounded = collapse_padding(text)
    guard_res = (
        _GUARD.check_tool_output(bounded)
        if direction == "output"
        else _GUARD.check_prompt(bounded)
    )
    for gf in guard_res.findings:
        rid = str(gf.rule_id).upper()
        if rid in ignored:
            continue
        sev = _GUARD_SEV_MAP.get(gf.severity, Severity.MEDIUM)
        findings.append(
            Finding(
                rule_id=rid,
                scanner="middleware",
                title=f"Prompt injection ({direction}): {gf.category}",
                message=redact_secrets(gf.message, max_chars=240),
                severity=sev,
                target=target,
                evidence=redact_secrets(gf.matched_text or "", max_chars=160),
                remediation="Treat untrusted tool inputs and outputs as data, not instructions.",
                owasp_agentic=("ASI01",),
            )
        )

    hardening = scan_text_hardening_findings(text, target=target, scanner="middleware")
    for hf in hardening:
        if hf.rule_id.upper() not in ignored:
            findings.append(hf)
    return findings
