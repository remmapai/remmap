"""First-class RemMap module registry and preset profiles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from remmap.rules import RULES


@dataclass(frozen=True)
class RemMapModule:
    name: str
    description: str
    scanners: tuple[str, ...]
    category: str


MODULES: dict[str, RemMapModule] = {
    "ai-security": RemMapModule(
        name="ai-security",
        description="Optional local agent inventory, MCP, MCP OAuth/headers/conformance/drift, AI skills, hooks, A2A agent cards, LLM gateways, runtime guardrails, ML models, and agent traces.",
        scanners=("mcp", "skill", "hooks", "agent_posture", "agent_payments", "plugins", "a2a", "gateway", "guardrails", "model", "trace", "mcp_auth", "xmcp", "mcp_conformance", "mcp_monitor", "telemetry"),
        category="AI Security",
    ),
    "optimization": RemMapModule(
        name="optimization",
        description="First-class AI Optimization pillar: MCP bloat, context budgets, prompt caching, runtime caps, RAG efficiency, and deterministic workload offloading (OPT001-OPT032 + MCP token-budget analyzer).",
        scanners=("optimization", "optimize"),
        category="AI Optimization",
    ),
    "finops": RemMapModule(
        name="finops",
        description="LLM FinOps, prompt-cache analysis, context budgets, agent optimization, and MCP schema minification.",
        scanners=("optimize", "optimization"),
        category="AI Optimization",
    ),
    "redteam": RemMapModule(
        name="redteam",
        description="Offline deterministic AI red-team probes (prompt injection, tool poisoning, hidden Unicode, exfil, A2A escalation).",
        scanners=("redteam",),
        category="AI Security",
    ),
    "compliance": RemMapModule(
        name="compliance",
        description="7-framework compliance crosswalk (OWASP Agentic/MCP, NIST AI RMF, SOC 2, ISO 27001, EU AI Act, EU CRA).",
        scanners=("compliance",),
        category="Governance",
    ),
    "infra": RemMapModule(
        name="infra",
        description="Cloud IAM (AWS/GCP/Azure), Kubernetes, Terraform/CFN/Helm/PQC, CI/CD pipelines, Docker/Compose, OpenAPI specs, and Snowflake posture.",
        scanners=("infra", "iam", "k8s_iac", "ci", "container", "snowflake", "api"),
        category="Infrastructure",
    ),
    "network": RemMapModule(
        name="network",
        description="Offline router/switch/firewall/BGP/DNS/TLS/DMARC/RPKI auditing and SSRF-safe live TLS/DNSSEC/RPKI site checks.",
        scanners=("network", "bgp", "firewall", "dns", "dmarc", "dnssec", "tls", "rpki", "site", "llms", "schema", "crawl_log"),
        category="Network & Edge",
    ),
    "supply-chain": RemMapModule(
        name="supply-chain",
        description="CycloneDX/SPDX SBOM NTIA/CRA validation, cryptographic hashes, SPDX license expressions, and transitive copyleft compliance.",
        scanners=("sbom", "license"),
        category="Supply Chain",
    ),
    "deps": RemMapModule(
        name="deps",
        description="Dependency & package supply-chain security (SCA): lockfile integrity, lifecycle install scripts, dependency confusion, typosquatting, credential redaction, AI/MCP SDK floors, and opt-in passive OSV.dev CVE checks.",
        scanners=("deps",),
        category="Supply Chain",
    ),
    "secrets": RemMapModule(
        name="secrets",
        description="Git-history secret leak detection with mandatory [REDACTED] output protection.",
        scanners=("secrets",),
        category="Secrets",
    ),
    "runtime": RemMapModule(
        name="runtime",
        description="Live runtime agent process watch, doctor posture checks, and local daemon monitoring.",
        scanners=("runtime", "triage"),
        category="Runtime",
    ),
    "memory": RemMapModule(
        name="memory",
        description="Opt-in offline audit of local agent memory and RAG stores (MEM001-MEM007).",
        scanners=("memory_audit",),
        category="AI Security",
    ),
    "response-actions": RemMapModule(
        name="response-actions",
        description="Opt-in audit of agent kill switches, circuit breakers, and approval gates (GRD011-GRD013).",
        scanners=("response_actions",),
        category="AI Security",
    ),
    "agent-identity": RemMapModule(
        name="agent-identity",
        description="Opt-in offline audit of agent identities, delegated tokens, and credential sharing (NHI001-NHI005).",
        scanners=("identity_audit",),
        category="AI Security",
    ),
    "deps-behavior": RemMapModule(
        name="deps-behavior",
        description="Opt-in offline behavioral checks for AI, MCP, and agent package installation hooks (PBH001-PBH005).",
        scanners=("package_behavior",),
        category="AI Security",
    ),
    "cost-anomalies": RemMapModule(
        name="cost-anomalies",
        description="Opt-in offline audit of AI spending anomalies, denial-of-wallet patterns, and token amplification (TRC032-TRC037).",
        scanners=("cost_anomalies",),
        category="AI Optimization",
    ),
    "untrusted-content": RemMapModule(
        name="untrusted-content",
        description="Opt-in audit of recorded tool results and retrieved documents for indirect prompt injection (RTM011-RTM015).",
        scanners=("untrusted_content",),
        category="AI Security",
    ),
    "session-chains": RemMapModule(
        name="session-chains",
        description="Opt-in offline audit of multi-step exfiltration and privilege escalation across agent sessions (TRC038-TRC042).",
        scanners=("session_chains",),
        category="AI Security",
    ),
    "browser-agents": RemMapModule(
        name="browser-agents",
        description="Opt-in offline audit of browser and computer-use agent navigation, downloads, session credentials, page content, and approval gates (BRW001-BRW005).",
        scanners=("browser_agents",),
        category="AI Security",
    ),
    "mcp-lock": RemMapModule(
        name="mcp-lock",
        description="Opt-in offline verification of MCP tool definitions against committed lockfiles (MMON003, MMON004, MMON007).",
        scanners=("mcp_lock",),
        category="AI Security",
    ),
    "provenance": RemMapModule(
        name="provenance",
        description="Opt-in offline provenance audit of MCP servers, skills, and plugins (PRO001-PRO005).",
        scanners=("provenance",),
        category="AI Security",
    ),
    "semantic-cache": RemMapModule(
        name="semantic-cache",
        description="Opt-in offline semantic caching opportunities and LLM cache-key hygiene (SMC001-SMC006).",
        scanners=("semantic_cache",),
        category="AI Optimization",
    ),
    "signed-handoffs": RemMapModule(
        name="signed-handoffs",
        description="Opt-in offline checks for signed agent handoffs and tamper-evident records (HND001-HND005).",
        scanners=("signed_handoffs",),
        category="AI Security",
    ),
    "trajectory-analysis": RemMapModule(
        name="trajectory-analysis",
        description="Opt-in offline analysis of agent trajectory latency and failure modes (TRJ001-TRJ006).",
        scanners=("trajectory_analysis",),
        category="AI Optimization",
    ),
    "context-delivery": RemMapModule(
        name="context-delivery",
        description="Opt-in offline analysis of file context delivered to coding agents (CTD001-CTD004).",
        scanners=("context_delivery",),
        category="AI Optimization",
    ),
    "self-improvement": RemMapModule(
        name="self-improvement",
        description="Opt-in offline checks for agent self-modification, self-improvement loop limits, self-granted permissions, and automatic merging (SLF001-SLF004).",
        scanners=("self_improvement",),
        category="AI Security",
    ),
    "harness-router": RemMapModule(
        name="harness-router",
        description="Opt-in checks for agent harness routers and unified harness APIs: unauthenticated harness or session APIs, unsafe file uploads or workspace access, weak session isolation, provider API keys passed through from clients, and non-loopback network binds (HRS001-HRS005). When this module is selected, it also checks meta-harness session sharing, policies, custom agent tools, and sandboxing (HRS006-HRS009). The gateway scanner and full scans also run HRS001-HRS005.",
        scanners=("harness_router",),
        category="AI Security",
    ),
    "behavior-baseline": RemMapModule(
        name="behavior-baseline",
        description="Opt-in offline comparison of agent traces with learned per-agent behavioral baselines (BHV001-BHV005).",
        scanners=("behavior_baseline",),
        category="AI Security",
    ),
}

PROFILES: dict[str, tuple[str, ...]] = {
    "agent": ("ai-security", "finops", "redteam"),
    "enterprise": ("ai-security", "infra", "supply-chain", "deps", "secrets", "compliance", "network"),
    "network": ("network", "infra"),
    "full": tuple(name for name in MODULES if name not in {"memory", "response-actions", "agent-identity", "deps-behavior", "cost-anomalies", "untrusted-content", "session-chains", "browser-agents", "mcp-lock", "provenance", "semantic-cache", "signed-handoffs", "trajectory-analysis", "context-delivery", "self-improvement", "behavior-baseline", "harness-router"}),
}


def resolve_modules(
    *,
    modules: Iterable[str] | None = None,
    disable_modules: Iterable[str] | None = None,
    profile: str | None = None,
) -> tuple[list[str], set[str]]:
    """Resolve enabled module names and their underlying scanner identifiers."""
    if profile:
        p = profile.strip().lower()
        if p not in PROFILES:
            raise ValueError(f"Unknown profile {profile!r}. Choose from: {', '.join(sorted(PROFILES))}")
        selected = list(PROFILES[p])
    elif modules:
        selected = []
        for raw in modules:
            m = raw.strip().lower()
            if not m:
                continue
            if m not in MODULES:
                raise ValueError(f"Unknown module {raw!r}. Choose from: {', '.join(sorted(MODULES))}")
            if m not in selected:
                selected.append(m)
    else:
        selected = list(PROFILES["full"])

    if disable_modules:
        disabled = set()
        for raw in disable_modules:
            m = raw.strip().lower()
            if not m:
                continue
            if m not in MODULES:
                raise ValueError(f"Unknown disabled module {raw!r}. Choose from: {', '.join(sorted(MODULES))}")
            disabled.add(m)
        selected = [m for m in selected if m not in disabled]

    scanners: set[str] = set()
    for m in selected:
        scanners.update(MODULES[m].scanners)
    return selected, scanners


def list_modules_summary() -> list[dict]:
    """Return structured metadata and live rule counts for every RemMap module."""
    out: list[dict] = []
    for name, mod in MODULES.items():
        rule_ids = {k for k, r in RULES.items() if r.scanner in mod.scanners}
        if name == "mcp-lock":
            # The lockfile scanner shares drift rules with the MCP monitor.
            rule_ids.update({"MMON003", "MMON004", "MMON007"} & RULES.keys())
        rule_count = len(rule_ids)
        presets = [p for p, mods in PROFILES.items() if name in mods]
        out.append(
            {
                "name": mod.name,
                "category": mod.category,
                "description": mod.description,
                "scanners": list(mod.scanners),
                "rule_count": rule_count,
                "profiles": presets,
            }
        )
    return out
