"""RemMap unified CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from remmap import __version__
from remmap.ai_optimize import run_ai_optimize
from remmap.custom_rules import discover_custom_rules_path, load_custom_rules, run_custom_rules_on_path, run_custom_rules_on_text
from remmap.doctor import format_doctor_text, run_doctor
from remmap.compliance import build_compliance_report, format_compliance
from remmap.finops import analyze_finops, format_finops
from remmap.fixer import format_fix_diff, format_fix_rules_text, format_fix_text, list_fixable_rules, run_fix
from remmap.git_secrets import scan_git_history
from remmap.modules import list_modules_summary, resolve_modules
from remmap.redteam import redteam_resilience_score, scan_redteam
from remmap.site_deep import scan_site_deep
from remmap.formatters import SUPPORTED_FORMATS, format_result, format_rule_explanation
from remmap.git_diff import filter_result_to_changed_files, get_changed_files
from remmap.init_cmd import format_init_text, run_init
from remmap.mcp_server import run_stdio_server
from remmap.models import Severity
from remmap.policy import apply_policy, load_baseline, load_policy, write_baseline
from remmap.baseline import apply_baseline_to_result, baseline_summary_line, load_baseline_file, save_baseline
from remmap.baseline_cli import run_baseline_command, run_rules_validate
from remmap.rules import RULES, list_rules
from remmap.snippet import scan_snippet
from remmap.runtime import (
    audit_runtime,
    benchmark_localhost_runtime,
    format_runtime_text,
)
from remmap.scanners import (
    scan_a2a,
    scan_api,
    scan_auto,
    scan_gateway,
    scan_guardrails,
    scan_infra,
    scan_mcp,
    scan_model,
    scan_optimize,
    scan_site,
    scan_skill,
    scan_snowflake,
    scan_dmarc,
    scan_network,
    scan_sbom,
    scan_trace,
)
from remmap.scanners.ci import scan_ci
from remmap.scanners.container import scan_container
from remmap.scanners.iam import scan_iam
from remmap.scanners.k8s_iac import scan_k8s_iac
from remmap.scanners.license import scan_license
from remmap.scanners.bgp import scan_bgp
from remmap.scanners.a2a import scan_a2a_live
from remmap.scanners.agents import scan_agents
from remmap.scanners.guardrails import scan_guard_text
from remmap.scanners.mcp_auth import scan_mcp_auth, scan_mcp_auth_live
from remmap.scanners.xmcp import scan_xmcp, scan_xmcp_live
from remmap.scanners.mcp_conformance import scan_mcp_conformance, scan_mcp_conformance_live
from remmap.scanners.mcp_monitor import scan_mcp_monitor, scan_mcp_monitor_live
from remmap.scanners.llms import scan_llms, scan_llms_url
from remmap.scanners.schema_audit import scan_schema, scan_schema_url
from remmap.scanners.crawl_log import export_crawl_waf, scan_crawl_log
from remmap.scanners.telemetry import scan_telemetry, scrub_telemetry_text
from remmap.scanners.triage import list_triage_checklists, render_triage_checklist, scan_triage
from remmap.scanners.deps import DEFAULT_OSV_BATCH_URL, scan_deps, scan_deps_live
from remmap.crosswalk import (
    audit_regulatory_citations,
    load_drift_report,
    load_stix_bundle,
    lookup_crosswalk,
    map_crosswalk,
    tag_advisory_text,
)
from remmap.cra_clock import build_cra_draft, compute_cra_clock, render_cra_markdown, triage_cra
from remmap.packs import export_pack, list_packs, render_profile_toml, show_pack
from remmap.scanners.firewall import scan_firewall
from remmap.scanners.dns import scan_dns, scan_dns_live
from remmap.scanners.dnssec import DEFAULT_DOH_RESOLVER, scan_dnssec, scan_dnssec_live
from remmap.scanners.tls import scan_tls, scan_tls_live
from remmap.scanners.rpki import DEFAULT_RPKI_SERVICE, scan_rpki, scan_rpki_live
from remmap.siem import SIEM_PLATFORMS, format_siem_text, render_siem_config
from remmap.watch import (
    WATCH_OUTPUT_FORMATS,
    EVENT_CATEGORIES,
    PRESETS,
    default_watch_config_path,
    format_watch_status_text,
    load_watch_config,
    run_watch_loop,
    run_watch_once,
    save_watch_config,
)
from remmap.watch_handoff import AGENTS as HANDOFF_AGENTS, render_all_handoffs, render_handoff_snippet

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")


def _add_common_flags(
    parser: argparse.ArgumentParser,
    *,
    default_format: str | None = "text",
    default_fail_on: str | None = "none",
) -> None:
    parser.add_argument(
        "-f",
        "--format",
        choices=SUPPORTED_FORMATS,
        default=default_format,
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default=default_fail_on,
        help="Exit with code 1 if any finding meets or exceeds this severity (default: none).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write formatted output to a file path instead of stdout.",
    )
    parser.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        help="Suppress a rule ID (repeatable or comma-separated, e.g. --ignore-rule INF002,MCP017).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude file/directory glob pattern (repeatable; merges with .remmapignore and .remmap.toml).",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to a RemMap baseline JSON file; suppress already-recorded findings so only new findings appear.",
    )
    parser.add_argument(
        "--write-baseline",
        default=None,
        help="Write current findings as a RemMap baseline JSON file at this path.",
    )
    parser.add_argument(
        "--include-baselined",
        action="store_true",
        help="With --baseline, keep baselined findings in the report (marked as baselined) instead of hiding them; they still do not fail --fail-on.",
    )
    parser.add_argument("--skip-baseline", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--config",
        default=None,
        help="Path to a .remmap.toml policy file (auto-discovered in target directory by default).",
    )
    parser.add_argument(
        "--no-config",
        action="store_true",
        help="Disable auto-loading .remmap.toml and .remmapignore from the target directory.",
    )
    parser.add_argument(
        "--no-inline-ignore",
        action="store_true",
        help="Disable inline 'remmap-ignore: <RULE-ID>' comment suppressions.",
    )
    parser.add_argument(
        "--rulepack",
        action="append",
        default=[],
        help="Load a modular rulepack by local directory path or synced cache name (repeatable).",
    )
    parser.add_argument(
        "--offline",
        "--no-network",
        dest="offline",
        action="store_true",
        help="Guarantee zero outbound network calls during rulepack resolution or sync.",
    )
    parser.add_argument(
        "--enable-plugins",
        nargs="?",
        const="*",
        default=None,
        help="Explicitly opt in to Python 'remmap.scanners' plugins (all if no names given, or comma-separated names).",
    )
    parser.add_argument(
        "--llm",
        default=None,
        help="Opt-in BYOM mode(s): triage, explain, expand, comma-separated (e.g. triage,explain), or all. Off by default.",
    )
    parser.add_argument(
        "--llm-provider",
        default=None,
        help="LLM endpoint preset: ollama, lmstudio, llamacpp, vllm, openai, or custom.",
    )
    parser.add_argument(
        "--llm-url",
        default=None,
        help="OpenAI-compatible base URL (overrides --llm-provider and .remmap.toml [llm]).",
    )
    parser.add_argument(
        "--llm-model",
        default=None,
        help="Model name to send to the OpenAI-compatible endpoint.",
    )
    parser.add_argument(
        "--llm-api-key-env",
        default=None,
        help="Environment variable name holding the API key (never pass a literal key on the CLI).",
    )
    parser.add_argument(
        "--llm-max-findings",
        type=int,
        default=None,
        help="Maximum findings to send to the model (default: 50).",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=None,
        help="HTTP timeout in seconds per LLM request (default: 60).",
    )
    parser.add_argument(
        "--llm-suppress-noise",
        action="store_true",
        help="Opt-in: move findings triaged as likely_noise to suppressed_by_model (kept in reports).",
    )
    parser.add_argument(
        "--llm-apply-fixes",
        action="store_true",
        help="Opt-in: apply clean unified diffs generated by --llm explain inside the scanned repo.",
    )
    parser.add_argument(
        "--diff",
        nargs="?",
        const="HEAD",
        default=None,
        metavar="BASE_REF",
        help="Only report findings in git-changed files (default: working tree vs HEAD, or pass a base ref like main).",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Only report findings in git-staged files (ideal for pre-commit checks).",
    )
    parser.add_argument(
        "--filename",
        default=None,
        help="Virtual filename when scanning from stdin ('-'), e.g. SKILL.md, mcp.json, Dockerfile.",
    )
    parser.add_argument(
        "--rules-file",
        default=None,
        help="Path to a declarative .remmap-rules.toml custom rules file (auto-discovered in target directory by default).",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="Custom policy rules: a YAML (.yaml/.yml) or TOML rule file, or a directory of rule files.",
    )
    parser.add_argument(
        "--no-custom-rules",
        action="store_true",
        help="Disable loading custom organization rules from .remmap-rules.toml.",
    )


def _baseline_root_path(target: str) -> Path:
    p = Path(target)
    if p.exists():
        return p.parent.resolve() if p.is_file() else p.resolve()
    return Path.cwd().resolve()


def _write_output(rendered: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap",
        description="RemMap — Unified AI Security, Optimization, Local Runtime & Host Watch CLI and MCP Server.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    sub = parser.add_subparsers(dest="subcommand", required=True)

    path_commands = [
        ("scan", "Auto-detect and run all applicable RemMap security scanners on a path."),
        ("snowflake", "Audit Snowflake SQL/DDL, Terraform, Cortex, Managed MCP & ACCOUNT_USAGE posture."),
        ("skill", "Audit AI agent skills, SKILL.md, .cursorrules & prompt-injection risks."),
        ("model", "Audit ML model artifacts (pickle, safetensors, GGUF, ONNX, Keras, HF configs)."),
        ("trace", "Audit AI agent traces & OTLP spans for prompt injection, PII & exfiltration."),
        ("api", "Audit OpenAPI / Swagger specifications for auth, SSRF & webhook risks."),
        ("infra", "Audit GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS & network configs."),
        ("a2a", "Audit A2A Agent Cards and multi-agent manifests for transport, auth, signature & injection risks."),
        ("gateway", "Audit LLM gateway / AI router configs (LiteLLM-style) for secrets, TLS, auth, CORS & prompt logging."),
        ("guardrails", "Audit NeMo Guardrails-style configs & cloud guardrails (Bedrock, Model Armor, Azure AI content filters)."),
        ("sbom", "Validate CycloneDX/SPDX SBOM provenance, hashes, and open-source license compliance."),
        ("network", "Audit router, switch, firewall (iptables/nftables/pf/ACL), and BGP configurations offline."),
        ("dmarc", "Audit DMARC XML aggregate reports for policy enforcement, alignment, and spoofing spikes."),
        ("iam", "Audit AWS, GCP, and Azure IAM policy, trust, and RBAC configurations (IAM001-IAM022)."),
        ("k8s", "Audit Kubernetes, Terraform, CloudFormation, Helm, Kustomize, and PQC configs (K8S/IAC/CFN/HLM/PQC)."),
        ("iac", "Alias for 'remmap k8s' — deep Kubernetes, Terraform, CloudFormation, Helm, and PQC auditor."),
        ("ci", "Audit GitHub Actions, GitLab CI, CircleCI, Azure, and Bitbucket pipelines (CI001-CI036)."),
        ("container", "Audit Dockerfiles, Containerfiles, Docker Compose, and OCI configs (CTR001-CTR024)."),
        ("license", "Audit open-source SPDX licenses, policy compliance, and transitive copyleft (LIC001-LIC019)."),
        ("bgp", "Audit BGP routing configs (FRR, BIRD, IOS, EOS, JunOS) and RPKI ROA snapshots (BGP001-BGP024)."),
        ("firewall", "Audit firewall policies (iptables, nftables, pf, UFW, ASA, SRX, PAN-OS, FortiGate, Cloud — FW001-FW025)."),
        ("dns", "Audit DNS zone files, BIND named.conf, Terraform DNS, or live DoH with --live (DNS001-DNS024)."),
        ("dnssec", "Audit DNSSEC chain, DS/DNSKEY/RRSIG, CAA, DANE/TLSA offline or with --live (DNSSEC001-DNSSEC016)."),
        ("tls", "Audit X.509 PEM/DER certs, server TLS configs, PQC KEX, or live endpoints with --live (TLS001-TLS030)."),
        ("rpki", "Audit BGP RPKI/ROA announcements (JSON/CSV/MRT) offline or with --live --asn (RPKI001-RPKI009)."),
        ("mcp-auth", "Audit MCP & A2A OAuth 2.1 / PKCE / JWKS / JWT configs offline or with --live (AUTH001-AUTH018)."),
        ("xmcp", "Audit MCP HTTP headers, X-Mesh-Mcp-Tool, CORS, Origin, and Session-ID offline or with --live (XMCP001-XMCP020)."),
        ("mcp-conformance", "Audit MCP JSON-RPC 2.0 & Streamable HTTP protocol conformance offline or with --live (MCONF001-MCONF014)."),
        ("mcp-monitor", "Audit MCP tool-list drift/rug-pulls offline or probe endpoints with --live (MMON001-MMON006)."),
        ("llms-lint", "Lint llms.txt / llms-full.txt for structure, budgets, broken links, and prompt injection (LLMS001-LLMS026)."),
        ("schema-audit", "Audit JSON-LD / Schema.org structured metadata offline or with --live (SCH001-SCH029)."),
        ("crawl-log", "Analyze web/CDN access logs for AI crawler attribution, spoofed bots & robots.txt compliance (ACL001-ACL021)."),
        ("telemetry-lint", "Audit OpenTelemetry GenAI configs & JSONL agent logs for PII/secrets (TL000-TL108)."),
        ("triage", "Safe read-only first-responder cyber triage snapshot validator & checklists (TRI001-TRI018)."),
        ("guard", "Inspect prompt or tool-output text/files with deterministic local runtime guardrails (RG-INJ/EXF/STR/OBF/CLS)."),
        ("deps", "Audit package manifests, lockfiles & registry configs for SCA/supply-chain risks, or live OSV.dev CVEs with --live (DEP001-DEP016)."),
    ]
    for name, help_text in path_commands:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("target", nargs="?", default=".", help="File, directory, or live host/domain/prefix with --live (default: .).")
        if name in {"dns", "dnssec", "tls", "rpki", "a2a", "mcp-auth", "xmcp", "mcp-conformance", "mcp-monitor", "llms-lint", "schema-audit", "deps"}:
            p.add_argument("--live", action="store_true", help="Run SSRF-protected live network check (offline by default).")
        if name == "deps":
            p.add_argument("--osv-url", default=DEFAULT_OSV_BATCH_URL, help="HTTPS OSV.dev batch API URL for --live CVE lookup.")
        if name == "dnssec":
            p.add_argument("--resolver", default=DEFAULT_DOH_RESOLVER, help="HTTPS DoH resolver URL for --live.")
            p.add_argument("--dane-port", type=int, default=None, help="Optional TCP port for TLSA/DANE check.")
        if name == "rpki":
            p.add_argument("--asn", default=None, help="Origin ASN (e.g. AS13335) for --live RPKI check.")
            p.add_argument("--roas", action="append", default=None, help="Optional ROA file path(s) for offline RPKI audit.")
            p.add_argument("--service", default=DEFAULT_RPKI_SERVICE, help="HTTPS RPKI validator URL for --live.")
        if name == "llms-lint":
            p.add_argument("--check-links", action="store_true", help="Perform SSRF-safe live HTTP checks on linked URLs.")
            p.add_argument("--max-tokens", type=int, default=None, help="Maximum estimated token budget.")
            p.add_argument("--max-bytes", type=int, default=None, help="Maximum file byte size budget.")
        if name == "crawl-log":
            p.add_argument("--robots", default=None, help="Optional robots.txt path for compliance cross-check.")
            p.add_argument("--llms", default=None, help="Optional llms.txt path for compliance cross-check.")
            p.add_argument("--sitemap", default=None, help="Optional sitemap.xml path for compliance cross-check.")
            p.add_argument("--export-waf", choices=("cloudflare", "nginx", "caddy", "robots"), default=None, help="Export WAF/edge rules.")
        if name == "telemetry-lint":
            p.add_argument("--scrub", action="store_true", help="Scrub secrets/PII from a JSONL telemetry log and print redacted output.")
        if name == "triage":
            p.add_argument("--iocs", action="append", default=[], help="Optional CSV/STIX IOC file(s) to match against snapshot.")
            p.add_argument("--checklist", default=None, help="Print a read-only first-responder checklist (list, linux, macos, windows, cloud, ai-agent).")
        _add_common_flags(p)
        if name == "scan":
            p.add_argument("--modules", default=None, help="Comma-separated modules to enable (see: remmap modules). Opt-in browser-agents checks browser and computer-use agents (BRW001-BRW005). Opt-in provenance checks MCP server, skill, and plugin sources (PRO001-PRO005). Opt-in semantic-cache finds similar LLM requests in traces and checks LLM response caches (SMC001-SMC006). Opt-in signed-handoffs checks agent handoffs and tamper-evident records (HND001-HND005). Opt-in trajectory-analysis analyzes recorded agent trajectories for latency and failure modes (TRJ001-TRJ006); see also remmap trajectory-report --help. Opt-in context-delivery finds coding-agent file deliveries where diffs, cached context, or line ranges would suffice (CTD001-CTD004); see also remmap context-report --help. Opt-in self-improvement checks agent configurations, Python code, and skills for unreviewed self-modification, unbounded self-improvement loops, self-granted permissions, and automatic merging (SLF001-SLF004). Opt-in behavior-baseline compares recorded agent sessions with learned per-agent behavior (BHV001-BHV005); see also remmap behavior-baseline --help.")
            p.add_argument("--only", default=None, help="Comma-separated scanner or module names to run exclusively (e.g. --only optimization).")
            p.add_argument("--disable-modules", default=None, help="Comma-separated modules to disable.")
            p.add_argument(
                "--compliance",
                nargs="?",
                const="all",
                default=None,
                help="Include OWASP Agentic / EU AI Act / 7-framework compliance summary (default: all).",
            )
            p.add_argument("--profile", default=None, choices=("agent", "enterprise", "network", "full"), help="Named module preset profile.")
            p.add_argument("--agents", action="store_true", help="Auto-discover AI agent, MCP, and skill configs across user home and target repo and audit them in one pass.")
            p.add_argument("--list", dest="list_agents", action="store_true", help="With --agents, list discovered agent/MCP/skill paths without running scanners.")
            p.add_argument("--home", dest="agents_home", default=None, help="With --agents, override the home directory used for user-level discovery.")
            p.add_argument("--no-user-agents", action="store_true", help="With --agents, skip user-level home configs and only discover within the target repo.")
            p.add_argument("--git-history", action="store_true", help="Also scan recent git commit diffs for leaked secrets (always [REDACTED]).")
            p.add_argument("--git-history-depth", type=int, default=50, help="Number of recent commits to scan with --git-history (default: 50).")

    # remmap optimize
    p_opt = sub.add_parser(
        "optimize",
        help="Audit MCP tool schemas, instruction prompts, cache prefixes & agent loop health (optional --ai proposals).",
    )
    p_opt.add_argument("target", nargs="?", default=".", help="File or directory to scan (default: .).")
    _add_common_flags(p_opt)
    p_opt.add_argument(
        "--ai",
        action="store_true",
        help="Opt-in: use your own local Ollama/llama.cpp model to generate deterministically verified optimization proposals (never auto-applied).",
    )
    p_opt.add_argument("--ai-model", default="qwen2.5-coder:7b", help="Local model name for --ai (default: qwen2.5-coder:7b).")
    p_opt.add_argument("--ai-endpoint", default="http://127.0.0.1:11434", help="Localhost model endpoint for --ai.")
    p_opt.add_argument("--allow-remote-ai", action="store_true", help="Explicitly allow a non-localhost --ai-endpoint.")
    p_opt.add_argument("--fix", action="store_true", help="Apply safe deterministic optimization auto-fixes (OPT005, OPT009, OPT010).")
    p_opt.add_argument("--dry-run", action="store_true", help="Preview deterministic optimization auto-fixes without writing.")
    p_opt.add_argument("--mcp-budget", action="store_true", help="Run the deterministic MCP Tool-Schema Token-Budget Analyzer.")

    # remmap doctor
    p_doc = sub.add_parser(
        "doctor",
        help="Zero-config, read-only discovery of current repo, local AI harness configs, and localhost LLM runtimes.",
    )
    p_doc.add_argument("target", nargs="?", default=".", help="Repository path to inspect (default: .).")
    p_doc.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p_doc.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="none")
    p_doc.add_argument("-o", "--output", default=None)
    p_doc.add_argument("--home", default=None, help="Override home directory for harness discovery.")
    p_doc.add_argument("--no-user-harnesses", action="store_true", help="Skip user-level harness config discovery.")
    p_doc.add_argument("--offline", action="store_true", help="Skip localhost runtime HTTP probes.")

    # remmap runtime
    p_rt = sub.add_parser(
        "runtime",
        help="Audit localhost LLM runtimes (Ollama, llama.cpp, vLLM), measure hardware, and advise safe model fit.",
    )
    p_rt.add_argument("action", nargs="?", choices=("audit", "bench"), default="audit", help="audit (default) or bench.")
    p_rt.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p_rt.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="none")
    p_rt.add_argument("-o", "--output", default=None)
    p_rt.add_argument("--offline", action="store_true", help="Skip localhost HTTP probes.")
    p_rt.add_argument("--model", default=None, help="Model name for 'remmap runtime bench'.")
    p_rt.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Localhost endpoint for 'remmap runtime bench'.")

    # remmap fix
    p_fix = sub.add_parser(
        "fix",
        help="Preview (dry-run default) or apply safe deterministic auto-remediations with atomic writes and backups.",
    )
    p_fix.add_argument("target", nargs="?", default=".", help="File or directory to fix (default: .).")
    p_fix.add_argument("--dry-run", action="store_true", default=True, help="Preview unified diffs without writing (default).")
    p_fix.add_argument("--apply", action="store_true", help="Apply safe deterministic fixes atomically.")
    p_fix.add_argument(
        "--backup",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Create .remmap.bak backups before overwriting files on --apply (default: --backup).",
    )
    p_fix.add_argument(
        "--rule",
        action="append",
        default=None,
        metavar="RULE_ID",
        help="Limit fixes to specific rule ID(s) or FIX-* ID(s), e.g. --rule MCP002 --rule MCP029 (repeatable or comma-separated).",
    )
    p_fix.add_argument(
        "--list-rules",
        action="store_true",
        help="List all supported deterministic auto-fix rules and exit.",
    )
    p_fix.add_argument(
        "--verify",
        action="store_true",
        help="Re-scan target after --apply to verify remediated findings clear.",
    )
    p_fix.add_argument("--diff", action="store_true", help="Output raw unified diff only (shorthand for --format diff).")
    p_fix.add_argument("--json", dest="json_output", action="store_true", help="Output JSON report (shorthand for --format json).")
    p_fix.add_argument("--optimize-mcp", action="store_true", help="Also deterministically minify verbose MCP/tool JSON schemas to save context tokens.")
    p_fix.add_argument("-f", "--format", choices=("text", "json", "diff"), default="text")
    p_fix.add_argument("-o", "--output", default=None)

    # remmap init
    p_init = sub.add_parser(
        "init",
        help="Install opt-in pre-commit, GitHub Actions, Claude Code hook, and MCP integrations.",
    )
    p_init.add_argument("target", nargs="?", default=".", help="Project root directory (default: .).")
    p_init.add_argument("--pre-commit", action="store_true", help="Configure .pre-commit-config.yaml.")
    p_init.add_argument("--github-action", action="store_true", help="Configure .github/workflows/remmap.yml.")
    p_init.add_argument("--claude-hook", action="store_true", help="Configure .claude/settings.json Stop hook.")
    p_init.add_argument("--pre-tool-hook", action="store_true", help="Configure .claude/settings.json PreToolUse hook (observe mode by default).")
    p_init.add_argument("--mcp", action="store_true", help="Register remmap in .mcp.json.")
    p_init.add_argument("--cursor", action="store_true", help="Register remmap in .cursor/mcp.json.")
    p_init.add_argument("--vscode", action="store_true", help="Register remmap in .vscode/mcp.json.")
    p_init.add_argument("--codex", action="store_true", help="Register remmap in .codex/config.toml.")
    p_init.add_argument("--policy", action="store_true", help="Scaffold starter .remmap.toml and .remmapignore policy files.")
    p_init.add_argument("--custom-rules", action="store_true", help="Scaffold starter .remmap-rules.toml custom organization rules file.")
    p_init.add_argument("--dry-run", action="store_true", help="Preview changes as a unified diff without writing.")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing generated workflow or .remmap.toml.")
    p_init.add_argument("--yes", "-y", action="store_true", help="Non-interactive: write the detected setup without prompting.")
    p_init.add_argument(
        "--platform",
        choices=("auto", "github", "gitlab"),
        default="auto",
        help="CI platform to configure (default: auto-detect from .github, .gitlab-ci.yml, or the git remote).",
    )
    p_init.add_argument("--config", action="store_true", help="Also write a starter .remmap.toml enabling only the modules relevant to the detected files.")
    p_init.add_argument("--no-pre-commit", action="store_true", help="Do not add a pre-commit hook entry.")
    p_init.add_argument(
        "--integrations",
        action="store_true",
        help="Legacy setup: pre-commit, GitHub Actions, Claude Code hook, and .mcp.json (plus Cursor / VS Code / Codex configs when those directories exist).",
    )
    p_init.add_argument("-f", "--format", choices=("text", "json"), default="text")

    # remmap badge
    p_badge = sub.add_parser(
        "badge",
        help="Write a Shields.io endpoint badge for this project's own remmap scan, or print README badge snippets.",
    )
    p_badge.add_argument("target", nargs="?", default=".", help="Project root directory (default: .).")
    p_badge.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default="high",
        help="Count findings at or above this severity (default: high). Below the threshold the badge reads 'passing'.",
    )
    p_badge.add_argument("-o", "--output", default=None, help="Write the endpoint JSON to this file (for example .remmap/badge.json).")
    p_badge.add_argument("--snippet", action="store_true", help="Print README Markdown snippets instead of JSON.")
    p_badge.add_argument("--endpoint-url", default=None, help="Public URL where the endpoint JSON is committed (used by --snippet).")

    # remmap watch
    p_watch = sub.add_parser(
        "watch",
        help="Optional AI & agent host event capture (off by default) -> local OCSF 1.3.0 + OTel GenAI JSONL / local syslog.",
    )
    p_watch.add_argument(
        "action",
        nargs="?",
        choices=("status", "enable", "disable", "config", "run", "handoff"),
        default=None,
        help="Watch action (or pass --once for a single read-only snapshot).",
    )
    p_watch.add_argument("--once", action="store_true", help="Capture a single read-only AI event snapshot and exit.")
    p_watch.add_argument("--preset", choices=tuple(PRESETS.keys()), default=None, help="Event preset (minimal, standard, full).")
    p_watch.add_argument("--enable", dest="enable_cats", action="append", choices=EVENT_CATEGORIES, default=[], help="Enable an AI event category.")
    p_watch.add_argument("--disable", dest="disable_cats", action="append", choices=EVENT_CATEGORIES, default=[], help="Disable an AI event category.")
    p_watch.add_argument("--enable-logs", action="store_true", help="Opt into reading existing OS logs filtered to AI activity.")
    p_watch.add_argument("--disable-logs", action="store_true", help="Disable OS log readers.")
    p_watch.add_argument("--output-syslog", action="store_true", help="Also emit events to local host syslog daemon.")
    p_watch.add_argument("--no-syslog", action="store_true", help="Disable local syslog output.")
    p_watch.add_argument("--interval", type=int, default=None, help="Polling interval in seconds (min 10).")
    p_watch.add_argument("--retention", type=int, default=None, help="Local JSONL retention in days (min 1).")
    p_watch.add_argument("--ocsf-path", default=None, help="Custom local OCSF JSONL file path.")
    p_watch.add_argument("--ecs-path", default=None, help="Optional local Elastic Common Schema (ECS 8.11) JSONL output path.")
    p_watch.add_argument("--config", default=None, help="Custom watch.toml config file path.")
    p_watch.add_argument("--home", default=None, help="Override ~/.remmap directory.")
    p_watch.add_argument("--target", default=".", help="Repository path to include in snapshot (default: .).")
    p_watch.add_argument("--offline", action="store_true", help="Skip localhost runtime probes.")
    p_watch.add_argument("--no-user-harnesses", action="store_true", help="Skip user-level harness discovery.")
    p_watch.add_argument("--max-cycles", type=int, default=None, help="Stop 'watch run' after N polling cycles.")
    p_watch.add_argument("--agent", choices=(*HANDOFF_AGENTS, "all"), default="all", help="Host log agent for 'watch handoff'.")
    p_watch.add_argument("--out", default=None, help="Append watch events to a local file path (strictly local-only; no remote URLs).")
    p_watch.add_argument("-f", "--format", choices=("text", "json", "jsonl", "ocsf", "ecs", "cef", "leef"), default="text")

    # remmap mcp (stdio server by default; audits MCP configs when given a target)
    p_mcp = sub.add_parser(
        "mcp",
        help="Start built-in RemMap MCP stdio server (no args), audit MCP configs, or pin tool definitions with 'remmap mcp lock'.",
        description="Start the built-in RemMap MCP stdio server (no args), or audit MCP configs when given a target path.",
        epilog="Pin approved MCP tool definitions: remmap mcp lock [PATH ...] . Verify a committed lockfile: remmap mcp lock --check . See: remmap mcp lock --help",
    )
    p_mcp.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Optional path to scan for MCP security issues; omit (or pass 'serve') to run MCP stdio server.",
    )
    p_mcp.add_argument("--serve", action="store_true", help="Explicitly run the RemMap MCP stdio server.")
    _add_common_flags(p_mcp, default_format=None, default_fail_on=None)

    sub.add_parser("serve", help="Run the built-in RemMap MCP stdio server (alias for 'remmap mcp').")

    # remmap mcp-guard (offline stdio MCP security proxy)
    p_mcp_guard = sub.add_parser(
        "mcp-guard",
        help="Offline stdio proxy wrapping an MCP server command to inspect tools/list, tools/call, and results against [runtime] policy.",
    )
    p_mcp_guard.add_argument("--policy", default=None, help="Path to .remmap.toml policy file.")
    p_mcp_guard.add_argument("--mode", choices=("observe", "enforce"), default=None, help="Override runtime mode (default: observe).")
    p_mcp_guard.add_argument("--server-name", default=None, help="Logical MCP server name for allow/deny policy and logs.")
    p_mcp_guard.add_argument("--log-file", default=None, help="Optional local JSONL audit log path (secrets redacted).")
    p_mcp_guard.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Wrapped MCP server command after '--' (e.g. -- npx -y @example/server@1.2.3).",
    )

    # remmap hook pre-tool-use (Claude Code / Codex / Cursor PreToolUse hook)
    p_hook = sub.add_parser(
        "hook",
        help="Agent harness hook entrypoints (e.g. 'remmap hook pre-tool-use').",
    )
    hook_sub = p_hook.add_subparsers(dest="hook_action", required=True)
    p_hook_ptu = hook_sub.add_parser(
        "pre-tool-use",
        help="Read PreToolUse JSON on stdin and return an allow/deny decision (observe mode by default).",
    )
    p_hook_ptu.add_argument("--policy", default=None, help="Path to .remmap.toml policy file.")
    p_hook_ptu.add_argument("--mode", choices=("observe", "enforce"), default=None, help="Override runtime mode (default: observe).")
    p_hook_ptu.add_argument("--log-file", default=None, help="Optional local JSONL audit log path (secrets redacted).")

    # remmap middleware (agent framework guardrail middleware helpers)
    p_guard = sub.add_parser(
        "middleware",
        help="Agent framework guardrail middleware helpers ('remmap middleware init' / 'remmap middleware test').",
    )
    guard_sub = p_guard.add_subparsers(dest="guard_action", required=True)
    p_guard_init = guard_sub.add_parser(
        "init",
        help="Print or write a 2-line drop-in guardrail starter snippet for an agent framework.",
    )
    p_guard_init.add_argument(
        "--framework",
        choices=("generic", "mcp", "langchain", "crewai", "openai", "claude", "all"),
        default="generic",
        help="Target framework snippet (default: generic).",
    )
    p_guard_init.add_argument(
        "--mode",
        choices=("audit", "enforce"),
        default="audit",
        help="Policy mode in the generated snippet (default: audit).",
    )
    p_guard_init.add_argument("--output", "-o", default=None, help="Optional file path to write the snippet.")

    p_guard_test = guard_sub.add_parser(
        "test",
        help="Test a simulated tool call or tool output against GuardPolicy (offline).",
    )
    p_guard_test.add_argument("--tool", required=True, help="Tool name to evaluate.")
    p_guard_test.add_argument("--args", default=None, help="JSON or string tool arguments to inspect.")
    p_guard_test.add_argument("--output-text", default=None, help="Tool output text to inspect instead of input.")
    p_guard_test.add_argument("--mode", choices=("audit", "enforce"), default="audit", help="Evaluation mode (default: audit).")
    p_guard_test.add_argument("--policy", default=None, help="Optional path to .remmap.toml policy file.")
    p_guard_test.add_argument("--allow-tools", nargs="*", default=None, help="Optional tool allowlist glob patterns.")
    p_guard_test.add_argument("--deny-tools", nargs="*", default=None, help="Optional tool denylist glob patterns.")
    p_guard_test.add_argument("-f", "--format", choices=("text", "json", "ocsf"), default="text", help="Output format (default: text).")

    from remmap.middleware.policy_generation import add_parser as add_policy_parser

    add_policy_parser(guard_sub)
    from remmap.middleware.grant_extraction import add_parser as add_grants_parser

    add_grants_parser(guard_sub)
    from remmap.middleware.stdio_proxy import add_parser as add_proxy_parser

    add_proxy_parser(guard_sub)

    p_site = sub.add_parser("site", help="Audit a public URL for agent-readiness, security headers, and (with --deep) TLS/DNS/DNSSEC/RPKI.")
    p_site.add_argument("url", help="Public http(s) URL or domain to check.")
    p_site.add_argument("--deep", action="store_true", help="Run deep TLS cert/protocol, SPF, DMARC, CAA, DNSSEC, and BGP RPKI ROA checks.")
    _add_common_flags(p_site)

    p_mods = sub.add_parser(
        "modules",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="List available RemMap flagship modules, rule counts, and preset profiles.",
        description="List available RemMap flagship modules, rule counts, and preset profiles.",
        epilog="Opt-in browser and computer-use checks: remmap scan . --modules browser-agents\nOpt-in extension provenance checks: remmap scan . --modules provenance\nOpt-in semantic caching checks: remmap scan . --modules semantic-cache\nOpt-in signed handoff checks: remmap scan . --modules signed-handoffs\nOpt-in trajectory latency and failure analysis: remmap scan . --modules trajectory-analysis\nOpt-in coding-agent context delivery: remmap scan . --modules context-delivery\nOpt-in self-improving agent checks: remmap scan . --modules self-improvement\nOpt-in learned agent behavior checks: remmap scan . --modules behavior-baseline",
    )
    p_mods.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_siem = sub.add_parser(
        "siem",
        help="Generate turnkey local-only SIEM ingestion configs (splunk, elastic, sentinel, wazuh, qradar, datadog, list).",
    )
    p_siem.add_argument(
        "platform",
        nargs="?",
        default="list",
        choices=(*SIEM_PLATFORMS, "list"),
        help="Target SIEM platform (default: list).",
    )
    p_siem.add_argument(
        "--log-path",
        default=None,
        help="Local file path your SIEM agent will tail (default: /var/log/remmap/watch.*).",
    )
    p_siem.add_argument(
        "--event-format",
        choices=("jsonl", "ocsf", "ecs", "cef", "leef"),
        default=None,
        help="Override the recommended RemMap event format for this platform.",
    )
    p_siem.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_cra = sub.add_parser("cra", help="EU Cyber Resilience Act Article 14 triage, 24h/72h/14d clock, and ENISA drafts.")
    p_cra.add_argument("action", choices=("triage", "clock", "draft"), help="CRA action to run.")
    p_cra.add_argument("--kind", choices=("vulnerability", "vuln", "incident"), default="vulnerability", help="CRA event kind (default: vuln).")
    p_cra.add_argument("--aware-at", default=None, help="ISO-8601 UTC timestamp of awareness.")
    p_cra.add_argument("--fix-available-at", default=None, help="ISO-8601 UTC timestamp when fix became available.")
    p_cra.add_argument("--cve", default=None, help="CVE identifier (e.g. CVE-2026-12345).")
    p_cra.add_argument("--actively-exploited", action="store_true", default=None, help="Mark vulnerability as actively exploited.")
    p_cra.add_argument("--product", default=None, help="Product name for ENISA notification draft.")
    p_cra.add_argument("--summary", default=None, help="Brief incident/vulnerability summary for draft.")
    p_cra.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")

    p_cw = sub.add_parser("crosswalk", help="Multi-framework AI security crosswalk, regulatory citation audit, drift & STIX export.")
    p_cw.add_argument("action", choices=("lookup", "map", "citations", "drift", "advisories", "export-stix"), help="Crosswalk action.")
    p_cw.add_argument("query", nargs="?", default=None, help="Query ID, framework, or advisory title.")
    p_cw.add_argument("--from-fw", default=None, help="Source framework for 'map'.")
    p_cw.add_argument("--to-fw", default=None, help="Target framework for 'map'.")
    p_cw.add_argument("--framework", default=None, help="Filter framework for 'citations'.")
    p_cw.add_argument("--description", default="", help="Advisory description for 'advisories' tagging.")
    p_cw.add_argument("-f", "--format", choices=("text", "json"), default="json")

    p_packs = sub.add_parser("packs", help="List, inspect, or export bundled security packs (Semgrep, OPA, Nuclei, Promptfoo) & .remmap.toml profiles.")
    p_packs.add_argument("action", nargs="?", default="list", choices=("list", "show", "export", "profile"), help="Pack action (default: list).")
    p_packs.add_argument("name", nargs="?", default=None, help="Pack or profile name (semgrep, opa, nuclei, promptfoo, all, agent-strict, enterprise-compliance, ...).")
    p_packs.add_argument("--out", default="./remmap-packs", help="Destination directory for 'export'.")
    p_packs.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_fin = sub.add_parser("finops", help="Analyze LLM context budgets, prompt-cache busting risks, and monthly tier costs.")
    p_fin.add_argument("target", nargs="?", default=".", help="File or directory to analyze (default: .).")
    p_fin.add_argument("--turns", type=int, default=10000, help="Monthly agent turns for cost estimate (default: 10000).")
    p_fin.add_argument("-f", "--format", choices=("text", "json", "markdown", "html"), default="text")
    p_fin.add_argument("-o", "--output", default=None)

    p_comp = sub.add_parser("compliance", help="Generate a 7-framework compliance crosswalk & EU CRA evidence pack.")
    p_comp.add_argument("target", nargs="?", default=".", help="File or directory to audit (default: .).")
    p_comp.add_argument("--framework", default="all", help="Framework filter: all, owasp_agentic, owasp_mcp, nist_ai_rmf, soc2, iso27001, eu_ai_act, eu_cra.")
    p_comp.add_argument("-f", "--format", choices=("text", "json", "markdown", "html"), default="text")
    p_comp.add_argument("-o", "--output", default=None)

    p_red = sub.add_parser("redteam", help="Run offline deterministic AI red-team adversarial probes.")
    p_threats = sub.add_parser("threats", help="Query the public RemMap AI & MCP Security Threat Feed (list|check|url|stix).")
    p_threats.add_argument("action", choices=["list", "check", "url", "stix"], help="Threat feed action.")
    p_threats.add_argument("--severity", default=None, help="Exact severity filter (critical, high, medium, low).")
    p_threats.add_argument("--min-severity", default=None, help="Minimum severity filter.")
    p_threats.add_argument("--fail-on", default="critical", choices=["critical", "high", "medium", "low"], help="Severity threshold for 'check'.")
    p_threats.add_argument("--package", default=None, help="Filter by package or title substring.")
    p_threats.add_argument("--kev", action="store_true", help="Filter to known exploited vulnerabilities only.")
    p_threats.add_argument("--region", default=None, help="Optional region filter.")
    p_threats.add_argument("--window", default=None, choices=["15d", "30d", "30plus", "60plus", "all"], help="Time window filter.")
    p_threats.add_argument("--format", default="json", choices=["json", "atom", "rss", "jsonfeed", "stix", "opml"], help="Feed format for 'url'.")
    p_threats.add_argument("--base", default="https://remmap.com", help="HTTPS threat feed base URL (SSRF/private-IP blocked).")
    p_threats.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")
    p_red.add_argument("target", nargs="?", default=".", help="File or directory to probe (default: .).")
    _add_common_flags(p_red)
    from remmap.redteam_scenarios import add_scenario_arguments

    add_scenario_arguments(p_red)

    from remmap.regression import add_regression_parser

    add_regression_parser(sub)

    p_rules = sub.add_parser("rules", help="List built-in RemMap security & optimization rules and OWASP/ATLAS mappings.")
    p_rules.add_argument("--scanner", default=None, help="Filter rules by scanner name.")
    p_rules.add_argument("--search", default=None, help="Filter rules by keyword, OWASP/ATLAS tag, or CWE.")
    p_rules.add_argument("--rules-file", default=None, help="Optional .remmap-rules.toml to include custom rules.")
    p_rules.add_argument("-f", "--format", choices=("text", "json"), default="text")
    rules_sub = p_rules.add_subparsers(dest="rules_action")
    p_rules_validate = rules_sub.add_parser(
        "validate",
        help="Validate custom YAML/TOML rule files, directories, or remmap-pack.yaml rulepacks.",
    )
    p_rules_validate.add_argument("rules_paths", nargs="+", metavar="file_or_dir", help="Rule file, directory, or rulepack to validate.")
    p_rules_validate.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_rules_init = rules_sub.add_parser(
        "init",
        help="Scaffold a modular custom rulepack (remmap-pack.yaml, rules/, tests/, README.md).",
    )
    p_rules_init.add_argument("dest", help="Directory to create the rulepack in.")
    p_rules_init.add_argument("--name", default=None, help="Override pack name (defaults to directory name).")
    p_rules_init.add_argument("--force", action="store_true", help="Overwrite files if destination is non-empty.")
    p_rules_init.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_rules_test = rules_sub.add_parser(
        "test",
        help="Run positive/negative fixture tests (# ruleid: / # ok: and test_cases YAML) for a rulepack.",
    )
    p_rules_test.add_argument("pack_or_dir", help="Rulepack directory or rules directory to test.")
    p_rules_test.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_rules_sync = rules_sub.add_parser(
        "sync",
        help="Sync SHA-256 verified declarative rulepacks from a remote HTTPS manifest into the local cache.",
    )
    p_rules_sync.add_argument("--source", default=None, help="Manifest JSON URL (default: https://remmap.com/rules/manifest.json).")
    p_rules_sync.add_argument("--cache-dir", default=None, help="Override local rulepack cache directory.")
    p_rules_sync.add_argument("--offline", "--no-network", dest="offline", action="store_true", help="Use cached verified packs without network access.")
    p_rules_sync.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_rules_pull = rules_sub.add_parser(
        "pull",
        help="Pull a single named rulepack from a manifest or a direct HTTPS pack URL with SHA-256 verification.",
    )
    p_rules_pull.add_argument("pack_or_url", help="Pack name in manifest or direct HTTPS URL to a YAML/tar.gz/zip pack.")
    p_rules_pull.add_argument("--sha256", default=None, help="Expected SHA-256 hex digest (required for direct URL pulls).")
    p_rules_pull.add_argument("--source", default=None, help="Manifest JSON URL for named pack lookup.")
    p_rules_pull.add_argument("--cache-dir", default=None, help="Override local rulepack cache directory.")
    p_rules_pull.add_argument("--offline", "--no-network", dest="offline", action="store_true", help="Check local cache only without network access.")
    p_rules_pull.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_rules_list_packs = rules_sub.add_parser(
        "list-packs",
        help="List bundled security packs, cached synced rulepacks, local configured packs, and optional plugins.",
    )
    p_rules_list_packs.add_argument("--cache-dir", default=None, help="Override local rulepack cache directory.")
    p_rules_list_packs.add_argument("--config", default=None, help="Optional .remmap.toml path.")
    p_rules_list_packs.add_argument("--plugins", action="store_true", help="Also list discovered Python 'remmap.scanners' plugins.")
    p_rules_list_packs.add_argument("-f", "--format", choices=("text", "json"), default="text")

    from remmap.inventory import add_inventory_parser

    add_inventory_parser(sub)

    p_plugins = sub.add_parser("plugins", help="Inspect installed Python 'remmap.scanners' scanner plugins.")
    plugins_sub = p_plugins.add_subparsers(dest="plugins_action")
    p_plugins_list = plugins_sub.add_parser("list", help="List installed Python scanner plugins (explicit opt-in required to run).")
    p_plugins_list.add_argument("-f", "--format", choices=("text", "json"), default="text")

    p_baseline = sub.add_parser("baseline", help="Create, update, or diff a findings baseline (.remmap-baseline.json).")
    baseline_sub = p_baseline.add_subparsers(dest="baseline_action", required=True)
    for b_name, b_help in (
        ("create", "Scan the target and write a new baseline file."),
        ("update", "Scan the target and rewrite the baseline, reporting new, resolved, and unchanged findings."),
        ("diff", "Compare the current scan with a baseline: new vs resolved vs unchanged findings."),
    ):
        bp = baseline_sub.add_parser(b_name, help=b_help)
        bp.add_argument("target", nargs="?", default=".", help="File or directory to scan (default: .).")
        bp.add_argument("-o", "--output", default=None, help="Baseline file path (default: .remmap-baseline.json).")
        bp.add_argument("--rules", default=None, help="Custom YAML/TOML policy rules file or directory to include.")
        bp.add_argument("--rules-file", default=None, help="Custom .remmap-rules.toml file to include.")
        bp.add_argument("--config", default=None, help="Path to a .remmap.toml policy file.")
        bp.add_argument("--no-config", action="store_true", help="Disable auto-loading .remmap.toml and .remmapignore.")
        bp.add_argument("--ignore-rule", action="append", default=[], help="Suppress a rule ID (repeatable).")
        bp.add_argument("--exclude", action="append", default=[], help="Exclude file/directory glob pattern (repeatable).")
        if b_name == "diff":
            bp.add_argument("-f", "--format", choices=("text", "json"), default="text")
            bp.add_argument("--fail-on-new", action="store_true", help="Exit with code 1 if any new finding is present.")

    p_explain = sub.add_parser("explain", help="Show detailed description, remediation, framework mappings, and suppression syntax for a rule ID.")
    p_explain.add_argument("rule_id", help="Rule ID to explain (e.g. MCP001, SKL002, INF001).")
    p_explain.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    p_explain.add_argument("-o", "--output", default=None, help="Write output to a file path instead of stdout.")
    p_explain.add_argument("--rules-file", default=None, help="Optional .remmap-rules.toml to look up custom rule IDs.")

    from remmap.handoff_chain import add_parser as add_handoff_parser

    add_handoff_parser(sub)

    from remmap.scanners.trajectory_analysis import add_parser as add_trajectory_parser

    add_trajectory_parser(sub)

    from remmap.scanners.context_delivery import add_parser as add_context_parser

    add_context_parser(sub)

    from remmap.scanners.behavior_baseline import add_parser as add_behavior_parser

    add_behavior_parser(sub)

    return parser


def _handle_watch(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser().resolve() if args.config else default_watch_config_path(args.home)

    if args.once:
        ev_fmt = args.format if args.format in WATCH_OUTPUT_FORMATS else "jsonl"
        try:
            res = run_watch_once(
                args.target,
                config_path=cfg_path,
                home_dir=args.home,
                include_user_harnesses=not args.no_user_harnesses,
                offline=args.offline,
                out_path=args.out,
                out_format=ev_fmt,
            )
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        if args.format in WATCH_OUTPUT_FORMATS and not args.out:
            for line in res.get("formatted_events", []):
                sys.stdout.write(line + "\n")
        elif args.format == "json":
            sys.stdout.write(json.dumps(res, indent=2) + "\n")
        else:
            dest = res.get("out_path") or res["ocsf_jsonl_path"]
            sys.stdout.write(
                f"RemMap Watch snapshot ({ev_fmt}): wrote {res['events_written']} event(s) to {dest}\n"
            )
            if not res.get("enabled"):
                sys.stdout.write("Watch remains disabled; --once captured a one-shot local snapshot only.\n")
            if res.get("os_log_fallbacks"):
                for fb in res["os_log_fallbacks"]:
                    sys.stdout.write(f"  [fallback] {fb}\n")
        return 0

    action = args.action or "status"
    cfg = load_watch_config(cfg_path, home_dir=args.home)

    if action == "handoff":
        out = (
            render_all_handoffs(cfg.ocsf_jsonl_path)
            if args.agent == "all"
            else render_handoff_snippet(args.agent, cfg.ocsf_jsonl_path)
        )
        sys.stdout.write(out)
        return 0

    if action == "enable":
        cfg.enabled = True
        if args.preset:
            cfg.preset = args.preset
            cfg.events = dict(PRESETS[args.preset])
        if args.preset == "full":
            cfg.logs_enabled = True
        saved = save_watch_config(cfg, cfg_path, home_dir=args.home)
        if args.format == "json":
            sys.stdout.write(json.dumps({"config_path": str(saved), **cfg.to_dict()}, indent=2) + "\n")
        else:
            sys.stdout.write(format_watch_status_text(cfg, saved))
        return 0

    if action == "disable":
        cfg.enabled = False
        saved = save_watch_config(cfg, cfg_path, home_dir=args.home)
        if args.format == "json":
            sys.stdout.write(json.dumps({"config_path": str(saved), **cfg.to_dict()}, indent=2) + "\n")
        else:
            sys.stdout.write(f"RemMap Watch disabled (config saved to {saved}).\n")
        return 0

    if action == "config":
        if args.preset:
            cfg.preset = args.preset
            cfg.events = dict(PRESETS[args.preset])
        for c in args.enable_cats:
            cfg.events[c] = True
        for c in args.disable_cats:
            cfg.events[c] = False
        if args.enable_logs:
            cfg.logs_enabled = True
        if args.disable_logs:
            cfg.logs_enabled = False
        if args.output_syslog:
            cfg.local_syslog = True
        if args.no_syslog:
            cfg.local_syslog = False
        if args.interval is not None:
            cfg.interval_seconds = max(10, args.interval)
        if args.retention is not None:
            cfg.retention_days = max(1, args.retention)
        if args.ocsf_path:
            cfg.ocsf_jsonl_path = str(Path(args.ocsf_path).expanduser())
        if args.ecs_path:
            cfg.ecs_jsonl_path = str(Path(args.ecs_path).expanduser())
        saved = save_watch_config(cfg, cfg_path, home_dir=args.home)
        if args.format == "json":
            sys.stdout.write(json.dumps({"config_path": str(saved), **cfg.to_dict()}, indent=2) + "\n")
        else:
            sys.stdout.write(format_watch_status_text(cfg, saved))
        return 0

    if action == "run":
        ev_fmt = args.format if args.format in WATCH_OUTPUT_FORMATS else "jsonl"
        try:
            res = run_watch_loop(
                args.target,
                config_path=cfg_path,
                home_dir=args.home,
                max_cycles=args.max_cycles,
                include_user_harnesses=not args.no_user_harnesses,
                offline=args.offline,
                out_path=args.out,
                out_format=ev_fmt,
            )
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        if args.format == "json":
            sys.stdout.write(json.dumps(res, indent=2) + "\n")
        else:
            if not res.get("ok"):
                sys.stderr.write(str(res.get("error", "Watch failed")) + "\n")
                return 2
            sys.stdout.write(
                f"RemMap Watch stopped after {res['cycles']} cycle(s), {res['total_events_written']} event(s) written.\n"
            )
        return 0 if res.get("ok") else 2

    # status
    if args.format == "json":
        sys.stdout.write(json.dumps({"config_path": str(cfg_path), **cfg.to_dict()}, indent=2) + "\n")
    else:
        sys.stdout.write(format_watch_status_text(cfg, cfg_path))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args[:2] == ["mcp", "lock"]:
        from remmap.scanners.mcp_lock import run_lock_command

        return run_lock_command(raw_args[2:])
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "behavior-baseline":
        from remmap.scanners.behavior_baseline import run as run_behavior

        return run_behavior(args)

    if args.subcommand == "context-report":
        from remmap.scanners.context_delivery import run as run_context

        return run_context(args)

    if args.subcommand == "trajectory-report":
        from remmap.scanners.trajectory_analysis import run as run_trajectory

        return run_trajectory(args)

    if args.subcommand == "handoff":
        from remmap.handoff_chain import run as run_handoff

        return run_handoff(args)

    if args.subcommand == "redteam":
        from remmap.redteam_scenarios import is_scenario_command, run_scenario_command

        if is_scenario_command(args):
            return run_scenario_command(args)

    if args.subcommand == "regression":
        from remmap.regression import run_regression_command

        return run_regression_command(args)

    if args.subcommand == "inventory":
        from remmap.inventory import run_inventory_command

        return run_inventory_command(args)

    if args.subcommand == "serve":
        return run_stdio_server()

    if args.subcommand == "baseline":
        return run_baseline_command(args)

    if args.subcommand == "rules" and getattr(args, "rules_action", None) == "validate":
        return run_rules_validate(args)
    if args.subcommand == "rules" and getattr(args, "rules_action", None) in (
        "init",
        "test",
        "sync",
        "pull",
        "list-packs",
    ):
        from remmap.rules_cli import (
            run_rules_init,
            run_rules_list_packs,
            run_rules_pull,
            run_rules_sync,
            run_rules_test,
        )

        action = args.rules_action
        if action == "init":
            return run_rules_init(args)
        if action == "test":
            return run_rules_test(args)
        if action == "sync":
            return run_rules_sync(args)
        if action == "pull":
            return run_rules_pull(args)
        return run_rules_list_packs(args)

    if args.subcommand == "plugins":
        from remmap.rules_cli import run_plugins_list

        return run_plugins_list(args)

    if args.subcommand == "mcp-guard":
        from remmap.mcp_guard import run_mcp_guard

        cmd = list(args.server_command or [])
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        return run_mcp_guard(
            cmd,
            policy_path=args.policy,
            mode=args.mode,
            server_name=args.server_name,
            log_file=args.log_file,
        )

    if args.subcommand == "hook":
        if args.hook_action == "pre-tool-use":
            from remmap.hook_cmd import run_pre_tool_use_hook

            return run_pre_tool_use_hook(
                policy_path=args.policy,
                mode=args.mode,
                log_file=args.log_file,
            )

    if args.subcommand == "middleware":
        if args.guard_action == "proxy":
            from remmap.middleware.stdio_proxy import run as run_proxy

            return run_proxy(args)
        if args.guard_action == "grants":
            from remmap.middleware.grant_extraction import run as run_grants

            return run_grants(args)
        if args.guard_action == "policy":
            from remmap.middleware.policy_generation import run as run_policy_generation

            return run_policy_generation(args)
        from remmap.middleware.cli_cmd import run_guard_init, run_guard_test

        if args.guard_action == "init":
            code, out = run_guard_init(
                framework=args.framework,
                mode=args.mode,
                output=args.output,
            )
            print(out, end="")
            return code
        if args.guard_action == "test":
            code, out = run_guard_test(
                tool_name=args.tool,
                args_json=args.args,
                output_text=args.output_text,
                mode=args.mode,
                policy_path=args.policy,
                allow_tools=args.allow_tools,
                deny_tools=args.deny_tools,
                fmt=args.format,
            )
            print(out, end="")
            return code

    if args.subcommand == "mcp":
        wants_server = (
            args.serve
            or args.target == "serve"
            or (
                args.target is None
                and args.format is None
                and args.fail_on is None
                and args.output is None
                and not getattr(args, 'baseline', None)
                and not getattr(args, 'write_baseline', None)
            )
        )
        if wants_server:
            return run_stdio_server()
        args.target = args.target or "."
        args.format = args.format or "text"
        args.fail_on = args.fail_on or "none"

    if args.subcommand == "explain":
        rid = args.rule_id.strip().upper()
        all_rules = dict(RULES)
        try:
            cr_path = discover_custom_rules_path(".", getattr(args, "rules_file", None))
            if cr_path is not None:
                for cr in load_custom_rules(cr_path):
                    all_rules[cr.metadata.rule_id] = cr.metadata
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Custom rules error: {exc}\n")
            return 2
        rule = all_rules.get(rid)
        if rule is None:
            close = [k for k in sorted(RULES) if rid in k or k.startswith(rid[:3])][:8]
            hint = f" Did you mean: {', '.join(close)}?" if close else ""
            sys.stderr.write(f"Unknown rule ID: {args.rule_id}.{hint}\n")
            return 2
        rendered = format_rule_explanation(rule, args.format)
        _write_output(rendered, args.output)
        return 0

    if args.subcommand == "rules":
        rules = list(list_rules(args.scanner))
        try:
            cr_path = discover_custom_rules_path(".", getattr(args, "rules_file", None))
            if cr_path is not None:
                for cr in load_custom_rules(cr_path):
                    if not args.scanner or cr.metadata.scanner == args.scanner:
                        rules.append(cr.metadata)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Custom rules error: {exc}\n")
            return 2
        if args.search:
            q = args.search.strip().lower()
            rules = [
                r for r in rules
                if q in r.rule_id.lower()
                or q in r.title.lower()
                or q in r.description.lower()
                or q in r.scanner.lower()
                or any(q in t.lower() for t in r.tags)
            ]
        if args.format == "json":
            data = [
                {
                    "rule_id": r.rule_id,
                    "scanner": r.scanner,
                    "severity": r.severity.value,
                    "title": r.title,
                    "cwe": list(r.cwe),
                    "owasp_agentic": list(r.owasp_agentic),
                    "owasp_mcp": list(r.owasp_mcp),
                    "mitre_atlas": list(r.mitre_atlas),
                    "help_uri": r.help_uri,
                }
                for r in rules
            ]
            sys.stdout.write(json.dumps(data, indent=2) + "\n")
        else:
            for r in rules:
                tags = list(r.owasp_agentic) + list(r.owasp_mcp) + list(r.mitre_atlas) + list(r.cwe)
                tag_s = f" [{', '.join(tags)}]" if tags else ""
                sys.stdout.write(f"{r.rule_id} ({r.severity.value.upper():8s}) [{r.scanner}] {r.title}{tag_s}\n")
        return 0

    if args.subcommand == "threats":
        from remmap.threats import feed_url, fetch_feed, fetch_stix, filter_advisories, summarize
        try:
            if args.action == "url":
                print(feed_url(args.format, args.base, args.severity, args.region, None, args.window, args.kev))
                return 0
            if args.action == "stix":
                print(json.dumps(fetch_stix(base=args.base, window=args.window), indent=2))
                return 0
            feed = fetch_feed(base=args.base, region=args.region, window=args.window)
            items = filter_advisories(
                feed.get("advisories"),
                min_severity=args.min_severity or (args.fail_on if args.action == "check" else None),
                package=args.package,
                kev=args.kev,
                severity=args.severity,
            )
            summary = summarize(items)
            if args.as_json:
                print(json.dumps({"command": args.action, "summary": summary, "advisories": items[:200]}, indent=2, ensure_ascii=False))
            else:
                print(f"RemMap AI & MCP Threat Feed: {summary['total']} advisories (known exploited {summary['known_exploited']})")
                for it in items[:20]:
                    print(f"- [{it.get('severity')}] {it.get('id')} {it.get('title')}")
            return 1 if args.action == "check" and items else 0
        except Exception as exc:
            sys.stderr.write(f"Threat feed error: {exc}\n")
            return 2

    if args.subcommand == "doctor":
        rep = run_doctor(
            args.target,
            home_dir=args.home,
            include_user_harnesses=not args.no_user_harnesses,
            offline=args.offline,
        )
        rendered = json.dumps(rep.to_dict(), indent=2) + "\n" if args.format == "json" else format_doctor_text(rep)
        _write_output(rendered, args.output)
        if args.fail_on != "none":
            thresh = Severity(args.fail_on)
            if any(f.severity.rank >= thresh.rank for f in rep.all_findings()):
                return 1
        return 0

    if args.subcommand == "runtime":
        if args.action == "bench":
            if not args.model:
                sys.stderr.write("Error: --model <name> is required for 'remmap runtime bench'.\n")
                return 2
            bres = benchmark_localhost_runtime(model=args.model, endpoint=args.endpoint)
            _write_output(json.dumps(bres, indent=2) + "\n", args.output)
            return 0 if bres.get("ok") else 2
        rep = audit_runtime(offline=args.offline)
        rendered = json.dumps(rep.to_dict(), indent=2) + "\n" if args.format == "json" else format_runtime_text(rep)
        _write_output(rendered, args.output)
        return 1 if rep.scan_result.should_fail(args.fail_on) else 0

    if args.subcommand == "modules":
        mods = list_modules_summary()
        if args.format == "json":
            print(json.dumps({"modules": mods}, indent=2))
        else:
            print("RemMap Modular Flagship — Modules & Presets")
            for m in mods:
                print(f"  {m['name']:14s} ({m['rule_count']:3d} rules) [{m['category']}] — {m['description']}")
                print(f"                 profiles: {', '.join(m['profiles'])}")
        return 0

    if args.subcommand == "finops":
        rep = analyze_finops(args.target, turns_per_month=args.turns)
        _write_output(format_finops(rep, args.format), args.output)
        return 0

    if args.subcommand == "compliance":
        scan_res = scan_auto(args.target)
        try:
            comp_rep = build_compliance_report(scan_res, framework=args.framework)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        _write_output(format_compliance(comp_rep, args.format), args.output)
        return 0

    if args.subcommand == "fix":
        fmt = "json" if getattr(args, "json_output", False) else ("diff" if getattr(args, "diff", False) else args.format)
        if getattr(args, "list_rules", False):
            rendered = json.dumps(list_fixable_rules(), indent=2) + "\n" if fmt == "json" else format_fix_rules_text()
            _write_output(rendered, args.output)
            return 0
        rep = run_fix(
            args.target,
            apply=bool(args.apply),
            optimize_mcp=bool(getattr(args, "optimize_mcp", False)),
            rules=getattr(args, "rule", None),
            backup=bool(getattr(args, "backup", True)),
            verify=bool(getattr(args, "verify", False)),
        )
        if fmt == "json":
            rendered = json.dumps(rep.to_dict(), indent=2) + "\n"
        elif fmt == "diff":
            rendered = format_fix_diff(rep)
        else:
            rendered = format_fix_text(rep)
        _write_output(rendered, args.output)
        return 2 if rep.errors else 0

    if args.subcommand == "init":
        legacy_flag = any(
            (
                args.pre_commit,
                args.github_action,
                args.claude_hook,
                args.pre_tool_hook,
                args.mcp,
                args.cursor,
                args.vscode,
                args.codex,
                args.policy,
                args.custom_rules,
                args.integrations,
            )
        )
        if not legacy_flag:
            from remmap.init_cmd import run_setup

            preview = run_setup(
                args.target,
                platform=args.platform,
                pre_commit=False if args.no_pre_commit else None,
                config=args.config,
                dry_run=True,
                force=args.force,
            )
            changes = any(a.diff for a in preview.actions)
            interactive = sys.stdin.isatty() and not args.yes and not args.dry_run and args.format != "json"
            if args.dry_run or not changes:
                rep = preview if args.dry_run else run_setup(
                    args.target,
                    platform=args.platform,
                    pre_commit=False if args.no_pre_commit else None,
                    config=args.config,
                    dry_run=False,
                    force=args.force,
                )
                if not args.dry_run:
                    rep.dry_run = False
            elif interactive:
                sys.stdout.write(format_init_text(preview))
                try:
                    answer = input("Write these changes? [y/N] ").strip().lower()
                except EOFError:
                    answer = ""
                if answer in ("y", "yes"):
                    rep = run_setup(
                        args.target,
                        platform=args.platform,
                        pre_commit=False if args.no_pre_commit else None,
                        config=args.config,
                        dry_run=False,
                        force=args.force,
                    )
                else:
                    sys.stdout.write("No files written. Re-run with --yes to write without prompting.\n")
                    return 0
            else:
                rep = run_setup(
                    args.target,
                    platform=args.platform,
                    pre_commit=False if args.no_pre_commit else None,
                    config=args.config,
                    dry_run=False,
                    force=args.force,
                )
            rendered = json.dumps(rep.to_dict(), indent=2) + "\n" if args.format == "json" else format_init_text(rep)
            sys.stdout.write(rendered)
            return 0
        if args.integrations:
            args.pre_commit = args.github_action = args.claude_hook = args.mcp = True
            root = Path(args.target).resolve()
            args.cursor = args.cursor or (root / ".cursor").is_dir()
            args.vscode = args.vscode or (root / ".vscode").is_dir()
            args.codex = args.codex or (root / ".codex").is_dir()
        rep = run_init(
            args.target,
            pre_commit=args.pre_commit,
            github_action=args.github_action,
            claude_hook=args.claude_hook,
            pre_tool_hook=args.pre_tool_hook,
            mcp=args.mcp,
            cursor=args.cursor,
            vscode=args.vscode,
            codex=args.codex,
            policy=args.policy,
            custom_rules=args.custom_rules,
            dry_run=args.dry_run,
            force=args.force,
        )
        rendered = json.dumps(rep.to_dict(), indent=2) + "\n" if args.format == "json" else format_init_text(rep)
        sys.stdout.write(rendered)
        return 0

    if args.subcommand == "badge":
        from remmap.badge import (
            build_badge,
            default_endpoint_url,
            endpoint_badge_markdown,
            render_badge_json,
            scan_for_badge,
            static_badge_markdown,
        )

        root = Path(args.target)
        if not root.exists():
            sys.stderr.write(f"remmap badge: target not found: {args.target}\n")
            return 2
        try:
            result = scan_for_badge(args.target)
            badge = build_badge(result, args.fail_on)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"remmap badge: {exc}\n")
            return 2
        if args.snippet:
            endpoint = args.endpoint_url or default_endpoint_url(root.resolve()) or "https://example.com/path/to/.remmap/badge.json"
            sys.stdout.write(endpoint_badge_markdown(endpoint) + "\n")
            sys.stdout.write(static_badge_markdown() + "\n")
            return 0
        text = render_badge_json(badge)
        if args.output:
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            sys.stderr.write(f"Wrote badge endpoint JSON: {out}\n")
        else:
            sys.stdout.write(text)
        return 0

    if args.subcommand == "watch":
        return _handle_watch(args)

    if args.subcommand == "siem":
        data = render_siem_config(
            args.platform,
            log_path=args.log_path,
            event_format=args.event_format,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(data, indent=2) + "\n")
        else:
            sys.stdout.write(format_siem_text(data))
        return 0

    if args.subcommand == "cra":
        if args.action == "triage":
            payload = triage_cra(args.kind, actively_exploited=args.actively_exploited, cve=args.cve)
        elif args.action == "clock":
            if not args.aware_at:
                sys.stderr.write("Error: --aware-at ISO-8601 timestamp is required for 'remmap cra clock'.\n")
                return 2
            payload = compute_cra_clock(args.kind, args.aware_at, fix_available_at=args.fix_available_at)
        else:
            payload = build_cra_draft(args.kind, product=args.product, aware_at=args.aware_at, summary=args.summary, cve=args.cve)
        if args.format == "json":
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(render_cra_markdown(payload, mode=args.action) + "\n")
        return 0

    if args.subcommand == "crosswalk":
        if args.action == "lookup":
            payload = lookup_crosswalk(args.query or "ASI01")
        elif args.action == "map":
            payload = map_crosswalk(args.from_fw or "owasp-agentic", args.query or "ASI01", to_framework=args.to_fw)
        elif args.action == "citations":
            payload = audit_regulatory_citations(framework=args.framework)
        elif args.action == "drift":
            payload = load_drift_report()
        elif args.action == "advisories":
            payload = tag_advisory_text(args.query or "AI Agent Advisory", args.description or args.query or "")
        else:
            payload = load_stix_bundle()
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if args.subcommand == "packs":
        if args.action == "list":
            data = list_packs()
            if args.format == "json":
                sys.stdout.write(json.dumps(data, indent=2) + "\n")
            else:
                lines = ["Bundled RemMap Security Packs:"]
                for pk in data["packs"]:
                    lines.append(f"  - {pk['name']} ({pk['kind']}, {pk['file_count']} files): {pk['description']}")
                lines.append("\nCurated .remmap.toml Policy Profiles:")
                for pr in data["profiles"]:
                    lines.append(f"  - {pr['name']} (fail_on={pr['fail_on']}): {pr['description']}")
                sys.stdout.write("\n".join(lines) + "\n")
            return 0
        if args.action == "profile":
            if not args.name:
                sys.stderr.write("Error: specify a profile name.\n")
                return 2
            toml_txt = render_profile_toml(args.name)
            sys.stdout.write(json.dumps({"profile": args.name, "toml": toml_txt}, indent=2) + "\n" if args.format == "json" else toml_txt)
            return 0
        if args.action == "show":
            if not args.name:
                sys.stderr.write("Error: specify a pack or profile name.\n")
                return 2
            data = show_pack(args.name)
            sys.stdout.write(json.dumps(data, indent=2) + "\n")
            return 0
        if args.action == "export":
            exported = export_pack(args.name or "all", args.out)
            sys.stdout.write(json.dumps({"exported": exported}, indent=2) + "\n" if args.format == "json" else "\n".join(exported) + "\n")
            return 0

    if args.subcommand == "triage" and getattr(args, "checklist", None):
        ck = str(args.checklist).strip().lower()
        if ck == "list":
            items = list_triage_checklists()
            sys.stdout.write(json.dumps(items, indent=2) + "\n" if args.format == "json" else "\n".join(f"- {i['name']}: {i['title']} ({i['steps']} steps)" for i in items) + "\n")
        else:
            sys.stdout.write(render_triage_checklist(ck, fmt="json" if args.format == "json" else "text") + "\n")
        return 0

    if args.subcommand == "telemetry-lint" and getattr(args, "scrub", False):
        p = Path(args.target)
        if not p.is_file():
            sys.stderr.write(f"Error: --scrub requires a JSONL file path, got {args.target}\n")
            return 2
        scrubbed, count = scrub_telemetry_text(p.read_text(encoding="utf-8", errors="replace"), path=str(p))
        sys.stdout.write(scrubbed + "\n")
        return 0

    if args.subcommand == "optimize":
        if getattr(args, "mcp_budget", False):
            from remmap.scanners.optimization import analyze_mcp_token_budget, format_mcp_budget_text

            budget = analyze_mcp_token_budget(args.target)
            if args.format == "json":
                _write_output(json.dumps(budget, indent=2) + "\n", args.output)
            else:
                _write_output(format_mcp_budget_text(budget), args.output)
            return 0
        if getattr(args, "fix", False) or getattr(args, "dry_run", False):
            fix_rep = run_fix(
                args.target,
                apply=bool(getattr(args, "fix", False)) and not bool(getattr(args, "dry_run", False)),
                rules=["OPT005", "OPT009", "OPT010"],
                verify=bool(getattr(args, "fix", False)) and not bool(getattr(args, "dry_run", False)),
            )
            if args.format == "json":
                _write_output(json.dumps(fix_rep.to_dict(), indent=2) + "\n", args.output)
            else:
                _write_output(format_fix_text(fix_rep), args.output)
            return 0
        result = scan_optimize(args.target)
        if args.ai:
            ai_rep = run_ai_optimize(
                args.target,
                model=args.ai_model,
                endpoint=args.ai_endpoint,
                allow_remote=args.allow_remote_ai,
            )
            if args.format == "json":
                payload = json.loads(format_result(result, "json"))
                payload["ai_proposals"] = ai_rep.to_dict()
                rendered = json.dumps(payload, indent=2) + "\n"
            else:
                rendered = format_result(result, args.format)
                rendered += "\nLocal AI Optimization Proposals (proposals only — verified deterministically):\n"
                if ai_rep.errors:
                    for e in ai_rep.errors:
                        rendered += f"  [ERROR] {e}\n"
                for p in ai_rep.proposals:
                    status = "VERIFIED" if p.verified else f"REJECTED ({p.rejection_reason})"
                    rendered += f"  - {p.path} [{status}]: est {p.original_tokens_est} -> {p.proposed_tokens_est} tokens\n"
            _write_output(rendered, args.output)
            return 1 if result.should_fail(args.fail_on) else 0

    dispatch = {
        "scan": scan_auto,
        "optimize": scan_optimize,
        "snowflake": scan_snowflake,
        "mcp": scan_mcp,
        "skill": scan_skill,
        "model": scan_model,
        "trace": scan_trace,
        "api": scan_api,
        "infra": scan_infra,
        "a2a": (lambda t: scan_a2a_live(t) if getattr(args, "live", False) else scan_a2a(t)),
        "gateway": scan_gateway,
        "guardrails": scan_guardrails,
        "sbom": scan_sbom,
        "network": scan_network,
        "dmarc": scan_dmarc,
        "iam": scan_iam,
        "k8s": scan_k8s_iac,
        "iac": scan_k8s_iac,
        "ci": scan_ci,
        "container": scan_container,
        "license": scan_license,
        "bgp": scan_bgp,
        "firewall": scan_firewall,
        "dns": (lambda t: scan_dns_live(t) if getattr(args, "live", False) else scan_dns(t)),
        "dnssec": (lambda t: scan_dnssec_live(t, resolver=getattr(args, "resolver", DEFAULT_DOH_RESOLVER), dane_port=getattr(args, "dane_port", None)) if getattr(args, "live", False) else scan_dnssec(t)),
        "tls": (lambda t: scan_tls_live(t) if getattr(args, "live", False) else scan_tls(t)),
        "rpki": (lambda t: scan_rpki_live(t, getattr(args, "asn", "") or "", service=getattr(args, "service", DEFAULT_RPKI_SERVICE)) if getattr(args, "live", False) else scan_rpki(t, roas=getattr(args, "roas", None))),
        "mcp-auth": (lambda t: scan_mcp_auth_live(t) if getattr(args, "live", False) else scan_mcp_auth(t)),
        "xmcp": (lambda t: scan_xmcp_live(t) if getattr(args, "live", False) else scan_xmcp(t)),
        "mcp-conformance": (lambda t: scan_mcp_conformance_live(t) if getattr(args, "live", False) else scan_mcp_conformance(t)),
        "mcp-monitor": (lambda t: scan_mcp_monitor_live(t) if getattr(args, "live", False) else scan_mcp_monitor(t)),
        "llms-lint": (lambda t: scan_llms_url(t, max_tokens=getattr(args, "max_tokens", None), max_bytes=getattr(args, "max_bytes", None), check_links=getattr(args, "check_links", False)) if getattr(args, "live", False) else scan_llms(t, max_tokens=getattr(args, "max_tokens", None), max_bytes=getattr(args, "max_bytes", None), check_links=getattr(args, "check_links", False))),
        "schema-audit": (lambda t: scan_schema_url(t) if getattr(args, "live", False) else scan_schema(t)),
        "crawl-log": (lambda t: scan_crawl_log(t, robots_path=getattr(args, "robots", None), llms_path=getattr(args, "llms", None), sitemap_path=getattr(args, "sitemap", None))),
        "telemetry-lint": scan_telemetry,
        "triage": (lambda t: scan_triage(t, ioc_paths=getattr(args, "iocs", []))),
        "guard": (lambda t: scan_guard_text(Path(t).read_text(encoding="utf-8", errors="replace"), target_label=str(t)) if Path(t).is_file() else scan_guard_text(str(t), target_label="<cli>")),
        "redteam": scan_redteam,
        "deps": (lambda t: scan_deps_live(t, osv_url=getattr(args, "osv_url", DEFAULT_OSV_BATCH_URL)) if getattr(args, "live", False) else scan_deps(t)),
    }

    if args.subcommand == "site":
        result = scan_site_deep(args.url) if getattr(args, "deep", False) else scan_site(args.url)
        policy_target = "."
    elif getattr(args, "target", None) == "-":
        try:
            stdin_text = sys.stdin.read()
            result = scan_snippet(
                stdin_text,
                getattr(args, "filename", None) or "stdin.txt",
                subcommand=args.subcommand,
            )
        except ValueError as exc:
            sys.stderr.write(f"Stdin scan error: {exc}\n")
            return 2
        policy_target = "."
    else:
        diff_ref = getattr(args, "diff", None)
        staged_only = bool(getattr(args, "staged", False))
        changed_ctx = None
        if diff_ref is not None or staged_only:
            try:
                changed_ctx = get_changed_files(
                    args.target,
                    base_ref=diff_ref,
                    staged=staged_only,
                )
            except ValueError as exc:
                sys.stderr.write(f"Git diff error: {exc}\n")
                return 2
        if args.subcommand == "scan":
            cli_mods = [m.strip() for m in args.modules.split(",") if m.strip()] if getattr(args, "modules", None) else None
            cli_only = [m.strip().lower() for m in args.only.split(",") if m.strip()] if getattr(args, "only", None) else None
            cli_dis = [m.strip() for m in args.disable_modules.split(",") if m.strip()] if getattr(args, "disable_modules", None) else None
            cli_prof = getattr(args, "profile", None)
            pre_pol = load_policy(args.target, config_path=getattr(args, "config", None), no_config=bool(getattr(args, "no_config", False)))
            eff_mods = cli_mods if cli_mods is not None else pre_pol.modules
            eff_dis = cli_dis if cli_dis is not None else pre_pol.disable_modules
            eff_prof = cli_prof if cli_prof is not None else pre_pol.profile
            allowed_scanners_eff: set[str] | None = None
            if cli_only:
                allowed_scanners_eff = set()
                for item in cli_only:
                    try:
                        _, sc = resolve_modules(modules=[item])
                        allowed_scanners_eff.update(sc)
                    except ValueError:
                        allowed_scanners_eff.add(item)
            elif eff_mods or eff_dis or eff_prof:
                try:
                    _, allowed_scanners_eff = resolve_modules(modules=eff_mods, disable_modules=eff_dis, profile=eff_prof)
                except ValueError as exc:
                    print(f"Error: {exc}", file=sys.stderr)
                    return 2
            if getattr(args, "agents", False):
                result = scan_agents(
                    args.target,
                    home_dir=getattr(args, "agents_home", None),
                    include_user=not bool(getattr(args, "no_user_agents", False)),
                    include_repo=True,
                    list_only=bool(getattr(args, "list_agents", False)),
                    allowed_scanners=allowed_scanners_eff,
                )
            else:
                from remmap.scanners.auto import defer_overlap_consolidation
                overlap_token = defer_overlap_consolidation.set(True)
                try:
                    if allowed_scanners_eff is not None:
                        result = scan_auto(args.target, allowed_scanners=allowed_scanners_eff)
                    else:
                        result = scan_auto(args.target)
                finally:
                    defer_overlap_consolidation.reset(overlap_token)
            if getattr(args, "git_history", False):
                gh_res = scan_git_history(args.target, depth=getattr(args, "git_history_depth", 50))
                result.scanners_run.append("secrets")
                result.findings.extend(gh_res.findings)
                result.errors.extend(gh_res.errors)
        else:
            result = dispatch[args.subcommand](args.target)
        policy_target = args.target
        if changed_ctx is not None:
            git_root, changed_files = changed_ctx
            filter_result_to_changed_files(result, args.target, git_root, changed_files)

    try:
        policy = load_policy(
            policy_target,
            config_path=getattr(args, "config", None),
            no_config=bool(getattr(args, "no_config", False)),
            cli_ignore_rules=getattr(args, "ignore_rule", []) or [],
            cli_exclude=getattr(args, "exclude", []) or [],
            cli_baseline=getattr(args, "baseline", None),
            inline_ignore=False if getattr(args, "no_inline_ignore", False) else None,
        )
        baseline_fps: set[str] = set()
        if policy.baseline_path and not getattr(args, "write_baseline", None):
            baseline_fps = load_baseline(policy.baseline_path)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"Policy/baseline error: {exc}\n")
        return 2

    if args.subcommand != "site" and result.subcommand != "scan-agents-list" and not bool(getattr(args, "no_custom_rules", False)):
        try:
            cr_explicit = getattr(args, "rules_file", None) or policy.rules_file
            rules_opt = getattr(args, "rules", None)
            if rules_opt and getattr(args, "rules_file", None):
                raise ValueError("Use either --rules or --rules-file, not both.")
            yaml_rule_paths: list[str] = []
            toml_rule_paths: list[str] = []
            if rules_opt:
                rp = Path(rules_opt)
                if not rp.exists():
                    raise FileNotFoundError(f"Custom rules path not found: {rules_opt}")
                if rp.is_dir():
                    for cand in sorted(rp.rglob("*")):
                        if cand.is_file() and cand.suffix.lower() in (".yaml", ".yml"):
                            yaml_rule_paths.append(str(cand))
                        elif cand.is_file() and cand.suffix.lower() == ".toml":
                            toml_rule_paths.append(str(cand))
                    if not yaml_rule_paths and not toml_rule_paths:
                        raise ValueError(f"No .yaml, .yml, or .toml rule files found in {rules_opt}")
                elif rp.suffix.lower() in (".yaml", ".yml"):
                    yaml_rule_paths.append(str(rp))
                else:
                    toml_rule_paths.append(str(rp))
            else:
                cr_path = discover_custom_rules_path(policy_target, cr_explicit)
                if cr_path is not None:
                    if cr_path.suffix.lower() in (".yaml", ".yml"):
                        yaml_rule_paths.append(str(cr_path))
                    else:
                        toml_rule_paths.append(str(cr_path))
            use_stdin = getattr(args, "target", None) == "-"
            for tp in toml_rule_paths:
                custom_rules = load_custom_rules(tp)
                if use_stdin:
                    run_custom_rules_on_text(stdin_text, result.target, custom_rules, result)
                else:
                    run_custom_rules_on_path(args.target, custom_rules, result)
            if yaml_rule_paths:
                from remmap.yaml_rules import load_yaml_rules, run_yaml_rules_on_path, run_yaml_rules_on_text

                seen_yaml_ids: dict[str, str] = {}
                for yp in yaml_rule_paths:
                    yrules = load_yaml_rules(yp)
                    for yr in yrules:
                        prev = seen_yaml_ids.get(yr.metadata.rule_id)
                        if prev is not None:
                            raise ValueError(f"{yp}: duplicate rule id {yr.metadata.rule_id!r} (first defined in {prev})")
                        seen_yaml_ids[yr.metadata.rule_id] = yp
                    if use_stdin:
                        run_yaml_rules_on_text(stdin_text, result.target, yrules, result)
                    else:
                        run_yaml_rules_on_path(args.target, yrules, result)
            # Modular rulepacks from .remmap.toml [rules].packs and --rulepack
            pack_refs: list[str] = []
            for pref in policy.rulepacks:
                if pref not in pack_refs:
                    pack_refs.append(pref)
            for pref in getattr(args, "rulepack", None) or []:
                if pref not in pack_refs:
                    pack_refs.append(pref)
            if pack_refs:
                from remmap.rules_sync import resolve_rulepack_ref
                from remmap.yaml_rules import run_yaml_rules_on_path, run_yaml_rules_on_text

                pack_base = Path(policy.config_source).parent if policy.config_source else Path(policy_target).resolve()
                seen_pack_ids: dict[str, str] = {}
                for pref in pack_refs:
                    rp = resolve_rulepack_ref(pref, base_dir=pack_base)
                    for yr in rp.rules:
                        prev = seen_pack_ids.get(yr.metadata.rule_id)
                        if prev is not None:
                            raise ValueError(
                                f"Rulepack {rp.name!r}: duplicate rule id {yr.metadata.rule_id!r} (first defined in {prev})"
                            )
                        seen_pack_ids[yr.metadata.rule_id] = rp.name
                    if use_stdin:
                        run_yaml_rules_on_text(stdin_text, result.target, rp.rules, result)
                    else:
                        run_yaml_rules_on_path(args.target, rp.rules, result)
                    tag = f"rulepack:{rp.name}"
                    if tag not in result.scanners_run:
                        result.scanners_run.append(tag)

            # Explicit opt-in Python scanner plugins (remmap.scanners entry points)
            cli_plugins_raw = getattr(args, "enable_plugins", None)
            enabled_plugins: list[str] | bool = False
            if cli_plugins_raw == "*":
                enabled_plugins = True
            else:
                merged_plugins: list[str] = list(policy.plugins)
                if isinstance(cli_plugins_raw, str) and cli_plugins_raw.strip():
                    for part in cli_plugins_raw.split(","):
                        s = part.strip()
                        if s and s not in merged_plugins:
                            merged_plugins.append(s)
                if merged_plugins:
                    enabled_plugins = merged_plugins
            if enabled_plugins:
                from remmap.plugins import run_plugins

                plugin_reports = run_plugins(
                    args.target,
                    result,
                    enabled_plugins=enabled_plugins,
                    stdin_text=stdin_text if use_stdin else None,
                    stdin_filename=result.target if use_stdin else None,
                )
                for prep in plugin_reports:
                    if prep["status"] != "ok":
                        sys.stderr.write(f"Plugin warning ({prep['name']}): {prep['error']}\n")

            changed_now = locals().get("changed_ctx")
            if changed_now is not None:
                git_root, changed_files = changed_now
                filter_result_to_changed_files(result, args.target, git_root, changed_files)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Custom rules error: {exc}\n")
            return 2

    baseline_root = policy_target
    if getattr(args, "target", None) == "-":
        baseline_root = "."
    if getattr(args, "write_baseline", None):
        apply_policy(result, policy, baseline_fps=set(), target_root=policy_target)
        if "overlap_token" in locals():
            from remmap.scanners.overlap import consolidate_overlapping_findings
            result.findings = consolidate_overlapping_findings(result.findings, repeated_documentation=True)
        count = save_baseline(result.findings, args.write_baseline, _baseline_root_path(baseline_root))
        sys.stderr.write(f"Wrote {count} finding(s) to baseline: {args.write_baseline}\n")
    else:
        apply_policy(result, policy, baseline_fps=set(), target_root=policy_target)
        if "overlap_token" in locals():
            from remmap.scanners.overlap import consolidate_overlapping_findings
            result.findings = consolidate_overlapping_findings(result.findings, repeated_documentation=True)
        if policy.baseline_path and not getattr(args, "skip_baseline", False):
            try:
                loaded_baseline = load_baseline_file(policy.baseline_path)
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"Policy/baseline error: {exc}\n")
                return 2
            apply_baseline_to_result(
                result,
                loaded_baseline,
                root=_baseline_root_path(baseline_root),
                include_baselined=bool(getattr(args, "include_baselined", False)),
            )

    llm_modes_raw = getattr(args, "llm", None)
    if llm_modes_raw:
        from remmap.llm import LLMConfig, LLMProviderError, parse_llm_modes, run_llm_assist
        try:
            llm_modes = parse_llm_modes(llm_modes_raw)
            base_cfg = policy.llm if isinstance(policy.llm, LLMConfig) else LLMConfig()
            merged_cfg = LLMConfig(
                provider=getattr(args, "llm_provider", None) or base_cfg.provider,
                base_url=getattr(args, "llm_url", None) or ("" if getattr(args, "llm_provider", None) else base_cfg.base_url),
                model=getattr(args, "llm_model", None) or base_cfg.model,
                api_key_env=getattr(args, "llm_api_key_env", None) or base_cfg.api_key_env,
                timeout=getattr(args, "llm_timeout", None) or base_cfg.timeout,
                temperature=base_cfg.temperature,
                max_tokens=base_cfg.max_tokens,
                max_findings=getattr(args, "llm_max_findings", None) or base_cfg.max_findings,
                max_snippet_lines=base_cfg.max_snippet_lines,
                expand_max_rounds=base_cfg.expand_max_rounds,
                expand_max_files=base_cfg.expand_max_files,
                expand_max_chars=base_cfg.expand_max_chars,
            )
            run_llm_assist(
                result,
                policy_target,
                modes=llm_modes,
                config=merged_cfg,
                suppress_noise=bool(getattr(args, "llm_suppress_noise", False)),
                apply_fixes=bool(getattr(args, "llm_apply_fixes", False)),
            )
        except (ValueError, LLMProviderError) as exc:
            sys.stderr.write(f"RemMap LLM error: {exc}\n")
            return 2

    effective_fail_on = args.fail_on
    if effective_fail_on == "none" and policy.fail_on:
        effective_fail_on = policy.fail_on

    rendered = format_result(result, args.format)
    comp_fw = getattr(args, "compliance", None)
    if args.subcommand == "scan" and comp_fw:
        try:
            comp_rep = build_compliance_report(result, framework=comp_fw)
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        if args.format == "json":
            payload = json.loads(rendered)
            payload["compliance"] = comp_rep
            rendered = json.dumps(payload, indent=2) + "\n"
        elif args.format in ("text", "markdown", "html"):
            rendered = rendered.rstrip() + "\n\n" + format_compliance(comp_rep, args.format)
    _write_output(rendered, args.output)
    if getattr(result, "baseline", None) and args.format != "text":
        sys.stderr.write(baseline_summary_line(result.baseline) + "\n")

    if result.errors and not result.findings and result.files_scanned == 0 and not result.inventory:
        return 2
    if result.should_fail(effective_fail_on):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
