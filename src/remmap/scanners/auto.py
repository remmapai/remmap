"""Unified auto-detecting repository scanner ('remmap scan <path>')."""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path


from remmap.models import ScanResult
from remmap.scanners.a2a import is_a2a_file, scan_a2a
from remmap.scanners.email_agent import is_email_agent_source
from remmap.scanners.agent_identity import is_agent_identity_source
from remmap.scanners.subagent_privilege import is_agent_definition
from remmap.scanners.api import is_api_file, scan_api
from remmap.scanners.common import deduplicate_findings, iter_files, safe_read_text
from remmap.scanners.gateway import is_gateway_file, scan_gateway
from remmap.scanners.guardrails import is_cloud_guardrails_file, is_guardrails_file, scan_guardrails
from remmap.scanners.hooks import is_hook_file, scan_hooks
from remmap.scanners.infra import is_infra_file, scan_infra
from remmap.scanners.mcp import is_mcp_file, scan_mcp
from remmap.scanners.trifecta import is_agent_config
from remmap.scanners.model import is_model_file, scan_model
from remmap.scanners.skill import is_skill_file, scan_skill
from remmap.scanners.snowflake import is_snowflake_file, scan_snowflake
from remmap.scanners.dmarc import is_dmarc_file, scan_dmarc
from remmap.scanners.network import is_network_file, scan_network
from remmap.scanners.sbom import is_sbom_file, scan_sbom
from remmap.scanners.ci import is_ci_file, scan_ci
from remmap.scanners.container import is_container_file, scan_container
from remmap.scanners.iam import is_iam_file, scan_iam
from remmap.scanners.k8s_iac import is_k8s_iac_file, scan_k8s_iac
from remmap.scanners.license import is_license_file, scan_license
from remmap.scanners.bgp import is_bgp_file, scan_bgp
from remmap.scanners.firewall import is_firewall_file, scan_firewall
from remmap.scanners.dns import is_dns_file, scan_dns
from remmap.scanners.dnssec import is_dnssec_file, scan_dnssec
from remmap.scanners.tls import is_tls_file, scan_tls
from remmap.scanners.rpki import is_rpki_file, scan_rpki
from remmap.scanners.trace import is_trace_file, scan_trace
from remmap.scanners.mcp_auth import is_mcp_auth_file, scan_mcp_auth
from remmap.scanners.xmcp import is_xmcp_file, scan_xmcp
from remmap.scanners.mcp_conformance import is_mcp_conformance_file, scan_mcp_conformance
from remmap.scanners.mcp_monitor import is_mcp_monitor_file, scan_mcp_monitor
from remmap.scanners.llms import is_llms_file, scan_llms
from remmap.scanners.schema_audit import is_schema_file, scan_schema
from remmap.scanners.crawl_log import is_crawl_log_file, scan_crawl_log
from remmap.scanners.telemetry import is_telemetry_file, scan_telemetry
from remmap.scanners.triage import is_triage_snapshot, scan_triage
from remmap.scanners.deps import is_deps_file, scan_deps
from remmap.scanners.scan_cache import scan_session



def _is_test_source(path: Path, root: Path) -> bool:
    """True for test files/directories below the scan root (scanning a tests dir directly still counts)."""
    try:
        parts = path.relative_to(root).parts if root.is_dir() else (path.name,)
    except ValueError:
        parts = path.parts
    dirs = {part.lower() for part in parts[:-1]}
    name = parts[-1].lower()
    if dirs & {"tests", "test", "__tests__", "fixtures", "testdata"}:
        return True
    return name.startswith("test_") or ".test." in name or ".spec." in name or name.endswith("_test.py")


defer_overlap_consolidation: ContextVar[bool] = ContextVar("defer_overlap_consolidation", default=False)


@scan_session
def scan_auto(target: str | Path, *, allowed_scanners: set[str] | None = None) -> ScanResult:
    """Auto-detect applicable file types under target and run all matching scanners in one pass."""
    root = Path(target)
    combined = ScanResult(subcommand="scan", target=str(target))
    if not root.exists():
        combined.errors.append(f"Target does not exist: {target}")
        return combined

    files = iter_files(root)
    needed: set[str] = set()

    for path in files:
        if is_model_file(path):
            needed.add("model")
        if is_skill_file(path):
            needed.add("skill")
        if is_hook_file(path):
            needed.add("hooks")
        text = safe_read_text(path)
        if text is None:
            continue
        if is_snowflake_file(path, text):
            needed.add("snowflake")
        if is_mcp_file(path, text) or is_agent_config(path):
            needed.add("mcp")
        if is_trace_file(path, text):
            needed.add("trace")
        if is_api_file(path, text):
            needed.add("api")
        if is_infra_file(path, text):
            needed.add("infra")
        if is_a2a_file(path, text):
            needed.add("a2a")
        elif is_email_agent_source(path.suffix, text) and not _is_test_source(path, root):
            needed.add("a2a")
        elif is_agent_identity_source(path.suffix, text) and not _is_test_source(path, root):
            needed.add("a2a")
        if root.is_dir() and is_agent_definition(path):
            needed.add("a2a")
        if is_gateway_file(path, text):
            needed.add("gateway")
        elif "gateway" not in needed:
            from remmap.scanners.gateway_router_env import is_router_env_file
            from remmap.scanners.harness_router import is_harness_router_file
            if is_router_env_file(path, text) or is_harness_router_file(path, text):
                needed.add("gateway")
        if is_guardrails_file(path, text) or is_cloud_guardrails_file(path, text):
            needed.add("guardrails")
        if is_sbom_file(path, text):
            needed.add("sbom")
        if is_network_file(path, text):
            needed.add("network")
        if is_dmarc_file(path, text):
            needed.add("dmarc")
        if is_iam_file(path, text):
            needed.add("iam")
        if is_k8s_iac_file(path, text):
            needed.add("k8s_iac")
        if is_ci_file(path, text):
            needed.add("ci")
        if is_container_file(path, text):
            needed.add("container")
        if is_license_file(path, text):
            needed.add("license")
        if is_bgp_file(path, text):
            needed.add("bgp")
        if is_firewall_file(path, text):
            needed.add("firewall")
        if is_dns_file(path, text):
            needed.add("dns")
        if is_dnssec_file(path, text):
            needed.add("dnssec")
        if is_tls_file(path, text):
            needed.add("tls")
        if is_rpki_file(path, text):
            needed.add("rpki")
        if is_mcp_auth_file(path, text):
            needed.add("mcp_auth")
        if is_xmcp_file(path, text):
            needed.add("xmcp")
        if is_mcp_conformance_file(path, text):
            needed.add("mcp_conformance")
        if is_mcp_monitor_file(path, text):
            needed.add("mcp_monitor")
        if is_llms_file(path, text):
            needed.add("llms")
        if is_schema_file(path, text):
            needed.add("schema")
        if is_crawl_log_file(path, text):
            needed.add("crawl_log")
        if is_telemetry_file(path, text):
            needed.add("telemetry")
        if is_deps_file(path, text):
            needed.add("deps")

    if root.is_dir() and is_triage_snapshot(root):
        needed.add("triage")

    scanner_order = [
        ("snowflake", scan_snowflake),
        ("mcp", scan_mcp),
        ("skill", scan_skill),
        ("model", scan_model),
        ("trace", scan_trace),
        ("api", scan_api),
        ("infra", scan_infra),
        ("a2a", scan_a2a),
        ("gateway", scan_gateway),
        ("guardrails", scan_guardrails),
        ("hooks", scan_hooks),
        ("sbom", scan_sbom),
        ("network", scan_network),
        ("dmarc", scan_dmarc),
        ("iam", scan_iam),
        ("k8s_iac", scan_k8s_iac),
        ("ci", scan_ci),
        ("container", scan_container),
        ("license", scan_license),
        ("bgp", scan_bgp),
        ("firewall", scan_firewall),
        ("dns", scan_dns),
        ("dnssec", scan_dnssec),
        ("tls", scan_tls),
        ("rpki", scan_rpki),
        ("mcp_auth", scan_mcp_auth),
        ("xmcp", scan_xmcp),
        ("mcp_conformance", scan_mcp_conformance),
        ("mcp_monitor", scan_mcp_monitor),
        ("llms", scan_llms),
        ("schema", scan_schema),
        ("crawl_log", scan_crawl_log),
        ("telemetry", scan_telemetry),
        ("triage", scan_triage),
        ("deps", scan_deps),
    ]

    for name, fn in scanner_order:
        if name not in needed:
            continue
        if allowed_scanners is not None and name not in allowed_scanners:
            continue
        sub = fn(root)
        combined.scanners_run.append(name)
        combined.files_scanned += sub.files_scanned
        combined.findings.extend(sub.findings)
        combined.errors.extend(sub.errors)

    if allowed_scanners is not None and 'optimization' in allowed_scanners:
        from remmap.scanners.optimization import scan_optimization
        opt_res = scan_optimization(root)
        combined.scanners_run.append('optimization')
        combined.files_scanned += opt_res.files_scanned
        combined.findings.extend(opt_res.findings)
        combined.errors.extend(opt_res.errors)
    if allowed_scanners is not None and 'redteam' in allowed_scanners:
        from remmap.redteam import scan_redteam
        rt = scan_redteam(root)
        combined.scanners_run.append('redteam')
        combined.findings.extend(rt.findings)
        combined.errors.extend(rt.errors)
    from remmap.scanners.mcp_bind import append_mcp_bind_findings

    append_mcp_bind_findings(combined, root)
    from remmap.scanners.security_context import append_additional_security
    for security_scanner in ("mcp", "model"):
        if security_scanner not in needed and (allowed_scanners is None or security_scanner in allowed_scanners):
            before = len(combined.findings)
            append_additional_security(combined, root, security_scanner)
            if len(combined.findings) > before:
                combined.scanners_run.append(security_scanner)
    if 'mcp' not in needed and (allowed_scanners is None or 'mcp' in allowed_scanners):
        from remmap.scanners.agent_data_boundary import append_agent_data_boundary
        before = len(combined.findings)
        append_agent_data_boundary(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if 'mcp' not in needed and (allowed_scanners is None or 'mcp' in allowed_scanners):
        from remmap.scanners.agent_loading_serving import append_langchain_deserialization
        before = len(combined.findings)
        append_langchain_deserialization(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if 'mcp' not in needed and (allowed_scanners is None or 'mcp' in allowed_scanners):
        from remmap.scanners.agent_safeguards import append_agent_safeguards
        before = len(combined.findings)
        append_agent_safeguards(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if 'mcp' not in needed and (allowed_scanners is None or 'mcp' in allowed_scanners):
        from remmap.scanners.mcp_migration_supply import append_mcp_migration_and_supply
        before = len(combined.findings)
        append_mcp_migration_and_supply(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if 'mcp' not in needed and (allowed_scanners is None or 'mcp' in allowed_scanners):
        from remmap.scanners.mcp_schema_refs import append_mcp_schema_refs
        before = len(combined.findings)
        append_mcp_schema_refs(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if allowed_scanners is None or 'plugins' in allowed_scanners:
        from remmap.scanners.plugin_manifest import scan_plugins
        plugin_res = scan_plugins(root)
        if plugin_res.files_scanned:
            combined.scanners_run.append('plugins')
            combined.files_scanned += plugin_res.files_scanned
            combined.findings.extend(plugin_res.findings)
            combined.errors.extend(plugin_res.errors)
    if allowed_scanners is None or 'agent_posture' in allowed_scanners:
        from remmap.scanners.agent_posture import scan_agent_posture
        posture_res = scan_agent_posture(root)
        if posture_res.files_scanned:
            combined.scanners_run.append('agent_posture')
            combined.files_scanned += posture_res.files_scanned
            combined.findings.extend(posture_res.findings)
            combined.errors.extend(posture_res.errors)
    if allowed_scanners is None or "agent_payments" in allowed_scanners:
        from remmap.scanners.agent_payments import scan_agent_payments
        payments_res = scan_agent_payments(root)
        if payments_res.files_scanned or payments_res.errors:
            combined.scanners_run.append("agent_payments")
            combined.files_scanned += payments_res.files_scanned
            combined.findings.extend(payments_res.findings)
            combined.errors.extend(payments_res.errors)
    if allowed_scanners is not None and "memory_audit" in allowed_scanners:
        from remmap.scanners.memory_audit import scan_memory
        memory_res = scan_memory(root)
        combined.scanners_run.append("memory_audit")
        combined.files_scanned += memory_res.files_scanned
        combined.findings.extend(memory_res.findings)
        combined.errors.extend(memory_res.errors)
    if allowed_scanners is not None and "response_actions" in allowed_scanners:
        from remmap.scanners.response_actions_audit import scan_response_actions
        response_res = scan_response_actions(root)
        combined.scanners_run.append("response_actions")
        combined.files_scanned += response_res.files_scanned
        combined.findings.extend(response_res.findings)
        combined.errors.extend(response_res.errors)
    if allowed_scanners is not None and "identity_audit" in allowed_scanners:
        from remmap.scanners.identity_audit import scan_identity
        identity_res = scan_identity(root)
        combined.scanners_run.append("identity_audit")
        combined.files_scanned += identity_res.files_scanned
        combined.findings.extend(identity_res.findings)
        combined.errors.extend(identity_res.errors)
    if allowed_scanners is not None and "package_behavior" in allowed_scanners:
        from remmap.scanners.package_behavior import scan_package_behavior
        behavior_res = scan_package_behavior(root)
        combined.scanners_run.append("package_behavior")
        combined.files_scanned += behavior_res.files_scanned
        combined.findings.extend(behavior_res.findings)
        combined.errors.extend(behavior_res.errors)
    if allowed_scanners is not None and "cost_anomalies" in allowed_scanners:
        from remmap.scanners.cost_anomalies import scan_cost_anomalies
        cost_res = scan_cost_anomalies(root)
        combined.scanners_run.append("cost_anomalies")
        combined.files_scanned += cost_res.files_scanned
        combined.findings.extend(cost_res.findings)
        combined.errors.extend(cost_res.errors)
    if allowed_scanners is not None and "untrusted_content" in allowed_scanners:
        from remmap.scanners.untrusted_content import scan_untrusted_content
        content_res = scan_untrusted_content(root)
        combined.scanners_run.append("untrusted_content")
        combined.files_scanned += content_res.files_scanned
        combined.findings.extend(content_res.findings)
        combined.errors.extend(content_res.errors)
    if allowed_scanners is not None and "session_chains" in allowed_scanners:
        from remmap.scanners.session_chains import scan_session_chains
        chain_res = scan_session_chains(root)
        combined.scanners_run.append("session_chains")
        combined.files_scanned += chain_res.files_scanned
        combined.errors.extend(chain_res.errors)
        combined.findings.extend(chain_res.findings)
    if allowed_scanners is not None and "browser_agents" in allowed_scanners:
        from remmap.scanners.browser_agents import scan_browser_agents
        browser_res = scan_browser_agents(root)
        combined.scanners_run.append("browser_agents")
        combined.files_scanned += browser_res.files_scanned
        combined.errors.extend(browser_res.errors)
        combined.findings.extend(browser_res.findings)
    if allowed_scanners is not None and "mcp_lock" in allowed_scanners:
        from remmap.scanners.mcp_lock import scan_mcp_lock
        lock_res = scan_mcp_lock(root)
        combined.scanners_run.append("mcp_lock")
        combined.files_scanned += lock_res.files_scanned
        combined.errors.extend(lock_res.errors)
        combined.findings.extend(lock_res.findings)
    if allowed_scanners is not None and "provenance" in allowed_scanners:
        from remmap.scanners.provenance import scan_provenance
        provenance_res = scan_provenance(root)
        combined.scanners_run.append("provenance")
        combined.files_scanned += provenance_res.files_scanned
        combined.errors.extend(provenance_res.errors)
        combined.findings.extend(provenance_res.findings)
    if allowed_scanners is not None and "semantic_cache" in allowed_scanners:
        from remmap.scanners.semantic_cache import scan_semantic_cache
        semantic_cache_res = scan_semantic_cache(root)
        combined.scanners_run.append("semantic_cache")
        combined.files_scanned += semantic_cache_res.files_scanned
        combined.errors.extend(semantic_cache_res.errors)
        combined.findings.extend(semantic_cache_res.findings)
    if allowed_scanners is not None and "signed_handoffs" in allowed_scanners:
        from remmap.scanners.signed_handoffs import scan_signed_handoffs
        signed_handoffs_res = scan_signed_handoffs(root)
        combined.scanners_run.append("signed_handoffs")
        combined.files_scanned += signed_handoffs_res.files_scanned
        combined.errors.extend(signed_handoffs_res.errors)
        combined.findings.extend(signed_handoffs_res.findings)
    if allowed_scanners is not None and "trajectory_analysis" in allowed_scanners:
        from remmap.scanners.trajectory_analysis import scan_trajectory_analysis
        trajectory_res = scan_trajectory_analysis(root)
        combined.scanners_run.append("trajectory_analysis")
        combined.files_scanned += trajectory_res.files_scanned
        combined.errors.extend(trajectory_res.errors)
        combined.findings.extend(trajectory_res.findings)
    if allowed_scanners is not None and "context_delivery" in allowed_scanners:
        from remmap.scanners.context_delivery import scan_context_delivery
        context_res = scan_context_delivery(root)
        combined.scanners_run.append("context_delivery")
        combined.files_scanned += context_res.files_scanned
        combined.errors.extend(context_res.errors)
        combined.findings.extend(context_res.findings)
    if allowed_scanners is not None and "self_improvement" in allowed_scanners:
        from remmap.scanners.self_improvement import scan_self_improvement
        improvement_res = scan_self_improvement(root)
        combined.scanners_run.append("self_improvement")
        combined.files_scanned += improvement_res.files_scanned
        combined.errors.extend(improvement_res.errors)
        combined.findings.extend(improvement_res.findings)
    if allowed_scanners is not None and "harness_router" in allowed_scanners:
        if "harness_router" not in combined.scanners_run:
            from remmap.scanners.harness_router import scan_harness_router
            harness_res = scan_harness_router(root, include_meta_harness=True)
            combined.scanners_run.append("harness_router")
            combined.files_scanned += harness_res.files_scanned
            combined.errors.extend(harness_res.errors)
            combined.findings.extend(harness_res.findings)
        else:
            from remmap.scanners.meta_harness import scan_meta_harness
            try:
                _, meta_findings = scan_meta_harness(root)
                combined.findings.extend(meta_findings)
            except Exception as exc:
                combined.errors.append(f"meta-harness checks failed: {exc}")
    if allowed_scanners is not None and "behavior_baseline" in allowed_scanners:
        from remmap.scanners.behavior_baseline import scan_behavior_baseline
        behavior_res = scan_behavior_baseline(root)
        combined.scanners_run.append("behavior_baseline")
        combined.files_scanned += behavior_res.files_scanned
        combined.errors.extend(behavior_res.errors)
        combined.findings.extend(behavior_res.findings)
    from remmap.scanners.agent_runtime_checks import append_agent_runtime_checks
    for runtime_module in ("a2a", "gateway"):
        if runtime_module not in needed and (allowed_scanners is None or runtime_module in allowed_scanners):
            before = len(combined.findings)
            append_agent_runtime_checks(combined, root, runtime_module)
            if len(combined.findings) > before and runtime_module not in combined.scanners_run:
                combined.scanners_run.append(runtime_module)
    if allowed_scanners is None or 'gateway' in allowed_scanners:
        from remmap.scanners.oauth2_proxy import append_oauth2_proxy_findings
        before = len(combined.findings)
        append_oauth2_proxy_findings(combined, root)
        if len(combined.findings) > before and 'gateway' not in combined.scanners_run:
            combined.scanners_run.append('gateway')
    if allowed_scanners is None or 'mcp' in allowed_scanners:
        from remmap.scanners.realtime_tools import append_realtime_tool_findings
        before = len(combined.findings)
        append_realtime_tool_findings(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    if allowed_scanners is None or 'mcp' in allowed_scanners:
        from remmap.scanners.ai_docker_socket import append_docker_socket_findings
        before = len(combined.findings)
        append_docker_socket_findings(combined, root)
        if len(combined.findings) > before and 'mcp' not in combined.scanners_run:
            combined.scanners_run.append('mcp')
    combined.findings = deduplicate_findings(combined.findings)
    # Cross-scanner dedupe: avoid reporting the same missing manifest license under both SBM005 and LIC009.
    sbm005_targets = {
        f.target.replace("\\", "/").lstrip("./")
        for f in combined.findings
        if f.rule_id == "SBM005"
    }
    if sbm005_targets:
        combined.findings = [
            f
            for f in combined.findings
            if not (f.rule_id == "LIC009" and f.target.replace("\\", "/").lstrip("./") in sbm005_targets)
        ]
    # One finding per unpinned workflow action; retain the secondary identifier.
    canonical_actions = {}
    for finding in combined.findings:
        if finding.rule_id == "CI001":
            key = (finding.target.replace("\\", "/").removeprefix("./"), finding.line)
            canonical_actions.setdefault(key, finding)
    if canonical_actions:
        merged = []
        for finding in combined.findings:
            if finding.rule_id == "INF001":
                key = (finding.target.replace("\\", "/").removeprefix("./"), finding.line)
                primary = canonical_actions.get(key)
                if primary is not None:
                    aliases = list(primary.metadata.get("aliases", []))
                    if "INF001" not in aliases:
                        aliases.append("INF001")
                    primary.metadata["aliases"] = aliases
                    if finding.severity.rank > primary.severity.rank:
                        primary.severity = finding.severity
                    continue
            merged.append(finding)
        combined.findings = merged
    if allowed_scanners is not None and "provenance" in allowed_scanners:
        from remmap.scanners.provenance import deduplicate_provenance
        combined.findings = deduplicate_provenance(combined.findings)
    if not defer_overlap_consolidation.get():
        from remmap.scanners.overlap import consolidate_overlapping_findings
        combined.findings = consolidate_overlapping_findings(combined.findings)
    return combined
