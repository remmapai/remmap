"""Consolidation of identical plugin and MCP unpinned-package findings."""

from remmap.rules import make_finding
from remmap.scanners.overlap import consolidate_overlapping_findings


def test_same_plugin_server_is_reported_once():
    generic = make_finding(
        "MCP007", ".mcp.json",
        "MCP server 'service' runs unpinned package 'sample@latest' via npx.", line=4,
    )
    plugin = make_finding(
        "PLG002", "./.mcp.json",
        "Plugin 'demo' MCP server 'service' runs unpinned package 'sample@latest' via npx.", line=4,
    )
    provenance = make_finding(
        "PRO002", ".mcp.json",
        "MCP server 'service' has no integrity hash, signature, or attestation reference: sample@latest",
        line=4,
        metadata={"component": "service", "component_type": "MCP server", "source": "sample@latest"},
    )
    advice = plugin.remediation
    result = consolidate_overlapping_findings([provenance, plugin, generic])
    assert result == [generic]
    assert set(generic.metadata["aliases"]) == {"PLG002", "PRO002"}
    assert advice in generic.remediation


def test_plugin_finding_remains_when_distinct_or_standalone():
    generic = make_finding(
        "MCP007", ".mcp.json",
        "MCP server 'service' runs unpinned package 'sample@latest' via npx.", line=4,
    )
    others = [
        make_finding(
            "PLG002", ".mcp.json",
            "Plugin 'demo' MCP server 'other' runs unpinned package 'sample@latest' via npx.", line=4,
        ),
        make_finding(
            "PLG002", ".mcp.json",
            "Plugin 'demo' MCP server 'service' runs unpinned package 'different' via npx.", line=4,
        ),
        make_finding(
            "PLG002", ".mcp.json",
            "Plugin 'demo' MCP server 'service' runs unpinned package 'sample@latest' via npx.", line=8,
        ),
        make_finding(
            "PLG002", "other.json",
            "Plugin 'demo' MCP server 'service' runs unpinned package 'sample@latest' via npx.", line=4,
        ),
        make_finding(
            "PLG002", ".mcp.json",
            "Plugin 'demo' MCP server 'service' uses plaintext transport.", line=4,
        ),
    ]
    assert consolidate_overlapping_findings([generic, *others]) == [generic, *others]
    assert consolidate_overlapping_findings(others) == others
