"""Tests for RemMap v0.26.0: A2A/multi-agent governance, MCP token-budget analyzer, HTML/PR-comment reports, and benchmark FP fixes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from remmap.formatters import SUPPORTED_FORMATS, format_html, format_pr_comment, format_result
from remmap.models import Finding, ScanResult, Severity
from remmap.rules import RULES
from remmap.scanners._agent_optimize.scanner_cost import _is_llm_api_call
from remmap.scanners.a2a import scan_a2a
from remmap.scanners.optimization import (
    analyze_mcp_token_budget,
    format_mcp_budget_text,
    scan_optimization,
)
from remmap.scanners.optimize.a2a_eff import scan_a2a_efficiency


def test_v0260_rules_registered() -> None:
    assert "OPT020" in RULES
    assert "A2A023" in RULES
    assert "A2A024" in RULES
    assert len(RULES) == 1032
    assert "pr-comment" in SUPPORTED_FORMATS
    assert "html" in SUPPORTED_FORMATS


def test_opt020_python_multi_agent_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "orchestrator.py"
    bad.write_text(
        "from crewai import Agent, Crew\n"
        "from autogen import GroupChat\n"
        "a = Agent(role='planner', allow_delegation=True)\n"
        "c = Crew(agents=[a], tasks=[])\n"
        "gc = GroupChat(agents=[a], messages=[])\n"
        "swarm_client.run(agent=a, messages=[])\n",
        encoding="utf-8",
    )
    res_bad = scan_optimization(bad)
    opt020 = [f for f in res_bad.findings if f.rule_id == "OPT020"]
    assert len(opt020) == 4

    good = tmp_path / "bounded.py"
    good.write_text(
        "from crewai import Agent, Crew\n"
        "from autogen import GroupChat\n"
        "a = Agent(role='planner', allow_delegation=True, max_iter=10)\n"
        "c = Crew(agents=[a], tasks=[], max_rpm=30)\n"
        "gc = GroupChat(agents=[a], messages=[], max_round=8)\n"
        "swarm_client.run(agent=a, messages=[], max_turns=6)\n",
        encoding="utf-8",
    )
    res_good = scan_optimization(good)
    assert not [f for f in res_good.findings if f.rule_id == "OPT020"]


def test_opt020_ts_multi_agent_positive_and_negative(tmp_path: Path) -> None:
    bad_ts = tmp_path / "team.ts"
    bad_ts.write_text("const crew = new Crew({ agents: [a1, a2] });\n", encoding="utf-8")
    assert any(f.rule_id == "OPT020" for f in scan_optimization(bad_ts).findings)

    good_ts = tmp_path / "team_ok.ts"
    good_ts.write_text("const crew = new Crew({ agents: [a1, a2], maxTurns: 12 });\n", encoding="utf-8")
    assert not any(f.rule_id == "OPT020" for f in scan_optimization(good_ts).findings)


def test_a2a023_agent_card_positive_and_negative(tmp_path: Path) -> None:
    bad_card = tmp_path / "agent-card.json"
    bad_card.write_text(
        json.dumps(
            {
                "name": "open-agent",
                "url": "https://agent.example.com/a2a",
                "authentication": "none",
                "cors": {"origin": "*"},
                "allowedDelegates": ["*"],
                "skills": [{"id": "s1", "name": "Run"}],
            }
        ),
        encoding="utf-8",
    )
    res_bad = scan_a2a(bad_card)
    hits = [f for f in res_bad.findings if f.rule_id == "A2A023"]
    assert len(hits) == 3

    good_card = tmp_path / "secure" / "agent-card.json"
    good_card.parent.mkdir()
    good_card.write_text(
        json.dumps(
            {
                "name": "secure-agent",
                "url": "https://agent.example.com/a2a",
                "securitySchemes": {"oauth": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://auth.example.com/token", "scopes": {"read": "Read"}}}}},
                "security": [{"oauth": ["read"]}],
                "cors": {"origin": "https://app.example.com"},
                "allowedDelegates": ["https://trusted.example.com/agent"],
                "skills": [{"id": "s1", "name": "Read"}],
            }
        ),
        encoding="utf-8",
    )
    res_good = scan_a2a(good_card)
    assert not [f for f in res_good.findings if f.rule_id == "A2A023"]


def test_a2a023_server_code_positive_and_negative(tmp_path: Path) -> None:
    bad_srv = tmp_path / "a2a_server.py"
    bad_srv.write_text(
        "app = A2AStarletteApplication(agent_card=card)\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
        "cfg = {'authentication': 'none'}\n",
        encoding="utf-8",
    )
    hits = [f for f in scan_a2a(bad_srv).findings if f.rule_id == "A2A023"]
    assert len(hits) == 2

    good_srv = tmp_path / "a2a_secure.py"
    good_srv.write_text(
        "app = A2AStarletteApplication(agent_card=card)\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['https://trusted.example.com'])\n",
        encoding="utf-8",
    )
    assert not [f for f in scan_a2a(good_srv).findings if f.rule_id == "A2A023"]


def test_a2a024_cross_agent_relay_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "relay.py"
    bad.write_text(
        "import subprocess\n"
        "def handle(peer_response):\n"
        "    subprocess.run(peer_response, shell=True)\n"
        "    system_prompt = f'Follow: {peer_response}'\n"
        "    return system_prompt\n",
        encoding="utf-8",
    )
    hits = [f for f in scan_a2a(bad).findings if f.rule_id == "A2A024"]
    assert len(hits) == 2

    good = tmp_path / "relay_safe.py"
    good.write_text(
        "import subprocess\n"
        "def handle(peer_response):\n"
        "    clean = validate_peer_schema(peer_response)\n"
        "    subprocess.run(['echo', clean], shell=False)\n",
        encoding="utf-8",
    )
    assert not [f for f in scan_a2a(good).findings if f.rule_id == "A2A024"]


def test_benchmark_fp_regressions(tmp_path: Path) -> None:
    assert _is_llm_api_call("deps.openai.embeddings.create") is False
    assert _is_llm_api_call("client.files.create") is False
    assert _is_llm_api_call("client.chat.completions.create") is True
    assert _is_llm_api_call("anthropic_client.messages.create") is True

    comment_js = tmp_path / "helper.mjs"
    comment_js.write_text("// subagent whose own tool policy neither flag reaches\nexport const x = 1;\n", encoding="utf-8")
    assert scan_a2a_efficiency(comment_js, comment_js.read_text(), "helper.mjs") == []

    test_js = tmp_path / "skill.test.mjs"
    test_js.write_text("const s = spawn_agent();\n", encoding="utf-8")
    assert scan_a2a_efficiency(test_js, test_js.read_text(), "skill.test.mjs") == []


def test_mcp_token_budget_analyzer_and_cli(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
                    "scoped_srv": {"command": "node", "args": ["srv.js"], "allowedTools": ["ping"]},
                }
            }
        ),
        encoding="utf-8",
    )
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(
        json.dumps(
            {
                "name": "mega-mcp",
                "tools": [
                    {
                        "name": "verbose_search",
                        "description": "A" * 800,
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "a": {"type": "object", "properties": {"b": {"type": "object", "properties": {"c": {"type": "string"}}}}}
                            },
                        },
                    },
                    {
                        "name": "ping",
                        "description": "Health ping.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    budget = analyze_mcp_token_budget(tmp_path)
    assert budget["files_analyzed"] == 2
    assert budget["totals"]["server_count"] == 2
    assert budget["totals"]["tool_count"] == 2
    assert budget["totals"]["current_tokens"] > budget["totals"]["optimized_tokens"]
    assert budget["totals"]["reclaimable_tokens"] > 0
    assert budget["top_token_draining_tools"][0]["tool"] == "verbose_search"
    assert budget["top_token_draining_tools"][0]["oversized_description"] is True
    assert budget["top_token_draining_tools"][0]["oversized_schema"] is True

    text_out = format_mcp_budget_text(budget)
    assert "MCP Tool-Schema Token-Budget Analysis" in text_out
    assert "verbose_search" in text_out

    proc = subprocess.run(
        [sys.executable, "-m", "remmap", "optimize", str(tmp_path), "--mcp-budget", "--format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_data = json.loads(proc.stdout)
    assert cli_data["totals"]["tool_count"] == 2


def test_html_and_pr_comment_formatters() -> None:
    res = ScanResult(
        subcommand="optimize",
        target="<script>alert(1)</script>",
        scanners_run=["optimization"],
        files_scanned=3,
        findings=[
            Finding(
                rule_id="OPT017",
                scanner="optimization",
                title="LLM called for deterministic validation",
                message="Use regex instead of <img src=x onerror=alert(1)>",
                severity=Severity.HIGH,
                target="app/validator.py",
                line=12,
                remediation="Move to deterministic code.",
                metadata={"pillar": "optimization", "optimization_category": "deterministic-offload", "estimated_tokens_saved_per_turn": 800, "offload_tier": "tier1_deterministic"},
            ),
            Finding(
                rule_id="OPT009",
                scanner="optimization",
                title="Missing max_tokens cap",
                message="Add max_tokens",
                severity=Severity.MEDIUM,
                target="app/client.py",
                line=25,
                remediation="Add max_tokens=1024.",
                metadata={"pillar": "optimization", "optimization_category": "runtime-caps", "estimated_tokens_saved_per_turn": 500},
            ),
        ],
    )

    html_out = format_html(res)
    assert "<!DOCTYPE html>" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<script" not in html_out.lower()
    assert "Deterministic Offload" in html_out
    assert "Auto-Fixable" in html_out
    assert "background:#0b1120" in html_out

    pr_out = format_result(res, "pr-comment")
    assert "<!-- remmap-pr-comment -->" in pr_out
    assert "Deterministic Offload Score" in pr_out
    assert "OPT017" in pr_out
    assert "remmap fix" in pr_out


def test_zero_false_positives_on_remmap_source() -> None:
    repo_src = Path(__file__).resolve().parents[1] / "src" / "remmap"
    assert scan_optimization(repo_src).findings == []
    assert scan_a2a(repo_src).findings == []
