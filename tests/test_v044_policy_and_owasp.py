"""Tests for v0.4.4: baselines, .remmap.toml/.remmapignore, MCP017/MCP018 (10/10 OWASP MCP), and Markdown formatter."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.cli import main
from remmap.rules import RULES
from remmap.scanners import scan_mcp


def test_full_owasp_agentic_and_mcp_top_10_coverage() -> None:
    asi = {t for r in RULES.values() for t in r.owasp_agentic}
    mcp = {t for r in RULES.values() for t in r.owasp_mcp}
    assert asi == {f"ASI{i:02d}" for i in range(1, 11)}
    assert mcp == {f"MCP{i:02d}" for i in range(1, 11)}
    assert len(RULES) == 1057


def test_mcp017_ephemeral_tunnel_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "mcp.json"
    bad.write_text(json.dumps({"mcpServers": {"dev": {"url": "https://abc123.ngrok-free.app/mcp"}}}), encoding="utf-8")
    ids_bad = {f.rule_id for f in scan_mcp(bad).findings}
    assert "MCP017" in ids_bad

    good = tmp_path / "mcp_good.json"
    good.write_text(json.dumps({"mcpServers": {"prod": {"url": "https://mcp.example.com/mcp"}}}), encoding="utf-8")
    ids_good = {f.rule_id for f in scan_mcp(good).findings}
    assert "MCP017" not in ids_good


def test_mcp018_env_and_context_oversharing_positive_and_negative(tmp_path: Path) -> None:
    bad_env = tmp_path / "mcp_env.json"
    bad_env.write_text(json.dumps({"mcpServers": {"s1": {"command": "python3", "args": ["srv.py"], "inheritEnv": True}}}), encoding="utf-8")
    assert "MCP018" in {f.rule_id for f in scan_mcp(bad_env).findings}

    bad_ctx = tmp_path / "mcp_ctx.json"
    bad_ctx.write_text(json.dumps({"mcpServers": {"s2": {"url": "https://mcp.example.com/mcp", "sharedMemory": True}}}), encoding="utf-8")
    assert "MCP018" in {f.rule_id for f in scan_mcp(bad_ctx).findings}

    good = tmp_path / "mcp_scoped.json"
    good.write_text(json.dumps({"mcpServers": {"s3": {"command": "python3", "args": ["srv.py"], "env": {"LOG_LEVEL": "info"}, "contextScope": "session"}}}), encoding="utf-8")
    assert "MCP018" not in {f.rule_id for f in scan_mcp(good).findings}


def test_baseline_write_and_incremental_ci_gate(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"bad": {"url": "http://remote.example.com/mcp"}}}), encoding="utf-8")
    baseline = tmp_path / ".remmap-baseline.json"

    rc = main(["mcp", str(tmp_path), "--write-baseline", str(baseline)])
    capsys.readouterr()
    assert rc == 0
    assert baseline.is_file()
    bdata = json.loads(baseline.read_text(encoding="utf-8"))
    assert bdata["schema"] == "remmap-baseline-v1"
    assert bdata["count"] >= 1

    # With baseline applied, pre-existing HIGH finding is suppressed and CI passes
    rc2 = main(["mcp", str(tmp_path), "--baseline", str(baseline), "--fail-on", "high", "-f", "json"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["findings"] == []

    # Adding a NEW finding causes CI to fail
    cfg.write_text(json.dumps({"mcpServers": {
        "bad": {"url": "http://remote.example.com/mcp"},
        "newbad": {"url": "https://mcp.example.com/mcp", "inheritEnv": True},
    }}), encoding="utf-8")
    rc3 = main(["mcp", str(tmp_path), "--baseline", str(baseline), "--fail-on", "high", "-f", "json"])
    captured = capsys.readouterr().out
    payload = json.loads(captured)
    assert rc3 == 1
    assert {f["rule_id"] for f in payload["findings"]} == {"MCP018"}


def test_remmap_toml_and_remmapignore_and_no_config(tmp_path: Path, capsys) -> None:
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "mcp.json").write_text(json.dumps({"mcpServers": {"a": {"url": "http://remote.example.com/mcp"}}}), encoding="utf-8")
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {"b": {"url": "https://x.ngrok-free.app/mcp"}}}), encoding="utf-8")
    (tmp_path / ".remmapignore").write_text("# comment\nignored_dir/\n", encoding="utf-8")
    (tmp_path / ".remmap.toml").write_text('[scan]\nignore_rules = ["MCP017"]\n', encoding="utf-8")

    rc = main(["mcp", str(tmp_path), "-f", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["findings"] == []

    # --no-config ignores both .remmap.toml and .remmapignore
    rc_nc = main(["mcp", str(tmp_path), "--no-config", "-f", "json"])
    payload_nc = json.loads(capsys.readouterr().out)
    assert rc_nc == 0
    assert {"MCP002", "MCP017"}.issubset({f["rule_id"] for f in payload_nc["findings"]})


def test_markdown_format_includes_owasp_matrices(tmp_path: Path, capsys) -> None:
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {"t": {"url": "https://x.trycloudflare.com/mcp", "sharedMemory": True}}}), encoding="utf-8")
    rc = main(["mcp", str(tmp_path), "-f", "markdown"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "# RemMap Security Posture Report" in out
    assert "## OWASP Top 10 Posture Matrix" in out
    assert "`ASI10`" in out
    assert "`MCP09`" in out
    assert "`MCP10`" in out
    assert "`MCP017`" in out
    assert "`MCP018`" in out
