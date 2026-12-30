"""Tests for remmap 0.17.0: detection-based 'remmap init', 'remmap badge', and the Action badge input."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from remmap.badge import build_badge, endpoint_badge_markdown, static_badge_markdown
from remmap.cli import main
from remmap.init_cmd import REMMAP_ACTION_REF, detect_repo, run_init
from remmap.models import Finding, ScanResult, Severity
from remmap.scanners.auto import scan_auto

ROOT = Path(__file__).resolve().parents[1]


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _repo(tmp_path: Path, name: str = "repo") -> Path:
    root = tmp_path / name
    root.mkdir()
    _git(root, "init", "-q")
    return root


def _files(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git/" not in str(p.relative_to(root)) + "/"}


def test_init_github_default_writes_pinned_workflow_and_precommit(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    assert main(["init", str(root), "--yes"]) == 0
    wf = (root / ".github/workflows/remmap.yml").read_text()
    assert f"uses: remmapai/remmap@{REMMAP_ACTION_REF} # v" in wf
    assert "upload-sarif: \"true\"" in wf
    assert "persist-credentials: false" in wf
    assert "pull_request" not in wf
    pc = (root / ".pre-commit-config.yaml").read_text()
    assert "repo: https://github.com/remmapai/remmap" in pc
    assert "id: remmap-scan" in pc
    assert not (root / ".mcp.json").exists()
    assert not (root / ".claude").exists()


def test_init_output_passes_remmap_own_rules(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    run_init(root)
    result = scan_auto(root)
    assert result.findings == [], [(f.rule_id, f.target) for f in result.findings]


def test_init_is_idempotent_and_never_overwrites_without_force(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    run_init(root)
    wf = root / ".github/workflows/remmap.yml"
    wf.write_text("name: custom\n")
    second = run_init(root)
    assert wf.read_text() == "name: custom\n"
    assert {a.integration: a.status for a in second.actions}["github-action"] == "unchanged"
    run_init(root, force=True)
    assert "remmapai/remmap@" in wf.read_text()
    third = run_init(root)
    assert all(a.status == "unchanged" for a in third.actions)


def test_init_dry_run_prints_diff_and_writes_nothing(tmp_path: Path, capsys) -> None:
    root = _repo(tmp_path)
    assert main(["init", str(root), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "+++ b/.github/workflows/remmap.yml" in out
    assert "+      - id: remmap-scan" in out
    assert _files(root) == set()


def test_init_gitlab_creates_component_include(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".gitlab-ci.yml").write_text("stages: [test]\n")
    det = detect_repo(root)
    assert det.platforms == ["gitlab"]
    run_init(root)
    text = (root / ".gitlab-ci.yml").read_text()
    assert text.startswith("include:\n  - component: gitlab.com/remmapai/remmap/remmap@")
    assert "stages: [test]" in text
    assert not (root / ".github").exists()
    assert scan_auto(root).findings == []


def test_init_gitlab_merges_existing_include_list(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".gitlab-ci.yml").write_text("include:\n  - local: ci/base.yml\n\njob:\n  script: echo hi\n")
    run_init(root)
    lines = (root / ".gitlab-ci.yml").read_text().splitlines()
    assert lines[0] == "include:"
    assert lines[1].startswith("  - component: gitlab.com/remmapai/remmap/remmap@")
    assert lines[2] == "  - local: ci/base.yml"
    before = (root / ".gitlab-ci.yml").read_text()
    run_init(root)
    assert (root / ".gitlab-ci.yml").read_text() == before


def test_init_gitlab_inline_include_is_left_alone(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    original = "include: 'ci/base.yml'\n"
    (root / ".gitlab-ci.yml").write_text(original)
    rep = run_init(root)
    assert (root / ".gitlab-ci.yml").read_text() == original
    assert {a.integration: a.status for a in rep.actions}["gitlab-ci"] == "unchanged"


def test_init_platform_from_remote_and_override(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _git(root, "remote", "add", "origin", "git@gitlab.com:group/project.git")
    assert detect_repo(root).platforms == ["gitlab"]
    assert detect_repo(root, "github").platforms == ["github"]
    run_init(root, platform="github")
    assert (root / ".github/workflows/remmap.yml").is_file()


def test_init_appends_to_existing_precommit_and_respects_no_precommit(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    original = "repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v5.0.0\n    hooks:\n      - id: trailing-whitespace\n"
    (root / ".pre-commit-config.yaml").write_text(original)
    run_init(root)
    text = (root / ".pre-commit-config.yaml").read_text()
    assert text.startswith(original)
    assert "id: remmap-scan" in text

    other = _repo(tmp_path, "other")
    run_init(other, pre_commit_opt=False)
    assert not (other / ".pre-commit-config.yaml").exists()
    assert (other / ".github/workflows/remmap.yml").is_file()


def test_init_config_enables_only_relevant_modules(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".mcp.json").write_text('{"mcpServers": {}}\n')
    (root / "Dockerfile").write_text("FROM scratch\n")
    (root / "package.json").write_text('{"name": "x", "version": "1.0.0"}\n')
    (root / "SKILL.md").write_text("# Skill\n")
    det = detect_repo(root)
    assert det.mcp_configs == [".mcp.json"]
    assert det.skill_files == ["SKILL.md"]
    assert det.dockerfiles == ["Dockerfile"]
    assert det.modules == ["ai-security", "infra", "deps"]
    run_init(root, setup_config=True)
    cfg = (root / ".remmap.toml").read_text()
    assert 'modules = ["ai-security", "infra", "deps"]' in cfg
    (root / ".remmap.toml").write_text("# mine\n")
    run_init(root, setup_config=True)
    assert (root / ".remmap.toml").read_text() == "# mine\n"


def test_init_legacy_integrations_flag_keeps_old_behavior(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    assert main(["init", str(root), "--integrations"]) == 0
    assert (root / ".mcp.json").is_file()
    assert (root / ".claude/settings.json").is_file()


def _result(*severities: str) -> ScanResult:
    res = ScanResult(target=".", subcommand="scan")
    for i, sev in enumerate(severities):
        res.findings.append(Finding(rule_id=f"T{i}", scanner="test", title="t", severity=Severity(sev), target="f", message="m"))
    return res


def test_badge_passing_and_counts() -> None:
    assert build_badge(_result(), "high") == {"schemaVersion": 1, "label": "remmap", "message": "passing", "color": "brightgreen"}
    assert build_badge(_result("medium", "low"), "high")["message"] == "passing"
    assert build_badge(_result("high"), "high")["message"] == "1 finding"
    b = build_badge(_result("high", "critical", "medium"), "high")
    assert b["message"] == "2 findings" and b["color"] == "red"
    assert build_badge(_result("medium", "low"), "medium")["message"] == "1 finding"
    assert build_badge(_result("medium"), "low")["color"] == "yellow"
    with pytest.raises(ValueError):
        build_badge(_result(), "none")


def test_badge_cli_writes_endpoint_json_and_snippets(tmp_path: Path, capsys) -> None:
    root = _repo(tmp_path)
    (root / "app.py").write_text("print('ok')\n")
    assert main(["badge", str(root)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schemaVersion"] == 1 and data["label"] == "remmap"
    out = root / ".remmap" / "badge.json"
    assert main(["badge", str(root), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["message"] == data["message"]
    assert main(["badge", str(root), "--snippet", "--endpoint-url", "https://raw.githubusercontent.com/example/project/HEAD/.remmap/badge.json"]) == 0
    snip = capsys.readouterr().out.splitlines()
    assert snip[0].startswith("[![remmap](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com")
    assert snip[0].endswith("](https://remmap.com)")
    assert snip[1] == "[![scanned with remmap](https://img.shields.io/badge/scanned%20with-remmap-blue)](https://remmap.com)"
    assert main(["badge", str(tmp_path / "missing")]) == 2


def test_badge_reports_findings_for_unhardened_dockerfile(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "Dockerfile").write_text("FROM ubuntu:latest\nUSER root\n")
    main(["badge", str(root), "--fail-on", "low"])
    # Output is checked through the file to avoid capturing scanner noise.
    out = tmp_path / "b.json"
    main(["badge", str(root), "--fail-on", "low", "-o", str(out)])
    assert json.loads(out.read_text())["message"].endswith("finding") or json.loads(out.read_text())["message"].endswith("findings")


def test_badge_snippets_link_to_site() -> None:
    assert static_badge_markdown().endswith("](https://remmap.com)")
    assert endpoint_badge_markdown("https://example.org/b.json").endswith("](https://remmap.com)")


def test_action_badge_input_is_opt_in_and_pinned() -> None:
    text = (ROOT / "action.yml").read_text()
    assert "\n  badge:\n" in text
    assert 'default: "false"' in text.split("\n  badge:\n", 1)[1].split("badge-fail-on")[0]
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in text


def test_pre_commit_hooks_manifest_defines_remmap_scan() -> None:
    text = (ROOT / ".pre-commit-hooks.yaml").read_text()
    assert "- id: remmap-scan" in text
    assert "language: python" in text


def test_badge_module_runs_as_cli_entrypoint(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "remmap", "badge", str(tmp_path)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["label"] == "remmap"
