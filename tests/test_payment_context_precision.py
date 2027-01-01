"""Synthetic regression cases for contextual payment, memory, and optimization findings."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from remmap.scanners.agent_payments import scan_agent_payments
from remmap.scanners.context_compression import scan_context_compression
from remmap.scanners.memory_audit import scan_memory

CASES = json.loads(
    (Path(__file__).parent / "fixtures" / "precision_2027" / "cases.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_contextual_precision(tmp_path, monkeypatch, case):
    monkeypatch.delenv("REMMAP_DETAILED_OPT032", raising=False)
    for name, content in case["files"].items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    if case.get("git"):
        git = shutil.which("git")
        if git is None:
            pytest.skip("git is unavailable")
        subprocess.run([git, "init", "--quiet", str(tmp_path)], check=True, capture_output=True)
        if not case.get("untracked"):
            subprocess.run([git, "-C", str(tmp_path), "add", "--", *case["files"]], check=True, capture_output=True)

    target = tmp_path / case["direct"] if case.get("direct") else tmp_path
    if case["scanner"] == "pay":
        result = scan_agent_payments(target)
        assert result.errors == []
        findings = result.findings
    elif case["scanner"] == "memory":
        result = scan_memory(target)
        assert result.errors == []
        findings = result.findings
    else:
        documents = case["files"]
        findings = scan_context_compression(
            tmp_path,
            {case["direct"]: documents[case["direct"]]} if case.get("direct") else documents,
            detailed_conditional=case.get("detailed", False),
            directory_scan=not bool(case.get("direct")),
        )
    assert sorted(f.rule_id for f in findings) == sorted(case["expected"])
    for key, value in case.get("check", {}).items():
        assert len(findings) == 1
        assert findings[0].metadata[key] == value
