"""Drift and public-copy hygiene tests for flagship remmap.

Enforces:
1. Capability manifest generator runs deterministically and matches live rules,
   modules, and MCP tools.
2. Public docs (README*.md, docs/*.md, pyproject.toml, action.yml, skills/README.md)
   never leak banned internal terms or personal identifiers.
3. Public docs never cite an unreleased semver higher than remmap.__version__.
4. pyproject.toml description covers both security and optimization.
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

import remmap
from remmap import cli, mcp_server, rules

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

BANNED_INTERNAL_TERMS = re.compile(
    r"(?i)"
    r"(?:\bmac\s+mini\b"
    r"|\bmac\s+studio\b"
    r"|\bbadlands\b"
    r"|\bgrok\s*bot\b"
    r"|\bjasper\s+graham\b"
    r"|\bchief\s+of\s+staff\b"
    r"|\bgrokbuilds\b"
    r"|\blanes?\s*[-_#:]?\s*[12]\b"
    r"|\bphase\s*[-_]?\s*[1-9]\s+rollout\b)"
)

SEMVER_RE = re.compile(r"\b(?:remmap(?:==|@v?|\s+v?)|v)(0\.(?:2[0-9]|3[0-9])\.[0-9]+)\b")


def _parse_ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _public_files() -> list[pathlib.Path]:
    files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "action.yml",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "TRADEMARKS.md",
    ]
    files.extend(sorted(REPO_ROOT.glob("README.*.md")))
    files.extend(sorted((REPO_ROOT / "docs").glob("*.md")))
    skills_readme = REPO_ROOT / "skills" / "README.md"
    if skills_readme.exists():
        files.append(skills_readme)
    return [f for f in files if f.exists()]


def test_capability_manifest_generator_matches_live_code():
    script = REPO_ROOT / "scripts" / "generate_capability_manifest.py"
    assert script.exists(), "scripts/generate_capability_manifest.py must exist"
    res = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(res.stdout)
    assert manifest["schema"] == "remmap-capability-manifest/1"
    assert manifest["version"] == remmap.__version__
    assert manifest["rule_count"] == len(rules.list_rules())
    assert manifest["module_count"] == len(cli.list_modules_summary())
    assert manifest["mcp_tool_count"] == len(mcp_server.MCP_TOOLS)
    assert manifest["rule_count"] > 0
    assert manifest["module_count"] > 0
    assert manifest["mcp_tool_count"] > 0


def test_public_docs_contain_no_banned_internal_terms():
    violations = []
    for path in _public_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in BANNED_INTERNAL_TERMS.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            violations.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: {m.group(0)!r}")
    assert not violations, "Banned internal terms found in public files:\n" + "\n".join(violations)


def test_public_docs_never_cite_unreleased_version():
    current = _parse_ver(remmap.__version__)
    violations = []
    for path in _public_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in SEMVER_RE.finditer(text):
            cited = m.group(1)
            if _parse_ver(cited) > current:
                line_no = text.count("\n", 0, m.start()) + 1
                violations.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: cited {cited} > {remmap.__version__}")
    assert not violations, "Unreleased version cited in public files:\n" + "\n".join(violations)


def test_pyproject_description_covers_security_and_optimization():
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^description\s*=\s*"([^"]+)"', text, re.M)
    assert m, "pyproject.toml must declare description"
    desc = m.group(1).lower()
    assert "security" in desc, "pyproject.toml description should mention security"
    assert "optimization" in desc, "pyproject.toml description should mention optimization"
