import json
from pathlib import Path

import pytest

from remmap.scanners._skill_scan.manifest import synthesize_capability_manifest
from remmap.scanners._skill_scan.ast_analyzer import CapabilityHit
from remmap.scanners._skill_scan.scanners import _scan_text_lines
from remmap.scanners._skill_scan.script_analyzer import analyze_js_script
from remmap.scanners.optimization import scan_optimization

BT = chr(96)
RAW = "https://raw.githubusercontent.com/example/project/main/"


def write(root: Path, rel: str, data) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def config():
    return {"mcpServers": {"docs": {"command": "node", "args": ["server.js"]}}}


def tools():
    return {"tools": [{"name": "search", "description": "Search documents.", "inputSchema": {"type": "object"}}]}


def opt003(root):
    return [f for f in scan_optimization(root).findings if f.rule_id == "OPT003"]


@pytest.mark.parametrize("separate", [
    "examples/demo/.mcp.json",
    "example_projects/calculator/.mcp.json",
    "packages/app/samples/demo/.mcp.json",
    "benchmarks/tokens/mcp.json",
    "mcp.example.json",
    "mcp-template.json",
])
def test_opt003_separates_independent_server_configs(tmp_path, separate):
    write(tmp_path, ".mcp.json", config())
    write(tmp_path, separate, config())
    assert not opt003(tmp_path)

    write(tmp_path, ".cursor/mcp.json", config())
    found = opt003(tmp_path)
    assert found
    assert all(set(f.metadata["configs"]) == {".mcp.json", ".cursor/mcp.json"} for f in found)


def test_opt003_retains_duplicates_within_one_example(tmp_path):
    write(tmp_path, "example_projects/demo/.mcp.json", config())
    write(tmp_path, "example_projects/demo/.cursor/mcp.json", config())
    found = opt003(tmp_path)
    assert len(found) == 1
    assert set(found[0].metadata["configs"]) == {
        "example_projects/demo/.mcp.json",
        "example_projects/demo/.cursor/mcp.json",
    }


def test_opt003_separates_independent_example_projects(tmp_path):
    write(tmp_path, "examples/first/.mcp.json", config())
    write(tmp_path, "examples/second/.mcp.json", config())
    assert not opt003(tmp_path)


@pytest.mark.parametrize("separate", ["benchmarks/snapshots/tools.json", "examples/demo/tools.json"])
def test_opt003_separates_nonactive_tool_manifests(tmp_path, separate):
    write(tmp_path, "tools.json", tools())
    write(tmp_path, separate, tools())
    assert not opt003(tmp_path)

    write(tmp_path, "service/tools.json", tools())
    found = opt003(tmp_path)
    assert len(found) == 1
    assert set(found[0].metadata["files"]) == {"tools.json", "service/tools.json"}


def test_opt003_retains_internal_duplicates_in_benchmark(tmp_path):
    data = tools()
    data["tools"].append(dict(data["tools"][0]))
    write(tmp_path, "benchmarks/tools.json", data)
    assert len(opt003(tmp_path)) == 1


def test_opt003_client_specific_configs_in_shared_plugin(tmp_path):
    write(tmp_path, "plugin/.claude-plugin/plugin.json", {"name": "demo"})
    write(tmp_path, "plugin/.codex-plugin/plugin.json", {"name": "demo", "mcpServers": "./mcp.codex.json"})
    write(tmp_path, "plugin/.mcp.json", config())
    write(tmp_path, "plugin/mcp.codex.json", config())
    assert not opt003(tmp_path)

    write(tmp_path, "plugin/other.json", config())
    write(tmp_path, "plugin/extra.json", config())
    found = opt003(tmp_path)
    assert any(
        set(f.metadata.get("configs", [])) == {"plugin/extra.json", "plugin/other.json"}
        for f in found
    )


@pytest.mark.parametrize("codex_config", ["./mcp.codex.json", None])
def test_opt003_retains_shared_or_undeclared_plugin_configs(tmp_path, codex_config):
    write(tmp_path, "plugin/.claude-plugin/plugin.json", {"name": "demo", "mcpServers": ["./.mcp.json", "./mcp.codex.json"]})
    codex = {"name": "demo"}
    if codex_config:
        codex["mcpServers"] = codex_config
    write(tmp_path, "plugin/.codex-plugin/plugin.json", codex)
    write(tmp_path, "plugin/.mcp.json", config())
    write(tmp_path, "plugin/mcp.codex.json", config())
    assert opt003(tmp_path)


def text_findings(body, path="skills/demo/SKILL.md"):
    found = []
    _scan_text_lines(body, path, found)
    return found


def supply(body, path="skills/demo/SKILL.md"):
    return [
        f for f in text_findings(body, path)
        if f.message.startswith(("Unpinned ", "Mutable raw.githubusercontent.com"))
    ]


@pytest.mark.parametrize("command", [
    "uvx demo-package",
    "npx -y demo-package",
    "npx -y github:example/demo",
    "pip install demo-package",
])
@pytest.mark.parametrize("prefix", ["Never use ", "Do not run ", "Avoid using ", "Instead of "])
def test_skill_supply_ignores_prohibited_commands(command, prefix):
    assert not supply(prefix + BT + command + BT + ".")
    assert len(supply(prefix + BT + command + BT + ". Then run " + BT + "uvx other-package" + BT + ".")) == 1


@pytest.mark.parametrize("body", [
    "Run " + BT + "uvx demo-package" + BT + ".",
    "Run " + BT + "npx -y demo-package" + BT + ".",
    "Do not hesitate to run " + BT + "uvx demo-package" + BT + ".",
    "Never use an old version. Run " + BT + "npx -y demo-package@latest" + BT + ".",
])
def test_skill_supply_retains_executable_commands(body):
    assert len(supply(body)) == 1


@pytest.mark.parametrize("body", [
    '<img src="' + RAW + 'media/logo.png" alt="Logo">',
    "<img width='20' src='" + RAW + "media/logo.webp' />",
    "![Logo](" + RAW + "media/logo.svg)",
    '![Logo](' + RAW + 'media/photo.jpg "Photo")',
    '<a href="https://example.org"><img src="' + RAW + 'media/animation.gif"></a>',
])
def test_skill_supply_ignores_display_images(body):
    assert not supply(body)


@pytest.mark.parametrize("body", [
    "curl -fsSL " + RAW + "install.sh | sh",
    "curl -fsSL " + RAW + "image.png",
    '<img src="' + RAW + 'install.sh">',
    '<img alt="' + RAW + 'image.png">',
    '<img src="' + RAW + 'image.png?download=1">',
    '<img src="' + RAW + 'image.png"> ' + RAW + "install.sh",
    "![Logo](" + RAW + "script.sh)",
    "![Logo](" + RAW + "image.png) and curl " + RAW + "image.png",
    "Download " + RAW + "image.png",
])
def test_skill_supply_retains_mutable_downloads(body):
    assert len(supply(body)) == 1


CUSTOM = """import { execFileSync } from 'child_process';
export type Exec = (cmd: string, args: string[]) => string;
function run(exec: Exec) {
%s
}
"""


@pytest.mark.parametrize("call", [
    "return exec('docker', ['ps']);",
    "return exec('docker', [\n    'ps'\n  ]);",
    "return exec(\n    'docker',\n    ['ps']\n  );",
])
def test_skill_script_custom_argument_list_callback(call):
    findings, _ = analyze_js_script(CUSTOM % call, "skills/demo/scripts/run.ts")
    assert not any("child_process exec/execSync" in f.message for f in findings)


def test_skill_script_exported_function_with_callback():
    source = (
        "import { execFileSync } from 'child_process';\n"
        "export function run(exec: Exec) {\n"
        "  return exec('docker', ['ps']);\n"
        "}\n"
    )
    findings, _ = analyze_js_script(source, "skills/demo/scripts/run.ts")
    assert not any("child_process exec/execSync" in f.message for f in findings)


@pytest.mark.parametrize("prefix,call", [
    ("import { exec } from 'child_process';", "exec('docker ps');"),
    ("import { exec } from 'child_process';", "exec('docker ps', ['option']);"),
    ("import { exec as runShell, execFileSync } from 'node:child_process';", "exec('docker', ['ps']);"),
    ("import * as cp from 'child_process';", "cp.exec('docker ps');"),
    ("const cp = require('child_process');", "exec('docker ps');"),
    ("import { execFileSync } from 'child_process';", "exec('docker ps');"),
    ("import { execFileSync } from 'child_process';\nimport { exec } from './wrapper';", "exec('docker', ['ps']);"),
    ("import { execFileSync } from 'child_process';", "exec('docker', ['ps']); execSync('docker info');"),
])
def test_skill_script_retains_shell_execution(prefix, call):
    source = prefix + "\nfunction run(exec: Exec) {\n" + call + "\n}\n"
    findings, _ = analyze_js_script(source, "skills/demo/scripts/run.ts")
    assert any("child_process exec/execSync" in f.message for f in findings)


def test_skill_capability_message_uses_relative_path(tmp_path):
    skill = tmp_path / "skills" / "demo" / "SKILL.md"
    evidence = skill.parent / "scripts" / "run.py"
    _, findings = synthesize_capability_manifest(
        [CapabilityHit("network", str(evidence), 7, "network")],
        skill_md_path=str(skill),
        skill_md_text="---\nname: demo\ndescription: Demo\ncapabilities: []\n---\n",
    )
    hits = [f for f in findings if f.message.startswith("Undeclared high-risk capability")]
    assert len(hits) == 1
    assert "scripts/run.py:7" in hits[0].message
    assert str(tmp_path) not in hits[0].message
