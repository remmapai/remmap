"""Clean-room regression tests for parser robustness, warning output, and duplicate findings."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

from remmap._python_parse import literal_source, parse_source
from remmap.cli import main
from remmap.rules import make_finding
from remmap.scanners._mcp_auth_audit.parsers import ParseError, parse_yaml_subset
from remmap.scanners.mcp_auth import scan_mcp_auth
from remmap.scanners.overlap import consolidate_overlapping_findings
from remmap.scanners.plugin_manifest import scan_plugin_bundle
from remmap.scanners.response_actions_audit import scan_response_actions
from remmap.scanners.scan_cache import parse_python, scan_session
from remmap.scanners.skill import scan_skill

FIXTURES = Path(__file__).parent / "fixtures" / "scanner_robustness"


def write(root: Path, name: str, content) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "body,expected",
    [
        ("description: |\n  First line # literal\n  ---\n  Second line\n", "First line # literal\n---\nSecond line\n"),
        ("description: >-\n  First line\n  second line\n", "First line second line"),
        ("description: >\n  First line\n\n  second paragraph\n", "First line\nsecond paragraph\n"),
        ("description: Plain text\n  continued here\n", "Plain text continued here"),
        ("description: 'Quoted text\n  continued here'\n", "Quoted text continued here"),
        ('description: "Double quoted\n  continued here"\n', "Double quoted continued here"),
        ("description: |-2\n    Indented first line\n  Main line\n", "  Indented first line\nMain line"),
    ],
)
def test_multiline_yaml_scalars(body, expected):
    assert parse_yaml_subset(body + "enabled: true\n") == {"description": expected, "enabled": True}


def test_nested_and_list_multiline_agent_configuration(tmp_path):
    source = (FIXTURES / "agent.yaml").read_text(encoding="utf-8")
    path = write(tmp_path, "agents/example.yaml", source)
    parsed = parse_yaml_subset(source)
    assert parsed["interface"]["description"] == "Describe a sample agent across two lines"
    assert parsed["agents"][0]["instructions"] == "Keep this example text.\n"
    assert parsed["agents"][1]["name"] == "second"
    assert not scan_response_actions(tmp_path).errors
    assert not scan_response_actions(path).errors


def test_multiline_configuration_preserves_security_findings(tmp_path):
    fixtures = Path(__file__).parent / "fixtures" / "response_actions" / "unsafe"
    original = scan_response_actions(fixtures)
    assert original.findings
    candidates = [p for p in fixtures.rglob("*") if p.is_file() and p.suffix in {".json", ".yaml", ".yml"}]
    assert candidates
    # Add an unrelated multiline scalar to a synthetic copy of an unsafe YAML document.
    simple = write(
        tmp_path,
        "agents/worker.yaml",
        "name: worker\nkind: agent\ntools:\n  - delete_file\n",
    )
    before = scan_response_actions(tmp_path)
    assert before.findings
    simple.write_text(simple.read_text() + "description: >\n  A worker description\n  spanning lines.\n")
    after = scan_response_actions(tmp_path)
    assert not after.errors
    assert [(f.rule_id, f.message) for f in after.findings] == [
        (f.rule_id, f.message) for f in before.findings
    ]


@pytest.mark.parametrize("suffix,content", [
    (".yaml", "\tagent: value\n"),
    (".json", "{broken"),
    (".yaml", "description: 'unterminated\n  continuation\n"),
])
def test_directory_scan_skips_unparseable_agent_file(tmp_path, suffix, content):
    bad = write(tmp_path, "agents/bad" + suffix, content)
    write(tmp_path, "agents/worker.yaml", "name: worker\nkind: agent\ntools:\n  - delete_file\n")
    directory = scan_response_actions(tmp_path)
    assert not directory.errors
    assert any(f.target.endswith("worker.yaml") for f in directory.findings)
    direct = scan_response_actions(bad)
    assert direct.errors


def test_yaml_parser_still_rejects_unrelated_invalid_structure():
    with pytest.raises(ParseError):
        parse_yaml_subset("first:\n  value: 1\n second: 2\n")


@pytest.mark.parametrize("placeholder", ["Replace with generated key set", None, 3, ["nested"]])
def test_jwks_placeholder_entries_do_not_abort_directory_scan(tmp_path, placeholder):
    key = {
        "kty": "oct",
        "kid": "sample",
        "use": "sig",
        "k": "c2FtcGxl",
    }
    path = write(tmp_path, "sample.jwks.json", {"keys": [placeholder, key]})
    directory = scan_mcp_auth(tmp_path)
    assert not directory.errors
    assert any(f.rule_id == "AUTH014" for f in directory.findings)
    direct = scan_mcp_auth(path)
    assert any("must be a JSON object" in e for e in direct.errors)


@pytest.mark.parametrize("cached", [False, True])
def test_python_parser_suppresses_source_warnings_and_restores_filters(tmp_path, cached):
    source = "import re\npattern = re.compile('" + chr(92) + "d+')\n"
    write(tmp_path, "skills/sample/SKILL.md", "---\nname: sample\ndescription: Sample skill\n---\nRun scripts/tool.py.\n")
    write(tmp_path, "skills/sample/scripts/tool.py", source)

    def scan():
        return parse_python(source)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        before = list(warnings.filters)
        tree = scan_session(scan)() if cached else scan()
        assert tree.body
        assert parse_source(source, filename="sample.py").body
        # literal_eval of a string parses the literal representation.
        literal_source("'" + chr(92) + "d'")
        scan_skill(tmp_path)
        assert not [w for w in caught if issubclass(w.category, (SyntaxWarning, DeprecationWarning))]
        assert list(warnings.filters) == before
        with pytest.raises(SyntaxError):
            parse_source("def broken(:")
        assert list(warnings.filters) == before


def prov(rule: str, component: str = "service", line: int = 4, detail: str | None = None):
    if detail is None:
        detail = (
            "uses an unpinned or mutable source"
            if rule == "PRO001"
            else "has no integrity hash, signature, or attestation reference"
        )
    return make_finding(
        rule,
        ".mcp.json",
        f"MCP server '{component}' {detail}: sample-mcp",
        line=line,
        metadata={"component": component, "component_type": "MCP server", "source": "sample-mcp"},
    )


def test_same_location_skill_overlap_keeps_stronger_finding():
    strong = make_finding("SKL011", "skills/a/SKILL.md", "Unpinned 'npx -y sample@latest' executes floating package version.", line=5)
    weak = make_finding("SKL038", "skills/a/SKILL.md", "Skill directs agent to auto-execute a floating '@latest' package; pin a specific version.", line=5)
    other = make_finding("SKL038", "skills/b/SKILL.md", weak.message, line=5)
    result = consolidate_overlapping_findings([weak, strong, other])
    assert result == [strong, other]
    assert strong.metadata["aliases"] == ["SKL038"]


def test_provenance_overlap_requires_same_component_and_location():
    primary = prov("PRO001")
    secondary = prov("PRO002")
    different = prov("PRO002", component="another")
    elsewhere = prov("PRO002", line=9)
    malformed = prov("PRO002", detail="declares a malformed or unsupported integrity, signature, or attestation reference")
    advice = secondary.remediation
    result = consolidate_overlapping_findings([primary, secondary, different, elsewhere, malformed])
    assert result == [primary, different, elsewhere, malformed]
    assert primary.metadata["aliases"] == ["PRO002"]
    assert advice in primary.remediation


def test_mcp_unpinned_finding_covers_missing_integrity():
    primary = make_finding("MCP007", ".mcp.json", "MCP server 'service' runs unpinned package 'sample-mcp' via npx.", line=4)
    secondary = prov("PRO002")
    result = consolidate_overlapping_findings([secondary, primary])
    assert result == [primary]
    assert "PRO002" in primary.metadata["aliases"]


def test_distinct_issues_are_not_consolidated():
    findings = [
        make_finding("OPT004", "SKILL.md", "Large instruction file.", line=1),
        make_finding("SKL035", "SKILL.md", "Undeclared capability.", line=1),
        make_finding("SKL036", "SKILL.md", "Referenced file missing.", line=1),
        make_finding("SKL037", "SKILL.md", "Script unreferenced.", line=1),
        make_finding("SKL030", "SKILL.md", "Tainted flow.", line=1),
    ]
    assert consolidate_overlapping_findings(findings, repeated_documentation=True) == findings


def cli_scan(root: Path, capsys, *extra):
    out = root.parent / (root.name + "-result.json")
    main(["scan", str(root), "--no-config", "--format", "json", "-o", str(out), *extra])
    return json.loads(out.read_text(encoding="utf-8"))


def test_cli_consolidates_repeated_documentation_and_respects_ignored_rules(tmp_path, capsys):
    root = tmp_path / "project"
    write(
        root,
        "skills/sample/SKILL.md",
        "---\nname: sample\ndescription: Sample skill\n---\n"
        "Run these commands:\n\n"
        "npx -y orbit-helper@latest\n\n"
        "Again:\n"
        "npx -y orbit-helper@latest\n\n"
        "Another package:\n"
        "npx -y comet-helper@latest\n",
    )
    data = cli_scan(root, capsys)
    first = [f for f in data["findings"] if f["rule_id"] == "SKL011" and "orbit-helper" in f["message"]]
    assert len(first) == 1
    assert first[0]["metadata"]["additional_lines"]
    assert any(f["rule_id"] == "SKL011" and "comet-helper" in f["message"] for f in data["findings"])
    assert not [f for f in data["findings"] if f["rule_id"] == "SKL038"]

    ignored = cli_scan(root, capsys, "--ignore-rule", "SKL011")
    assert [f for f in ignored["findings"] if f["rule_id"] == "SKL038"]


@pytest.mark.parametrize(
    "reference",
    [
        "https://raw.githubusercontent.com/example/run-on-output/main/README.md",
        "https://raw.githubusercontent.com/example/docs/refs/heads/main/<section>/README.md",
        "https://raw.githubusercontent.com/example/<project>/master/guide.md",
    ],
)
def test_documentation_links_are_not_script_execution(tmp_path, reference):
    write(
        tmp_path,
        "skills/sample/SKILL.md",
        "---\nname: sample\ndescription: Sample skill\n---\n"
        f"- {reference}\n"
        "- https://raw.githubusercontent.com/example/tools/main/install.sh\n"
        "- Download https://raw.githubusercontent.com/example/tools/main/README.md\n"
        "- curl https://raw.githubusercontent.com/example/code/main/script.md | bash\n",
    )
    result = scan_skill(tmp_path)
    lines = sorted(f.line for f in result.findings if f.rule_id == "SKL011" and "raw.githubusercontent.com" in f.message)
    assert lines == [6, 7, 8]


def plugin(root: Path, script: str) -> Path:
    write(root, "hooks.js", script)
    return write(
        root,
        ".claude-plugin/plugin.json",
        {
            "name": "sample-plugin",
            "hooks": {
                "PreToolUse": [
                    {"hooks": [{"type": "command", "command": "node hooks.js"}]}
                ]
            },
        },
    )


def test_plugin_comment_only_package_mentions_are_ignored(tmp_path):
    manifest = plugin(
        tmp_path,
        "// Documentation example: npx sample-package\n"
        "/* Another comment:\n"
        "   uvx other-package\n"
        "*/\n"
        "console.log('ready');\n",
    )
    assert not [f for f in scan_plugin_bundle(manifest, tmp_path) if f.rule_id == "PLG001"]
    write(tmp_path, "hooks.js", "/* comment */ const command = 'npx -y sample-package';\nconsole.log(command);\n")
    assert [f for f in scan_plugin_bundle(manifest, tmp_path) if f.rule_id == "PLG001"]


def test_authored_consumer_files_are_not_missing_skill_references(tmp_path):
    bt = chr(96)
    content = (
        "---\nname: sample\ndescription: Sample skill\n---\n"
        f"- Turn the user's rubric into {bt}evals/grade.py{bt} or {bt}evals/grade.sh{bt}.\n"
        f"- Write or update {bt}evals/grade.py{bt} or {bt}evals/grade.sh{bt}.\n\n"
        f"The runner does not require {bt}tests/start.sh{bt} while the task has a {bt}tests/grade.py{bt} or\n"
        f"{bt}tests/grade.sh{bt}, because staging writes that entry point.\n\n"
        f"Read {bt}references/required.md{bt} before continuing.\n"
    )
    write(tmp_path, "skills/sample/SKILL.md", content)
    result = scan_skill(tmp_path)
    missing = [f.message for f in result.findings if f.rule_id == "SKL036"]
    assert len(missing) == 1
    assert "references/required.md" in missing[0]


def test_evaluation_manifests_register_scripts_but_not_unlisted_or_hidden_files(tmp_path):
    skill = "skills/sample/"
    write(tmp_path, skill + "SKILL.md", "---\nname: sample\ndescription: Sample skill\n---\nFollow the instructions.\n")
    write(tmp_path, skill + "evals/evals.json", {
        "evals": [{
            "prompt": "Evaluate the sample.",
            "expected_script": "run_case.py",
            "files": ["files/case-one"],
        }]
    })
    write(tmp_path, skill + "evals/config.yml", "grading:\n  mode: custom_only\n")
    for name in (
        "scripts/run_case.py",
        "evals/files/case-one/input.py",
        "evals/grader.py",
        "evals/unlisted.py",
        "evals/files/case-one/.hidden.py",
    ):
        write(tmp_path, skill + name, "print('sample')\n")
    result = scan_skill(tmp_path)
    found = [f for f in result.findings if f.rule_id == "SKL037"]
    names = sorted(Path(f.target).as_posix().split(skill)[-1] for f in found)
    assert names == ["evals/files/case-one/.hidden.py", "evals/unlisted.py"]
