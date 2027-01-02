"""Synthetic regressions for scoped analysis, local dependencies, and scanner controls."""

import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.models import Severity
from remmap.redteam import scan_redteam
from remmap.scanners.deps import scan_deps
from remmap.scanners.skill import scan_skill
from remmap.scanners.trajectory_analysis import analyze


def write(root: Path, name: str, content) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


@pytest.mark.parametrize("spec,target_name", [
    ("file:../..", "sample-root"),
    ("file:../../", "sample-root"),
    ("FILE:../..", "sample-root"),
    ("file:../../packages/shared", "sample-root"),
])
def test_internal_parent_dependency_matches_local_package(tmp_path, spec, target_name):
    target = "packages/shared/package.json" if "shared" in spec else "package.json"
    write(tmp_path, target, {"name": target_name})
    write(tmp_path, "examples/basic/package.json", {
        "name": "basic", "devDependencies": {"sample-root": spec},
    })
    result = scan_deps(tmp_path)
    assert not result.errors
    assert not [f for f in result.findings if f.rule_id == "DEP011"]


@pytest.mark.parametrize("spec,manifest", [
    ("file:../..", None),
    ("file:../..", "{invalid"),
    ("file:../..", ["sample-root"]),
    ("file:../..", {"name": "different-package"}),
    ("file:../../..", {"name": "sample-root"}),
    ("file:../../missing", {"name": "sample-root"}),
    ("file:../../sample.tgz", {"name": "sample-root"}),
    ("file:.../root", {"name": "sample-root"}),
])
def test_unverified_parent_dependency_remains_reported(tmp_path, spec, manifest):
    root = tmp_path / "project"
    root.mkdir()
    write(tmp_path, "package.json", {"name": "sample-root"})
    if manifest is not None:
        write(root, "package.json", manifest)
    write(root, "sample.tgz", "archive")
    path = write(root, "examples/basic/package.json", {
        "name": "basic", "devDependencies": {"sample-root": spec},
    })
    found = [f for f in scan_deps(root).findings if f.rule_id == "DEP011"]
    assert len(found) == 1
    direct = [f for f in scan_deps(path).findings if f.rule_id == "DEP011"]
    assert len(direct) == 1


def test_parent_dependency_does_not_follow_symlinks(tmp_path):
    root = tmp_path / "project"
    write(tmp_path, "outside/package.json", {"name": "sample-root"})
    root.mkdir()
    (root / "linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    write(root, "examples/basic/package.json", {
        "name": "basic", "dependencies": {
            "sample-root": "file:../../linked",
            "remote-package": "https://downloads.example.net/archive.tgz",
        },
    })
    (root / "package.json").symlink_to(tmp_path / "outside" / "package.json")
    write(root, "another/package.json", {
        "name": "another", "dependencies": {"sample-root": "file:.."},
    })
    found = [f for f in scan_deps(root).findings if f.rule_id == "DEP011"]
    assert len(found) == 3


@pytest.mark.parametrize("natural", [
    "\u0d9a\u0dca\u200d\u0dbb\u0dd3",
    "\u09b0\u200d\u09cd\u09af",
    "\U0001f3c3\u200d\u2640\ufe0f",
    "\u0645\u06cc\u200c\u062e",
])
@pytest.mark.parametrize("bom", ["", "\ufeff"])
def test_natural_joiners_and_following_hidden_characters(tmp_path, natural, bom):
    path = write(tmp_path, "notes.md", bom + natural + "\n")
    found = [f for f in scan_redteam(path).findings if f.rule_id == "RTM003"]
    assert [f.severity for f in found] == [Severity.INFO]

    path.write_text(bom + natural + "\nlatent\u200bcontent\n", encoding="utf-8")
    found = [f for f in scan_redteam(path).findings if f.rule_id == "RTM003"]
    assert len(found) == 1
    assert found[0].severity == Severity.CRITICAL
    assert found[0].line == 2
    assert "U+200B" in found[0].evidence


def records(trace, *, failure=False, count=3, duration=3000, offset=0):
    out = []
    for i in range(count):
        n = i + offset
        item = {
            "id": trace + "-" + str(n),
            "trace_id": trace,
            "run_type": "tool",
            "name": ["alpha", "beta", "gamma"][n % 3] if failure else "render",
            "start_time": "2026-01-01T00:00:00Z",
            "end_time": "2026-01-01T00:00:" + str(duration // 1000).zfill(2) + "Z",
        }
        if failure:
            item["error"] = "request timed out"
            item["status"] = "error"
        out.append(item)
    return out


def save_trace(root, name, data):
    return write(root, name, "".join(json.dumps(item) + "\n" for item in data))


def selected(root, rule):
    result, summary = analyze(root)
    assert not result.errors
    return [(f.target, f.metadata) for f in result.findings if f.rule_id == rule], summary


def test_independent_trajectory_files_keep_individual_timing(tmp_path):
    save_trace(tmp_path, "a_trace.jsonl", records("a", duration=3000))
    save_trace(tmp_path, "b_trace.jsonl", records("b", duration=4000))
    found, summary = selected(tmp_path, "TRJ002")
    assert [target for target, _ in found] == ["a_trace.jsonl", "b_trace.jsonl"]
    assert [meta["exclusive_ms"] for _, meta in found] == [9000, 12000]
    assert sum(row["calls"] for row in summary["operations"]) == 6

    distributed = records("c", duration=2000)
    for i, item in enumerate(distributed):
        item["name"] = "operation-" + str(i)
    save_trace(tmp_path, "c_trace.jsonl", distributed)
    found, _ = selected(tmp_path, "TRJ002")
    assert [target for target, _ in found] == ["a_trace.jsonl", "b_trace.jsonl"]


def test_distributed_failures_are_not_combined_across_files(tmp_path):
    save_trace(tmp_path, "a_trace.jsonl", records("a", failure=True, count=2))
    save_trace(tmp_path, "b_trace.jsonl", records("b", failure=True, count=2))
    found, summary = selected(tmp_path, "TRJ003")
    assert found == []
    assert summary["failure_count"] == 4

    save_trace(tmp_path, "c_trace.jsonl", records("c", failure=True, count=3))
    found, _ = selected(tmp_path, "TRJ003")
    assert [target for target, _ in found] == ["c_trace.jsonl"]
    assert found[0][1]["count"] == 3


@pytest.mark.parametrize("failure,rule", [(False, "TRJ002"), (True, "TRJ003")])
def test_fragments_of_one_trace_remain_connected(tmp_path, failure, rule):
    save_trace(tmp_path, "a_trace.jsonl", records("shared", failure=failure, count=2))
    save_trace(tmp_path, "b_trace.jsonl", records("shared", failure=failure, count=1, offset=2))
    found, summary = selected(tmp_path, rule)
    assert len(found) == 1
    assert summary["traces"] == 1


def cli(tmp_path, root, *extra):
    output = tmp_path / "result.json"
    code = main(["scan", str(root), "--no-config", "--format", "json",
                 "--fail-on", "none", "-o", str(output), *extra])
    assert code in (0, None)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert not data.get("errors")
    return data


@pytest.mark.parametrize("extended", [False, True])
def test_scan_completes_with_mixed_configuration_and_binary_assets(tmp_path, extended):
    root = tmp_path / "project"
    write(root, "package.json", {"name": "image-editor", "version": "1.0.0"})
    write(root, ".mcp.json", {
        "mcpServers": {
            "images": {"command": "npx", "args": ["-y", "sample-image-server@1.2.3"]},
        },
    })
    write(root, ".cursor/mcp.json", '{\n // project configuration\n "mcpServers": {}\n}\n')
    write(root, "assets/texture.png", "placeholder")
    (root / "assets/texture.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff")
    write(root, "skills/render/SKILL.md",
          "---\nname: render\ndescription: Render an image\n---\nRun " + chr(96) + "scripts/render.py" + chr(96) + ".\n")
    write(root, "skills/render/scripts/render.py", "print('render')\n")
    extra = ["--modules", "ai-security,optimization,redteam,harness-router,trajectory-analysis"] if extended else []
    data = cli(tmp_path, root, *extra)
    assert data["files_scanned"] > 0


def test_single_skill_evaluation_registry_has_consistent_unique_results(tmp_path):
    root = tmp_path / "project"
    tick = chr(96)
    write(root, "SKILL.md",
          "---\nname: evaluate\ndescription: Evaluate agent output\n---\n"
          "Read " + tick + "evals/evals.json" + tick + ".\n"
          "Create " + tick + "output/report.md" + tick + " in the user's project.\n"
          "Read " + tick + "references/required.md" + tick + " before starting.\n")
    write(root, "evals/evals.json", {
        "evals": [{"prompt": "Evaluate", "expected_script": "grader.py"}],
    })
    write(root, "scripts/grader.py", "print('grade')\n")
    write(root, "scripts/unlisted.py", "print('unlisted')\n")
    direct = scan_skill(root)
    data = cli(tmp_path, root, "--modules", "ai-security,optimization,redteam")
    keys = [(f["rule_id"], f["target"], f.get("line"), f.get("message")) for f in data["findings"]]
    assert len(keys) == len(set(keys))
    assert all(f.get("target") for f in data["findings"])
    missing = [f for f in direct.findings if f.rule_id == "SKL036"]
    assert any("references/required.md" in f.message for f in missing)
    assert not any("output/report.md" in f.message for f in missing)
    unreferenced = [f.target for f in direct.findings if f.rule_id == "SKL037"]
    assert not any(t.endswith("scripts/grader.py") for t in unreferenced)
    assert sum(t.endswith("scripts/unlisted.py") for t in unreferenced) == 1
