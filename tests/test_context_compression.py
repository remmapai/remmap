import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from remmap.rules import RULES
from remmap.scanners.context_compression import (
    COMPRESSION_RULES,
    is_context_file,
    scan_context_compression,
)
from remmap.scanners.optimization import (
    scan_optimization,
    summarize_optimization_impact,
)
from remmap.scanners.optimize import scan_optimize

FIXTURES = Path(__file__).parent / "fixtures" / "context_compression"
A = "Always validate every uploaded document before processing its contents."
B = "Never include private customer information in a generated summary."
C = "Return the final answer as a concise numbered list of recommendations."
F = chr(96)


def logs(count=12):
    return "\n".join(
        f"2026-12-01T10:00:{i:02d}Z INFO Processed document batch {i} and stored the resulting records"
        for i in range(count)
    )


def relevant(findings):
    return [f for f in findings if f.rule_id in COMPRESSION_RULES]


def run(text, name="AGENTS.md"):
    return scan_context_compression(Path("."), {name: text})


def ids(findings):
    return [f.rule_id for f in relevant(findings)]


def put(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return p


@pytest.mark.parametrize("case", json.loads((FIXTURES / "cases.json").read_text()), ids=lambda c: c["name"])
def test_fixture_cases(tmp_path, case):
    for name, content in case["documents"].items():
        put(tmp_path, name, content)
    found = relevant(scan_optimization(tmp_path).findings)
    assert sorted(f.rule_id for f in found) == sorted(case["expected"])
    assert [f.to_dict() for f in found] == [
        f.to_dict() for f in relevant(scan_optimization(tmp_path).findings)
    ]
    for f in found:
        assert f.severity.value == "info"
        assert f.metadata["estimated_tokens_saved"] > 0
        assert f.metadata["estimated_characters_saved"] > 0
        assert f.metadata["optimization_category"] == "context-compression"
        assert f.scanner == "optimization"
    for name, content in case["documents"].items():
        assert (tmp_path / name).read_bytes().decode("utf-8") == content


@pytest.mark.parametrize(
    "name",
    [
        "AGENTS.md", "CLAUDE.md", "GEMINI.md", "skills/review/SKILL.md",
        ".cursorrules", ".github/copilot-instructions.md", "system_prompt.txt",
        "prompts/review.md", "review.prompt.md", ".cursor/rules/review.mdc",
        "python.instructions.md",
    ],
)
def test_supported_prompt_files(tmp_path, name):
    p = put(tmp_path, name, A + "\n\n" + A + "\n")
    assert is_context_file(name)
    assert ids(scan_optimization(tmp_path).findings) == ["OPT029"]
    assert ids(scan_optimization(p).findings) == ["OPT029"]


@pytest.mark.parametrize(
    "name",
    ["README.md", "docs/guide.md", "notes.txt", "settings.json", "src/app.py", "copilot-instructions.md"],
)
def test_unrelated_files_are_not_analyzed(tmp_path, name):
    put(tmp_path, name, A + "\n\n" + A + "\n\n" + logs() + "\n")
    assert not relevant(scan_optimization(tmp_path).findings)


DUPLICATE = A + "\n\n" + A + "\n"


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(A + "\n\n" + A.replace("Always", "Never") + "\n", id="different-meaning"),
        pytest.param("# First\n" + A + "\n\n# Second\n" + A + "\n", id="different-sections"),
        pytest.param("# Examples\n" + DUPLICATE, id="examples"),
        pytest.param(F * 3 + "text\n" + DUPLICATE + F * 3 + "\n", id="backtick-fence"),
        pytest.param("~~~text\n" + DUPLICATE + "~~~\n", id="tilde-fence"),
        pytest.param(F * 4 + "text\n" + F * 3 + "\n" + DUPLICATE + F * 4 + "\n", id="shorter-fence"),
        pytest.param("~~~text\n" + DUPLICATE, id="unclosed-fence"),
        pytest.param("    " + A + "\n\n    " + A + "\n", id="indented-code"),
        pytest.param("> " + A + "\n\n> " + A + "\n", id="quotes"),
        pytest.param("<!--\n" + DUPLICATE + "-->\n", id="html-comment"),
        pytest.param("---\n" + DUPLICATE + "---\n", id="frontmatter"),
        pytest.param("1. " + A + "\n2. " + A + "\n", id="ordered-steps"),
        pytest.param("- " + A + "\n    - Apply the first exception.\n- " + A + "\n    - Apply the second exception.\n", id="nested-items"),
        pytest.param("Keep it short.\n\nKeep it short.\n", id="short-emphasis"),
        pytest.param(
            "Use the setting " + F + "Mode" + F + " when starting the document processing service.\n\n"
            "Use the setting " + F + "mode" + F + " when starting the document processing service.\n",
            id="case-sensitive-inline-code",
        ),
        pytest.param(
            ("The uploaded document was processed by the previous service.\n\n") * 2,
            id="non-directive-prose",
        ),
    ],
)
def test_duplicate_precision(text):
    assert "OPT029" not in ids(run(text))


def test_duplicate_estimates_and_private_evidence():
    findings = run("# Instructions\n- " + A + "\n- " + B + "\n- " + A.upper() + "\n")
    assert ids(findings) == ["OPT029"]
    f = findings[0]
    assert f.line == 4
    assert f.metadata["locations"] == [4]
    assert f.metadata["first_occurrence_lines"] == [2]
    assert f.metadata["estimated_characters_saved"] == len("- " + A) + 1
    assert A not in json.dumps(f.to_dict())
    assert A.upper() not in json.dumps(f.to_dict())


def test_repeated_decorative_boilerplate():
    assert ids(run(("=" * 30 + "\nA section of descriptive material.\n\n") * 3)) == ["OPT029"]
    assert ids(run(("=" * 30 + "\nA section of descriptive material.\n\n") * 2)) == []
    assert ids(run(("-" * 30 + "\n\nA section of descriptive material.\n\n") * 3)) == []


@pytest.mark.parametrize(
    "wrapper",
    ["{}", F * 3 + "log\n{}\n" + F * 3, "~~~\n{}\n~~~"],
)
def test_log_savings_preserve_diagnostics(wrapper):
    entries = logs().splitlines()
    entries[5] = "2026-12-01T10:00:05Z ERROR Document processing failed for the current batch"
    entries[6] = "[WARN] Retrying document processing for the current batch"
    findings = run(wrapper.format("\n".join(entries)))
    assert ids(findings) == ["OPT030"]
    f = findings[0]
    assert f.metadata["routine_log_lines"] == 8
    assert f.metadata["estimated_characters_saved"] < sum(len(x) + 1 for x in entries)
    assert "Document processing" not in json.dumps(f.to_dict())


@pytest.mark.parametrize(
    "text",
    [
        logs(7),
        F * 3 + "python\n" + logs() + "\n" + F * 3,
        "# Examples\n" + logs(),
        "# Task\nCount every log entry and report the total.\n\n" + logs(),
        "\n".join(f"ERROR Processing failed for document number {i} in this batch" for i in range(12)),
        "\n".join(f"2026-12-01T10:00:{i:02d}Z The meeting started in room {i}" for i in range(12)),
        "\n".join(f"Information about document number {i} is available below" for i in range(12)),
        F * 3 + "logs\n" + logs(45) + "\n" + F * 3,
        "\n".join("[INFO] ok" for _ in range(8)),
    ],
)
def test_log_precision(text):
    assert "OPT030" not in ids(run(text))


def test_large_fenced_logs_keep_existing_rule(tmp_path):
    put(tmp_path, "AGENTS.md", F * 3 + "logs\n" + logs(45) + "\n" + F * 3 + "\n")
    findings = scan_optimization(tmp_path).findings
    assert "OPT007" in {f.rule_id for f in findings}
    assert "OPT030" not in ids(findings)


def test_whitespace_exact_estimate():
    text = "Read the document." + " " * 29 + "Then summarize it.\n" + "\n" * 10 + "Provide your answer.\n"
    findings = run(text)
    assert ids(findings) == ["OPT031"]
    md = findings[0].metadata
    assert md["excess_horizontal_characters"] == 28
    assert md["excess_blank_lines"] == 9
    assert md["estimated_characters_saved"] == 37
    assert md["estimated_tokens_saved"] == 12


@pytest.mark.parametrize(
    "text",
    [
        "Read the document.\n\nProvide your answer.\n\n\nUse plain language.\n",
        "Read the document.  \nProvide your answer.\n",
        F * 3 + "python\ndef run():\n" + " " * 60 + "\n" + F * 3 + "\n",
        "    " + " " * 80 + "indented code text\n",
        "| Column A" + " " * 80 + "| Column B |\n",
        "Preserve whitespace when reproducing the following text.\n\nRead" + " " * 80 + "this.\n",
        "Use " + F + "code" + " " * 80 + "inside" + F + " as the literal value.\n",
        "---\ndescription: Read" + " " * 80 + "this\n---\n",
        "# Examples\n" + "Read" + " " * 80 + "this.\n",
    ],
)
def test_whitespace_precision(text):
    assert "OPT031" not in ids(run(text))


def test_cross_file_coloaded_and_conditional(tmp_path):
    put(tmp_path, "AGENTS.md", "# Instructions\n" + A + "\n")
    put(tmp_path, "CLAUDE.md", "# Project\n@AGENTS.md\n\n" + A + "\n")
    put(tmp_path, "skills/review/SKILL.md", B + "\n")
    put(tmp_path, "prompts/summary.md", B + "\n")
    findings = relevant(scan_optimization(tmp_path).findings)
    by_target = {f.target: f for f in findings}
    assert set(by_target) == {"CLAUDE.md", "skills/review/SKILL.md"}
    direct = by_target["CLAUDE.md"]
    conditional = by_target["skills/review/SKILL.md"]
    assert direct.rule_id == conditional.rule_id == "OPT032"
    assert direct.metadata["co_loaded"] is True
    assert direct.metadata["estimated_tokens_saved_per_turn"] > 0
    assert conditional.metadata["co_loaded"] is False
    assert conditional.metadata["estimated_tokens_saved_per_turn"] == 0
    assert conditional.metadata["estimated_conditional_tokens_saved"] > 0
    summary = summarize_optimization_impact(findings)
    assert summary["estimated_tokens_saved_per_turn"] == direct.metadata["estimated_tokens_saved"]
    assert summary["estimated_conditional_tokens_saved"] == conditional.metadata["estimated_tokens_saved"]


def test_cross_file_does_not_repeat_long_paragraph_rule(tmp_path):
    paragraph = (
        "Always validate every uploaded document before processing its contents, "
        "and check the document format, verify the file size, reject unsupported "
        "content, and report any problem to the person who uploaded the document."
    )
    assert len(paragraph) > 200
    block = "\n".join("- " + s for s in (A, B, C))
    assert len(block) > 200
    for content in (paragraph, block):
        for name in ("AGENTS.md", "CLAUDE.md"):
            put(tmp_path, name, content + "\n")
        findings = scan_optimization(tmp_path).findings
        assert "OPT006" in {f.rule_id for f in findings}
        assert not relevant(findings)


@pytest.mark.parametrize(
    "other",
    [
        "# Examples\n" + A + "\n",
        "# Before deployment\n" + A + "\n",
        A.replace("Always", "Never") + "\n",
        F * 3 + "\n" + A + "\n" + F * 3 + "\n",
    ],
)
def test_cross_file_precision(tmp_path, other):
    put(tmp_path, "AGENTS.md", A + "\n")
    put(tmp_path, "CLAUDE.md", other)
    assert not relevant(scan_optimization(tmp_path).findings)


@pytest.mark.parametrize("first", ["AGENTS.md", "plugins/claude/AGENTS.md"])
def test_separate_distribution_bundles(tmp_path, first):
    put(tmp_path, first, A + "\n")
    put(tmp_path, "plugins/codex/AGENTS.md", A + "\n")
    assert not relevant(scan_optimization(tmp_path).findings)


def test_no_double_counting_of_removed_duplicate(tmp_path):
    padded = A.replace("every uploaded", "every" + " " * 80 + "uploaded")
    put(tmp_path, "AGENTS.md", A + "\n\n" + padded + "\n")
    put(tmp_path, "nested/AGENTS.md", A + "\n\n" + A + "\n")
    findings = relevant(scan_optimization(tmp_path).findings)
    assert sorted((f.target, f.rule_id) for f in findings) == [
        ("AGENTS.md", "OPT029"),
        ("nested/AGENTS.md", "OPT029"),
        ("nested/AGENTS.md", "OPT032"),
    ]
    cross = next(f for f in findings if f.rule_id == "OPT032")
    assert cross.metadata["locations"] == [1]


def test_directory_scan_skips_nonproduction_and_symlinks(tmp_path):
    content = DUPLICATE
    example = put(tmp_path, "examples/AGENTS.md", content)
    put(tmp_path, "tests/AGENTS.md", content)
    outside = put(tmp_path, "outside.txt", content)
    try:
        (tmp_path / "CLAUDE.md").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert not relevant(scan_optimization(tmp_path).findings)
    assert ids(scan_optimization(example).findings) == ["OPT029"]


def test_crlf_and_empty_input():
    assert run("") == []
    assert [f.to_dict() for f in run(DUPLICATE)] == [
        f.to_dict() for f in run(DUPLICATE.replace("\n", "\r\n"))
    ]


def test_module_and_optimize_integration(tmp_path):
    from remmap.modules import MODULES

    for rule in COMPRESSION_RULES:
        assert RULES[rule].scanner in MODULES["optimization"].scanners
        assert RULES[rule].scanner not in MODULES["ai-security"].scanners
    put(tmp_path, "AGENTS.md", DUPLICATE)
    assert ids(scan_optimize(tmp_path).findings) == ["OPT029"]


def test_cli_json_and_disable_rule(tmp_path):
    put(tmp_path, "AGENTS.md", DUPLICATE + "\n" + logs() + "\n")
    env = dict(os.environ, REMMAP_TELEMETRY="0", DO_NOT_TRACK="1")
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    command = [
        sys.executable, "-m", "remmap", "optimize", str(tmp_path),
        "--format", "json", "--no-config", "--offline",
    ]
    first = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, check=False)
    assert first.returncode == 0, first.stderr
    assert sorted(f["rule_id"] for f in json.loads(first.stdout)["findings"] if f["rule_id"] in COMPRESSION_RULES) == [
        "OPT029", "OPT030",
    ]
    second = subprocess.run(
        command + ["--ignore-rule", "OPT029"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, check=False,
    )
    assert second.returncode == 0, second.stderr
    assert [f["rule_id"] for f in json.loads(second.stdout)["findings"] if f["rule_id"] in COMPRESSION_RULES] == [
        "OPT030",
    ]


@pytest.mark.parametrize("directory", ["bench", "benchmark", "Benchmarks"])
def test_benchmark_snapshots_excluded_from_cross_file_duplicates(tmp_path, directory):
    documents = {
        f"{directory}/draft/prompt.md": B + "\n",
        f"{directory}/final/prompt.md": B + "\n",
        "prompts/a.md": B + "\n",
        "prompts/b.md": B + "\n",
    }
    found = scan_context_compression(tmp_path, documents, detailed_conditional=True)
    cross = [f for f in found if f.rule_id == "OPT032"]
    assert [f.target for f in cross] == ["prompts/b.md"]
    assert cross[0].metadata["duplicated_from"] == ["prompts/a.md"]

    del documents["prompts/b.md"]
    found = scan_context_compression(tmp_path, documents, detailed_conditional=True)
    assert not [f for f in found if f.rule_id == "OPT032"]

    explicit = scan_context_compression(
        tmp_path, documents, detailed_conditional=True, directory_scan=False
    )
    assert [f for f in explicit if f.rule_id == "OPT032"]


def test_similarly_named_directories_keep_cross_file_duplicates(tmp_path):
    documents = {
        "benchmarking/prompt.md": B + "\n",
        "prompt-benchmark/prompt.md": B + "\n",
        "prompts/prompt.md": B + "\n",
    }
    found = scan_context_compression(tmp_path, documents, detailed_conditional=True)
    assert len([f for f in found if f.rule_id == "OPT032"]) == 2
