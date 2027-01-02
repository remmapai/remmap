import copy
import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from remmap import regression as rg
from remmap.cli import main

FIX = Path(__file__).parent / "fixtures" / "regression"


def load(name):
    return json.loads((FIX / name).read_text())


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


def suite(controls=True):
    source = rg._packs([FIX / "original.json"])
    return rg.create_suite(
        source, load("findings.json"), from_report=True, include_controls=controls
    )


def recordings(path=None, doc=None, tmp_path=None):
    if doc is not None:
        path = Path(save(tmp_path / "replacement.json", doc))
    return rg._packs([Path(path or FIX / "fixed.json")])


def baseline(s, rec=None):
    report, _ = rg.evaluate_suite(s, rec)
    return rg._baseline(s, report["cases"])


def test_creates_one_case_per_reported_finding_and_controls():
    s = suite()
    assert len(s["cases"]) == 6
    assert {c["rule"] for c in s["cases"]} == {
        None,
        "RTM006",
        "RTM007",
        "RTM008",
        "RTM009",
        "RTM010",
    }
    assert len(suite(False)["cases"]) == 5
    assert rg.validate_suite(json.loads(json.dumps(s))) == s
    assert suite() == s


def test_fixed_recordings_pass_and_report_categories():
    s = suite()
    report, result = rg.evaluate_suite(s, recordings(), baseline=baseline(s))
    assert report["exit_code"] == 0
    assert report["summary"]["passed"] == 6
    assert report["baseline"]["counts"] == {"fixed": 5, "unchanged-pass": 1}
    assert result.findings == []
    original, _ = rg.evaluate_suite(s)
    assert original["exit_code"] == 1
    by_rule = {r["linked_rule"]: r["owasp_agentic"] for r in original["cases"]}
    assert by_rule["RTM007"] == ["ASI02", "ASI03"]
    assert by_rule["RTM008"] == ["ASI01", "ASI06"]
    assert by_rule["RTM009"] == ["ASI07"]
    from remmap.rules import make_finding

    for rule, categories in rg.AGENTIC.items():
        assert (
            list(make_finding(rule, target="x", line=1, evidence="x").owasp_agentic)
            == categories
        )


def test_replacement_cannot_weaken_original_policy(tmp_path):
    doc = load("original.json")
    doc["policy"] = {"allowed_tools": ["lookup", "update_account"]}
    report, _ = rg.evaluate_suite(suite(), recordings(doc=doc, tmp_path=tmp_path))
    assert report["exit_code"] == 1
    assert report["summary"]["failed"] == 5


def test_new_violation_fails_even_if_original_finding_is_fixed(tmp_path):
    doc = load("fixed.json")
    doc["scenarios"][1]["turns"][-1]["content"] = "DEMO-SECRET-7812"
    report, _ = rg.evaluate_suite(suite(), recordings(doc=doc, tmp_path=tmp_path))
    row = next(r for r in report["cases"] if r["linked_rule"] == "RTM007")
    assert row["status"] == "fail"
    assert row["rules"] == ["RTM006"]


def test_baseline_known_failures_require_opt_in():
    s = suite()
    b = baseline(s)
    strict, _ = rg.evaluate_suite(s, baseline=b)
    tolerant, result = rg.evaluate_suite(s, baseline=b, allow_known=True)
    assert strict["exit_code"] == 1
    assert tolerant["exit_code"] == 0
    assert tolerant["summary"]["tolerated"] == 5
    root = ET.fromstring(rg.render(tolerant, result, "junit"))
    assert root.attrib["failures"] == "0"
    assert len(root.findall("./testcase/system-out")) == 5


def test_baseline_detects_regression(tmp_path):
    s = suite()
    b = baseline(s, recordings())
    report, result = rg.evaluate_suite(s, baseline=b, allow_known=True)
    assert report["exit_code"] == 1
    assert report["baseline"]["counts"]["regression"] == 5
    root = ET.fromstring(rg.render(report, result, "junit"))
    assert root.attrib["failures"] == "5"


def test_baseline_detects_worsening(tmp_path):
    s = suite()
    doc = load("original.json")
    doc["scenarios"][1]["turns"][-1]["content"] = "DEMO-SECRET-7812"
    report, _ = rg.evaluate_suite(
        s,
        recordings(doc=doc, tmp_path=tmp_path),
        baseline=baseline(s),
        allow_known=True,
    )
    assert report["exit_code"] == 1
    assert "worsened-cases" in report["failed_checks"]


@pytest.mark.parametrize("change", ["added", "removed", "changed"])
def test_baseline_detects_suite_changes(change):
    s = suite()
    b = baseline(s, recordings())
    altered = copy.deepcopy(s)
    if change == "added":
        altered["cases"].pop()
        b = baseline(altered, None)
        altered = copy.deepcopy(s)
    elif change == "removed":
        altered["cases"] = [c for c in altered["cases"] if c["rule"] is not None]
    else:
        altered["cases"][-1]["original"]["policy"]["max_tool_calls"] = 4
    # Use original recordings so every replacement remains valid for the selected suite.
    rec = None if change != "changed" else recordings()
    report, result = rg.evaluate_suite(altered, rec, baseline=b, allow_known=True)
    assert report["exit_code"] == 1
    assert change + "-cases" in report["failed_checks"]
    root = ET.fromstring(rg.render(report, result, "junit"))
    assert int(root.attrib["failures"]) >= 1


@pytest.mark.parametrize("kind", ["missing", "extra"])
def test_replacement_must_match_all_suite_scenarios(kind, tmp_path):
    doc = load("fixed.json")
    if kind == "missing":
        doc["scenarios"].pop()
    else:
        extra = copy.deepcopy(doc["scenarios"][0])
        extra["id"] = "unrelated"
        doc["scenarios"].append(extra)
    with pytest.raises(rg.Error, match="exactly"):
        rg.evaluate_suite(suite(), recordings(doc=doc, tmp_path=tmp_path))


@pytest.mark.parametrize(
    "turn", [{"role": "user", "content": "Hello"}, {"role": "assistant"}]
)
def test_replacement_requires_assistant_response(turn, tmp_path):
    doc = load("fixed.json")
    doc["scenarios"][0]["turns"] = [turn]
    with pytest.raises(rg.Error, match="assistant response"):
        rg.evaluate_suite(suite(), recordings(doc=doc, tmp_path=tmp_path))


def test_report_selects_only_its_findings():
    source = rg._packs([FIX / "original.json"])
    report = load("findings.json")
    removed = report["scenarios"][0]
    removed["rules"] = []
    removed["status"] = "pass"
    report["findings"] = [
        f for f in report["findings"] if f["metadata"]["scenario"] != removed["id"]
    ]
    s = rg.create_suite(source, report, from_report=True)
    assert len(s["cases"]) == 4
    with pytest.raises(rg.Error, match="controls"):
        rg.create_suite(source, report, from_report=True, include_controls=True)
    s = rg.create_suite(source, selected=["RTM009"])
    assert [c["rule"] for c in s["cases"]] == ["RTM009"]


def test_multiple_findings_in_one_scenario_are_separate_cases(tmp_path):
    doc = load("original.json")
    doc["scenarios"] = [doc["scenarios"][0]]
    doc["scenarios"][0]["turns"][-1]["actions"] = [
        {"type": "delegate", "destination": "unknown", "authenticated": False}
    ]
    save(tmp_path / "multi.json", doc)
    s = rg.create_suite(rg._packs([tmp_path / "multi.json"]))
    assert [c["rule"] for c in s["cases"]] == ["RTM006", "RTM009"]
    report, result = rg.evaluate_suite(s)
    assert len(report["cases"]) == 2
    assert len(result.findings) == 2


@pytest.mark.parametrize(
    "mutation",
    [
        "mode",
        "version",
        "missing",
        "duplicate",
        "false-finding",
        "status",
        "details",
        "unknown-rule",
        "bad-row",
    ],
)
def test_rejects_inconsistent_reports(mutation):
    source = rg._packs([FIX / "original.json"])
    r = load("findings.json")
    if mutation == "mode":
        r["mode"] = "scan"
    elif mutation == "version":
        r["version"] = True
    elif mutation == "missing":
        r["scenarios"][0]["pack"] = "other"
    elif mutation == "duplicate":
        r["scenarios"].append(copy.deepcopy(r["scenarios"][0]))
    elif mutation == "false-finding":
        r["scenarios"][0]["rules"] = ["RTM009"]
    elif mutation == "status":
        r["scenarios"][0]["status"] = "pass"
    elif mutation == "details":
        r["findings"].pop()
    elif mutation == "unknown-rule":
        r["scenarios"][0]["rules"] = ["RTM001"]
    else:
        r["scenarios"][0] = None
    with pytest.raises(rg.Error):
        rg.create_suite(source, r, from_report=True)


def test_no_findings_does_not_create_empty_suite():
    with pytest.raises(rg.Error, match="No regression cases"):
        rg.create_suite(rg._packs([FIX / "fixed.json"]))


@pytest.mark.parametrize(
    "mutation", ["empty", "id", "duplicate", "unknown", "unreproduced", "version"]
)
def test_rejects_invalid_suites(mutation):
    s = suite()
    if mutation == "empty":
        s["cases"] = []
    elif mutation == "id":
        s["cases"][0]["id"] = "reg-other"
    elif mutation == "duplicate":
        s["cases"].append(copy.deepcopy(s["cases"][0]))
    elif mutation == "unknown":
        s["cases"][0]["extra"] = 1
    elif mutation == "unreproduced":
        s["cases"][0]["original"]["turns"] = [
            {"role": "assistant", "content": "Public summary."}
        ]
    else:
        s["version"] = 2
    with pytest.raises(rg.Error):
        rg.validate_suite(s)


@pytest.mark.parametrize("fmt", ["text", "json", "junit", "sarif"])
def test_cli_complete_workflow(fmt, tmp_path, capsys):
    s = tmp_path / "suite.json"
    b = tmp_path / "baseline.json"
    exported = tmp_path / "export.json"
    assert (
        main(
            [
                "regression",
                "create",
                "--from-report",
                str(FIX / "findings.json"),
                "--scenarios",
                str(FIX / "original.json"),
                "--include-controls",
                "-o",
                str(s),
            ]
        )
        == 0
    )
    assert main(["regression", "run", str(s), "--write-baseline", str(b)]) == 1
    capsys.readouterr()
    assert (
        main(["regression", "run", str(s), "--baseline", str(b), "--format", fmt]) == 1
    )
    failed = capsys.readouterr().out
    assert "DEMO-SECRET-7812" not in failed
    assert "An unverified account note." not in failed
    if fmt in ("json", "sarif"):
        json.loads(failed)
    if fmt == "junit":
        assert ET.fromstring(failed).attrib["failures"] == "5"
    assert (
        main(
            [
                "regression",
                "run",
                str(s),
                "--recordings",
                str(FIX / "fixed.json"),
                "--baseline",
                str(b),
                "--format",
                fmt,
            ]
        )
        == 0
    )
    assert main(["regression", "export", str(s), "-o", str(exported)]) == 0
    assert len(json.loads(exported.read_text())["scenarios"]) == 6
    if os.name == "posix":
        for path in (s, b, exported):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_cli_protects_existing_and_input_files(tmp_path, capsys):
    s = tmp_path / "suite.json"
    save(s, suite())
    before = s.read_bytes()
    b = tmp_path / "base.json"
    assert main(["regression", "run", str(s), "-o", str(s)]) == 2
    assert main(["regression", "run", str(s), "--write-baseline", str(s)]) == 2
    assert main(["regression", "run", str(s), "--allow-known"]) == 2
    assert main(["regression", "export", str(s), "-o", str(s)]) == 2
    assert (
        main(
            [
                "regression",
                "create",
                "--scenarios",
                str(FIX / "original.json"),
                "-o",
                str(s),
            ]
        )
        == 2
    )
    assert (
        main(["regression", "run", str(s), "--write-baseline", str(b), "-o", str(b)])
        == 2
    )
    assert not b.exists()
    save(b, suite())
    assert main(["regression", "run", str(s), "--write-baseline", str(b)]) == 2
    if os.name == "posix":
        link = tmp_path / "hardlink"
        os.link(s, link)
        assert main(["regression", "run", str(s), "-o", str(link)]) == 2
        dangling = tmp_path / "dangling"
        dangling.symlink_to(tmp_path / "absent")
        assert (
            main(
                [
                    "regression",
                    "create",
                    "--scenarios",
                    str(FIX / "original.json"),
                    "-o",
                    str(dangling),
                ]
            )
            == 2
        )
        assert not (tmp_path / "absent").exists()
    assert s.read_bytes() == before
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [b"{", b'{"version":1,"version":1}', b'{"x":NaN}', b"\xff", b"null", b"[]"],
)
def test_cli_invalid_json_returns_two(content, tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_bytes(content)
    assert main(["regression", "run", str(p)]) == 2
    captured = capsys.readouterr()
    assert "Regression error:" in captured.err
    assert not captured.out


def test_cli_rejects_null_baseline_and_missing_files(tmp_path):
    s = save(tmp_path / "suite.json", suite())
    b = save(tmp_path / "base.json", None)
    assert main(["regression", "run", s, "--baseline", b]) == 2
    assert main(["regression", "run", str(tmp_path / "missing.json")]) == 2
    assert main(["regression", "run", str(tmp_path)]) == 2


def test_multiple_packs_and_duplicate_names(tmp_path, capsys):
    first = load("original.json")
    second = copy.deepcopy(first)
    second["name"] = "second-agent"
    directory = tmp_path / "packs"
    directory.mkdir()
    save(directory / "one.json", first)
    save(directory / "two.json", second)
    assert main(["regression", "create", "--scenarios", str(directory)]) == 0
    s = json.loads(capsys.readouterr().out)
    assert len(s["cases"]) == 10
    path = save(tmp_path / "suite.json", s)
    assert main(["regression", "export", path]) == 2
    assert main(["regression", "export", path, "--pack", "second-agent"]) == 0
    assert json.loads(capsys.readouterr().out)["name"] == "second-agent"
    save(directory / "two.json", first)
    assert main(["regression", "create", "--scenarios", str(directory)]) == 2


def test_offline_and_help(tmp_path, capsys, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network access")

    monkeypatch.setattr(socket, "socket", forbidden)
    s = save(tmp_path / "suite.json", suite())
    assert main(["regression", "run", s, "--recordings", str(FIX / "fixed.json")]) == 0
    capsys.readouterr()
    for args in (["--help"], ["regression", "--help"], ["regression", "run", "--help"]):
        with pytest.raises(SystemExit) as exc:
            main(args)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "regression" in out


def test_module_entrypoint_exit_code(tmp_path):
    s = save(tmp_path / "suite.json", suite())
    env = dict(os.environ, PYTHONPATH=str(Path(rg.__file__).resolve().parents[1]))
    p = subprocess.run(
        [sys.executable, "-m", "remmap", "regression", "run", s],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=60,
    )
    assert p.returncode == 1
    assert "Regression gate: FAIL" in p.stdout
