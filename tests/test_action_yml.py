"""Regression tests for the root action.yml (GitHub Action metadata).

The Action metadata must be valid YAML, follow the composite-action schema, and
only call remmap subcommands and options that the CLI actually accepts.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"

TOP_LEVEL_KEYS = {"name", "author", "description", "inputs", "outputs", "runs", "branding"}
STEP_KEYS = {
    "id", "if", "name", "uses", "run", "working-directory", "shell", "with", "env",
    "continue-on-error", "timeout-minutes",
}
INPUT_KEYS = {"description", "deprecationMessage", "required", "default"}
BRANDING_COLORS = {"white", "black", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"}
ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


def _load() -> dict:
    data = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    assert isinstance(data, dict), "action.yml must be a YAML mapping"
    return data


def _cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "remmap", *args],
        capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
    )


def _cli_subcommands() -> set[str]:
    proc = _cli("--help")
    assert proc.returncode == 0, proc.stderr
    match = re.search(r"\{([a-z0-9_,-]+)\}", proc.stdout)
    assert match, proc.stdout
    return set(match.group(1).split(","))


def _run_steps(data: dict) -> list[dict]:
    return list(data["runs"]["steps"])


def test_action_yml_parses_as_yaml():
    _load()


def test_action_yml_required_metadata_and_marketplace_branding():
    data = _load()
    assert set(data) <= TOP_LEVEL_KEYS, f"unknown top-level keys: {set(data) - TOP_LEVEL_KEYS}"
    for key in ("name", "description", "runs"):
        assert isinstance(data.get(key), str if key != "runs" else dict) and data[key], f"missing {key}"
    branding = data.get("branding")
    assert isinstance(branding, dict), "Marketplace listing requires branding"
    assert branding.get("icon") and branding.get("color") in BRANDING_COLORS


def test_action_yml_inputs_and_outputs_follow_schema():
    data = _load()
    for name, spec in (data.get("inputs") or {}).items():
        assert ID_RE.match(name), name
        assert isinstance(spec, dict) and set(spec) <= INPUT_KEYS, (name, spec)
        assert spec.get("description"), f"input {name} needs a description"
        if "required" in spec:
            assert isinstance(spec["required"], bool)
    for name, spec in (data.get("outputs") or {}).items():
        assert ID_RE.match(name), name
        assert isinstance(spec, dict) and spec.get("description"), name
        assert spec.get("value"), f"composite output {name} needs a value"


def test_action_yml_composite_steps_follow_schema():
    data = _load()
    runs = data["runs"]
    assert runs.get("using") == "composite"
    steps = runs.get("steps")
    assert isinstance(steps, list) and steps
    ids = set()
    for step in steps:
        assert isinstance(step, dict)
        assert set(step) <= STEP_KEYS, f"unknown step keys: {set(step) - STEP_KEYS}"
        assert ("run" in step) != ("uses" in step), f"step needs exactly one of run/uses: {step}"
        if "run" in step:
            assert step.get("shell"), f"composite run step needs shell: {step.get('name')}"
        if "id" in step:
            assert step["id"] not in ids
            ids.add(step["id"])
    # Every steps.<id> reference must point at a real step id.
    text = ACTION.read_text(encoding="utf-8")
    for ref in re.findall(r"steps\.([A-Za-z0-9_-]+)\.outputs", text):
        assert ref in ids, f"reference to unknown step id {ref}"
    # Every inputs.<name> reference must be declared.
    declared = set(data.get("inputs") or {})
    for ref in re.findall(r"inputs\.([A-Za-z0-9_-]+)", text):
        assert ref in declared, f"reference to undeclared input {ref}"


def test_action_yml_referenced_repo_files_exist():
    text = ACTION.read_text(encoding="utf-8")
    refs = re.findall(r"\$\{GITHUB_ACTION_PATH\}/([^\"'\s]+)", text)
    assert refs, "expected the Action to reference its bundled scripts"
    for ref in refs:
        assert (ROOT / ref).is_file(), f"action.yml references missing file {ref}"


def _invocations(data: dict) -> list[tuple[str | None, list[str]]]:
    """Return (subcommand-or-None, flags) for each `remmap ...` call in run steps."""
    env_inputs = {}
    calls = []
    for step in _run_steps(data):
        script = step.get("run")
        if not script:
            continue
        env_inputs = {k: v for k, v in (step.get("env") or {}).items()}
        joined = script.replace("\\\n", " ")
        for line in joined.splitlines():
            m = re.search(r"(?:^|[;&|(]\s*|\$\(\s*)remmap\s+(.*)$", line.strip())
            if not m:
                continue
            tokens = m.group(1).split()
            args = []
            for tok in tokens:
                if tok in (">", ">>", "||", "&&", "|", "2>") or tok.startswith(">"):
                    break
                args.append(tok.strip('"'))
            sub = args[0] if args else None
            flags = [a.split("=")[0] for a in args if a.startswith("-")]
            # Resolve env indirection such as "$REMMAP_SUBCOMMAND".
            if sub and sub.startswith("$"):
                var = sub.lstrip("$").strip("{}")
                expr = str(env_inputs.get(var, ""))
                im = re.search(r"inputs\.([A-Za-z0-9_-]+)", expr)
                sub = ("input:", im.group(1)) if im else None
            calls.append((sub, flags))
    return calls


def test_action_yml_cli_subcommands_and_flags_exist():
    data = _load()
    calls = _invocations(data)
    assert calls, "no remmap invocations found in action.yml"
    available = _cli_subcommands()

    sub_input = (data.get("inputs") or {}).get("subcommand", {})
    documented = re.search(r"\(([^)]*)\)", sub_input.get("description", ""))
    selectable = {s.strip() for s in documented.group(1).split(",")} if documented else set()
    if sub_input.get("default"):
        selectable.add(sub_input["default"])

    for sub, flags in calls:
        if isinstance(sub, tuple):
            targets = sorted(selectable)
            assert targets, "subcommand input lists no choices"
        elif sub is None:
            targets = []
        else:
            targets = [sub]
        for target in targets:
            assert target in available, f"action.yml uses unknown subcommand {target!r}"
            help_text = _cli(target, "--help")
            assert help_text.returncode == 0, help_text.stderr
            for flag in flags:
                assert re.search(rf"(^|[\s,\[]){re.escape(flag)}([\s,=\[]|$)", help_text.stdout, re.M), (
                    f"remmap {target} does not accept {flag}"
                )


def test_action_yml_choice_inputs_match_cli_choices():
    data = _load()
    inputs = data.get("inputs") or {}
    scan_help = _cli("scan", "--help").stdout
    for name, flag in (("format", "--format"), ("fail-on", "--fail-on")):
        documented = re.search(r"\(([^)]*)\)", inputs[name]["description"])
        values = {v.strip() for v in documented.group(1).split(",")}
        m = re.search(rf"{flag} \{{([^}}]*)\}}", scan_help)
        assert m, scan_help
        cli_values = set(m.group(1).split(","))
        assert values <= cli_values, f"{name} lists values the CLI rejects: {values - cli_values}"
        assert inputs[name]["default"] in cli_values


def test_pr_summary_script_renders_table(tmp_path: Path):
    src = tmp_path / "summary.json"
    src.write_text(
        '{"summary": {"critical": 1, "high": 2, "medium": 0, "low": 3, "info": 0, "total": 6}}',
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "pr_summary.py"), str(src)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "### RemMap AI Security Summary" in proc.stdout
    assert "| 1 | 2 | 0 | 3 | 0 | 6 |" in proc.stdout

    bad = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "pr_summary.py"), str(tmp_path / "missing.json")],
        capture_output=True, text=True, timeout=30,
    )
    assert bad.returncode == 0
    assert "summary unavailable" in bad.stdout
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" not in bad.stdout


def _extract_run_step(name: str) -> str:
    data = _load()
    for step in _run_steps(data):
        if step.get("name") == name:
            return step["run"]
    raise AssertionError(name)


def test_run_remmap_step_writes_summary_and_exit_code(tmp_path: Path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shim = bindir / "remmap"
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m remmap "$@"\n', encoding="utf-8")
    shim.chmod(0o755)
    script = tmp_path / "step.sh"
    script.write_text(_extract_run_step("Run RemMap"), encoding="utf-8")
    out = tmp_path / "gh_output"
    summary = tmp_path / "gh_summary"
    out.touch()
    summary.touch()
    env = dict(os.environ)
    env.update(
        PATH=f"{bindir}{os.pathsep}{env.get('PATH', '')}",
        PYTHONPATH=str(ROOT / "src"),
        GITHUB_OUTPUT=str(out),
        GITHUB_STEP_SUMMARY=str(summary),
        GITHUB_ACTION_PATH=str(ROOT),
        RUNNER_TEMP=str(tmp_path),
        REMMAP_SUBCOMMAND="scan",
        REMMAP_TARGET=str(ROOT),
        REMMAP_FORMAT="sarif",
        REMMAP_FAIL_ON="none",
        REMMAP_OUTPUT_FILE=str(tmp_path / "results.sarif"),
        REMMAP_PR_SUMMARY="true",
    )
    proc = subprocess.run(["bash", str(script)], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "exit_code=0" in out.read_text(encoding="utf-8")
    assert (tmp_path / "results.sarif").is_file()
    text = summary.read_text(encoding="utf-8")
    assert "### RemMap AI Security Summary" in text
    assert re.search(r"\| \d+ \| \d+ \| \d+ \| \d+ \| \d+ \| \d+ \|", text), text

PINNED_USES = {
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",  # v7.1.0
    "github/codeql-action/upload-sarif": "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",  # v4.39.7
}
SHA_USE_RE = re.compile(
    r"^\s*(?:-\s+)?uses:\s+(?P<action>[^@\s]+)@(?P<sha>[0-9a-f]{40})\s+#\s+(?P<version>v\d+\.\d+\.\d+)\s*$",
    re.M,
)


def test_run_scripts_have_no_expression_interpolation():
    data = _load()
    for step in _run_steps(data):
        script = step.get("run")
        if script is None:
            continue
        assert "${{" not in script, f"run script interpolates an expression: {step.get('name')}"


def test_shell_inputs_and_step_outputs_are_passed_through_env():
    data = _load()
    steps = {step.get("name"): step for step in _run_steps(data)}
    run_env = steps["Run RemMap"].get("env") or {}
    for name in ("subcommand", "target", "format", "fail-on", "output-file", "pr-summary"):
        assert any(f"inputs.{name}" in str(v) for v in run_env.values()), name
    enforce = steps["Enforce fail-on threshold"]
    env = enforce.get("env") or {}
    assert any("inputs.fail-on" in str(v) for v in env.values()), "fail-on must reach the last step via env"
    assert any("steps.remmap-run.outputs.exit_code" in str(v) for v in env.values())
    install = steps["Install RemMap"]["run"]
    assert "$GITHUB_ACTION_PATH" in install


def test_third_party_actions_are_pinned_to_release_shas():
    text = ACTION.read_text(encoding="utf-8")
    pinned = {m.group("action"): (m.group("sha"), m.group("version")) for m in SHA_USE_RE.finditer(text)}
    for action, sha in PINNED_USES.items():
        assert action in pinned, f"{action} is not pinned to a full commit SHA with a version comment"
        assert pinned[action][0] == sha, (action, pinned[action])
    data = _load()
    for step in _run_steps(data):
        uses = step.get("uses")
        if not uses or uses.startswith("./"):
            continue
        action, _, ref = uses.partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{uses} is not pinned to a full commit SHA"


def test_target_description_says_site_needs_a_url():
    desc = _load()["inputs"]["target"]["description"].lower()
    assert "site" in desc and "url" in desc, desc


def test_ci_runs_the_local_action_against_a_fixture():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    local = [
        (job_name, step)
        for job_name, job in jobs.items()
        for step in job.get("steps", [])
        if step.get("uses") == "./"
    ]
    assert local, "CI must run the local Action with uses: ./"
    for job_name, step in local:
        with_ = step.get("with") or {}
        assert str(with_.get("upload-sarif", "")).lower() == "false", "local Action job must not upload SARIF"
        target = with_.get("target", ".")
        assert (ROOT / target).exists(), f"fixture {target} is missing"
        perms = jobs[job_name].get("permissions") or workflow.get("permissions") or {}
        assert "security-events" not in perms


def test_changelog_action_line_is_short_and_user_facing():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = text.split("## 0.4.3", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if "action.yml" in line or "GitHub Action" in line]
    assert lines, section
    joined = "\n".join(lines)
    assert "Marketplace" not in joined
    assert "0.4.0" in joined and "0.4.1" in joined
    assert "commit SHAs" in joined


def _summary_script(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "pr_summary.py"), *args],
        capture_output=True, text=True, timeout=30,
    )


def test_pr_summary_reports_unavailable_instead_of_zeros(tmp_path: Path):
    good = tmp_path / "good.json"
    good.write_text(
        '{"summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}}',
        encoding="utf-8",
    )
    ok = _summary_script(str(good), "0")
    assert ok.returncode == 0
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" in ok.stdout

    findings = _summary_script(str(good), "1")
    assert "### RemMap AI Security Summary" in findings.stdout

    failed = _summary_script(str(good), "2")
    assert failed.returncode == 0
    assert "summary unavailable" in failed.stdout
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" not in failed.stdout

    invalid = tmp_path / "invalid.json"
    invalid.write_text("not json", encoding="utf-8")
    bad = _summary_script(str(invalid), "0")
    assert "summary unavailable" in bad.stdout
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" not in bad.stdout

    no_summary = tmp_path / "nosummary.json"
    no_summary.write_text('{"tool": "remmap"}', encoding="utf-8")
    missing_summary = _summary_script(str(no_summary), "0")
    assert "summary unavailable" in missing_summary.stdout


def _run_action_step(tmp_path: Path, target: str, shim_body: str | None = None) -> str:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    shim = bindir / "remmap"
    if shim_body is None:
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m remmap "$@"\n', encoding="utf-8")
    else:
        shim.write_text(shim_body, encoding="utf-8")
    shim.chmod(0o755)
    script = tmp_path / "step.sh"
    script.write_text(_extract_run_step("Run RemMap"), encoding="utf-8")
    out = tmp_path / "gh_output"
    summary = tmp_path / "gh_summary"
    out.touch()
    summary.touch()
    env = dict(os.environ)
    env.update(
        PATH=f"{bindir}{os.pathsep}{env.get('PATH', '')}",
        PYTHONPATH=str(ROOT / "src"),
        GITHUB_OUTPUT=str(out),
        GITHUB_STEP_SUMMARY=str(summary),
        GITHUB_ACTION_PATH=str(ROOT),
        RUNNER_TEMP=str(tmp_path),
        REMMAP_SUBCOMMAND="scan",
        REMMAP_TARGET=target,
        REMMAP_FORMAT="sarif",
        REMMAP_FAIL_ON="none",
        REMMAP_OUTPUT_FILE=str(tmp_path / "results.sarif"),
        REMMAP_PR_SUMMARY="true",
    )
    proc = subprocess.run(["bash", str(script)], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return summary.read_text(encoding="utf-8")


def test_run_step_summary_unavailable_when_scan_fails(tmp_path: Path):
    text = _run_action_step(tmp_path, str(tmp_path / "does-not-exist"))
    assert "summary unavailable" in text, text
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" not in text


def test_run_step_summary_unavailable_when_remmap_cannot_run(tmp_path: Path):
    text = _run_action_step(tmp_path, str(ROOT), shim_body="#!/bin/sh\nexit 127\n")
    assert "summary unavailable" in text, text
    assert "| 0 | 0 | 0 | 0 | 0 | 0 |" not in text


def test_enforce_step_uses_env_and_propagates_exit_code(tmp_path: Path):
    script = tmp_path / "enforce.sh"
    script.write_text(_extract_run_step("Enforce fail-on threshold"), encoding="utf-8")
    env = dict(os.environ, REMMAP_EXIT_CODE="1", REMMAP_FAIL_ON="high")
    failed = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert failed.returncode == 1
    assert "fail-on=high" in failed.stdout
    env["REMMAP_EXIT_CODE"] = "0"
    passed = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert passed.returncode == 0


def test_ci_action_fixture_contains_files_remmap_scans():
    from remmap.scanners.auto import scan_auto

    fixture = ROOT / "tests" / "fixtures" / "action"
    result = scan_auto(fixture)
    assert result.files_scanned >= 1, "CI Action fixture must contain at least one file remmap scans"
    assert result.scanners_run, result.scanners_run
