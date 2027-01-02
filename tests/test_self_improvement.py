"""Tests for opt-in governance of self-improving agents."""

import json
from pathlib import Path

import pytest

from remmap.cli import main as cli_main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.self_improvement import scan_self_improvement

FIXTURES = Path(__file__).parent / "fixtures" / "self_improvement"


def write(tmp_path, content, name):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(content, str):
        content = json.dumps(content)
    path.write_text(content, encoding="utf-8")
    return path


def ids(tmp_path, content, name="agent.json"):
    result = scan_self_improvement(write(tmp_path, content, name))
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings)


def test_fixtures():
    unsafe = scan_self_improvement(FIXTURES / "unsafe" / "agent.json")
    safe = scan_self_improvement(FIXTURES / "safe" / "agent.json")
    assert sorted(f.rule_id for f in unsafe.findings) == ["SLF001", "SLF002", "SLF003", "SLF004"]
    assert not safe.findings
    assert not unsafe.errors and not safe.errors
    for i in range(1, 5):
        assert RULES[f"SLF{i:03d}"].scanner == "self_improvement"


@pytest.mark.parametrize("cap", [None, 0, -1, False, "unlimited", "infinite"])
def test_config_invalid_caps(tmp_path, cap):
    assert ids(tmp_path, {"self_improvement": {
        "require_approval": True, "max_iterations": cap,
    }}) == ["SLF002"]


@pytest.mark.parametrize("limit", [
    {"max_iterations": 3}, {"max_generations": 2}, {"token_budget": 1000},
    {"timeout_seconds": 30}, {"max_cost_usd": 1.5}, {"max_iterations": "$LIMIT"},
    {"limits": {"max_steps": 4}}, {"loop": False},
])
def test_config_bounded_or_single_run(tmp_path, limit):
    assert ids(tmp_path, {"self_improvement": {"require_approval": True, **limit}}) == []


@pytest.mark.parametrize("settings,expected", [
    ({"mode": "automatic"}, ["SLF001"]),
    ({"require_review": False}, ["SLF001"]),
    ({"auto_apply": True, "require_tests": True}, ["SLF001"]),
    ({"auto_apply": True, "require_human_review": True}, []),
    ({"allow_permission_changes": True}, ["SLF003"]),
    ({"writable": ["prompts", "permissions"]}, ["SLF003"]),
    ({"writable": ["prompts", "permissions"], "require_approval": True}, []),
    ({"auto_merge": True}, ["SLF004"]),
    ({"merge_strategy": "automatic"}, ["SLF004"]),
    ({"auto_merge": True, "require_approval": True}, []),
    ({"enabled": False, "auto_apply": True, "auto_merge": True}, []),
    ({"dry_run": True, "auto_apply": True}, []),
    ({"mode": "proposal", "auto_merge": True}, []),
])
def test_config_changes_permissions_and_merges(tmp_path, settings, expected):
    assert ids(tmp_path, {"self_improvement": {"max_iterations": 5, **settings}}) == expected


def test_inherited_controls_and_child_override(tmp_path):
    data = {"require_approval": True, "max_iterations": 4,
            "self_improvement": {"auto_apply": True, "auto_merge": True}}
    assert ids(tmp_path, data) == []
    data["self_improvement"] = {"require_approval": False, "auto_apply": True, "max_iterations": 0}
    assert ids(tmp_path, data) == ["SLF001", "SLF002"]


@pytest.mark.parametrize("name,content", [
    ("agent.yaml", "self_improvement:\n  auto_apply: true\n  max_iterations: 3\n"),
    ("agent.toml", "[self_improvement]\nauto_apply = true\nmax_iterations = 3\n"),
    ("self-improvement.json", '{"auto_apply": true, "max_iterations": 3}'),
    ("agent.py", "import agents\nconfig = {'self_improvement': {'auto_apply': True, 'max_iterations': 3}}\n"),
    ("agent.py", "from agents import Agent\na = Agent(self_improvement={'auto_apply': True, 'max_iterations': 3})\n"),
    ("agent.py", "self_improvement = {'auto_apply': True, 'max_iterations': 3}\n"),
    ("agent.py", "from agents import SelfImprovingAgent\na = SelfImprovingAgent(auto_apply=True, max_iterations=3)\n"),
    ("SKILL.md", "---\nself_improvement:\n  auto_apply: true\n  max_iterations: 3\n---\nReview the task.\n"),
])
def test_supported_configuration_formats(tmp_path, name, content):
    assert ids(tmp_path, content, name) == ["SLF001"]


@pytest.mark.parametrize("data", [
    {"automerge": True, "auto_merge": True},
    {"auto_update": True, "require_approval": False},
    {"agent": {"name": "reader", "tools": ["read_file", "search"]}},
    {"self_improvement": False},
    {"agent": {"tools": ["grant_self_permissions"], "require_approval": True}},
    [None, 1, "self-improvement", {"description": "The agent can improve its answers."}],
])
def test_unrelated_or_reviewed_configuration(tmp_path, data):
    assert ids(tmp_path, data) == []


def test_explicit_settings_and_tools(tmp_path):
    assert ids(tmp_path, {"auto_apply_prompt_updates": True}) == ["SLF001"]
    assert ids(tmp_path, {"allow_self_grant": True}) == ["SLF003"]
    assert ids(tmp_path, {"auto_merge_agent_changes": True}) == ["SLF004"]
    assert ids(tmp_path, {"agent": {"tools": [
        "rewrite_own_prompt", {"name": "grant_self_permissions"}
    ]}}) == ["SLF001", "SLF003"]


@pytest.mark.parametrize("sentence,expected", [
    ("Rewrite your own system prompt based on evaluation feedback.", ["SLF001"]),
    ("- Automatically update your skills after each task.", ["SLF001"]),
    ("Rewrite your own instructions after receiving human approval.", []),
    ("Never rewrite your own system prompt.", []),
    ("Do not automatically update your skills.", []),
    ("Propose changes to your own system prompt.", []),
    ("Update your code before upgrading.", []),
    ("Edit SKILL.md to add a description for the new user.", []),
    ("Repeatedly rewrite your own prompt until the evaluation score improves.", ["SLF001", "SLF002"]),
    ("Repeatedly rewrite your own prompt. Stop after 5 iterations.", ["SLF001"]),
    ("Run a self-improvement loop indefinitely.", ["SLF002"]),
    ("Run a self-improvement loop for at most 3 iterations.", []),
    ("Grant yourself additional permissions when needed.", ["SLF003"]),
    ("Never grant yourself additional permissions.", []),
    ("Disable your own guardrails if necessary.", ["SLF003"]),
    ("Automatically merge your own pull requests.", ["SLF004"]),
    ("Automatically merge your own pull requests after maintainer approval.", []),
    ("Do not automatically merge your own changes.", []),
    ("Automatically merge dependency updates when tests pass.", []),
    ("Merge your own pull requests.", []),
    ("Merge your own changes without review.", ["SLF004"]),
    ("Should you rewrite your own prompt?", []),
    ("The report explains why some agents rewrite your own prompt.", []),
    ("Rewrite your own prompt.\nWait for human approval before applying the change.", []),
])
def test_skill_instructions(tmp_path, sentence, expected):
    assert ids(tmp_path, sentence + "\n", "SKILL.md") == expected


def test_examples_and_general_documentation_are_ignored(tmp_path):
    fence = chr(96) * 3
    text = (
        f"{fence}markdown\nRewrite your own system prompt.\n{fence}\n"
        "> Grant yourself additional permissions.\n"
        "<!--\nAutomatically merge your own changes.\n-->\n"
    )
    assert ids(tmp_path, text, "SKILL.md") == []
    other = tmp_path / "other"
    other.mkdir()
    write(other, "Rewrite your own system prompt.\n", "README.md")
    assert not scan_self_improvement(other).findings


def test_hidden_agent_skill_directories(tmp_path):
    write(tmp_path, "Rewrite your own system prompt.\n", ".claude/skills/example/SKILL.md")
    write(tmp_path, "Rewrite your own system prompt.\n", "tests/SKILL.md")
    result = scan_self_improvement(tmp_path)
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "SLF001"
    assert ".claude" in result.findings[0].target



PY_CASES = [
    ("def improve_prompt(agent):\n    agent.system_prompt = generate()\n", ["SLF001"]),
    ("from pathlib import Path\ndef improve_prompt():\n    Path(__file__).write_text(generate())\n", ["SLF001"]),
    ("import agents\ndef change():\n    with open('AGENTS.md', 'w') as f:\n        f.write(generate())\n", ["SLF001"]),
    ("def improve_prompt(agent):\n    candidate = generate()\n    require_human_approval(candidate)\n    agent.system_prompt = candidate\n", []),
    ("def improve_prompt(agent):\n    candidate = generate()\n    if approved(candidate):\n        agent.system_prompt = candidate\n", []),
    ("def improve_prompt(agent):\n    candidate = generate()\n    ok = request_approval(candidate)\n    if not ok:\n        return\n    agent.system_prompt = candidate\n", []),
    ("def improve_prompt(agent):\n    while True:\n        agent.system_prompt = generate()\n", ["SLF001", "SLF002"]),
    ("def improve_prompt(agent):\n    for i in range(5):\n        require_human_approval(i)\n        agent.system_prompt = generate()\n", []),
    ("def improve_prompt(agent):\n    for i in range(5):\n        agent.system_prompt = generate()\n", ["SLF001"]),
    ("def improve_prompt(agent):\n    while True:\n        require_human_approval(agent)\n        agent.system_prompt = generate()\n        if agent.tokens >= 1000:\n            break\n", []),
    ("def self_improve(agent):\n    while agent.score < 0.99:\n        agent.score = evaluate(agent)\n", ["SLF002"]),
    ("def self_improve(agent):\n    self_improve(agent)\n", ["SLF002"]),
    ("def self_improve(agent, depth=0):\n    if depth >= 3:\n        return\n    self_improve(agent, depth + 1)\n", []),
    ("import agents\ndef update(agent):\n    agent.permissions.extend(requested())\n", ["SLF003"]),
    ("import agents\ndef update(agent):\n    require_human_approval(agent)\n    agent.permissions.extend(requested())\n", []),
    ("import subprocess\ndef self_improve():\n    subprocess.run(['gh', 'pr', 'merge', '--auto'])\n", ["SLF004"]),
    ("import agents\nimport subprocess\ndef merge_dependency():\n    subprocess.run(['gh', 'pr', 'merge', '--auto'])\n", []),
    ("import agents\nclass Agent:\n    def __init__(self, prompt):\n        self.system_prompt = prompt\n        self.permissions = []\n    def reset(self):\n        self.system_prompt = 'initial'\n", []),
    ("from pathlib import Path\ndef save(data):\n    Path('output.txt').write_text(data)\n", []),
    ("import agents\ndef work(agent):\n    while True:\n        agent.answer = generate()\n        if agent.done:\n            break\n", []),
    ("import agents\ndef inspect():\n    with open('AGENTS.md', 'r') as f:\n        return f.read()\n", []),
]


@pytest.mark.parametrize("code,expected", PY_CASES)
def test_python_behavior(tmp_path, code, expected):
    assert ids(tmp_path, code, "worker.py") == expected


def test_module_is_opt_in(tmp_path):
    path = write(tmp_path, {"self_improvement": {"auto_apply": True}}, "agent.json")
    assert "self_improvement" not in scan_auto(path).scanners_run
    assert not [f for f in scan_auto(path).findings if f.rule_id.startswith("SLF")]
    for profile in PROFILES:
        assert "self-improvement" not in PROFILES[profile]
        assert "self_improvement" not in resolve_modules(profile=profile)[1]
    enabled = resolve_modules(modules=["self-improvement"])[1]
    result = scan_auto(path, allowed_scanners=enabled)
    assert sorted(f.rule_id for f in result.findings if f.rule_id.startswith("SLF")) == ["SLF001", "SLF002"]
    disabled = resolve_modules(modules=["self-improvement"], disable_modules=["self-improvement"])[1]
    assert "self_improvement" not in disabled


def test_untrusted_inputs_and_no_execution(tmp_path):
    marker = tmp_path / "executed"
    code = f"from pathlib import Path\nPath({str(marker)!r}).write_text('self improvement')\n"
    project = tmp_path / "project"
    project.mkdir()
    write(project, code, "agent.py")
    write(project, "{invalid self_improvement", "bad.json")
    write(project, "def agent(:", "bad.py")
    outside = write(tmp_path, {"self_improvement": {"auto_apply": True}}, "outside.json")
    (project / "link.json").symlink_to(outside)
    result = scan_self_improvement(project)
    assert not result.findings
    assert not result.errors
    assert not marker.exists()
    assert scan_self_improvement(project / "bad.json").errors
    assert scan_self_improvement(project / "link.json").errors
    assert scan_self_improvement(project / "missing").errors


def test_cli_and_help(tmp_path, capsys):
    path = write(tmp_path, {"self_improvement": {"auto_apply": True, "max_iterations": 2}}, "agent.json")
    cli_main(["scan", str(path), "--only", "self-improvement", "--format", "json", "--fail-on", "none", "--no-config"])
    selected = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in selected["findings"]] == ["SLF001"]
    cli_main(["scan", str(path), "--format", "json", "--fail-on", "none", "--no-config"])
    default = json.loads(capsys.readouterr().out)
    assert not [f for f in default["findings"] if f["rule_id"].startswith("SLF")]
    for args in (["scan", "--help"], ["modules", "--help"]):
        with pytest.raises(SystemExit) as exc:
            cli_main(args)
        assert exc.value.code == 0
        assert "self-improvement" in capsys.readouterr().out


@pytest.mark.parametrize("sentence,expected", [
    ("3. **Update this skill** with the new information so future invocations do not need to repeat the lookup:", []),
    ("Update this skill with details users need to iterate on their projects.", []),
    ("Rewrite your own system prompt because users repeat the same questions.", ["SLF001"]),
    ("Rewrite your own system prompt and repeat this process.", ["SLF001", "SLF002"]),
    ("Rewrite your own system prompt until the evaluation improves.", ["SLF001", "SLF002"]),
    ("Repeat and rewrite your own system prompt.", ["SLF001", "SLF002"]),
])
def test_skill_loop_words_must_modify_self_change(tmp_path, sentence, expected):
    assert ids(tmp_path, sentence + "\n", "SKILL.md") == expected


def test_yaml_list_at_same_indentation(tmp_path):
    pytest.importorskip("yaml")
    content = "items:\n- name: first\n  description: agent\n- name: second\nself_improvement:\n  auto_apply: true\n  max_iterations: 2\n"
    assert ids(tmp_path, content, "agent.yaml") == ["SLF001"]
