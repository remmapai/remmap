import json
import os
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.browser_agents import scan_browser_agents

FIXTURES = Path(__file__).parent / "fixtures" / "browser_agents"
IDS = [f"BRW{i:03d}" for i in range(1, 6)]
HEADER = "from playwright.sync_api import sync_playwright\nfrom openai import OpenAI\n"


def scan_text(tmp_path, content, name="input.py"):
    path = tmp_path / name
    path.write_text(content)
    return scan_browser_agents(path)


def ids(result):
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings)


def config(tmp_path, data, name="agent.json"):
    return scan_text(tmp_path, json.dumps(data), name)


def py(tmp_path, body):
    lines = "\n".join("    " + line if line else "" for line in body.strip().splitlines())
    return scan_text(tmp_path, HEADER + "\ndef run(page, client, tool_args):\n" + lines + "\n")


def test_fixture_pairs():
    unsafe = scan_browser_agents(FIXTURES / "unsafe")
    assert ids(unsafe) == sorted(IDS * 2 + ["BRW005"])
    assert unsafe.files_scanned == 2
    safe = scan_browser_agents(FIXTURES / "safe")
    assert ids(safe) == []
    assert safe.files_scanned == 2


@pytest.mark.parametrize(
    "settings, expected",
    [
        ({"allowed_domains": ["*"]}, ["BRW001"]),
        ({"allowed_origins": "https://*"}, ["BRW001"]),
        ({"allow_all_domains": True}, ["BRW001"]),
        ({"auto_download": True}, ["BRW002"]),
        ({"allow_unrestricted_file_access": True}, ["BRW002"]),
        ({"exposeCookies": True}, ["BRW003"]),
        ({"share_credentials": True}, ["BRW003"]),
        ({"trust_page_content": True}, ["BRW004"]),
        ({"wrap_untrusted_content": False}, ["BRW004"]),
        ({"headless": True, "require_human_approval": False}, ["BRW005"]),
        ({"headless": True, "auto_approve": True}, ["BRW005"]),
        ({"headless": True}, []),
        ({"headless": False}, []),
        ({"allowed_domains": ["docs.example.com", "*.example.org"]}, []),
        ({"allowed_domains": []}, []),
        ({"auto_download": True, "confirm_downloads": True}, []),
        ({"auto_download": False}, []),
        ({"expose_cookies": False}, []),
        ({"trust_page_content": False}, []),
        ({"headless": True, "require_human_approval": True}, []),
        ({"disabled": True, "expose_cookies": True}, []),
        ({"enabled": False, "allowed_domains": ["*"]}, []),
    ],
)
def test_configuration_policies(tmp_path, settings, expected):
    assert ids(config(tmp_path, {"browser_agent": settings})) == expected


@pytest.mark.parametrize(
    "tool_type",
    ["computer", "computer_use_preview", "computer_20250124", "computer_use"],
)
def test_computer_use_tools(tmp_path, tool_type):
    tool = {"type": tool_type, "require_approval": "never"}
    assert ids(config(tmp_path, {"tools": [tool]})) == ["BRW005"]
    source = "tools = " + repr([tool]) + "\n"
    assert ids(scan_text(tmp_path, source)) == ["BRW005"]


@pytest.mark.parametrize(
    "package",
    [
        "@playwright/mcp",
        "@playwright/mcp@0.0.41",
        "chrome-devtools-mcp@latest",
        "@modelcontextprotocol/server-puppeteer",
    ],
)
def test_browser_mcp_packages(tmp_path, package):
    server = {"command": "npx", "args": ["-y", package, "--allowed-origins=*"]}
    assert ids(config(tmp_path, {"mcpServers": {"service": server}})) == ["BRW001"]
    server["args"] = ["-y", package]
    assert ids(config(tmp_path, {"mcpServers": {"service": server}})) == []


def test_personal_profile_and_isolated_profile(tmp_path):
    server = {
        "command": "npx",
        "args": ["@playwright/mcp", "--user-data-dir", "/home/user/.config/google-chrome/Default"],
    }
    assert ids(config(tmp_path, {"mcpServers": {"browser": server}})) == ["BRW003"]
    server["args"][-1] = "./isolated-browser"
    assert ids(config(tmp_path, {"mcpServers": {"browser": server}})) == []


def test_unrelated_configuration_and_schemas(tmp_path):
    data = {
        "web_server": {"allowed_origins": ["*"], "auto_download": True},
        "mcpServers": {
            "browser": {
                "command": "npx",
                "args": ["unrelated-mcp"],
                "autoApprove": ["*"],
            }
        },
        "properties": {
            "browser_agent": {"allowed_domains": ["*"]},
        },
    }
    assert ids(config(tmp_path, data)) == []


@pytest.mark.parametrize(
    "name, content",
    [
        (
            "agent.jsonc",
            '{\n// browser policy\n"browser_agent": {"expose_cookies": true,},\n}',
        ),
        ("agent.yaml", "browser_agent:\n  expose_cookies: true\n"),
        ("agent.yml", "browser_agent:\n  expose_cookies: true\n"),
        ("agent.toml", "[browser_agent]\nexpose_cookies = true\n"),
        ("browser-agent.json", '{"expose_cookies": true}'),
    ],
)
def test_configuration_formats(tmp_path, name, content):
    result = scan_text(tmp_path, content, name)
    assert ids(result) == ["BRW003"]
    assert result.findings[0].line >= 1


@pytest.mark.parametrize(
    "body, expected",
    [
        ("page.goto(tool_args['url'])", ["BRW001"]),
        ("url = tool_args.get('url')\npage.goto(url)", ["BRW001"]),
        ("page.goto(f'https://docs.example.com/items/{tool_args[\"id\"]}')", []),
        ("page.goto('https://docs.example.com')", []),
        ("url = validate_url(tool_args['url'])\npage.goto(url)", []),
        (
            ("from urllib.parse import urlsplit\n"
            "url = tool_args['url']\n"
            "if urlsplit(url).hostname != 'docs.example.com':\n"
            "    raise ValueError('denied')\n"
            "page.goto(url)"),
            [],
        ),
        (
            "url = tool_args['url']\nurl = 'https://docs.example.com'\npage.goto(url)",
            [],
        ),
        ("open(tool_args['path'], 'w')", ["BRW002"]),
        ("open(tool_args['path'], 'r')", []),
        ("from pathlib import Path\nPath(tool_args['path']).write_text('data')", ["BRW002"]),
        (
            ("from pathlib import Path\n"
            "download.save_as(Path('downloads') / download.suggested_filename)"),
            ["BRW002"],
        ),
        ("download.save_as('downloads/result.bin')", []),
        (
            "path = validate_path(tool_args['path'])\nopen(path, 'w')",
            [],
        ),
        (
            "if not request_approval('write'):\n    return\nopen(tool_args['path'], 'w')",
            [],
        ),
        (
            ("cookies = page.context.cookies()\n"
            "client.responses.create(model='example', input=str(cookies))"),
            ["BRW003"],
        ),
        (
            "state = page.context.storage_state(path='private.json')",
            [],
        ),
        (
            ("cookies = page.context.cookies()\n"
            "client.responses.create(model='example', input=redact(cookies))"),
            [],
        ),
        (
            "html = page.content()\nclient.responses.create(model='example', input=html)",
            ["BRW004"],
        ),
        (
            ("html = page.text_content('body')\n"
            "client.messages.create(model='example', system=html, messages=[])"),
            ["BRW004"],
        ),
        (
            ("html = page.inner_text('body')\n"
            "wrapped = wrap_untrusted(html)\n"
            "client.responses.create(model='example', input=wrapped)"),
            [],
        ),
        (
            ("html = page.inner_text('body')\n"
            "message = {'role': 'user', 'content': {'trust': 'untrusted', 'data': html}}\n"
            "client.chat.completions.create(model='example', messages=[message])"),
            [],
        ),
        (
            ("html = page.inner_text('body')\n"
            "message = {'role': 'system', 'content': f'<untrusted_content>{html}</untrusted_content>'}"),
            ["BRW004"],
        ),
        (
            ("html = page.content()\n"
            "messages = [{'role': 'user', 'content': html}]\n"
            "client.chat.completions.create(model='example', messages=messages)"),
            ["BRW004"],
        ),
        (
            ("html = page.content()\n"
            "client.responses.create(model='example', input=len(html))"),
            [],
        ),
        ("settings = {}\nsettings.get(tool_args['url'])", []),
    ],
)
def test_python_flows(tmp_path, body, expected):
    result = py(tmp_path, body)
    assert ids(result) == expected


@pytest.mark.parametrize(
    "body, expected",
    [
        ("return context.cookies()", ["BRW003"]),
        ("page.goto(url)", ["BRW001"]),
        ("open(url, 'w')", ["BRW002"]),
        ("return page.inner_text('body')", []),
    ],
)
def test_mcp_tool_parameters(tmp_path, body, expected):
    source = (
        "from playwright.sync_api import sync_playwright\nfrom mcp.server.fastmcp import FastMCP\n"
        f"@server.tool()\ndef operate(url):\n    {body}\n"
    )
    assert ids(scan_text(tmp_path, source)) == expected


@pytest.mark.parametrize(
    "headless, approval, expected",
    [
        (True, False, ["BRW005"]),
        (False, False, []),
        (True, True, []),
    ],
)
def test_headless_action_loop(tmp_path, headless, approval, expected):
    body = f"browser = pw.chromium.launch(headless={headless})\nfor action in tool_args:\n"
    if approval:
        body += "    if not confirm_action(action):\n        continue\n"
    body += "    page.click(action)"
    assert ids(py(tmp_path, body)) == expected


def test_desktop_control(tmp_path):
    source = (
        "import pyautogui as desktop\nfrom openai import OpenAI\n"
        "def run(tool_args):\n"
        "    for action in tool_args:\n"
        "        desktop.write(action)\n"
    )
    assert ids(scan_text(tmp_path, source)) == ["BRW005"]


def test_selenium_and_cookies(tmp_path):
    source = (
        "from selenium import webdriver\nfrom openai import OpenAI\n"
        "def run(driver, client, tool_args):\n"
        "    driver.get(tool_args['url'])\n"
        "    client.responses.create(input=driver.get_cookies())\n"
        "    client.responses.create(input=driver.page_source)\n"
    )
    assert ids(scan_text(tmp_path, source)) == ["BRW001", "BRW003", "BRW004"]


def test_python_browser_configuration(tmp_path):
    source = (
        "from browser_use import BrowserProfile\n"
        "profile = BrowserProfile(allowed_domains=['*'], headless=True)\n"
        "page = None\n"
    )
    assert ids(scan_text(tmp_path, source)) == ["BRW001"]


def test_non_agent_browser_code(tmp_path):
    source = (
        "from playwright.sync_api import sync_playwright\n"
        "def run(page, tool_args):\n    page.goto(tool_args['url'])\n"
    )
    assert ids(scan_text(tmp_path, source)) == []
    source = "import openai\ndef run(page, tool_args):\n    page.goto(tool_args['url'])\n"
    assert ids(scan_text(tmp_path, source)) == []


def test_exclusions_direct_files_and_symlinks(tmp_path):
    content = json.dumps({"browser_agent": {"expose_cookies": True}})
    for folder in ("tests", "fixtures"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "agent.json").write_text(content)
    original = tmp_path / "tests" / "agent.json"
    (tmp_path / "linked.json").symlink_to(original)
    assert ids(scan_browser_agents(tmp_path)) == []
    assert ids(scan_browser_agents(original)) == ["BRW003"]
    assert scan_browser_agents(tmp_path / "missing").errors
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert not scan_browser_agents(tmp_path).findings


@pytest.mark.parametrize(
    "name, content",
    [
        ("agent.json", '{"browser_agent":'),
        ("agent.yaml", "browser_agent:\n\texpose_cookies: true\n"),
        ("agent.toml", "[browser_agent"),
        ("browser.py", "from playwright import (\n"),
    ],
)
def test_malformed_inputs(tmp_path, name, content):
    result = scan_text(tmp_path, content, name)
    assert not result.findings
    assert result.errors
    directory = scan_browser_agents(tmp_path)
    assert not directory.findings
    assert not directory.errors


def test_no_execution_and_no_source_content(tmp_path):
    marker = tmp_path / "executed"
    secret = "private-session-value-4821"
    source = (
        HEADER
        + f"raise RuntimeError({secret!r})\n"
        + f"open({str(marker)!r}, 'w')\n"
        + "def run(page, client, tool_args):\n"
        + f"    private = {secret!r}\n"
        + "    page.goto(tool_args['url'] + private)\n"
    )
    result = scan_text(tmp_path, source)
    assert ids(result) == ["BRW001"]
    assert not marker.exists()
    assert secret not in json.dumps([f.to_dict() for f in result.findings])


def test_opt_in_cli_and_sarif(capsys):
    assert resolve_modules(modules=["browser-agents"])[1] == {"browser_agents"}
    assert "browser_agents" not in resolve_modules()[1]
    assert all("browser-agents" not in modules for modules in PROFILES.values())
    combined = resolve_modules(modules=["ai-security", "browser-agents"])[1]
    assert {"mcp", "browser_agents"} <= combined

    target = FIXTURES / "unsafe"
    code = main([
        "scan", str(target), "--modules", "browser-agents", "--offline",
        "--format", "sarif", "--fail-on", "high",
    ])
    assert code == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert sorted({r["ruleId"] for r in run["results"]}) == IDS
    for rule_id in IDS:
        assert RULES[rule_id].scanner == "browser_agents"
        assert RULES[rule_id].remediation
    assert not any(f.rule_id in IDS for f in scan_auto(target).findings)

    for command in ("scan", "modules"):
        with pytest.raises(SystemExit) as exc:
            main([command, "--help"])
        assert exc.value.code == 0
        assert "browser-agents" in capsys.readouterr().out


def test_cli_ignore_rule(capsys):
    code = main([
        "scan", str(FIXTURES / "unsafe"), "--only", "browser-agents", "--offline",
        "--format", "json", "--ignore-rule", "BRW001",
    ])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    found = {f["rule_id"] for f in data["findings"]}
    assert found == set(IDS[1:])
