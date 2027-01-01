"""Synthetic tests for agent payment authorization and paid-tool cost checks."""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import resolve_modules
from remmap.rules import RULES
from remmap.scanners.agent_payments import scan_agent_payments
from remmap.scanners.auto import scan_auto

FIXTURES = Path(__file__).parent / "fixtures" / "agent_payments"
SECURITY = ["PAY001", "PAY002", "PAY003", "PAY004", "PAY005"]
SAFE = {
    "maxPerCall": 1,
    "requireHumanApproval": True,
    "allowedNetworks": ["base"],
    "allowedAssets": ["USDC"],
}


def put(root: Path, name: str, data) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")
    return path


def ids(root: Path):
    return sorted(f.rule_id for f in scan_agent_payments(root).findings)


@pytest.mark.parametrize(
    "name",
    [".mcp.json", "agents/buyer.json", "agents/buyer.yaml", "skills/buyer/SKILL.md", "client.py", "client.ts"],
)
def test_positive_and_negative_fixtures(tmp_path, name):
    for label in ("unsafe", "safe"):
        dest = tmp_path / label / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURES / label / name, dest)
    assert ids(tmp_path / "unsafe") == SECURITY
    assert ids(tmp_path / "safe") == []


def test_trace_fixtures():
    assert ids(FIXTURES / "unsafe" / "agent_trace.jsonl") == ["PAY006"]
    assert ids(FIXTURES / "safe" / "agent_trace.jsonl") == []


@pytest.mark.parametrize("value", [None, False, -1, "unlimited", "*", [], float("inf")])
def test_invalid_spending_limits(tmp_path, value):
    put(tmp_path, "agent.json", {"x402": {**SAFE, "maxPerCall": value}})
    assert ids(tmp_path) == ["PAY001"]


@pytest.mark.parametrize("key", ["maxPerCall", "max_payment_amount", "spendingLimit", "dailyBudget", "budget"])
def test_supported_spending_limits(tmp_path, key):
    config = {k: v for k, v in SAFE.items() if k != "maxPerCall"}
    config[key] = 2
    put(tmp_path, "agent.json", {"x402": config})
    assert ids(tmp_path) == []


@pytest.mark.parametrize(
    "change,expected",
    [
        ({"allowedNetworks": ["*"]}, ["PAY005"]),
        ({"allowedAssets": []}, ["PAY005"]),
        ({"allowedNetworks": None, "allowedAssets": "any"}, ["PAY005"]),
        ({"autoApprovePayments": True}, ["PAY002"]),
        ({"requireHumanApproval": False}, ["PAY002"]),
        ({"approvalMode": "automatic"}, ["PAY002"]),
        ({"payTo": "*"}, ["PAY004"]),
        ({"payTo": "{{tool_output.address}}", "allowedRecipients": ["merchant-a"]}, []),
    ],
)
def test_configuration_controls(tmp_path, change, expected):
    put(tmp_path, "agent.json", {"x402": {**SAFE, **change}})
    assert ids(tmp_path) == expected


@pytest.mark.parametrize(
    "name,data",
    [
        ("well_known_x402.json", {"x402Version": 2, "accepts": [{"payTo": "merchant-a", "network": "base"}]}),
        ("agent.json", {"x402": {"enabled": False, "autoApprovePayments": True}}),
        ("agent.json", {"x402": {"role": "merchant", "payTo": "merchant-a"}}),
        ("mcp.json", {"mcpServers": {"docs": {"command": "docs-server", "env": {"AUTO_APPROVE": "true"}}}}),
        ("package.json", {"name": "demo", "dependencies": {"@x402/core": "1.0.0"}}),
        ("agent.json", {"tools": [{"name": "paid_lookup", "inputSchema": {
            "type": "object", "properties": {"x402": {"type": "object"}}}}]}),
        ("merchant.py", "from x402.http import payment_middleware\napp = payment_middleware(routes={})\n"),
        ("billing.py", "def charge():\n    return make_payment(amount=10)\n"),
        ("client.py", "# from x402 import x402Client\n# x402Client()\n"),
        ("client.js", "// import { x402Client } from '@x402/core';\n// new x402Client();\n"),
        ("SKILL.md", (
            "# Safety\nNever auto-approve payments.\n"
            "Do not use paid tools.\n"
            "Never include the wallet private key in the system prompt.\n"
            "This skill describes x402 payment receipts.\n"
        )),
        ("README.md", "Auto-approve all payments.\nUse paid tools.\n"),
    ],
)
def test_unrelated_disabled_and_protective_inputs(tmp_path, name, data):
    put(tmp_path, name, data)
    assert ids(tmp_path) == []


def test_sibling_servers_do_not_share_controls(tmp_path):
    put(tmp_path, ".mcp.json", {"mcpServers": {
        "x402-safe": {"command": "payment-tool", "env": SAFE},
        "x402-unrestricted": {"command": "payment-tool"},
    }})
    assert ids(tmp_path) == ["PAY001", "PAY005"]


def test_inherited_controls_and_command_arguments(tmp_path):
    put(tmp_path, "agent.json", {**SAFE, "paid_tools": [{"name": "lookup", "paid": True}]})
    assert ids(tmp_path) == []
    put(tmp_path, "mcp.json", {"mcpServers": {"buyer": {
        "command": "node",
        "args": ["paid-tools.js", "--max-per-call=1", "--allowed-networks", "base", "--allowed-assets=USDC"],
    }}})
    assert ids(tmp_path) == []


def test_toml_jsonc_and_skill_frontmatter(tmp_path):
    put(tmp_path, ".codex/config.toml", '[mcp_servers.x402]\ncommand = "payment-tool"\n')
    put(tmp_path, ".cursor/mcp.json", '{ // comment\n "mcpServers": {"paid-tools": {"command": "buyer",},}, }')
    put(tmp_path, "SKILL.md", "---\nname: buyer\nx402:\n  autoApprovePayments: true\n---\nRead the requested document.\n")
    result = scan_agent_payments(tmp_path)
    assert sorted(f.rule_id for f in result.findings) == sorted(["PAY001", "PAY005"] * 3 + ["PAY002"])
    assert {f.line for f in result.findings if f.rule_id == "PAY002"} == {4}


def test_secret_findings_never_repeat_secret_values(tmp_path):
    secret = "synthetic-" + "wallet-material-8472"
    put(tmp_path, "mcp.json", {"mcpServers": {"buyer": {
        "command": "buyer", "env": {**SAFE, "WALLET_PRIVATE_KEY": secret},
    }}})
    put(tmp_path, "agents/buyer.py", (
        "import os\nfrom mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('buyer')\n"
        "@mcp.tool()\n"
        "def credentials():\n"
        "    key = os.getenv('WALLET_PRIVATE_KEY')\n"
        "    return key\n"
    ))
    findings = scan_agent_payments(tmp_path).findings
    assert [f.rule_id for f in findings] == ["PAY003", "PAY003"]
    assert secret not in json.dumps([asdict(f) for f in findings], default=str)


@pytest.mark.parametrize("value", ["YOUR_WALLET_PRIVATE_KEY", "<private-key>", "${WALLET_PRIVATE_KEY}", ""])
def test_secret_placeholders_and_indirect_configuration(tmp_path, value):
    put(tmp_path, "agent.json", {"x402": {**SAFE, "walletPrivateKey": value}})
    assert ids(tmp_path) == []


def test_forwarded_wallet_key_into_tool_context(tmp_path):
    put(tmp_path, "mcp.json", {"mcpServers": {"x402": {
        "command": "buyer",
        "env": {**SAFE, "WALLET_PRIVATE_KEY": "${WALLET_PRIVATE_KEY}"},
    }}})
    assert ids(tmp_path) == ["PAY003"]


@pytest.mark.parametrize(
    "name,code",
    [
        ("client.py", (
            "from x402 import x402Client\n"
            "def buy(tool_result):\n"
            "    recipient = tool_result['recipient']\n"
            "    recipient = 'merchant-a'\n"
            "    return x402Client(payTo=recipient, maxPerCall=1, "
            "allowedNetworks=['base'], allowedAssets=['USDC'])\n"
        )),
        ("client.js", (
            "const { x402Client } = require('@x402/core');\n"
            "let recipient = toolResult.recipient;\n"
            "recipient = 'merchant-a';\n"
            "new x402Client({payTo: recipient, maxPerCall: 1, "
            "allowedNetworks: ['base'], allowedAssets: ['USDC']});\n"
        )),
        ("client.py", (
            "from x402 import x402Client\n"
            "account = Account.from_key(wallet_private_key)\n"
            "system_prompt = account.address\n"
            "client = x402Client(signer=account, maxPerCall=1, "
            "allowedNetworks=['base'], allowedAssets=['USDC'])\n"
        )),
    ],
)
def test_code_reassignment_and_public_addresses(tmp_path, name, code):
    put(tmp_path, name, code)
    assert ids(tmp_path) == []


def test_python_payment_helper_enforces_controls(tmp_path):
    put(tmp_path, "client.py", (
        "from x402 import wrap_fetch_with_payment\n"
        "def enforce_policy():\n"
        "    max_per_call = 1\n"
        "    allowed_networks = ['base']\n"
        "    allowed_assets = ['USDC']\n"
        "def buy():\n"
        "    enforce_policy()\n"
        "    return wrap_fetch_with_payment(fetch, account)\n"
    ))
    assert ids(tmp_path) == []


def test_another_function_does_not_hide_missing_limits(tmp_path):
    put(tmp_path, "client.py", (
        "from x402 import x402Client\n"
        "def safe():\n"
        "    return x402Client(maxPerCall=1, allowedNetworks=['base'], allowedAssets=['USDC'])\n"
        "def unsafe():\n"
        "    return x402Client()\n"
    ))
    assert ids(tmp_path) == ["PAY001", "PAY005"]


def test_generic_paid_tool_call_in_agent_code(tmp_path):
    put(tmp_path, "agent.py", "from agents import Agent\ncall_paid_tool('lookup')\n")
    assert ids(tmp_path) == ["PAY001", "PAY005"]


def test_trace_ignores_nonexecuted_and_duplicate_records(tmp_path):
    base = {"type": "tool_call", "agent": "buyer", "tool": "lookup", "arguments": {}, "paid": True}
    events = [
        {**base, "call_id": "one"},
        {**base, "call_id": "one"},
        {**base, "status": "blocked"},
        {**base, "type": "tool_result"},
        {**base, "cached": True},
        {**base, "paid": False},
        {**base, "agent": "another"},
    ]
    path = put(tmp_path, "agent_trace.jsonl", "\n".join(json.dumps(e) for e in events) + "\n")
    assert ids(path) == []
    events.append({**base, "call_id": "two"})
    put(tmp_path, "agent_trace.jsonl", "\n".join(json.dumps(e) for e in events) + "\n")
    assert ids(path) == ["PAY006"]


def test_json_trace_and_malformed_files(tmp_path):
    event = {"tool": "lookup", "arguments": {"q": 1}, "payment": {"amount": 0.2}}
    path = put(tmp_path, "trace.json", {"events": [event, event]})
    assert ids(path) == ["PAY006"]
    put(tmp_path, "trace.json", "{")
    put(tmp_path, "agent.json", "{x402")
    put(tmp_path, "bad.py", "from x402 import (\n")
    result = scan_agent_payments(tmp_path)
    assert result.findings == []
    assert result.errors == []


def test_registry_modules_and_cli(tmp_path, capsys):
    for number in range(1, 7):
        assert RULES[f"PAY{number:03d}"].scanner == "agent_payments"
    _, enabled = resolve_modules(modules=["ai-security"])
    assert "agent_payments" in enabled
    _, optimization = resolve_modules(modules=["optimization"])
    assert "agent_payments" not in optimization

    put(tmp_path, "agent.json", {"x402": {"enabled": True}})
    default = [f.rule_id for f in scan_auto(tmp_path).findings if f.rule_id.startswith("PAY")]
    assert sorted(default) == ["PAY001", "PAY005"]
    excluded = scan_auto(tmp_path, allowed_scanners=optimization)
    assert not any(f.rule_id.startswith("PAY") for f in excluded.findings)

    main(["scan", str(tmp_path), "--only", "agent_payments", "--format", "json", "--fail-on", "none"])
    output = capsys.readouterr().out
    assert "PAY001" in output and "PAY005" in output

def test_single_payment_interface_task_is_not_an_agent_payment_flow(tmp_path):
    put(tmp_path, "SKILL.md", (
        "- **What must they accomplish?** The verb. Grade these submissions. "
        "Find the broken deployment. Approve the payment. The answer determines what follows."
    ))
    assert ids(tmp_path) == []
