import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.identity_audit import scan_identity

FIXTURES = Path(__file__).parent / "fixtures" / "identity_audit"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"


def put(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        content if isinstance(content, str) else json.dumps(content), encoding="utf-8"
    )
    return path


def rules(root):
    result = scan_identity(root)
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings)


def ref(name):
    return "$" + "{" + name + "}"


def servers(first, second):
    return {
        "mcpServers": {
            "alpha": {"url": "https://alpha.example.org/mcp", **first},
            "beta": {"url": "https://beta.example.org/mcp", **second},
        }
    }


def py(body):
    return (
        "import os\nimport time\nimport jwt\nimport httpx\nfrom agents import Agent\n\n"
        + body
    )


def card(**extra):
    return {
        "name": "card-agent",
        "url": "https://agent.example.org",
        "protocolVersion": "1.0",
        "skills": [],
        **extra,
    }


def test_fixtures():
    unsafe = scan_identity(FIXTURES / "unsafe")
    assert not unsafe.errors
    assert {f.rule_id for f in unsafe.findings} == {f"NHI{i:03d}" for i in range(1, 6)}
    assert len(unsafe.findings) == 7
    shared = next(
        f
        for f in unsafe.findings
        if f.rule_id == "NHI001" and f.target.endswith("agents.json")
    )
    assert len(shared.metadata["locations"]) == 2
    assert shared.line > 2
    safe = scan_identity(FIXTURES / "safe")
    assert not safe.errors
    assert safe.findings == []


@pytest.mark.parametrize(
    "first,second,expected",
    [
        (
            {"headers": {"Authorization": "Bearer " + ref("SERVICE_TOKEN")}},
            {"env": {"SERVICE_TOKEN": "$SERVICE_TOKEN"}},
            ["NHI001"],
        ),
        (
            {"env": {"SERVICE_TOKEN": ref("SERVICE_TOKEN")}},
            {"env": {"SERVICE_TOKEN": ref("OTHER_TOKEN")}},
            [],
        ),
        (
            {"env": {"OPENAI_API_KEY": ref("OPENAI_API_KEY")}},
            {"env": {"OPENAI_API_KEY": ref("OPENAI_API_KEY")}},
            [],
        ),
        (
            {"headers": {"X-API-Key": "<your-api-key>"}},
            {"headers": {"X-API-Key": "<your-api-key>"}},
            [],
        ),
        (
            {"env": {"SERVICE_TOKEN": ref("SERVICE_TOKEN")}},
            {"disabled": True, "env": {"SERVICE_TOKEN": ref("SERVICE_TOKEN")}},
            [],
        ),
        (
            {"bearer_token_env_var": "SERVICE_TOKEN"},
            {"env": {"ACCESS_TOKEN": ref("SERVICE_TOKEN")}},
            ["NHI001"],
        ),
        (
            {"env": {"SERVICE_TOKEN": {"secretRef": "shared-service"}}},
            {"env": {"SERVICE_TOKEN": {"secretRef": "shared-service"}}},
            ["NHI001"],
        ),
        (
            {"env": {"REGION": "region-1234567890"}},
            {"env": {"REGION": "region-1234567890"}},
            [],
        ),
    ],
)
def test_shared_credentials(tmp_path, first, second, expected):
    put(tmp_path, ".mcp.json", servers(first, second))
    assert rules(tmp_path) == expected


def test_literal_credential_is_not_exposed(tmp_path):
    value = "abc123" + "Q7x9" * 5
    put(
        tmp_path,
        ".mcp.json",
        servers(
            {"headers": {"X-API-Key": value}},
            {"headers": {"X-API-Key": value}},
        ),
    )
    result = scan_identity(tmp_path)
    assert [f.rule_id for f in result.findings] == ["NHI001"]
    assert value not in json.dumps([f.to_dict() for f in result.findings])


def test_aliases_of_same_endpoint(tmp_path):
    data = servers(
        {"env": {"SERVICE_TOKEN": ref("SERVICE_TOKEN")}},
        {
            "url": "https://alpha.example.org/mcp",
            "env": {"SERVICE_TOKEN": ref("SERVICE_TOKEN")},
        },
    )
    put(tmp_path, ".mcp.json", data)
    assert rules(tmp_path) == []


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({"forward_user_token": True}, ["NHI002"]),
        ({"forward_user_token": False}, []),
        ({"token_exchange": {"grant_type": EXCHANGE}}, ["NHI002"]),
        (
            {
                "token_exchange": {
                    "grant_type": EXCHANGE,
                    "audience": "https://api.example.org",
                    "scope": "read",
                }
            },
            [],
        ),
        (
            {
                "token_exchange": {
                    "grant_type": EXCHANGE,
                    "resource": "https://api.example.org",
                }
            },
            [],
        ),
        (
            {
                "token_exchange": {
                    "grant_type": EXCHANGE,
                    "audience": "*",
                    "scope": "read",
                }
            },
            ["NHI002"],
        ),
        (
            {
                "token_exchange": {
                    "grant_type": EXCHANGE,
                    "audience": "https://api.example.org",
                    "scope": "*",
                }
            },
            ["NHI002"],
        ),
        ({"requested_token_use": "on_behalf_of"}, ["NHI002"]),
        ({"grant_type": "client_credentials"}, []),
        ({"delegation": {"audience": None}}, ["NHI002"]),
        (
            {"delegation": {"audience": "https://api.example.org", "scopes": ["read"]}},
            [],
        ),
    ],
)
def test_delegation_configuration(tmp_path, settings, expected):
    put(tmp_path, "agents.json", {"agents": [{"name": "worker", **settings}]})
    assert rules(tmp_path) == expected


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({"token_ttl": "never"}, ["NHI003"]),
        ({"expires_in": 0}, ["NHI003"]),
        ({"access_token_ttl": 365 * 86400}, ["NHI003"]),
        ({"token_ttl_days": 91}, ["NHI003"]),
        ({"token_never_expires": True}, ["NHI003"]),
        ({"token_ttl": "90d"}, []),
        ({"token_ttl": 900}, []),
        ({"token_ttl": None}, []),
        ({"cache_ttl": 0}, []),
        ({"refresh_token_ttl": "never"}, []),
        ({}, []),
    ],
)
def test_token_lifetime(tmp_path, settings, expected):
    put(tmp_path, "agents.json", {"agents": [{"name": "worker", **settings}]})
    assert rules(tmp_path) == expected


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({"signed_identity": True}, ["NHI004"]),
        ({"signed_identity": False}, []),
        ({}, []),
        ({"identity": {"type": "signed"}}, ["NHI004"]),
        ({"identity": {"type": "signed", "signature": "synthetic-signature"}}, []),
        ({"signed": True, "signatures": []}, ["NHI004"]),
        (
            {
                "signed": True,
                "signatures": [
                    {"protected": "eyJhbGciOiJIUzI1NiJ9", "signature": "abc"}
                ],
            },
            [],
        ),
        (
            {
                "signed": True,
                "signatures": [
                    {"protected": "eyJhbGciOiJub25lIn0", "signature": "abc"}
                ],
            },
            ["NHI004"],
        ),
        ({"verify_agent_card_signature": False}, ["NHI004"]),
        ({"verify_agent_card_signature": True}, []),
    ],
)
def test_signed_agent_card(tmp_path, settings, expected):
    put(tmp_path, "agent-card.json", card(**settings))
    assert rules(tmp_path) == expected


def test_signatures_for_mcp_and_detached_files(tmp_path):
    manifest = put(
        tmp_path,
        "server.json",
        {
            "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
            "name": "org.example/service",
            "version": "1.0.0",
            "packages": [],
            "signed_identity": True,
        },
    )
    assert rules(tmp_path) == ["NHI004"]
    put(tmp_path, "server.json.sig", "synthetic-signature")
    assert rules(tmp_path) == []
    assert rules(manifest) == []


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({"inherit_credentials": True}, ["NHI005"]),
        ({"credentials": "all"}, ["NHI005"]),
        ({"credentials": ["*"]}, ["NHI005"]),
        ({"credentials": ["reader"]}, []),
        ({"inherit_credentials": False}, []),
        ({"inherit_credentials": True, "allowed_credentials": ["reader"]}, []),
        ({"inherit_credentials": True, "allowed_credentials": ["*"]}, ["NHI005"]),
        ({}, []),
    ],
)
def test_subagent_credentials(tmp_path, settings, expected):
    put(
        tmp_path,
        "agents.json",
        {"agents": [{"name": "parent", "subagents": [{"name": "child", **settings}]}]},
    )
    assert rules(tmp_path) == expected


@pytest.mark.parametrize(
    "name,content",
    [
        ("agents.yaml", "agents:\n  - name: worker\n    token_ttl: never\n"),
        ("agents.toml", "[mcp_servers.alpha]\nforward_user_token = true\n"),
        (
            "agents.jsonc",
            '{\n // agent settings\n "agents": [{"name": "worker", "token_ttl": "never"}]\n}',
        ),
    ],
)
def test_configuration_formats(tmp_path, name, content):
    put(tmp_path, name, content)
    assert len(rules(tmp_path)) == 1


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            'def send(request):\n    token = request.headers.get("Authorization")\n    return httpx.post("https://api.example.org", headers={"Authorization": token})\n',
            ["NHI002"],
        ),
        (
            'def send(request):\n    token = request.headers["Authorization"]\n    return httpx.post("https://api.example.org", headers={"Authorization": f"Bearer {exchange(token)}"})\n',
            [],
        ),
        (
            'def send():\n    token = os.getenv("SERVICE_TOKEN")\n    return httpx.post("https://api.example.org", headers={"Authorization": f"Bearer {token}"})\n',
            [],
        ),
        (
            'def exchange(token):\n    return httpx.post("https://id.example.org", data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token})\n',
            ["NHI002"],
        ),
        (
            'def exchange(token):\n    data = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token}\n    data["audience"] = "https://api.example.org"\n    return data\n',
            [],
        ),
        (
            'def exchange(token, policy):\n    return {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token, **policy}\n',
            [],
        ),
        (
            'def issue(key):\n    return jwt.encode({"sub": "agent", "exp": time.time() + 365 * 86400}, key)\n',
            ["NHI003"],
        ),
        (
            'def issue(key):\n    return jwt.encode({"sub": "agent", "exp": time.time() + 3600}, key)\n',
            [],
        ),
        (
            'def issue(key, expires):\n    return jwt.encode({"sub": "agent", "exp": expires}, key)\n',
            [],
        ),
        (
            'def load_agent_card(token):\n    return jwt.decode(token, options={"verify_signature": False})\n',
            ["NHI004"],
        ),
        (
            'def load_agent_card(token, key):\n    jwt.decode(token, options={"verify_signature": False})\n    return jwt.decode(token, key, algorithms=["RS256"])\n',
            [],
        ),
        (
            'def inspect_cache_entry(token):\n    return jwt.decode(token, options={"verify_signature": False})\n',
            [],
        ),
        (
            'def child(parent):\n    return SubAgent(name="child", credentials=dict(parent.credentials))\n',
            ["NHI005"],
        ),
        (
            'def child(parent):\n    return SubAgent(name="child", credentials={"reader": parent.credentials["reader"]})\n',
            [],
        ),
    ],
)
def test_python_checks(tmp_path, body, expected):
    put(tmp_path, "application.py", py(body))
    assert rules(tmp_path) == expected


DELEGATE = """def delegate(token):
    request = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token}
    HELPER
    return request
"""
SECURITY = """def restrict(request):
    request["audience"] = "https://api.example.org"
    request["scope"] = "read"
"""


@pytest.mark.parametrize(
    "imports,call",
    [
        ("from security import restrict", "restrict(request)"),
        ("from .security import restrict as narrow", "narrow(request)"),
        ("import security", "security.restrict(request)"),
        ("import security as sec", "sec.restrict(request)"),
    ],
)
def test_imported_sibling_controls(tmp_path, imports, call):
    put(tmp_path, "security.py", SECURITY)
    put(
        tmp_path,
        "application.py",
        py(imports + "\n\n" + DELEGATE.replace("HELPER", call)),
    )
    assert rules(tmp_path) == []


def test_unused_or_unrelated_imports_do_not_suppress(tmp_path):
    put(tmp_path, "security.py", SECURITY + "\ndef describe():\n    return 'status'\n")
    put(
        tmp_path,
        "application.py",
        py(
            "from security import restrict, describe\n\n"
            + DELEGATE.replace("HELPER", "describe()")
        ),
    )
    assert rules(tmp_path) == ["NHI002"]


def test_imported_decorator_and_parent_package(tmp_path):
    put(
        tmp_path,
        "app/security.py",
        SECURITY
        + """
def restricted(fn):
    def wrapper(request):
        request["audience"] = "https://api.example.org"
        return fn(request)
    return wrapper
""",
    )
    body = "from .security import restricted\n\n@restricted\ndef delegate(request):\n    return {'grant_type': 'urn:ietf:params:oauth:grant-type:token-exchange', 'subject_token': 't'}\n"
    put(tmp_path, "app/flow.py", py(body))
    assert rules(tmp_path) == []


def test_registered_imported_signature_verification(tmp_path):
    put(
        tmp_path,
        "security.py",
        """import jwt

def verify_agent_card(card, key):
    return jwt.decode(card, key, algorithms=["RS256"])
""",
    )
    put(
        tmp_path,
        "application.py",
        py("""from security import verify_agent_card

server = create_app()
config = {}
add_middleware(verify_agent_card)

def load_agent_card(token):
    return jwt.decode(token, options={"verify_signature": False})
"""),
    )
    assert rules(tmp_path) == []


def test_entry_module_registers_control(tmp_path):
    put(tmp_path, "flow.py", py(DELEGATE.replace("HELPER", "pass")))
    assert rules(tmp_path) == ["NHI002"]
    put(tmp_path, "security.py", SECURITY)
    put(
        tmp_path,
        "main.py",
        """import flow
from security import restrict

app.use(restrict)
""",
    )
    assert rules(tmp_path) == []


def test_imported_constants(tmp_path):
    put(
        tmp_path,
        "settings.py",
        """POLICY = {
    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
    "audience": "https://api.example.org",
    "scope": "read",
}
""",
    )
    put(
        tmp_path,
        "application.py",
        py("""from settings import POLICY

def delegate(token):
    return {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token, **POLICY}
"""),
    )
    assert rules(tmp_path) == []


@pytest.mark.parametrize(
    "layout", ["sdk-directory", "python-package", "node-package", "generic-adapter"]
)
def test_reusable_library_internals_are_not_reported(tmp_path, layout):
    body = """def forward(request):
    token = request.headers.get("Authorization")
    return httpx.post("https://api.example.org", headers={"Authorization": token})

def exchange(token):
    return {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token}
"""
    name = "application.py"
    if layout == "sdk-directory":
        name = "sdk/application.py"
    elif layout == "python-package":
        put(tmp_path, "pyproject.toml", '[project]\nname = "example-agent-sdk"\n')
    elif layout == "node-package":
        put(tmp_path, "package.json", {"name": "@modelcontextprotocol/sdk"})
    else:
        body = "class TransportAdapter:\n" + "".join(
            "    " + line + "\n" for line in body.splitlines()
        )
    put(tmp_path, name, py(body))
    assert rules(tmp_path) == []
    # An application outside the reusable component is still checked.
    if layout == "sdk-directory":
        put(tmp_path, "consumer.py", py(body))
        assert rules(tmp_path) == ["NHI002", "NHI002"]


def test_ignored_files_and_direct_selection(tmp_path):
    unsafe = {"agents": [{"name": "worker", "token_ttl": "never"}]}
    put(tmp_path, "tests/agents.json", unsafe)
    put(tmp_path, "docs/agents.json", unsafe)
    put(tmp_path, "examples/agents.json", unsafe)
    put(tmp_path, "package.json", {"name": "application", **unsafe})
    put(tmp_path, "tsconfig.json", '{// comment\n"compilerOptions": {}}\n')
    put(
        tmp_path,
        "schema.json",
        {"type": "object", "properties": {"agents": {"default": unsafe}}},
    )
    put(tmp_path, "unrelated.py", 'agent = {"token_ttl": "never"}\n')
    put(tmp_path, "other.json", {"service": {"expires_in": 0}})
    assert rules(tmp_path) == []
    assert rules(tmp_path / "tests/agents.json") == ["NHI003"]


def test_symlinks_and_errors(tmp_path):
    outside = put(
        tmp_path,
        "outside/agents.json",
        {"agents": [{"name": "worker", "token_ttl": "never"}]},
    )
    root = tmp_path / "project"
    root.mkdir()
    (root / "agents.json").symlink_to(outside)
    assert scan_identity(root).findings == []
    assert scan_identity(tmp_path / "missing").errors
    put(root, "broken.json", "{")
    assert not scan_identity(root).errors
    put(root, ".mcp.json", "{")
    assert scan_identity(root).errors


def test_import_outside_scan_root_is_ignored(tmp_path):
    put(tmp_path, "security.py", SECURITY)
    root = tmp_path / "project"
    put(
        root,
        "application.py",
        py(
            "from ..security import restrict\n\n"
            + DELEGATE.replace("HELPER", "restrict(request)")
        ),
    )
    assert rules(root) == ["NHI002"]


def test_opt_in_module_and_cli(capsys):
    assert resolve_modules(modules=["agent-identity"])[1] == {"identity_audit"}
    assert "identity_audit" not in resolve_modules()[1]
    assert all("agent-identity" not in mods for mods in PROFILES.values())
    target = FIXTURES / "unsafe"
    code = main(
        [
            "scan",
            str(target),
            "--modules",
            "agent-identity",
            "--format",
            "json",
            "--fail-on",
            "high",
        ]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "NHI002" in output
    for i in range(1, 6):
        assert RULES[f"NHI{i:03d}"].scanner == "identity_audit"
    default = scan_auto(target)
    assert not any(f.rule_id.startswith("NHI") for f in default.findings)
