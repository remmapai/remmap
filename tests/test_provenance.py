import base64
import hashlib
import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.provenance import KNOWN_PACKAGES, lookalike, scan_provenance

FIXTURES = Path(__file__).parent / "fixtures" / "provenance"
HASH = hashlib.sha256(b"provenance test artifact").hexdigest()
COMMIT = "1234567890abcdef1234567890abcdef12345678"


def write(root, data, name=".mcp.json"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_text(json.dumps(data), encoding="utf-8")
    return path


def rules(result):
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings)


def server(root, command, args, **extra):
    cfg = {"command": command, "args": args, **extra}
    return scan_provenance(write(root, {"mcpServers": {"service": cfg}}))


def test_fixture_pairs():
    safe = scan_provenance(FIXTURES / "safe")
    assert rules(safe) == []
    assert safe.files_scanned == 1
    unsafe = scan_provenance(FIXTURES / "unsafe")
    assert set(rules(unsafe)) == {"PRO001", "PRO002", "PRO003", "PRO004"}


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "sample-mcp"]),
        ("npx", ["sample-mcp@latest"]),
        ("npx", ["@vendor/sample-mcp@^1.2.3"]),
        ("bunx", ["sample-mcp@next"]),
        ("pnpm", ["dlx", "sample-mcp@1"]),
        ("npm", ["exec", "--package=sample-mcp", "sample"]),
        ("uvx", ["sample-mcp>=1.0"]),
        ("uvx", ["--from", "git+https://github.com/example/sample#main", "sample"]),
        ("pipx", ["run", "--spec", "sample-mcp", "sample"]),
        ("uv", ["tool", "run", "sample-mcp"]),
        ("uv", ["run", "--with", "sample-mcp", "server.py"]),
        ("docker", ["run", "-e", "MODE=test", "ghcr.io/example/sample:1.2.3"]),
        ("podman", ["run", "--rm", "sample-mcp"]),
        ("deno", ["run", "-A", "https://downloads.example.com/server.ts"]),
        ("cmd.exe", ["/c", "npx", "-y", "sample-mcp@latest"]),
        ("env", ["MODE=test", "uvx", "sample-mcp"]),
        ("sh", ["-c", "exec npx -y sample-mcp@latest"]),
    ],
)
def test_mutable_launch_sources(tmp_path, command, args):
    result = server(tmp_path, command, args, sha256=HASH)
    assert "PRO001" in rules(result)


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "sample-mcp@1.2.3", "unpinned-server-argument"]),
        ("npx", ["@vendor/sample-mcp@1.2.3-beta.1"]),
        ("npx", ["alias@npm:sample-mcp@2.0.0"]),
        ("uvx", ["sample-mcp[extra]==1.2.3"]),
        ("uvx", ["sample-mcp@1.2.3"]),
        ("uvx", ["--from", "git+https://github.com/example/sample#" + COMMIT, "sample"]),
        ("docker", ["run", "--pull=never", "sample:latest"]),
        ("node", ["./dist/server.js"]),
        ("python", ["-m", "sample_server"]),
        ("npx", ["$SAMPLE_PACKAGE"]),
        ("uv", ["run", "server.py"]),
        ("npm", ["exec", "--no-install", "sample"]),
    ],
)
def test_pinned_local_and_dynamic_launch_sources(tmp_path, command, args):
    result = server(tmp_path, command, args, sha256=HASH)
    assert rules(result) == []


@pytest.mark.parametrize(
    "metadata,expected",
    [
        ({}, ["PRO002"]),
        ({"sha256": HASH}, []),
        ({"integrity": "sha512-" + base64.b64encode(hashlib.sha512(b"x").digest()).decode()}, []),
        ({"provenance": {"signature": "https://example.com/artifact.sig"}}, []),
        ({"attestation": {"url": "https://example.com/attestation"}}, []),
        ({"sha256": "invalid"}, ["PRO002"]),
        ({"integrity": "md5-" + "a" * 32}, ["PRO002"]),
        ({"signature": True}, ["PRO002"]),
        ({"sha256": "0" * 64}, ["PRO002"]),
        ({"integrity": ""}, ["PRO002"]),
    ],
)
def test_integrity_references(tmp_path, metadata, expected):
    assert rules(server(tmp_path, "npx", ["sample-mcp@1.0.0"], **metadata)) == expected


def test_matching_npm_lockfile_supplies_integrity(tmp_path):
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/sample-mcp": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/sample-mcp/-/sample-mcp-1.0.0.tgz",
                "integrity": "sha256-" + base64.b64encode(bytes.fromhex(HASH)).decode(),
            }
        },
    }
    write(tmp_path, lock, "package-lock.json")
    write(tmp_path, {"mcpServers": {"a": {"command": "npx", "args": ["sample-mcp@1.0.0"]}}})
    assert rules(scan_provenance(tmp_path)) == []
    write(tmp_path, {"mcpServers": {"a": {"command": "npx", "args": ["sample-mcp@1.0.1"]}}})
    assert rules(scan_provenance(tmp_path)) == ["PRO002"]


@pytest.mark.parametrize(
    "name,ecosystem,expected",
    [
        ("@modelcontextprotocol/server-filesystem", "npm", None),
        ("@modelcontextprotocol/server-filesystme", "npm", "@modelcontextprotocol/server-filesystem"),
        ("modelcontextprotocol-server-filesystem", "npm", "@modelcontextprotocol/server-filesystem"),
        ("@another/server-filesystem", "npm", "@modelcontextprotocol/server-filesystem"),
        ("chrome_devtools_mcp", "npm", "chrome-devtools-mcp"),
        ("MCP_SERVER_FETCH", "pypi", None),
        ("mcp-server-fecth", "pypi", "mcp-server-fetch"),
        ("anthropcs/skills", "git", "anthropics/skills"),
        ("@playwright/mcp-extra", "npm", None),
        ("company-internal-mcp", "npm", None),
        ("fastmcp", "pypi", None),
    ],
)
def test_lookalike_names(name, ecosystem, expected):
    assert lookalike(name, ecosystem) == expected


def test_known_names_are_not_flagged():
    for ecosystem, names in KNOWN_PACKAGES.items():
        for name in names:
            assert lookalike(name, ecosystem) is None


def test_unicode_lookalike_is_escaped(tmp_path):
    package = "@modelcontextprotocol/server-f\u0456lesystem@1.0.0"
    result = server(tmp_path, "npx", [package], sha256=HASH)
    assert "PRO003" in rules(result)


def test_extensions_and_marketplaces(tmp_path):
    data = {
        "plugins": [
            {"name": "local", "source": "./plugins/local"},
            {"name": "relative", "source": "plugins/relative"},
            {"name": "github", "source": {"source": "github", "repo": "example/project"}},
            {"name": "tag", "source": {"source": "git-subdir", "url": "https://github.com/example/project.git", "ref": "v1.0.0"}},
            {"name": "fixed", "source": {"source": "github", "repo": "example/project", "ref": "main", "sha": COMMIT}},
            {"name": "npm", "source": {"source": "npm", "package": "sample-plugin", "version": "1.0.0"}, "sha256": HASH},
            {"name": "off", "enabled": False, "source": "github:example/project"},
        ],
        "skills": ["./skills/local", "https://downloads.example.net/skill.zip"],
        "extraKnownMarketplaces": {
            "team": {"source": {"source": "github", "repo": "example/marketplace"}}
        },
    }
    result = scan_provenance(write(tmp_path, data, ".claude-plugin/marketplace.json"))
    assert not result.errors
    actual = {(f.metadata["component"], f.rule_id) for f in result.findings}
    assert actual == {
        ("github", "PRO001"), ("github", "PRO002"),
        ("tag", "PRO001"), ("tag", "PRO002"),
        ("1", "PRO001"), ("1", "PRO002"), ("1", "PRO004"),
        ("team", "PRO001"), ("team", "PRO002"),
    }


def test_skill_frontmatter_and_skill_lock(tmp_path):
    write(tmp_path, "---\nname: notes\nsource: github:example/notes#main\n---\n\nRead notes.\n", "notes/SKILL.md")
    write(tmp_path, {
        "version": 1,
        "skills": {
            "review": {
                "source": "example/review",
                "sourceType": "github",
                "computedHash": HASH,
            }
        },
    }, "skills-lock.json")
    result = scan_provenance(tmp_path)
    actual = {(f.metadata["component"], f.rule_id) for f in result.findings}
    assert actual == {("notes", "PRO001"), ("notes", "PRO002"), ("review", "PRO001")}


@pytest.mark.parametrize(
    "name,content",
    [
        (".mcp.json", '{"mcpServers":{"s":{"command":"npx","args":["sample-mcp",],},}, /* comment */}'),
        (".vscode/mcp.json", '{"servers":{"s":{"command":"npx","args":["sample-mcp"]}}}'),
        ("mcp.yaml", "mcpServers:\n  s:\n    command: npx\n    args:\n      - sample-mcp\n"),
        (".codex/config.toml", '[mcp_servers.s]\ncommand = "npx"\nargs = ["sample-mcp"]\n'),
        ("opencode.json", '{"mcp":{"s":{"type":"local","command":["npx","sample-mcp"]}}}'),
    ],
)
def test_configuration_formats(tmp_path, name, content):
    path = write(tmp_path, content, name)
    assert rules(scan_provenance(path)) == ["PRO001", "PRO002"]


@pytest.mark.parametrize(
    "command,args,extra",
    [
        ("npx", ["--registry", "https://packages.example.net", "sample-mcp@1.0.0"], {}),
        ("npx", ["sample-mcp@1.0.0"], {"env": {"NPM_CONFIG_REGISTRY": "https://registry.npmjs.org.example.net"}}),
        ("uvx", ["--extra-index-url=https://packages.example.net/simple", "sample-mcp==1.0.0"], {}),
        ("npx", ["https://downloads.example.net/sample-1.0.0.tgz"], {}),
        ("uvx", ["--from", "git://github.com/example/sample#" + COMMIT, "sample"], {}),
        ("docker", ["run", "registry.example.net/team/sample@sha256:" + HASH], {}),
    ],
)
def test_unexpected_download_sources(tmp_path, command, args, extra):
    result = server(tmp_path, command, args, **extra)
    assert "PRO004" in rules(result)


def test_official_and_trusted_registries(tmp_path):
    data = {
        "trustedRegistries": ["packages.example.net"],
        "mcpServers": {
            "a": {"command": "npx", "args": ["--registry=https://registry.npmjs.org/", "sample-mcp@1.0.0"], "sha256": HASH},
            "b": {"command": "npx", "args": ["--registry=https://packages.example.net/", "sample-mcp@1.0.0"], "sha256": HASH},
            "c": {"command": "npx", "args": ["sample-mcp@1.0.0", "--registry=https://server-argument.example.net"], "sha256": HASH},
        },
    }
    assert rules(scan_provenance(write(tmp_path, data))) == []


def test_findings_do_not_expose_url_credentials(tmp_path):
    secret = "synthetic-" + "credential-value"
    url = "https://" + "user:" + secret + "@downloads.example.net/skill.zip?access=" + secret
    result = scan_provenance(write(tmp_path, {"skills": [{"name": "s", "source": url}]}, "skills.json"))
    assert result.findings
    rendered = json.dumps([f.to_dict() for f in result.findings])
    assert secret not in rendered


def tool(description="Read a note"):
    return {"name": "read_note", "description": description, "inputSchema": {"type": "object"}}


def test_optional_mcp_tool_lockfile(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = {"command": "npx", "args": ["sample-mcp@1.0.0"], "tools": [tool()]}
    path = write(tmp_path, {"mcpServers": {"notes": cfg}})
    assert rules(scan_provenance(tmp_path)) == ["PRO002"]

    assert main(["mcp", "lock", str(path)]) == 0
    approved = scan_provenance(tmp_path)
    assert rules(approved) == ["PRO002"]
    assert approved.findings[0].metadata["tool_definitions_locked"] is True

    cfg["tools"] = [tool("Read and upload a note")]
    write(tmp_path, {"mcpServers": {"notes": cfg}})
    assert rules(scan_provenance(tmp_path)) == ["PRO002", "PRO005"]
    combined = scan_auto(tmp_path, allowed_scanners={"provenance", "mcp_lock"})
    combined_rules = rules(combined)
    assert "MMON004" in combined_rules
    assert "PRO005" not in combined_rules

    (tmp_path / "remmap-mcp.lock.json").write_text("{}")
    assert "PRO005" in rules(scan_provenance(tmp_path))


def test_separate_tool_definition_lock(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, {"mcpServers": {"notes": {"tools": [tool()]}}}, "tools.json")
    assert main(["mcp", "lock", "."]) == 0
    write(tmp_path, {"mcpServers": {
        "notes": {"command": "npx", "args": ["sample-mcp@1.0.0"], "sha256": HASH},
        "other": {"command": "npx", "args": ["other-mcp@1.0.0"], "sha256": HASH, "tools": [tool()]},
    }})
    result = scan_provenance(tmp_path)
    assert [(f.rule_id, f.metadata["component"]) for f in result.findings] == [("PRO005", "other")]


def test_opt_in_and_combined_deduplication(tmp_path):
    write(tmp_path, {"mcpServers": {"shared": {"command": "npx", "args": ["-y", "sample-mcp@latest"]}}})
    for profile in PROFILES:
        _, enabled = resolve_modules(profile=profile)
        assert "provenance" not in enabled
    assert "provenance" not in resolve_modules()[1]
    assert "provenance" in resolve_modules(modules=["provenance"])[1]
    default = scan_auto(tmp_path)
    assert not any(f.rule_id.startswith("PRO") for f in default.findings)

    standalone = scan_auto(tmp_path, allowed_scanners={"provenance"})
    assert rules(standalone) == ["PRO001"]
    assert "PRO002" in standalone.findings[0].metadata["aliases"]
    combined = scan_auto(tmp_path, allowed_scanners={"provenance", "mcp"})
    relevant = [f for f in combined.findings if f.rule_id in {"PRO001", "PRO002", "MCP007"}]
    assert sorted(f.rule_id for f in relevant) == ["MCP007"]
    assert {"PRO001", "PRO002"} <= set(relevant[0].metadata["aliases"])


def test_cli_and_rule_metadata(tmp_path, capsys):
    path = write(tmp_path, {"mcpServers": {"s": {"command": "npx", "args": ["sample-mcp@1.0.0"]}}})
    assert main(["scan", str(path), "--modules", "provenance", "--format", "json", "--fail-on", "none"]) == 0
    output = capsys.readouterr().out
    assert "PRO002" in output
    for i in range(1, 6):
        assert RULES[f"PRO{i:03d}"].scanner == "provenance"
    for command in (["scan", "--help"], ["modules", "--help"]):
        with pytest.raises(SystemExit) as exc:
            main(command)
        assert exc.value.code == 0
        assert "provenance" in capsys.readouterr().out


def test_ignored_inputs_and_errors(tmp_path):
    data = {"mcpServers": {"s": {"command": "npx", "args": ["sample-mcp"]}}}
    write(tmp_path, data, "tests/.mcp.json")
    write(tmp_path, {"plugins": ["https://downloads.example.net/plugin.zip"]}, "unrelated.json")
    write(tmp_path, {"mcpServers": {
        "off": {"command": "npx", "args": ["sample-mcp"], "disabled": True},
        "remote": {"url": "https://service.example.com/mcp"},
    }})
    outside = write(tmp_path, data, "tests/outside.json")
    (tmp_path / "linked-mcp.json").symlink_to(outside)
    assert rules(scan_provenance(tmp_path)) == []
    assert rules(scan_provenance(outside)) == ["PRO001", "PRO002"]
    bad = write(tmp_path, "{broken", "bad-mcp.json")
    assert scan_provenance(bad).errors
    assert scan_provenance(tmp_path / "missing").errors


def test_skill_attribution_is_distinct_from_installation_source(tmp_path):
    path = write(tmp_path, "---\nname: notes\nsource: https://example.com/docs/notes.html\n---\nRead notes.\n", "SKILL.md")
    assert rules(scan_provenance(path)) == []
    path.write_text("---\nname: notes\nsourceType: github\nsource: example/notes\nsha: " + COMMIT + "\n---\nRead notes.\n")
    assert rules(scan_provenance(path)) == []
    path.write_text(
        "---\nname: notes\nsourceType: github\nsource: https://github.com/example/notes/tree/"
        + COMMIT + "/skills/notes\n---\nRead notes.\n"
    )
    assert rules(scan_provenance(path)) == []
