import hashlib
import hmac
import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.handoff_chain import GENESIS, create_chain, verify_chain
from remmap.modules import PROFILES
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.signed_handoffs import scan_signed_handoffs

FIXTURES = Path(__file__).parent / "fixtures" / "signed_handoffs"
KEY = "k7V2" * 10


def write(root, data, name="config.json"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def rules(result):
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings if f.rule_id.startswith("HND"))


def message(**changes):
    data = {
        "from_agent": "planner", "to_agent": "worker", "task": "prepare report",
        "signature": "sample-signature", "nonce": "message-1",
    }
    data.update(changes)
    return data


def scan(root, data, name="config.json"):
    return rules(scan_signed_handoffs(write(root, data, name)))


def test_fixture_pairs():
    unsafe = scan_signed_handoffs(FIXTURES / "unsafe")
    safe = scan_signed_handoffs(FIXTURES / "safe")
    assert set(rules(unsafe)) == {f"HND00{i}" for i in range(1, 6)}
    assert rules(safe) == []
    assert safe.files_scanned == 4
    assert unsafe.files_scanned == 3
    for folder in ("safe", "unsafe"):
        for path in (FIXTURES / folder).iterdir():
            direct = scan_signed_handoffs(path)
            assert not direct.errors
            assert direct.files_scanned == 1
            assert bool(rules(direct)) == (folder == "unsafe")


@pytest.mark.parametrize("container", [
    "agent_handoff", "agentHandoff", "a2a-delegation", "multi_agent_handoffs",
    "shared_agent_tasks", "shared_task_records",
])
@pytest.mark.parametrize("signature", [None, "", [], {}, False])
def test_missing_signatures(tmp_path, container, signature):
    assert scan(tmp_path, {container: message(signature=signature)}) == ["HND001"]


@pytest.mark.parametrize("field", ["signature", "signatures", "hmac", "mac", "jws", "proof"])
def test_supported_authentication_fields(tmp_path, field):
    data = message()
    del data["signature"]
    data[field] = "sample-authentication"
    assert scan(tmp_path, {"agent_handoff": data}) == []


def test_unkeyed_hash_does_not_authenticate(tmp_path):
    data = message()
    del data["signature"]
    data["content_hash"] = "a" * 64
    assert scan(tmp_path, {"shared_agent_task": data}) == ["HND001"]


@pytest.mark.parametrize("changes", [
    {"verify_signatures": False},
    {"verify": "false"},
    {"allow_unsigned": True},
    {"alg": "none"},
    {"algorithms": ["EdDSA", "NONE"]},
    {"alg": "md5"},
    {"header": {"alg": "none"}},
    {"security": {"verify_hmac": False}},
    {"shared_secret": "lantern-quartz-8274"},
    {"signing": {"hmac_key": "lantern-quartz-8274"}},
])
def test_insecure_verification(tmp_path, changes):
    assert scan(tmp_path, {"agent_handoff": message(**changes)}) == ["HND002"]


@pytest.mark.parametrize("changes", [
    {"verify_signatures": True},
    {"allow_unsigned": False},
    {"algorithms": ["EdDSA", "ES256"]},
    {"shared_secret": "$" + "{HANDOFF_KEY}"},
    {"shared_secret": "env:HANDOFF_KEY"},
    {"signing_key_env": "HANDOFF_KEY"},
    {"signing_key": "<load-from-secret-manager>"},
])
def test_secure_verification(tmp_path, changes):
    assert scan(tmp_path, {"agent_handoff": message(**changes)}) == []


@pytest.mark.parametrize("field", ["nonce", "timestamp", "expires_at", "seq", "jti"])
def test_replay_fields(tmp_path, field):
    data = message()
    del data["nonce"]
    assert scan(tmp_path, {"agent_delegation": data}) == ["HND003"]
    data[field] = "value-1"
    assert scan(tmp_path, {"agent_delegation": data}) == []


def test_metadata_authentication_and_replay(tmp_path):
    data = message()
    del data["signature"]
    del data["nonce"]
    data["metadata"] = {"hmac": "sample", "nonce": "n-1"}
    assert scan(tmp_path, {"agent_handoff": data}) == []


def test_policies(tmp_path):
    assert scan(tmp_path, {"agent_handoff": {"require_signature": False, "require_nonce": False}}) == ["HND001", "HND003"]
    assert scan(tmp_path, {"agent_handoff": {"require_signature": True, "ttl": 300}}) == []
    assert scan(tmp_path, {"agent_handoff": {"require_signature": True, "ttl": 0}}) == ["HND003"]
    assert scan(tmp_path, {"agent_handoff": {"authentication": "mtls", "require_nonce": True}}) == []
    assert scan(tmp_path, {"agent_handoff": {"enabled": False}}) == []
    assert scan(tmp_path, {"agent_handoff": {"max_turns": 3}}) == []


@pytest.mark.parametrize("config,expected", [
    ({"append_only": True}, ["HND004"]),
    ({"hash_chain": False}, ["HND004"]),
    ({"hash_chain": True}, []),
    ({"integrity": "hash-chain"}, []),
    ({"entries": [{"event": "created"}]}, ["HND004"]),
    ({"entries": [{"prev_hash": GENESIS, "hash": "a" * 64}]}, []),
    ({"hash_chain": True, "entries": [{"event": "created"}]}, ["HND004"]),
    ({"prev_hash": None, "hash": "a" * 64}, []),
    ({"hash_chain": False, "enabled": False}, []),
])
def test_logs(tmp_path, config, expected):
    assert scan(tmp_path, {"agent_audit_log": config}) == expected


@pytest.mark.parametrize("config,expected", [
    ({"writable_by": "*"}, ["HND005"]),
    ({"writers": ["planner", "*"]}, ["HND005"]),
    ({"write_access": "any_agent"}, ["HND005"]),
    ({"allow_any_agent_write": True}, ["HND005"]),
    ({"permissions": {"*": ["read", "write"]}}, ["HND005"]),
    ({"permissions": {"write": "*"}}, ["HND005"]),
    ({"acl": [{"principal": "*", "permission": "write"}]}, ["HND005"]),
    ({"mode": "0666"}, ["HND005"]),
    ({"writable_by": ["planner"]}, []),
    ({"permissions": {"*": ["read"]}}, []),
    ({"acl": [{"principal": "*", "permission": "read"}]}, []),
    ({"mode": "0600"}, []),
    ({"storage": "sqlite"}, []),
    ({"read_only": True, "writable_by": "*"}, []),
])
@pytest.mark.parametrize("container", ["shared_agent_memory", "agent_handoff_store"])
def test_store_permissions(tmp_path, container, config, expected):
    assert scan(tmp_path, {container: config}) == expected


@pytest.mark.parametrize("data", [
    {"handoff": {"from": "cell-a", "to": "cell-b", "task": "move"}},
    {"agent_message": {"role": "assistant", "content": "hello"}},
    {"audit_log": {"append_only": True}},
    {"shared_memory": {"writable_by": "*"}},
    {"cache": {"verify": False, "shared_secret": "lantern-quartz-8274"}},
    {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {
        "agent_handoff": {"task": {"type": "string"}}}},
    {"properties": {"agent_handoff": {"task": {"type": "string"}}}},
    {"name": "worker", "protocolVersion": "0.3", "skills": [], "signatures": []},
    {"a2a_task": {"id": "1", "status": {"state": "completed"}}},
])
def test_unrelated_configuration(tmp_path, data):
    assert scan(tmp_path, data) == []


def test_generic_handoff_with_agent_participants(tmp_path):
    data = {"from_agent": "a", "to_agent": "b", "payload": {"action": "run"}}
    assert scan(tmp_path, {"handoff": data}) == ["HND001", "HND003"]


def test_formats_and_line_numbers(tmp_path):
    unsafe = {"task": "prepare report"}
    assert scan(tmp_path, "agent_handoff:\n  task: prepare report\n", "config.yaml") == ["HND001", "HND003"]
    assert scan(tmp_path, '[agent_handoff]\ntask = "prepare report"\n', "config.toml") == ["HND001", "HND003"]
    jsonc = '{\n // handoff\n "agent_handoff": {"task": "prepare report"}\n}\n'
    assert scan(tmp_path, jsonc, "config.jsonc") == ["HND001", "HND003"]
    path = write(tmp_path, json.dumps(message()) + "\n" + json.dumps({"agent_handoff": unsafe}) + "\n", "events.jsonl")
    result = scan_signed_handoffs(path)
    assert rules(result) == ["HND001", "HND003"]
    assert {f.line for f in result.findings} == {2}
    assert scan(tmp_path, unsafe, "agent_handoff.json") == ["HND001", "HND003"]


def test_yaml_alias_cycle(tmp_path):
    pytest.importorskip("yaml")
    text = "root: &root\n  self: *root\n  agent_audit_log:\n    hash_chain: false\n"
    assert scan(tmp_path, text, "config.yml") == ["HND004"]


@pytest.mark.parametrize("source,expected", [
    ('agent_handoff = {"task": task}\n', ["HND001", "HND003"]),
    ('agent_handoff = {"task": task}\nagent_handoff["signature"] = sign(task)\nagent_handoff["nonce"] = nonce\n', []),
    ('agent_handoff = {"task": task, "nonce": nonce}\nagent_handoff.update(signature=sig)\n', []),
    ('agent_handoff = sign_message({"task": task, "nonce": nonce})\n', []),
    ('agent_handoff = {**base, "task": task}\n', []),
    ('agent_handoff = dict(task=task, signature=sig, nonce=nonce)\n', []),
    ('config = {"agent_handoff": {"verify": enabled, "require_signature": True, "require_nonce": True}}\n', []),
    ('def receive_agent_handoff(message):\n    return message["task"]\n', ["HND002", "HND003"]),
    ('def receive_agent_handoff(message):\n    ...\n', []),
    ('def receive_agent_handoff(message):\n    return service.handle_handoff(message)\n', []),
    ('def receive_agent_handoff(message):\n    verify_signature(message)\n    return message\n', ["HND003"]),
    ('import jwt\ndef receive_agent_handoff(token, nonce):\n    jwt.decode(token, options={"verify_signature": False})\n    return nonce\n', ["HND002"]),
    ('import hmac\ndef send_agent_handoff(data):\n    return hmac.new(b"lantern-quartz-8274", data, "sha256").hexdigest()\n', ["HND002"]),
    ('AGENT_HANDOFF_SECRET = os.getenv("KEY", "lantern-quartz-8274")\n', ["HND002"]),
    ('AGENT_HANDOFF_SECRET = os.environ["KEY"]\n', []),
    ('agent_ledger = []\nagent_ledger.append(event)\n', ["HND004"]),
    ('agent_ledger[0] = event\n', ["HND004"]),
    ('agent_ledger.clear()\n', ["HND004"]),
    ('open("agent_audit_log.jsonl", "w")\n', ["HND004"]),
    ('open("agent_audit_log.jsonl", "r")\n', []),
    ('agent_ledger.append({"prev_hash": previous, "hash": current})\n', []),
    ('import os\nos.chmod("agent_memory.json", 0o666)\n', ["HND005"]),
    ('import os\nos.chmod("report.json", 0o666)\n', []),
    ('shared_agent_memory = SharedStore(writable_by="*")\n', ["HND005"]),
    ('agent_message = {"role": "user", "content": "hello"}\n', []),
    ('def handoff(task):\n    return {"task": task}\n', []),
    ('import hmac\nhmac.new(b"lantern-quartz-8274", data, "sha256")\n', []),
])
def test_python(tmp_path, source, expected):
    assert scan(tmp_path, source, "app.py") == expected


def test_traversal_and_symlinks(tmp_path):
    hidden = write(tmp_path, {"agent_audit_log": {"hash_chain": False}}, "tests/config.json")
    assert rules(scan_signed_handoffs(tmp_path)) == []
    assert rules(scan_signed_handoffs(hidden)) == ["HND004"]
    link = tmp_path / "link.json"
    link.symlink_to(hidden)
    assert rules(scan_signed_handoffs(link)) == []
    assert rules(scan_signed_handoffs(tmp_path)) == []


def test_invalid_input(tmp_path):
    assert scan_signed_handoffs(tmp_path / "missing").errors
    bad = write(tmp_path, "{ invalid agent_handoff", "bad.json")
    assert scan_signed_handoffs(bad).errors
    assert not scan_signed_handoffs(tmp_path).errors
    py = write(tmp_path, "def agent_handoff(:", "bad.py")
    assert scan_signed_handoffs(py).errors


def test_findings_do_not_copy_content(tmp_path):
    secret = "lantern-quartz-8274"
    result = scan_signed_handoffs(write(tmp_path, {
        "agent_handoff": {"task": "private task content", "shared_secret": secret}
    }))
    output = json.dumps([f.to_dict() for f in result.findings], default=str)
    assert result.findings
    assert secret not in output
    assert "private task content" not in output


def test_module_is_opt_in():
    assert all(f"HND00{i}" in RULES for i in range(1, 6))
    assert all("signed-handoffs" not in profile for profile in PROFILES.values())


def test_default_and_enabled_scan(tmp_path):
    write(tmp_path, {"agent_audit_log": {"hash_chain": False}})
    assert "signed_handoffs" not in scan_auto(tmp_path).scanners_run
    enabled = scan_auto(tmp_path, allowed_scanners={"signed_handoffs"})
    assert [f.rule_id for f in enabled.findings if f.rule_id.startswith("HND")] == ["HND004"]


def test_cli_scan_and_help(tmp_path, capsys):
    path = write(tmp_path, {"agent_audit_log": {"hash_chain": False}})
    code = main(["scan", str(path), "--modules", "signed-handoffs", "--format", "json", "--fail-on", "none"])
    assert code == 0
    assert "HND004" in capsys.readouterr().out
    for args, expected in [
        (["--help"], "handoff"),
        (["scan", "--help"], "signed-handoffs"),
        (["modules", "--help"], "signed-handoffs"),
        (["handoff", "--help"], "verify"),
        (["handoff", "verify", "--help"], "--expected-head"),
    ]:
        with pytest.raises(SystemExit) as exc:
            main(args)
        assert exc.value.code == 0
        assert expected in capsys.readouterr().out


def make_chain(tmp_path, key=None):
    source = write(tmp_path, '{"event":"one"}\n{"event":"two"}\n{"event":"three"}\n', "input.jsonl")
    output = tmp_path / "chain.jsonl"
    return output, create_chain(source, output, key)


def test_chain_format(tmp_path):
    output, result = make_chain(tmp_path, KEY.encode())
    entries = [json.loads(line) for line in output.read_text().splitlines()]
    assert entries[0]["prev_hash"] == GENESIS
    for i, entry in enumerate(entries):
        body = json.dumps(
            {"record": entry["record"], "seq": i, "prev_hash": entry["prev_hash"]},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode()
        assert entry["hash"] == hashlib.sha256(body).hexdigest()
        assert entry["hmac"] == hmac.new(KEY.encode(), body, hashlib.sha256).hexdigest()
        if i:
            assert entry["prev_hash"] == entries[i - 1]["hash"]
    verified = verify_chain(output, KEY.encode(), result["head"])
    assert verified["ok"] and verified["hmac_verified"] and verified["records"] == 3
    assert not verify_chain(output)["hmac_verified"]


@pytest.mark.parametrize("mutation", ["content", "remove", "reorder", "duplicate", "sequence", "boolean", "extra", "mac", "no-mac"])
def test_chain_detects_tampering(tmp_path, mutation):
    output, _ = make_chain(tmp_path, KEY.encode())
    entries = [json.loads(line) for line in output.read_text().splitlines()]
    if mutation == "content":
        entries[1]["record"]["event"] = "changed"
    elif mutation == "remove":
        del entries[1]
    elif mutation == "reorder":
        entries[0], entries[1] = entries[1], entries[0]
    elif mutation == "duplicate":
        entries.insert(1, entries[0])
    elif mutation == "sequence":
        entries[1]["seq"] = 9
    elif mutation == "boolean":
        entries[0]["seq"] = False
    elif mutation == "extra":
        entries[0]["extra"] = True
    elif mutation == "mac":
        entries[0]["hmac"] = "0" * 64
    elif mutation == "no-mac":
        del entries[2]["hmac"]
    output.write_text("".join(json.dumps(e) + "\n" for e in entries))
    assert not verify_chain(output, KEY.encode())["ok"]


def test_chain_truncation_requires_trusted_head(tmp_path):
    output, result = make_chain(tmp_path)
    lines = output.read_text().splitlines()
    output.write_text("\n".join(lines[:-1]) + "\n")
    assert verify_chain(output)["ok"]
    assert not verify_chain(output, expected_head=result["head"])["ok"]


@pytest.mark.parametrize("content", [
    "", "not json\n", "[]\n", '{"record":1,"record":2}\n', '{"x":NaN}\n',
])
def test_chain_invalid_records(tmp_path, content):
    assert not verify_chain(write(tmp_path, content, "bad.jsonl"))["ok"]


def test_chain_cli(tmp_path, capsys, monkeypatch):
    source = write(tmp_path, '{"event":"private event"}\n', "input.jsonl")
    output = tmp_path / "created.jsonl"
    monkeypatch.setenv("REMMAP_TEST_HANDOFF_KEY", KEY)
    args = ["--hmac-key-env", "REMMAP_TEST_HANDOFF_KEY", "--format", "json"]
    assert main(["handoff", "create", str(source), "-o", str(output), *args]) == 0
    created = json.loads(capsys.readouterr().out)
    assert main(["handoff", "verify", str(output), "--expected-head", created["head"], "--require-hmac", *args]) == 0
    printed = capsys.readouterr().out
    assert json.loads(printed)["ok"]
    assert KEY not in printed and "private event" not in printed
    before = output.read_bytes()
    assert main(["handoff", "create", str(source), "-o", str(output)]) == 2
    assert output.read_bytes() == before
    capsys.readouterr()
    output.write_text(output.read_text().replace("private event", "changed event"))
    assert main(["handoff", "verify", str(output)]) == 1
    assert main(["handoff", "verify", str(output), "--require-hmac"]) == 2
    link = tmp_path / "link.jsonl"
    link.symlink_to(output)
    assert main(["handoff", "verify", str(link)]) == 2
    monkeypatch.setenv("REMMAP_TEST_HANDOFF_KEY", "short")
    assert main(["handoff", "verify", str(output), "--hmac-key-env", "REMMAP_TEST_HANDOFF_KEY"]) == 2


def test_fixture_chain():
    assert verify_chain(FIXTURES / "safe" / "agent_ledger.jsonl")["ok"]


def test_observational_handoff_events_are_ignored(tmp_path):
    trace = """class HandoffSpanData:
    def export(self):
        return {"type": self.type, "from_agent": self.from_agent, "to_agent": self.to_agent}
"""
    assert scan(tmp_path, trace, "trace_export.py") == []
    event = """class MultiAgentHandoffEvent:
    def __init__(self, message):
        self.data = {"type": "multiagent_handoff", "message": message}
"""
    assert scan(tmp_path, event, "events.py") == []
    assert scan(tmp_path, {"event": {"from_agent": "a", "to_agent": "b"}}) == []
    assert scan(tmp_path, {"agent_handoff": {"task": "run"}}) == ["HND001", "HND003"]


def test_nested_agent_context_in_directory(tmp_path):
    write(tmp_path, {"multi_agent": {"audit_log": {"hash_chain": False}}})
    assert rules(scan_signed_handoffs(tmp_path)) == ["HND004"]
