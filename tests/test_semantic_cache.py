import copy
import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.modules import PROFILES, resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.semantic_cache import scan_semantic_cache

FIXTURES = Path(__file__).parent / "fixtures" / "semantic_cache"
TOKEN = "sk-" + "Q7m2V9x4L8p3N6r5T1s0W2z8"


def write(root, data, name="gateway.json"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def rules(result):
    assert not result.errors, result.errors
    return sorted(f.rule_id for f in result.findings if f.rule_id.startswith("SMC"))


def safe_config(**changes):
    cfg = {
        "similarity_threshold": 0.94,
        "key_fields": ["prompt", "model", "system_prompt", "tools", "tenant_id", "user_id"],
        "ttl": 600,
    }
    cfg.update(changes)
    return cfg


def config(root, cfg, name="semantic_cache"):
    return scan_semantic_cache(write(root, {name: cfg}))


def event(prompt="How do I reset my account password?", **changes):
    data = {
        "type": "llm_call",
        "model": "model-a",
        "system_prompt": "Answer support questions.",
        "tenant_id": "tenant-a",
        "user_id": "user-a",
        "prompt": prompt,
        "response": "Open account settings and choose the password recovery option.",
        "usage": {"total_tokens": 120},
    }
    data.update(changes)
    return data


def trace(root, events):
    return scan_semantic_cache(write(root, "\n".join(json.dumps(e) for e in events) + "\n", "calls.jsonl"))


def test_fixture_pairs():
    safe = scan_semantic_cache(FIXTURES / "safe")
    unsafe = scan_semantic_cache(FIXTURES / "unsafe")
    assert rules(safe) == []
    assert safe.files_scanned >= 3
    assert set(rules(unsafe)) == {f"SMC00{i}" for i in range(1, 7)}


@pytest.mark.parametrize("second", [
    "Please tell me how to reset the password for my account.",
    "Can you explain how to reset my account passcode?",
])
def test_near_duplicate_requests(tmp_path, second):
    result = trace(tmp_path, [event(), event(second)])
    assert rules(result) == ["SMC001"]
    finding = result.findings[0]
    assert finding.metadata["near_duplicate_count"] == 1
    assert finding.metadata["estimated_saved_tokens"] == 120
    assert second not in json.dumps(finding.to_dict())


@pytest.mark.parametrize("change", [
    {"model": "model-b"},
    {"system_prompt": "Use a different policy."},
    {"tenant_id": "tenant-b"},
    {"user_id": "user-b"},
    {"tools": [{"name": "search_docs"}]},
    {"prompt": "How do I reset my account password?"},
    {"prompt": "HOW DO I RESET MY ACCOUNT PASSWORD!"},
    {"prompt": "What ingredients make a good vegetable soup?"},
    {"error": "request failed"},
    {"status": "failed"},
    {"cache_hit": True},
    {"no_cache": True},
    {"response": ""},
    {"tool_calls": [{"name": "send_email", "arguments": {}}]},
])
def test_incompatible_or_excluded_requests(tmp_path, change):
    second = event("Please explain how to reset my account password.")
    second.update(change)
    assert "SMC001" not in rules(trace(tmp_path, [event(), second]))


@pytest.mark.parametrize("first,second", [
    ("Reset password for account number 123", "Reset password for account number 456"),
    ("Enable account password recovery notifications", "Disable account password recovery notifications"),
    ("Can customers change account password settings", "Can customers not change account password settings"),
    ("What is the current account password recovery process", "Explain the current account password recovery process"),
    ("Hello there", "Hello there friend"),
    ('Translate "account password" into French language', 'Translate "account username" into French language'),
])
def test_meaning_changes_and_time_sensitive_requests(tmp_path, first, second):
    assert rules(trace(tmp_path, [event(first), event(second)])) == []


@pytest.mark.parametrize("end,expected", [(1100, ["SMC001"]), (91000, [])])
def test_trace_time_window(tmp_path, end, expected):
    events = [
        event(timestamp=1000),
        event("Please explain how to reset my account password.", timestamp=end),
    ]
    assert rules(trace(tmp_path, events)) == expected


def test_message_history_is_part_of_context(tmp_path):
    first, second = event(), event()
    first.pop("prompt")
    second.pop("prompt")
    first["messages"] = [{"role": "user", "content": "How do I reset my account password?"}]
    second["messages"] = [{"role": "user", "content": "Please explain how to reset my account password."}]
    path = write(tmp_path, {"events": [first, second]}, "calls.json")
    assert rules(scan_semantic_cache(path)) == ["SMC001"]
    second["messages"] = [
        {"role": "user", "content": "Earlier question"},
        {"role": "assistant", "content": "Earlier answer"},
        second["messages"][0],
    ]
    assert rules(scan_semantic_cache(write(tmp_path, {"events": [first, second]}, "calls.json"))) == []


def test_otlp_trace(tmp_path):
    def span(prompt, start):
        values = {
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": "model-a",
            "gen_ai.prompt": prompt,
            "gen_ai.completion": "Open the account settings.",
        }
        return {
            "startTimeUnixNano": str(start * 1000000000),
            "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in values.items()],
        }

    data = {"resourceSpans": [{"scopeSpans": [{"spans": [
        span("Please explain how to reset my account password.", 20),
        span("How do I reset my account password?", 10),
    ]}]}]}
    assert rules(scan_semantic_cache(write(tmp_path, data, "otlp.json"))) == ["SMC001"]


@pytest.mark.parametrize("value,expected", [
    (None, ["SMC002"]), (0.5, ["SMC002"]), (0, ["SMC002"]),
    (1.2, ["SMC002"]), (-0.1, ["SMC002"]), (True, ["SMC002"]),
    ("invalid", ["SMC002"]), (0.85, []), (1.0, []),
    ("${CACHE_SIMILARITY}", []),
])
def test_similarity_thresholds(tmp_path, value, expected):
    assert rules(config(tmp_path, safe_config(similarity_threshold=value))) == expected


def test_missing_similarity_and_exact_cache(tmp_path):
    cfg = safe_config()
    del cfg["similarity_threshold"]
    assert rules(config(tmp_path, cfg)) == ["SMC002"]
    assert rules(config(tmp_path, cfg, "llm_cache")) == []


@pytest.mark.parametrize("distance,expected", [(0.1, []), (0.5, ["SMC002"]), (-1, ["SMC002"])])
def test_distance_threshold(tmp_path, distance, expected):
    cfg = safe_config(distance_threshold=distance)
    del cfg["similarity_threshold"]
    assert rules(config(tmp_path, cfg)) == expected


@pytest.mark.parametrize("component,label", [
    ("model", "model"),
    ("system_prompt", "system prompt"),
    ("tools", "tool set"),
    ("tenant_id", "tenant"),
    ("user_id", "user"),
])
def test_each_cache_key_component(tmp_path, component, label):
    cfg = safe_config()
    cfg["key_fields"].remove(component)
    result = config(tmp_path, cfg)
    assert rules(result) == ["SMC003"]
    assert result.findings[0].metadata["missing_components"] == [label]
    assert result.findings[0].severity.value == ("high" if label in {"tenant", "user"} else "medium")


def test_public_missing_and_dynamic_keys(tmp_path):
    cfg = safe_config(key_fields=["prompt", "model", "system_prompt"], visibility="public", tools_enabled=False)
    assert rules(config(tmp_path, cfg)) == []
    assert rules(config(tmp_path, safe_config(key_fields="${CACHE_KEY_FIELDS}"))) == []
    cfg = safe_config()
    del cfg["key_fields"]
    assert rules(config(tmp_path, cfg)) == ["SMC003"]


@pytest.mark.parametrize("ttl", [None, 0, -1, False, "never", "infinite"])
def test_unbounded_ttl(tmp_path, ttl):
    assert rules(config(tmp_path, safe_config(ttl=ttl))) == ["SMC004"]


@pytest.mark.parametrize("change", [
    {"ttl": 60}, {"ttl": "10m"}, {"ttl": "${CACHE_TTL}"},
    {"invalidate_on": ["content_updated"]},
])
def test_expiration_options(tmp_path, change):
    cfg = safe_config()
    del cfg["ttl"]
    cfg.update(change)
    assert rules(config(tmp_path, cfg)) == []


@pytest.mark.parametrize("fmt", ["yaml", "toml", "jsonc"])
def test_configuration_formats(tmp_path, fmt):
    if fmt == "yaml":
        text = "semantic_cache:\n  similarity_threshold: 0.6\n  key_fields: [prompt, model, system_prompt, tools, tenant_id, user_id]\n  ttl: 300\n"
    elif fmt == "toml":
        text = '[semantic_cache]\nsimilarity_threshold = 0.6\nkey_fields = ["prompt", "model", "system_prompt", "tools", "tenant_id", "user_id"]\nttl = 300\n'
    else:
        text = "// gateway\n" + json.dumps({"semantic_cache": safe_config(similarity_threshold=0.6)})
    assert rules(scan_semantic_cache(write(tmp_path, text, "gateway." + fmt))) == ["SMC002"]


def test_gateway_caches(tmp_path):
    cfg = safe_config(type="redis-semantic", similarity_threshold=0.7)
    data = {"litellm_settings": {"cache": True, "cache_params": cfg}}
    assert rules(scan_semantic_cache(write(tmp_path, data))) == ["SMC002"]
    data["litellm_settings"]["cache"] = False
    assert rules(scan_semantic_cache(write(tmp_path, data))) == []
    assert rules(scan_semantic_cache(write(tmp_path, {"cache": {"mode": "semantic", **safe_config()}}))) == []


def test_disabled_unrelated_and_prompt_caches(tmp_path):
    data = {
        "semantic_cache": {"enabled": False},
        "cache": {"type": "redis"},
        "prompt_cache": {"enabled": True},
        "http_cache": {"key": "url"},
        "properties": {"semantic_cache": {"type": "object"}},
    }
    assert rules(scan_semantic_cache(write(tmp_path, data))) == []


def test_cached_secrets_are_not_repeated_in_findings(tmp_path):
    secret = event(response="Credential: " + TOKEN, cached=True)
    result = trace(tmp_path, [secret])
    assert rules(result) == ["SMC005"]
    assert TOKEN not in json.dumps([f.to_dict() for f in result.findings])
    uncached = copy.deepcopy(secret)
    uncached.pop("cached")
    assert rules(trace(tmp_path, [uncached])) == []
    assert rules(trace(tmp_path, [event(response="api_key=[REDACTED]", cached=True)])) == []


def test_cached_tool_actions(tmp_path):
    action = event(cached=True, tool_calls=[{"function": {"name": "delete_file", "arguments": "{}"}}])
    assert rules(trace(tmp_path, [action])) == ["SMC006"]
    read = event(cached=True, tool_calls=[{"function": {"name": "get_deleted_items", "arguments": "{}"}}])
    assert rules(trace(tmp_path, [read])) == []
    action["cached"] = False
    assert rules(trace(tmp_path, [action])) == []


@pytest.mark.parametrize("change,expected", [
    ({"cache_secrets": True}, ["SMC005"]),
    ({"redact_secrets": False}, ["SMC005"]),
    ({"redact_secrets": True}, []),
    ({"cache_side_effects": True}, ["SMC006"]),
    ({"exclude_side_effects": True}, []),
])
def test_cache_content_policies(tmp_path, change, expected):
    assert rules(config(tmp_path, safe_config(**change))) == expected


def test_recorded_cache_key_collision(tmp_path):
    first = event(cached=True, cache_key="private-key-value")
    second = event(cached=True, cache_key="private-key-value", user_id="user-b")
    result = trace(tmp_path, [first, second])
    assert rules(result) == ["SMC003"]
    assert result.findings[0].metadata["conflicting_components"] == ["user"]
    assert "private-key-value" not in result.findings[0].message
    second["cache_key"] = "another-key"
    assert rules(trace(tmp_path, [first, second])) == []


def python(root, text):
    return scan_semantic_cache(write(root, text, "app.py"))


def test_python_constructors(tmp_path):
    unsafe = """
from langchain_core.caches import InMemorySemanticCache as CacheAlias
cache = CacheAlias(similarity_threshold=0.5)
"""
    assert set(rules(python(tmp_path, unsafe))) == {"SMC002", "SMC004"}
    safe = """
from langchain_redis import RedisSemanticCache
cache = RedisSemanticCache(distance_threshold=0.1, ttl=300)
"""
    assert rules(python(tmp_path, safe)) == []


def test_python_custom_keys(tmp_path):
    template = """
import hashlib
from cachetools import TTLCache
from openai import OpenAI

llm_cache = TTLCache(maxsize=100, ttl=300)

def answer(client, prompt, model, system_prompt, tools, tenant_id, user_id):
    cache_key = hashlib.sha256(repr(({fields})).encode()).hexdigest()
    response = client.chat.completions.create(model=model, messages=[])
    llm_cache[cache_key] = response
    return response
"""
    unsafe = python(tmp_path, template.replace("{fields}", "prompt,"))
    assert rules(unsafe) == ["SMC003"]
    fields = "prompt, model, system_prompt, tools, tenant_id, user_id"
    assert rules(python(tmp_path, template.replace("{fields}", fields))) == []


def test_generic_cache_keys_in_llm_application(tmp_path):
    code = """
from openai import OpenAI

def lookup(user_id, prompt):
    cache_key = None
    cache_key = ("auth", user_id)
    auth_cache[cache_key] = "authenticated"
    return cache_key
"""
    assert rules(python(tmp_path, code)) == []


def test_unrelated_python_cache(tmp_path):
    code = """
cache = {}
cache_key = "image"
cache[cache_key] = "image data"
"""
    assert rules(python(tmp_path, code)) == []


def test_python_dictionary_expiration(tmp_path):
    code = """
from openai import OpenAI
llm_cache = {}

def answer(client, prompt, model, system_prompt, tools, tenant_id, user_id):
    cache_key = f"{prompt}:{model}:{system_prompt}:{tools}:{tenant_id}:{user_id}"
    response = client.chat.completions.create(model=model, messages=[])
    llm_cache[cache_key] = response
    return response
"""
    assert rules(python(tmp_path, code)) == ["SMC004"]
    assert rules(python(tmp_path, code + "\ndef refresh():\n    llm_cache.clear()\n")) == []


def test_module_is_opt_in_and_cli_help(tmp_path, capsys):
    path = write(tmp_path, {"semantic_cache": safe_config(similarity_threshold=0.4)})
    assert rules(scan_auto(path)) == []
    assert rules(scan_auto(path, allowed_scanners={"semantic_cache"})) == ["SMC002"]
    for profile in PROFILES:
        _, scanners = resolve_modules(profile=profile)
        assert "semantic_cache" not in scanners
    selected, scanners = resolve_modules(modules=["semantic-cache"])
    assert selected == ["semantic-cache"]
    assert scanners == {"semantic_cache"}
    for i in range(1, 7):
        assert RULES[f"SMC00{i}"].scanner == "semantic_cache"
    for args in (["scan", "--help"], ["modules", "--help"]):
        with pytest.raises(SystemExit) as exc:
            main(args)
        assert exc.value.code == 0
        assert "semantic-cache" in capsys.readouterr().out
    main(["scan", str(path), "--modules", "semantic-cache", "--format", "json", "--fail-on", "none"])
    assert "SMC002" in capsys.readouterr().out


def test_invalid_missing_and_symlink_inputs(tmp_path):
    assert scan_semantic_cache(tmp_path / "missing.json").errors
    bad = write(tmp_path, "{broken", "broken.json")
    assert scan_semantic_cache(bad).errors
    target = write(tmp_path, {"semantic_cache": safe_config(similarity_threshold=0.1)}, "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert scan_semantic_cache(link).findings == []


def test_directory_skips_tests_and_evaluation_data(tmp_path):
    write(tmp_path, {"semantic_cache": safe_config(similarity_threshold=0.1)}, "tests/config.json")
    first = event(expected="answer")
    second = event("Please explain how to reset my account password.", expected="answer")
    write(tmp_path, json.dumps(first) + "\n" + json.dumps(second), "data.jsonl")
    assert rules(scan_semantic_cache(tmp_path)) == []
