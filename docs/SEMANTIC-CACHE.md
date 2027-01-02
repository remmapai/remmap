# Semantic caching opportunities and cache-key hygiene

The opt-in `semantic-cache` module finds similar questions in recorded LLM traces that a semantic cache could serve, and audits LLM response caches for threshold, isolation, expiration, and content problems.
It is complementary to the exact-duplicate checks TRC013 and OPT019 and the prompt-prefix checks TRC012 and OPT008.

```bash
remmap scan . --modules semantic-cache --fail-on none
remmap scan traces/calls.jsonl --modules semantic-cache --format json --fail-on none
```

The module is excluded from default scans and every preset profile.
It runs offline, does not execute inspected code, and does not send requests to a model.

| Rule | Severity | Detection |
|---|---|---|
| SMC001 | Info | Near-duplicate successful LLM requests in recorded traces that could share a cached response. |
| SMC002 | Medium | A semantic cache without an explicit similarity threshold, or with an unsafe or invalid threshold. |
| SMC003 | High or medium | A cache key that omits the model, system prompt, tool set, tenant, or user; or a recorded cache key reused across different contexts. Missing tenant or user isolation is high severity. |
| SMC004 | Medium | An LLM response cache without a finite TTL or invalidation policy. |
| SMC005 | High | Caching responses containing secrets, or explicitly allowing secrets to be cached. |
| SMC006 | High | Caching tool actions with side effects, or explicitly allowing such actions to be cached. |

## Cache configuration

Supported configuration files are JSON, JSONC, YAML, and TOML.
Use a `semantic_cache`, `llm_cache`, `llm_response_cache`, or `ai_response_cache` object.
Gateway configurations can also declare a `cache` object with `mode: semantic`, or use `litellm_settings.cache_params`.
Generic HTTP caches, provider prompt caching, disabled caches, and JSON schemas are ignored.

```json
{
  "semantic_cache": {
    "similarity_threshold": 0.94,
    "key_fields": ["prompt", "model", "system_prompt", "tools", "tenant_id", "user_id"],
    "ttl": 900,
    "redact_secrets": true,
    "exclude_side_effects": true
  }
}
```

- Similarity thresholds must be between 0.85 and 1.0 inclusive. Alternatively, `distance_threshold` or `max_distance` must be between 0 and 0.15 inclusive. Exact-match LLM caches do not require a similarity threshold.
- Cache keys can be declared with `key_fields`, `cache_key`, `key_components`, `key_template`, or related partition fields. A namespace or key prefix also contributes to the key.
- For content that is entirely public, set `"visibility": "public"` to allow sharing between tenants and users. Set `"tools_enabled": false`, `"system_prompt_enabled": false`, or `"single_tenant": true` only when that dimension genuinely does not apply.
- Expiration can be declared with `ttl`, `ttl_seconds`, `ttl_ms`, `max_age`, or another supported TTL field. Zero, negative, and unlimited TTL values do not expire entries. An invalidation policy such as `"invalidate_on": ["content_updated"]` is also accepted.
- Environment-variable references are treated as dynamic values and are not reported as invalid.

## Recorded traces

The module reads JSON, JSONL, and NDJSON recordings.
A call can use `type: llm_call` with `model`, `prompt` or `messages`, and `response`.
Nested `request` objects, `events` and `spans` arrays, and OpenTelemetry `resourceSpans` with generative AI attributes are also supported.

```jsonl
{"type":"llm_call","model":"model-a","system_prompt":"Answer support questions.","tenant_id":"tenant-a","user_id":"user-a","prompt":"How do I reset my account password?","response":"Open the account settings."}
{"type":"llm_call","model":"model-a","system_prompt":"Answer support questions.","tenant_id":"tenant-a","user_id":"user-a","prompt":"Please explain how to reset my account password.","response":"Open the account settings."}
```

SMC001 compares normalized content words using a small synonym list.
This is a deterministic, approximate match, not an embedding model.
Requests are compared only within the same file and only when their model, system instructions, conversation history, retrieved context, tools, tenant, user, and output settings match.
Exact duplicates, failed calls, short prompts, time-sensitive questions, high-temperature generation, tool-call responses, and responses containing secrets are excluded from caching recommendations.
Differences in numbers, negation, opposing actions, and quoted text prevent a match.
When both calls have timestamps, they must be no more than 24 hours apart.
Each file reports at most 20 groups. Token savings use recorded usage when available and otherwise estimate four characters per token.

Mark a trace event with `cached`, `cache_hit`, or `cache_stored` set to `true` when its response was stored in or served from a cache.
SMC005 and SMC006 inspect those responses.
If the event also records `cache_key`, SMC003 reports reuse of that key across different models, system prompts, tools, tenants, or users.
Configuration can also list stored entries under `cached_entries`.

## Python

The module recognizes common semantic cache constructors, including `RedisSemanticCache`, `InMemorySemanticCache`, and `GPTCache`, as well as LangChain and LiteLLM response caches.
Custom dictionaries named `llm_cache` or `response_cache` are checked when they store model responses.

For library constructors, SMC003 checks an explicitly supplied cache key or explicit exclusion, because the library may construct its own key.
A generic `cache_key` is checked only when the same scope shows that it stores or retrieves an LLM response; keys for authentication, tool, and metadata caches are ignored. Custom keys assigned to `cache_key`, `llm_cache_key`, `semantic_cache_key`, or `response_cache_key` are checked in Python files that use an LLM library.
A function that stores only public content can declare `cache-scope: public` on its own line in its docstring.

```python
import hashlib

def make_key(prompt, model, system_prompt, tools, tenant_id, user_id):
    cache_key = hashlib.sha256(
        repr((prompt, model, system_prompt, tools, tenant_id, user_id)).encode()
    ).hexdigest()
    return cache_key
```

## Limits and output

Directory analysis skips test, fixture, documentation, example, and vendored directories.
Scan an individual file directly to audit it.
Symbolic links and files larger than the standard scanner size limit are skipped.
Analysis is static and local to each file; expiration or isolation implemented in another file may not be visible.

Findings report rule details and counts without copying prompts, responses, user identifiers, cache keys, or detected secrets.
Disable individual rules in `.remmap.toml` if needed:

```toml
[rules]
disable = ["SMC001"]
```
