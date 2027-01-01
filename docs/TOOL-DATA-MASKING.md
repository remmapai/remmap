# Sensitive-data masking in tool calls

RemMap can replace secrets and personal-data patterns in agent tool inputs and outputs with `[REDACTED]`.
Masking is disabled by default, runs offline, and uses only the Python standard library.

```python
from remmap.middleware import GuardPolicy, ToolGuard

contact = "sample" + "@" + "example.invalid"

def lookup(message: str, customer_ref: str):
    return {"received": message, "customer_ref": customer_ref, "phone": "202-555-0143"}

guard = ToolGuard(GuardPolicy(
    mode="enforce",
    sensitive_data_action="mask",
    sensitive_fields=("customer_ref",),
))

result = guard.wrap(lookup)("Contact: " + contact, customer_ref="synthetic-42")
# {"received": "Contact: [REDACTED]", "customer_ref": "[REDACTED]", "phone": "[REDACTED]"}
```

Use `ToolGuard`, `@guard_tool(sensitive_data_action="mask")`, or a framework wrapper that executes tools through `ToolGuard.call` or `ToolGuard.acall`.
`GuardPolicy.from_dict()` also accepts the same settings.

## Policy settings

| Setting | Default | Meaning |
|---|---|---|
| `sensitive_data_action` | `"none"` | Set to `"mask"` to replace sensitive values. |
| `sensitive_data_directions` | `("input", "output")` | Choose which directions to transform. Use `("output",)` when a tool, such as an email sender, needs the original input. |
| `sensitive_data_categories` | all five | Select from `secret`, `email`, `ssn`, `payment_card`, and `phone`. |
| `sensitive_fields` | `()` | Additional field or parameter names whose values are always masked. Names match regardless of case, hyphens, underscores, or camel case. |

Categories cover:
- **secret**: private-key blocks, common API tokens, bearer and basic authorization values, passwords in URLs, and credential assignments.
- **email**: email addresses.
- **ssn**: values shaped like US Social Security numbers, with hyphens.
- **payment_card**: 13 to 19 digit card numbers that pass the Luhn checksum.
- **phone**: formatted North American phone numbers and international numbers beginning with `+`.

Named fields such as `password`, `api_key`, `email`, `ssn`, `phone_number`, and `card_number` are masked according to their category. Custom `sensitive_fields` are masked independently of the selected categories.

## Execution and audit behavior

When explicitly enabled, masking applies in both `audit` and `enforce` modes.
The middleware masks a copy and passes it to the tool, then masks the returned value before passing it to the caller. Original containers are not modified.

For a direction with masking enabled, existing secret checks, including the embedded-credential check on inputs, inspect the masked data, so a secret that was fully masked does not block that call. Leave masking disabled for that direction if you want detected secrets to retain their existing blocking behavior. Tool permissions, URL checks, dangerous-command checks, and prompt-injection checks still inspect the original data.

Decision metadata under `sensitive_data` records replacement counts by category without the original values. When masking is enabled, decision and audit excerpts are masked before being sent to audit sinks.

Masking supports strings, JSON encoded in strings, UTF-8 bytes, dictionaries, lists, tuples, named tuples, sets, dataclasses, and Pydantic v2 models. LangChain and LangGraph tool-call request hooks copy requests through the request's `override` method when necessary. The CrewAI after-tool-call hook also masks the result it returns.

Cyclic data, data nested more than 40 levels, non-UTF-8 binary data, and streaming results block the call with `GuardViolation` (or raise `MaskingError` when using the standalone helper) instead of passing the original data onward. This happens regardless of `on_error`.

## Callbacks

Inspection callbacks and evaluation-only guardrail hooks do not replace tool data automatically. Call `mask_sensitive_data` in your integration when it needs to replace data itself:

```python
from remmap.middleware import mask_sensitive_data

safe_output = mask_sensitive_data({"email": "sample" + "@" + "example.invalid", "status": "ok"})
```

## Limitations

Pattern matching cannot identify every sensitive value; add application-specific names to `sensitive_fields`.
Framework-owned objects outside the supported data types, such as database connections and execution contexts, and method receivers named `self` or `cls` retain their identity and are not rewritten.
Exceptions raised by the tool itself are not rewritten.
Only arguments supplied by the caller are masked; default parameter values are not injected.
Tools that need an exact contact address or credential should exclude that direction from masking or use a separate trusted credential source.

## Checking recorded traces and tool configurations

**TRC030** checks recorded tool inputs, outputs, and tool configurations when the recording declares that masking is required. It belongs to the trace scanner in the `ai-security` module.
Findings contain only the direction, categories, and counts.

Save the following as `agent_trace.jsonl`:

```jsonl
{"type": "data_masking", "data_masking": {"require_masking": true, "sensitive_fields": ["customer_ref"]}}
{"type": "tool_config", "tool": "export_report", "defaults": {"customer_ref": "synthetic-42"}}
{"type": "tool_call", "tool": "export_report", "arguments": {"customer_ref": "[REDACTED]"}, "output": {"status": "ok"}}
```

```bash
remmap trace agent_trace.jsonl
remmap scan . --modules ai-security
```

A dedicated declaration applies to subsequent events in the same file. The first valid declaration remains in effect.
A JSON document can declare `data_masking` beside its root `events`, `spans`, or `resourceSpans` array to apply it to the whole document.
An individual event, including a tool configuration event, can also contain its own `data_masking` object.

The declaration accepts the same optional `sensitive_fields`, plus `categories` and `directions` lists.
An optional `tools` list restricts the declaration to case-sensitive tool names or glob patterns, such as `["export_*"]`.
If masking is required but an optional setting is invalid, the check applies the default masking requirements to every tool.

The rule recognizes flat `tool` and `tool_name` events, nested `tool_calls`, tool-result messages, and OTLP tool attributes.
Files without a masking declaration do not receive TRC030 findings.
Disable `ai-security` during unified analysis, or disable this rule in `.remmap.toml`:

```toml
[rules]
disable = ["TRC030"]
```
