# Cost anomaly and denial-of-wallet detection

Enable this offline module explicitly:

```sh
remmap scan . --modules cost-anomalies
remmap scan . --modules finops,cost-anomalies --format sarif
```

The module is excluded from default scans and preset profiles. It reads local
JSON, JSONL, and NDJSON traces, YAML and JSON gateway or middleware configuration,
and Python source. It does not execute code or contact providers.

## Rules

| Rule | Detection |
| --- | --- |
| TRC032 | A call is at least five times its baseline and costs at least 1 USD, or, when cost is unavailable, uses at least 20,000 tokens. |
| TRC033 | At least three consecutive expensive calls to the same model or tool make no progress. |
| TRC034 | Request-controlled data drives an unbounded number of model or tool calls, or one recorded parent starts at least 20 child AI calls totaling at least 5 USD or 200,000 tokens without a recorded limit. |
| TRC035 | Untrusted input controls a model choice, token limit, generation count, retry count, or iteration limit. |
| TRC036 | Public or multi-tenant AI gateway or middleware configuration has no per-user or per-session spending cap, or explicitly disables one. |
| TRC037 | Linked downstream model calls consume at least 50,000 input tokens and at least ten times the source output tokens. |

## Recorded traces

Events are grouped by session identifier, then trace identifier. An event in a
file without either identifier is grouped with other such events in that file.
The scanner supports flat events, `spans`, `events`, and OTLP `resourceSpans`.
Costs are read from `cost_usd`, `total_cost_usd`, `gen_ai.usage.cost`,
`llm.cost.total`, `llm.cost`, `calculatedTotalCost`, and `response_cost`.
A generic `cost` field is used only when the currency is USD. The scanner does
not estimate prices. Common flat, nested usage, GenAI, and OpenInference token
fields are supported.

For spending spikes, calls are compared with equivalent operations: the same
model or the same tool. The baseline is the median of up to the previous eight
positive measurements, requiring at least five. A call can instead provide
`baseline_cost_usd` or `baseline_tokens`. Events are ordered by timestamp when
every event in the group has a usable timestamp.

For repeated calls, each call must cost at least 0.05 USD or, without a cost,
use at least 2,000 tokens. Three or more calls must total at least 0.25 USD or
10,000 tokens. No progress means every call explicitly records
`progress: false` (or `progress_made`), or consecutive calls have identical
recorded inputs and outputs. Record `progress: true` when work advances and
`polling: true` for intentional polling.

Recorded fan-out uses parent span identifiers. Record a positive
`max_fanout`, `max_calls`, `max_budget`, or another supported limit on the
parent, or record `budget_enforced: true`.

Record input-controlled spending with an `input_source` such as
`untrusted`, `user`, or `tool_output`, and list the affected parameters in
`user_controlled_parameters`. The finding is omitted when
`server_limits_enforced: true` or `budget_enforced: true`.

Token amplification follows `input_from` or `previous_span_id` links from a
downstream model call to the call that supplied its input. It also checks
sequential model calls sharing a `chain_id`. Recording
`input_truncated: true` or `context_truncated: true` excludes a downstream
call from this check.

Cached calls, explicitly aggregate calls, and duplicate exported spans do not
increase measured usage. Agent parent spans with recorded children are treated
as aggregates. Each trace rule reports at most one finding per session or trace
in a file. Findings contain numerical measurements and parameter names, not
prompts, inputs, or outputs.

```json
{"session_id":"example","span_id":"1","model":"example-model","cost_usd":2.0,"baseline_cost_usd":0.2}
```

## Python request handlers

The scanner follows local assignments from request data and from parameters of
functions decorated as HTTP routes. It reports loops, comprehensions, and mapped
calls that invoke model or tool operations for every item in request-controlled
data. A fixed-size slice, `islice`, a rejection check, or a loop counter that
stops the loop prevents this finding.

For spending parameters, use a clamp such as `min(value, 500)`, reject values
outside an allowlist or upper limit before the call, or declare route parameter
constraints such as `Query(100, le=500)`. The analysis is local to each
function and does not follow calls into other functions.

## Gateway and middleware configuration

Configuration is recognized from `llm_gateway`, `ai_gateway`,
`agent_gateway`, `mcp_gateway`, corresponding middleware keys,
gateway-specific filenames, and LiteLLM proxy configuration. Python constructors
such as `LLMGateway` and `AgentMiddleware` are also checked.

```yaml
llm_gateway:
  public: true
  per_user_budget: 10
  per_session_budget: 2
```

A global budget alone does not limit an individual user or session. Set
`external_budget_enforcement: true` when another service enforces scoped
limits. A configuration that does not declare public or multi-tenant access and
does not explicitly disable scoped limits is not reported merely because those
limits are absent; they may be managed outside the file.

## Scope

Directory scans skip tests, fixtures, dependency directories, and symbolic links.
Scan an individual fixture directory or file directly to analyze its contents.
Malformed records are skipped; malformed JSONL lines do not prevent analysis of
the remaining lines.
