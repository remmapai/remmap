# Agent payment authorization

RemMap audits outgoing agent payments and paid-tool usage offline. The scanner does not execute code, contact payment services, or make payments.

```bash
remmap scan . --only agent_payments --fail-on high
remmap scan . --modules ai-security
```

`agent_payments` is part of the `ai-security` module and can be selected independently. It complements `MCP034`, which covers requests for payment credentials.

| Rule | Severity | Detection |
|---|---|---|
| PAY001 | Medium | An outgoing payment flow has no effective spending limit or per-call maximum. |
| PAY002 | High | A configuration, code setting, or instruction explicitly bypasses human approval for payments. |
| PAY003 | High / Medium | A payment or wallet signing secret is exposed to agent or tool context. Literal secrets and exposure to model context are high severity; environment references forwarded directly to an MCP tool are medium severity. |
| PAY004 | High | A payment recipient is unrestricted or derived from tool output or other untrusted content without a trusted recipient check. |
| PAY005 | Medium | An outgoing payment flow lacks a network restriction, an asset restriction, or both. |
| PAY006 | Low | A recorded session contains two or more identical paid tool calls by the same agent. |

## Configuration

Use a payment-specific object in an agent definition to declare the controls enforced by the agent runtime:

```json
{
  "name": "research-agent",
  "x402": {
    "enabled": true,
    "maxPerCall": 0.25,
    "requireHumanApproval": true,
    "allowedNetworks": ["base"],
    "allowedAssets": ["USDC"],
    "allowedRecipients": ["merchant-a"],
    "payTo": "merchant-a",
    "wallet": {
      "signer": "isolated-signing-service"
    }
  }
}
```

Supported payment objects include `x402`, `x402Client`, `paid_tools`, `agent_payments`, and `payment_client`. Tool definitions marked `"paid": true` are also checked. MCP servers are recognized when their name, command, or launcher arguments identify an x402, paid-tools, or agent-payments client.

The scanner reads JSON, JSONC, TOML, and common YAML agent, skill, tool, and MCP configuration files. Controls can be declared on the payment object, in its environment, arguments, or policy settings, or on an enclosing object. Controls on one MCP server do not apply to another server.

- Spending limits include `maxPerCall`, `maxPaymentAmount`, `maxAmount`, `spendingLimit`, `dailyBudget`, and `budget`. Negative, unlimited, or empty limits are not effective. A zero limit is accepted because it prevents spending.
- Network restrictions include `allowedNetworks` and `allowedChains`. Asset restrictions include `allowedAssets`, `allowedTokens`, and `allowedCurrencies`. A single fixed `network` or `asset` also counts as a restriction. Wildcards do not.
- Recipient restrictions include `allowedRecipients`, `allowedPayees`, and `trustedRecipients`.
- Environment-variable names may use an `X402_` prefix, such as `X402_MAX_PER_CALL`.

PAY002 reports explicit automatic approval, such as `autoApprovePayments: true` or `requireHumanApproval: false`. An omitted approval setting alone does not produce PAY002.

PAY003 reports literal wallet and payment signing secrets, secrets passed into prompts or model messages, and payment signing credentials forwarded through an MCP server's environment. Use an isolated signing service so that the agent and its tools do not receive raw signing keys. Findings do not include the secret value.

## Skills and code

Markdown agent and skill definitions, including YAML frontmatter, are checked for direct instructions about payments. Prohibitive instructions such as "Never auto-approve payments" and fenced examples are not treated as payment directives.

Python, JavaScript, and TypeScript analysis recognizes x402 client constructors and payment helpers, as well as explicit paid-tool and payment calls in agent or MCP code. Python checks spending and allowlist controls in the current function, enclosing scopes, module-level settings, and directly called local helpers. JavaScript and TypeScript checks use controls declared in the same file.

The local data-flow analysis follows simple assignments from tool results, payment requirements, and other untrusted content into payment recipients, and from signing secrets into prompts, model messages, and tool results. Signing through a backend service or returning only a public wallet address is not treated as secret exposure.

Disabled payment configurations, merchant and facilitator configurations, x402 discovery documents, and dependency manifests are not treated as outgoing agent payment flows.

## Repeated paid calls

PAY006 reads JSON, JSONL, and NDJSON traces identified by a trace or agent-log filename, or by a `traces` directory. Calls must record their arguments and indicate that they are paid, using `paid`, `x402`, a `payment` object, a positive `payment_amount`, or a tool name beginning with `paid_` or `x402_`.

```json
{"type": "tool_call", "session_id": "session-a", "agent": "buyer", "tool": "lookup", "arguments": {"query": "weather"}, "paid": true}
```

PAY006 groups calls by session, agent, tool, arguments, network, asset, and recipient. It ignores cached calls, dry runs, tool results, and calls marked blocked, denied, rejected, cancelled, skipped, failed, or not executed. Repeated records with the same call identifier are counted once.

## Scope and suppression

This is a static analysis of the scanned files. Controls enforced only by another service or a separate file may need a corresponding declaration in the scanned configuration or a suppression. Cross-file data flow and languages other than Python, JavaScript, and TypeScript are not analyzed.

Disable individual rules in `.remmap.toml` when needed:

```toml
[rules]
disable = ["PAY006"]
```
