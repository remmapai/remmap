# Agent identity posture

The optional `agent-identity` module performs an offline audit of agent and MCP identities.
It complements the checks for unverified agent identity headers (A2A028) and missing delegation information in telemetry (TL104).

```bash
remmap scan . --modules agent-identity
remmap scan . --modules agent-identity --format json --fail-on high
```

The module is excluded from default scans and preset profiles. It supports JSON, JSONC, YAML and TOML configurations, and Python applications that import a supported agent or MCP framework.
JavaScript, TypeScript and other programming languages are not analyzed by this module.

| Rule | Check | Remediation |
|---|---|---|
| NHI001 | Shared Service Credential Across Agents or MCP Servers | Issue a separate workload identity and credential to each agent or MCP server, and restrict each identity to the services that component needs. |
| NHI002 | Agent Token Delegation Without Audience or Scope Restriction | Exchange incoming credentials for a separate token bound to the destination audience or resource, and request only the scopes required for that operation. |
| NHI003 | Non-Expiring or Long-Lived Agent Token | Issue short-lived credentials with a finite expiration, preferably minutes or hours, and renew them through the identity provider. |
| NHI004 | Claimed Agent Identity Has No Verifiable Signature | Provide a cryptographic signature and verify it against a trusted key before trusting the declared agent or server identity. |
| NHI005 | Subagent Inherits Full Parent Credentials | Give the subagent its own scoped credentials, or pass only an explicit allowlist of the credentials it requires. |

## What is reported

- **NHI001** compares service credentials within one file across distinct agents and MCP servers.
  Credentials may refer to environment variables or secret references.
  Shared model-provider API keys, placeholders, disabled components, and identical aliases of the same MCP endpoint are ignored.
  One report covers all components sharing the same credential. Credential values are never included in findings.
- **NHI002** reports explicit forwarding settings such as `forward_user_token: true` or `token_passthrough: true`, Python requests that forward an incoming Authorization header, and OAuth token-exchange or on-behalf-of requests without an audience or resource.
  It also reports wildcard scopes and scopes copied directly from the original caller.
  An omitted scope alone is not reported, because the authorization server may narrow the granted scope.
- **NHI003** reports explicit non-expiring settings and token lifetimes longer than 90 days, such as `token_ttl: "never"`, `expires_in: 0`, or a Python JWT payload with `exp` set to `None`.
  A missing lifetime setting is not treated as proof that the credential never expires.
- **NHI004** reports an agent card or MCP server that claims a signed identity, for example with `signed_identity: true`, but has no usable signature.
  Detached `.sig`, `.jws`, and `.signature` files beside the configuration are recognized.
  Explicitly disabling identity-signature verification is also reported.
- **NHI005** reports explicit inheritance such as `inherit_credentials: true`, or a Python subagent receiving `credentials=parent.credentials`.
  A nonempty, restricted list in `allowed_credentials` or an equivalent allowlist limits the inherited access.

## Example

```json
{
  "mcpServers": {
    "billing": {
      "url": "https://billing.example.org/mcp",
      "token_exchange": {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "audience": "https://billing.example.org",
        "scope": "billing:read"
      },
      "token_ttl": 900,
      "signed_identity": true,
      "signature_file": "billing.jws"
    }
  }
}
```

## Context and limitations

Python analysis follows local imports to resolve constants and to recognize restrictions applied by called helper functions, decorators, and registered middleware, including helpers in sibling modules.
An unused import does not suppress a finding.

The scanner does not report Python implementation code in recognized SDK and agent-framework packages, and generic adapter code is not reported because its caller supplies the final policy.
Directory scans skip tests, fixtures, documentation, examples, samples, and dependency directories. A file can still be selected directly.
Unrelated schemas and dependency manifests are ignored.

This is static analysis. It does not verify cryptographic signatures, contact identity providers, or establish that runtime behavior enforces every declared setting.
