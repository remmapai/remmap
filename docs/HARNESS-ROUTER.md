# Agent harness router checks

Agent harness routers run coding-agent harness sessions behind one HTTP API. They accept tasks, keep sessions, store workspace files, and call model providers with stored keys. RemMap checks their deployment files and API descriptions offline.

## Rules

| Rule | Severity | What it reports |
|---|---|---|
| HRS001 | high | Authentication is disabled, or a harness, session, or workspace operation has no security requirement. |
| HRS002 | high | Path traversal, absolute paths, symlink uploads, workspace escapes, or unlimited upload sizes are allowed, or a workspace file write has no security requirement. |
| HRS003 | medium | Session or workspace isolation is disabled, or sessions share one workspace. |
| HRS004 | medium | Provider API keys are accepted from clients or client credentials are forwarded to providers. |
| HRS005 | medium | The router listens on all interfaces or publishes container ports without a loopback address. |

## Usage

```bash
remmap gateway .
remmap scan .
remmap scan . --modules harness-router
```

`remmap gateway` and full scans include these checks. The `harness-router` module runs these checks and the meta-harness checks described below.

## Scope

RemMap reads Compose files, dotenv files, container files, router configuration, and OpenAPI descriptions that describe a harness router or a unified harness API. It skips tests, fixtures, workflow files, translation catalogs, package manifests, and JSON Schema files. A discovery operation that a protocol serves without authentication is not reported, because only harness, session, and workspace operations are checked.

## Environment-configured LLM gateways

`remmap gateway` also recognizes multi-provider LLM gateways configured through dotenv and Docker Compose files. It reports a gateway that does not require an API key while published beyond loopback (GWY003), wildcard cross-origin access (GWY005), and settings that reveal stored provider API keys in plaintext (GWY009).

## Meta-harness deployments

A meta-harness supervises sessions across several coding-agent harnesses. The following checks run only when the `harness-router` module is selected:

```bash
remmap scan . --modules harness-router
```

| Rule | Severity | What it reports |
|---|---|---|
| HRS006 | high or medium | Session sharing or remote co-drive is enabled without authentication (high), or authenticated sharing is published beyond localhost (medium). |
| HRS007 | medium | No policy is configured, a referenced policy file is missing, or a policy skips approval, leaves spending unlimited, or allows all tools. |
| HRS008 | high or medium | A YAML custom agent grants wildcard tools (high) or shell access (medium). |
| HRS009 | medium | Agent sandboxing is disabled or the agent runs on the host. |

See `tests/fixtures/meta-harness/` for safe and unsafe configuration examples.

Policies can be inline (`policy`, `policies`, or `guardrails`), referenced by a policy file setting, or provided as `policy.yaml`, `policies.yaml`, or `guardrails.yaml` beside the configuration or in a parent directory. Custom agents are recognized by an executor that names a harness.
