# Coding-agent settings posture

Review the settings that control how coding agents run commands, approve tools, and execute hooks. The check runs offline and does not execute or change any configuration.

## Quick start

Run from the repository or workspace to check:

```bash
remmap scan . --only agent_posture --fail-on high
remmap rules --scanner agent_posture
```

These checks are enabled in the default scan and in the `ai-security` module:

```bash
remmap scan . --modules ai-security
```

Use `--only agent_posture` to run these checks on their own. Select only other modules to leave these checks out. To save a report for CI:

```bash
remmap scan . --only agent_posture --format sarif --fail-on high > agent-posture.sarif
```

## Supported files

| Client | Files |
| --- | --- |
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json` |
| Cursor | `.cursor/cli.json`, `.cursor/cli-config.json`, `.cursor/hooks.json` |
| Codex | `.codex/config.toml`, `.codex/hooks.json`, including Codex profiles |
| Gemini CLI | `.gemini/settings.json` |
| VS Code | `.vscode/settings.json`, including language-specific settings |
| GitHub Copilot | `.github/hooks/*.json` |
| OpenCode | `opencode.json`, `opencode.jsonc`, `.opencode.json`, `.opencode/opencode.json`, `.opencode/opencode.jsonc` |

Nested project directories are included. You can also pass one of these files directly to `remmap scan`. JSON files may contain comments and trailing commas. Symlinked settings files are skipped.

## Rules

| Rule | Severity | Checks |
| --- | --- | --- |
| AGP001 | High | Permission modes that bypass approval, such as Claude Code `permissions.defaultMode` set to `bypassPermissions`, VS Code global tool auto-approval, and OpenCode global `allow`. Codex `danger-full-access` is high when `approval_policy` is `never`, otherwise medium. Codex `approval_policy = "never"` outside a read-only sandbox is medium. Claude Code `auto` is reported as low. |
| AGP002 | High | Allowlists that permit every shell command, every invocation of an interpreter, or broad tool access. Entries limited to specific commands, such as `Bash(git status:*)`, are not reported. |
| AGP003 | High | Hooks and helper commands that execute downloaded code, for example by piping a download to a shell or running a downloaded file. Notification requests and local scripts are not reported. |
| AGP004 | Medium | Automatic approval of all project MCP servers or application tools, and disabled workspace trust checks. |
| AGP005 | Medium | Disabled hooks, broad sandbox exclusions or additional directories, and unencrypted model endpoints. Disabling TLS certificate verification is high. |

## Safer configuration example

Create or update `.claude/settings.json`:

```json
{
  "permissions": {
    "defaultMode": "default",
    "allow": [
      "Bash(git status:*)",
      "Bash(npm test)"
    ],
    "deny": [
      "Read(.env)"
    ]
  },
  "enabledMcpjsonServers": ["docs"]
}
```

Each rule's remediation describes how to narrow the reported setting. Findings identify the client and setting name without copying command contents or environment values into the evidence.

## Scope

The scanner evaluates each file independently. It does not merge user, project, and managed settings or command-line overrides. An allow entry is ignored when the same file explicitly denies that exact entry or denies all tools.

Current Claude Code versions do not apply `auto` or `bypassPermissions` from project or local settings; these modes apply in user settings. Claude Code versions before 2.1.257 applied `bypassPermissions` from any file. RemMap still reports these values for older clients and for settings reused as user configuration.

Codex with `approval_policy = "never"` and `sandbox_mode = "read-only"` is not reported. Local model endpoints over HTTP are allowed. Malformed recognized settings files are recorded as errors without including their contents.
