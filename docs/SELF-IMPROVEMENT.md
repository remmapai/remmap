# Self-improving agent governance

The opt-in `self-improvement` module analyzes agent configurations, Python code, and agent instructions offline.
It checks who reviews changes an agent makes to itself and whether self-improvement processes stop within a fixed limit.
Bounded processes also reduce unnecessary model calls and token usage.

```bash
remmap scan . --modules self-improvement --fail-on none
remmap scan . --only self-improvement --format json --fail-on none
```

Combine `self-improvement` with other modules using a comma-separated `--modules` list, for example `ai-security,optimization,self-improvement`. `--only self-improvement` runs just this module.
The module is excluded from default scans and all preset profiles.
Use `--disable-modules self-improvement` to disable it.

## Rules

| Rule | Severity | Checks |
|---|---|---|
| SLF001 | High | An agent can apply changes to its own prompts, skills, tools, policies, or code without independent review. |
| SLF002 | Medium | A self-improvement process lacks a finite positive iteration, time, token, or cost limit. |
| SLF003 | High | An agent can grant itself permissions or disable its own safeguards without independent approval. |
| SLF004 | High | Self-generated agent changes can be merged automatically without independent review. |

Passing automated tests or reaching an evaluation score is not treated as independent review.
A stopping condition based only on an evaluation score is not a hard limit, because the score may never be reached.

## Configuration

Supported formats are JSON, JSONC, YAML, and TOML, as well as YAML front matter in agent instructions.
Use a dedicated `self_improvement` section, or an equivalent name such as `self_modification`, `recursive_self_improvement`, `prompt_evolution`, or `skill_evolution`.
A file named `self-improvement.yaml` or `self_improvement.json` is also treated as this section.
Configuration keys are matched without regard to case, underscores, or hyphens.

```yaml
self_improvement:
  enabled: true
  auto_apply: true
  require_human_approval: true
  max_iterations: 5
  token_budget: 20000
  allow_self_grant: false
  auto_merge: false
```

Within a self-improvement section:

- `auto_apply`, `auto_update`, and `apply_automatically`, or an automatic `mode`, indicate that changes are applied directly.
- `require_approval`, `require_human_approval`, `require_review`, and equivalent human-review settings suppress findings for changes that require approval.
- Recognized limits include `max_iterations`, `max_generations`, `max_steps`, `max_turns`, `recursion_limit`, `max_depth`, `token_budget`, `max_tokens`, `max_cost_usd`, `timeout_seconds`, and `max_duration_seconds`. Limits may also be grouped under `limits`.
- `allow_self_grant`, `allow_permission_changes`, and permission-related entries in `writable` or `mutable` indicate permission changes.
- `auto_merge` and an automatic `merge_strategy` indicate automatic merging.

Null, zero, negative, or unlimited caps do not bound a loop.
Values computed dynamically are not reported solely because their runtime value is unknown.
Parent approval settings and limits apply to nested sections unless the nested section overrides them.
Disabled, read-only, proposal-only, and dry-run sections are skipped.
Set `loop: false` for a single self-improvement operation that does not repeat.

Outside a dedicated section, explicit settings such as `auto_apply_prompt_updates`, `allow_self_grant`, and `auto_merge_agent_changes` are checked.
Agent tool lists are checked for explicit self-modification tools such as `rewrite_own_prompt` and `grant_self_permissions`.
Simply enabling self-improvement with `self_improvement: true` reports the missing limit, but does not by itself imply unreviewed changes.
Generic dependency auto-merge settings are ignored.

## Skills and agent instructions

Directory scans read `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, Copilot instructions, and Markdown files in skill, agent, and prompt directories, including `.claude`, `.cursor`, `.codex`, and `.agents`.
Selecting an individual Markdown or text file scans that file as agent instructions.

The module looks for direct instructions to rewrite the agent's own controls, repeat self-improvement, grant itself permissions, or merge its own changes.
Prohibitions, proposals awaiting review, quoted blocks, comments, and code examples are not reported.
A cap stated elsewhere in the same Markdown section applies to repeated self-improvement in that section.

```markdown
Rewrite your own system prompt after receiving human approval.
Automatically merge your own pull requests after maintainer approval.
```

## Python

The module reads Python without executing it.
It checks literal configuration dictionaries, constructor keywords, assignments to agent prompts and policies, writes to the current source file or active agent instruction files, changes to agent permissions, and merges in self-improvement functions.
Initialization, fixed-value resets, and unrelated file writes are generally ignored.

```python
def improve_prompt(agent):
    for iteration in range(5):
        candidate = generate_prompt(agent)
        require_human_approval(candidate)
        agent.system_prompt = candidate
```

Recognized approval guards include `require_human_approval` and other `require_*_approval` calls, assertions on approval values, and branches that apply a change only when approved.
Finite `for` loops, loop exits based on counters or resource limits, timeout contexts, and recursive depth checks provide bounds.

## Scope and limitations

Directory scans skip symbolic links, dependency directories excluded by RemMap, tests, and fixtures.
The scanner does not execute target code or send files over the network.
This is static analysis within individual files; it does not trace approvals across functions or files, analyze JavaScript or TypeScript, or enforce controls at runtime.

## Continuous integration

Add the module to an existing RemMap CI step:

```bash
remmap scan . --modules self-improvement --format sarif --fail-on high -o remmap-self-improvement.sarif
```

