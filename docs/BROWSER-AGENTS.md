# Browser and computer-use agent checks

The opt-in `browser-agents` module performs offline static checks on browser and computer-use agents. It complements MCP032, which checks remote browser control and experimental WebMCP access.

```bash
remmap scan . --modules browser-agents
remmap scan . --modules ai-security,browser-agents --format sarif --fail-on high
```

The module is excluded from default scans and every preset profile. It does not launch a browser, execute the inspected code, or contact a model.

## Rules

| Rule | Severity | Detection |
|---|---|---|
| BRW001 | High | Explicit wildcard navigation policies, disabled browser web-security protections, or navigation to an agent-selected URL without a visible domain restriction. |
| BRW002 | High | Automatic downloads or unrestricted file access, saving a download under its suggested filename, or writing and removing files at agent-selected paths without confirmation or path validation. |
| BRW003 | High | Browser cookies or stored session data sent to a model or returned by an agent tool, and browser MCP servers using a personal browser profile. |
| BRW004 | Medium | Web page content sent to a model without an untrusted-content boundary, placed in system or developer instructions, or explicitly configured as trusted. |
| BRW005 | Medium | Headless browser actions or desktop actions executed automatically from model output, disabled approval for headless or computer-use agents, and automatically approved browser MCP tools. |

## Supported inputs

- Python source using Playwright, Selenium, browser-use, or desktop automation libraries together with an AI or agent library. Literal computer-use tool definitions are also checked.
- JSON, JSONC, YAML, and TOML configurations under `browser_agent`, `computer_use`, `computer_use_agent`, `computer_agent`, or `desktop_agent`; objects whose `type`, `kind`, or `agent_type` identifies a browser or computer-use agent; files named after one of these agent types; and MCP server entries that launch a recognized browser automation server.

Configuration checks report explicitly risky settings. A browser MCP server without an allowlist is not reported solely for that omission, because navigation may be restricted by the surrounding agent. In Python, BRW001 reports model-selected or exposed tool navigation when no domain restriction is visible. Headless mode alone and saving browser session state to a local file are not reported.

## Recommended configuration

```json
{
  "browser_agent": {
    "headless": true,
    "allowed_domains": ["docs.example.com"],
    "auto_download": false,
    "expose_cookies": false,
    "trust_page_content": false,
    "require_human_approval": true
  }
}
```

In Python, keep page content separate from privileged instructions:

```python
html = page.inner_text("body")
message = {
    "role": "user",
    "content": f"<untrusted_content>{html}</untrusted_content>",
}
```

A delimiter helps separate data from instructions; it does not replace restrictions on the actions an agent can perform. Validate destination hosts and URL schemes before navigation, confine file writes to a dedicated directory, and ask for human approval before changing state.

## Scope and suppression

Directory scans skip test files, test directories, fixtures, dependency directories, and symbolic links. To check an individual test or fixture, pass that file directly. An unreadable or malformed file reports an error when scanned directly; directory scans ignore malformed unrelated files.

Python analysis follows local assignments within a file. It does not prove that controls implemented in other files are absent. JavaScript and TypeScript source are not analyzed by this module. Findings contain generic descriptions and do not include source content.

Use `--ignore-rule BRW004` to ignore a rule, or an inline `remmap-ignore: BRW004` comment where supported.

```python
from remmap.scanners.browser_agents import scan_browser_agents

result = scan_browser_agents("./my-agent")
```
