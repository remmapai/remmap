# MCP server, skill, and plugin provenance

The opt-in provenance module checks where configured MCP servers, skills, and plugins come from:

~~~bash
remmap scan . --modules provenance --fail-on none
remmap scan .mcp.json --modules provenance --format json --fail-on high
remmap scan . --modules provenance,ai-security,mcp-lock --fail-on high
~~~

The module is excluded from default scans and all preset profiles. It runs offline and does not execute commands or download extensions.

## Rules

| Rule | Severity | Detection |
|---|---|---|
| PRO001 | Medium | Unpinned package, version range, distribution tag, Git branch or tag, container image without a digest, or mutable direct download. |
| PRO002 | Low | Missing integrity hash, signature, or attestation reference, or a malformed declared reference. |
| PRO003 | High | Package or repository name that resembles, but does not match, one of a small RemMap list of well-known MCP and agent extension sources. |
| PRO004 | Medium | Unexpected package registry, Git host, container registry, or direct download, or an insecure download transport. |
| PRO005 | High | Tool definitions associated with an MCP server differ from, or cannot be verified against, an existing remmap-mcp.lock.json. |

Names that resemble well-known packages are review signals, not proof that a package is malicious. Credentials and URL query strings are removed from reported sources.

## Supported configuration

- JSON, JSONC, YAML, and TOML configurations containing mcpServers, mcp_servers, context_servers, VS Code MCP servers, or OpenCode mcp entries.
- Launchers including npx, bunx, pnpm dlx, yarn dlx, npm exec, uvx, pipx run, uv tool run, uv run with additional packages, Docker, Podman, and Deno.
- Plugin marketplaces, plugin and skill lists in agent configuration, skills-lock.json, and explicit installation metadata in SKILL.md frontmatter or plugin manifests.

Local extensions, disabled entries, and hosted MCP service endpoints are not treated as downloaded artifacts. Descriptive attribution links in a local SKILL.md or plugin manifest are also ignored. To mark such a link as an installation source, specify a typed source, for example sourceType: github together with source, or use downloadUrl.

Directory scans skip dependency directories, tests, fixtures, documentation, examples, and symbolic links. Pass an individual configuration file to audit an excluded file directly.

## Recording integrity

Record integrity metadata on each MCP server, skill, or plugin entry:

~~~json
{
  "trustedRegistries": [
    "packages.example.com"
  ],
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem@1.2.3",
        "."
      ],
      "sha256": "<64 hexadecimal characters>"
    }
  },
  "plugins": [
    {
      "name": "review",
      "source": {
        "source": "github",
        "repo": "example/review-plugin",
        "sha": "<40 hexadecimal characters>"
      }
    }
  ]
}
~~~

Replace the placeholders with the actual values. Integrity metadata can also be placed in a nested provenance object. Supported hashes are SHA-256, SHA-384, and SHA-512. Signature and attestation references include signature, signatureUrl, attestation, and attestationUrl.

A full Git commit, a container digest, or a matching npm package-lock.json entry with a registry integrity hash also satisfies PRO002. The top-level trustedRegistries list contains additional approved hostnames for that configuration file.

These checks inspect declared metadata. RemMap does not download the referenced artifacts or cryptographically verify signatures or attestations. Verify artifacts before installing or running them.

## MCP tool lockfile

If the project contains remmap-mcp.lock.json, created as described in [MCP tool-definition lockfile](MCP-LOCKFILE.md), provenance scanning also compares matching MCP server names with that lockfile. A server can refer to a differently named locked server by setting mcpServer inside its provenance object. No lockfile is required. A matching tool lockfile is recorded in finding metadata as tool_definitions_locked; it approves tool definitions and does not replace an artifact integrity hash.

## Combining with existing checks

When this module runs with other scanners, existing MCP007 or PLG002 findings take precedence over PRO001 for the same MCP server and source. Existing MCP lockfile findings similarly take precedence over matching PRO005 findings. The retained finding lists the duplicate rule in its metadata aliases. A provenance-only scan reports PRO001 itself so that the selected module provides a complete audit.
