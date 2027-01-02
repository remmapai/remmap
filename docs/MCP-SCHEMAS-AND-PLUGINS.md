# MCP schemas, gateway proxies, and plugin bundles

All checks on this page run offline in the default scan and with `remmap scan . --modules ai-security`.

| Rule | Severity | Detection | Remediation |
| --- | --- | --- | --- |
| GWY008 | High | OAuth2 Proxy 7.5.1 through 7.15.4 protects an MCP server, LLM gateway, or model service in Docker Compose, Kubernetes, Helm, or a Dockerfile. These versions are affected by CVE-2026-162896. | Upgrade OAuth2 Proxy to 7.15.5 or later. Until upgraded, remove skip-auth-route and skip-auth-regex exemptions and require authentication. |
| MCP045 | High | An MCP tool input or output schema contains a non-local reference: an HTTP(S) or file URL, an absolute path, or parent-directory traversal. | Use local JSON Pointer references starting with #, or inline the referenced definitions. |
| MCP046 | High | MCP client code resolves tool schema references with jsonref, jsonschema, referencing, or json-schema-ref-parser without restricting remote and file retrieval. | Resolve only local references, or disable HTTP and file retrieval in the resolver. |
| MCP047 | High | A Docker Compose file, container launch command, or Kubernetes hostPath mounts the host Docker socket into an MCP server, agent runtime, or code-execution sandbox. | Remove the Docker socket mount, or limit access with a Docker socket proxy. |
| PLG001 | High | A plugin hook runs a risky command, downloads unverified content, modifies files outside plugin state, or contacts the network when a session starts. | Use bundled, reviewed hooks with pinned and verified downloads. |
| PLG002 | High | A plugin MCP server launches a package without an exact version or uses plaintext remote transport. | Pin the package to an exact version and use HTTPS for remote endpoints. |
| PLG003 | Medium | A plugin references a component outside its bundle, or a plugin hook conflicts with instructions in one of the bundle's skills. | Keep components inside the bundle and make hook behavior consistent with bundled skills. |

MCP045 reads MCP tool definitions, including tools/list JSON responses. MCP046 reports resolver calls and ignores definitions of resolver functions or classes.

PLG001-PLG003 review Cursor, Claude Code, Codex, and Antigravity plugin bundles as one trust unit.
