# Local MCP integration

pqready provides a local, read-only Model Context Protocol server using newline-delimited JSON-RPC over stdio. It supports the handshake-based protocol revisions 2025-11-25 and 2025-06-18. It does not provide an HTTP endpoint or open a listening port.

From an installed package:

```json
{
  "mcpServers": {
    "pqready": {
      "command": "pqready",
      "args": ["mcp", "--root", "/absolute/path/to/project"]
    }
  }
}
```

From a trusted checkout, use `node` with `/absolute/path/to/pqready/src/mcp.mjs`, followed by `--root` and the project path.

| Tool | Inputs | Purpose |
| --- | --- | --- |
| `pqready_scan` | Optional `path` | Source indicators and incomplete-scan diagnostics |
| `pqready_findings` | Optional `path`, `algorithm`, `status`, `file`, `offset`, `limit` | Inspect a paginated subset of findings with exact filters |
| `pqready_dependencies` | Optional `path` | Dependency inventory from existing manifests and lockfiles |
| `pqready_cbom` | Optional `path` | Export CycloneDX inventory as JSON text |
| `pqready_plan` | Optional `path` | Evidence-linked migration review plan |
| `pqready_check` | Optional `path`, inline `policy` | Evaluate policy and report violations |
| `pqready_lookup_algorithm` | Required `query` | Algorithm lookup in bundled reference data |
| `pqready_advisories` | Optional `query` | Search the bundled advisory catalog, not a live vulnerability feed |

Results contain JSON text inside standard MCP tool content. For a large scan use the paginated findings tool and inspect errors, skipped and excluded paths. Filtering uses exact algorithm (case-insensitive), status and file-path matches.

Example arguments for the policy tool:

```json
{
  "path": "packages/server",
  "policy": {
    "deny": ["weak-crypto", "migration-candidate"],
    "allowAlgorithms": [],
    "minimumConfidence": "any"
  }
}
```

## Trust boundary

- Configure an explicit, narrowly scoped, trusted directory. Calls may select only a relative directory under that root. Absolute paths, parent traversal, and symlink targets are rejected. Filesystem checks are not an operating-system sandbox, especially if another process modifies the project concurrently.
- No project code, shell commands, installs, file writes or network probes are exposed. Use the CLI for explicit authorized endpoint checks.
- Input frames are limited to 64 KiB; result JSON is limited to 1 MiB before JSON-RPC wrapping. Scan calls are bounded to 5,000 files, 32 MiB total source bytes and 10,000 findings, with a 2 MiB per-file limit.
- Source may contain sensitive file names, dependency names or cryptographic metadata. MCP clients may send tool outputs to their own model providers. Run in a trusted client and grant only necessary access.
- Findings and bundled advisories are indicators for human review, not live vulnerability alerts, exploitability conclusions, or post-quantum certification.
