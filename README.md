# pqready

Local-first cryptographic discovery and post-quantum migration planning. Identify likely cryptographic assets, inventory dependencies, and plan human-reviewed changes without uploading source code or executing scanned projects.

**Not a security certification:** findings are indicators, not proof of cryptographic use, exploitability, or post-quantum readiness. A clean report is not a clean bill of health.

## Quick start

Node.js 22 or later is required. Run from a trusted checkout:

```sh
npm ci --ignore-scripts
npm test
node src/cli.mjs scan ./src
node src/cli.mjs scan . --json > report.json
node src/cli.mjs dependencies .
node src/cli.mjs cbom . > cbom.json
node src/cli.mjs plan . > migration.json
node src/cli.mjs check .
```

After an npm release is available, `npx pqready <command>` provides the same interface. For local installation use `npm pack`, then install the resulting archive.

## Commands

| Command | Purpose |
| --- | --- |
| `scan [directory] [--json]` | Source and configuration indicators |
| `dependencies [directory]` | Manifest and lockfile inventory |
| `cbom [directory]` | CycloneDX cryptographic asset inventory |
| `plan [directory]` | Prioritized review and migration tasks |
| `check [directory] [--policy file]` | Enforce a local policy |
| `tls host[:port]` | Inspect an authorized TLS endpoint |
| `ssh host[:port]` | Inspect an authorized SSH endpoint |
| `mcp --root directory` | Read-only local MCP stdio server |

Exit codes: 0 successful command; 1 policy violations; 2 invalid input, incomplete scan or operational failure. JSON output is intended for automation; diagnostics go to stderr.

Network probes connect to one explicitly requested host, not a range, and do not exploit or authenticate to services. Only probe systems you have permission to inspect. TLS results describe the current connection and runtime, not all server capabilities. SSH reports advertised algorithms, not proof of negotiated protection.

## MCP

Configure a local MCP client to launch:

```json
{"mcpServers":{"pqready":{"command":"node","args":["/absolute/path/to/pqready/src/mcp.mjs","--root","/absolute/path/to/project"]}}}
```

Choose the smallest trusted project root. The server exposes local read-only inventory and planning; it does not expose network probes or execute project code. Treat reports as potentially sensitive because they include source paths and dependency names.

## CI

Run `node src/cli.mjs check .` to fail builds on policy violations. Review false positives before adopting gating across an organization. The composite action also supports a `policy` input. Pin the action to a reviewed commit SHA in production.

## Migration principles

Inventory and prioritize long-lived confidentiality and trust dependencies, establish crypto agility, validate interoperable standardized implementations, test rollback and performance, and migrate gradually. Do not automatically substitute signature and key-encapsulation algorithms for each other. See [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography).

The public Next.js website is in `apps/web`. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Apache-2.0 licensed.

## Development workspace

`pnpm install --ignore-scripts` installs the workspace, including `apps/web`; `pnpm build` runs Turborepo builds. See [architecture](docs/ARCHITECTURE.md), [GitHub Actions](docs/GITHUB_ACTIONS.md), and [changelog](CHANGELOG.md).

Additional commands: `report . --format sarif`, `report . --format markdown`, `dashboard . > report.html`, `init .` (creates a policy without overwriting an existing file), `completion bash`. `check . --baseline previous.json` evaluates newly added findings only.

Read [MCP client configuration](docs/mcp.md). Use `--exclude 'vendor/**'` to omit a relative glob and `.pqreadyignore` for project exclusions. The default policy reports migration candidates; `--threshold N` allows up to N policy violations. Review policy exceptions and baseline provenance carefully.

See [scanner and limits](docs/scanner.md), [inventory and schema validation](docs/inventory.md). `cbom-validate report.json` validates against the bundled official CycloneDX 1.6 schema; `cbom-compare old.json new.json` compares semantic components. `advisories RSA` searches the offline guidance catalog. `plan . --context context.json` accepts sensitivity and retention context.

**Cryptography will change. Your codebase should be ready.**

Production operations and public checker limits: [docs/OPERATIONS.md](docs/OPERATIONS.md). The site uses no database. The initial implementation retains an ESM core with TypeScript workspace entry points; full strict TypeScript migration of all engine files is future work.
