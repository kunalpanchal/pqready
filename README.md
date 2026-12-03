<p align="center">
  <img src="banner.svg" alt="pqready — post-quantum cryptography readiness" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/kunalpanchal/pqready/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/kunalpanchal/pqready/ci.yml?branch=main&style=flat-square&label=CI&color=b6ef71&labelColor=101715"/></a>
  <a href="https://www.npmjs.com/package/pqready"><img alt="npm" src="https://img.shields.io/npm/v/pqready?style=flat-square&color=b6ef71&labelColor=101715"/></a>
  <a href="https://www.npmjs.com/package/pqready"><img alt="npm downloads" src="https://img.shields.io/npm/dm/pqready?style=flat-square&color=b6ef71&labelColor=101715"/></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-b6ef71?style=flat-square&labelColor=101715"/></a>
  <a href="https://nodejs.org"><img alt="Node" src="https://img.shields.io/badge/node-%3E%3D22-b6ef71?style=flat-square&labelColor=101715"/></a>
</p>

<p align="center">
  <strong>Find cryptographic assets in your codebase. Inventory dependencies. Plan your post-quantum migration — without uploading source code.</strong>
</p>

---

> **Not a security certification.** Findings are indicators, not proof of exploitability or post-quantum readiness. A clean report is not a clean bill of health.

## Why pqready?

Cryptographic algorithms that protect data today will be broken by quantum computers. NIST standardized the first post-quantum algorithms in 2024. `pqready` helps you answer the question every security team now faces: *what do we need to migrate, and in what order?*

- **Local-first** — your source code never leaves your machine
- **No execution** — scanned projects are never run
- **CycloneDX CBOM** — machine-readable cryptographic bill of materials
- **CI-ready** — policy enforcement with actionable exit codes

## Quick start

Node.js 22 or later is required.

```sh
npx pqready scan .
```

Or from a local checkout:

```sh
npm ci --ignore-scripts
node src/cli.mjs scan .
```

## Commands

| Command | What it does |
|---|---|
| `scan [dir] [--json]` | Surface crypto indicators in source and config |
| `dependencies [dir]` | Inventory manifests and lockfiles |
| `cbom [dir]` | Produce a CycloneDX 1.6 cryptographic asset inventory |
| `plan [dir]` | Prioritized migration task list |
| `check [dir] [--policy file]` | Enforce a local policy (use in CI) |
| `tls host[:port]` | Inspect an authorized TLS endpoint |
| `ssh host[:port]` | Inspect an authorized SSH endpoint |
| `mcp --root dir` | Read-only MCP stdio server for AI tooling |

**Exit codes:** `0` success · `1` policy violations · `2` invalid input or operational failure

Additional commands: `report . --format sarif`, `report . --format markdown`, `dashboard . > report.html`, `init .`, `completion bash`, `cbom-validate report.json`, `cbom-compare old.json new.json`, `advisories RSA`

## CI integration

```yaml
- name: Post-quantum check
  uses: kunalpanchal/pqready@main
  with:
    policy: .pqready-policy.json  # optional
```

Or run directly:

```sh
node src/cli.mjs check . --baseline previous.json
```

Fail only on newly added findings with `--baseline`. Review false positives before gating an organization. Pin the action to a reviewed commit SHA in production.

## MCP server

Connect any MCP-compatible AI client to your codebase:

```json
{
  "mcpServers": {
    "pqready": {
      "command": "node",
      "args": ["/absolute/path/to/pqready/src/mcp.mjs", "--root", "/absolute/path/to/project"]
    }
  }
}
```

The server is read-only. It does not expose network probes or execute project code. See [MCP client configuration](docs/mcp.md).

## Network probes

`tls` and `ssh` connect to **one explicitly named host** — not a range. They do not exploit or authenticate to services. Only probe systems you have permission to inspect. TLS results describe the current connection; SSH reports advertised algorithms.

## Migration guidance

1. **Inventory** long-lived confidentiality and trust dependencies first
2. **Establish crypto agility** before swapping algorithms
3. **Validate** standardized interoperable implementations
4. **Test** rollback and performance impact
5. **Migrate gradually** — do not automatically substitute signature and KEM algorithms for each other

Reference: [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)

## Development

```sh
pnpm install --ignore-scripts   # installs workspace including apps/web
pnpm build                       # Turborepo builds
npm test                         # run all tests
```

Docs: [Architecture](docs/ARCHITECTURE.md) · [GitHub Actions](docs/GITHUB_ACTIONS.md) · [Scanner](docs/scanner.md) · [Inventory](docs/inventory.md) · [Operations](docs/OPERATIONS.md) · [Changelog](CHANGELOG.md)

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

<p align="center">Apache-2.0 · <strong>Cryptography will change. Your codebase should be ready.</strong></p>
