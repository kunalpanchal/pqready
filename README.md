# pqready

Open-source cryptographic discovery for the post-quantum era.

## Quick start

Requires Node.js 22+.

```sh
npm install
npm run scan -- .
npm test
```

The initial scanner detects literal algorithm names in JavaScript and TypeScript syntax, reports locations and migration candidates, and supports JSON output. It does not establish exploitability, resolve transitive dependencies, or certify quantum readiness.

```sh
npm run scan -- ./src --json
```

## Roadmap

- Context-aware cryptographic API detection and dependency analysis
- CycloneDX CBOM export
- TLS and SSH readiness probes
- Policy checks and migration guidance
- Local dashboard and MCP integration

## Security

Run locally. Reports can contain sensitive source paths. Review findings manually; never replace cryptography solely on scanner advice. See [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography).

License: Apache-2.0.
