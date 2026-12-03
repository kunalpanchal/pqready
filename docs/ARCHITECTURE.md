# Architecture

pqready is local-first. `src/` contains the executable ESM engine used by the published CLI; `packages/` exposes workspace-facing typed TypeScript entry points for the same engine, rather than duplicating implementations. `apps/web` is a separate Next.js application. The pnpm workspace and Turborepo orchestrate development builds. The root npm package remains independently installable.

- Scanner: TypeScript AST analysis for JS/TS plus conservative lexical adapters for additional languages. Outputs evidence and confidence, never proof of runtime execution.
- Dependencies: local metadata and resolved npm paths where known. Other formats have partial coverage; no package installation or source execution.
- Protocols: authenticated TLS connection and unauthenticated SSH algorithm advertisement. The public checker has a distinct public-IP-only trust boundary.
- CBOM: versioned CycloneDX inventory from observed indicators. Unknown relationships remain absent.
- Policies and migration: deterministically evaluates user policy and proposes human-reviewed tasks.
- MCP: bounded JSON-RPC stdio with explicit workspace root. No remote filesystem service.
- Web: public knowledge and optional endpoint checking; uploaded report parsing stays browser-local.

## Threat model

Scanned content is untrusted. Do not execute source or dependency hooks. Reports expose metadata and should be treated as sensitive. A local scanner is not an OS sandbox; scan only projects you control and avoid concurrently mutating files. Public checks do not accept URLs or arbitrary ports; they must resolve, validate, pin public destinations and authenticate TLS using the supplied hostname.
