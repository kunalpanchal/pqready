# Dependency inventory, CBOMs, policies and migration planning

## Dependency inventory

`inventory(directory)` reads known files in the selected directory without installing packages, invoking package managers, executing hooks, resolving URLs or accessing the network.

| Input | Coverage |
| --- | --- |
| npm package-lock v1/v2/v3 | Package nodes, installed paths, versions, dependency names, resolvable local dependency links, and unresolved dependencies |
| package.json without an npm lockfile | Direct declared packages and safe version ranges; resolved versions are unknown |
| pnpm-lock.yaml | Package name/version inventory from the packages section (common v5-v9 forms) |
| yarn.lock | Yarn Classic and common modern Yarn package declarations |
| requirements.txt | Simple named Python requirements; exact pins where present |
| poetry.lock / Cargo.lock | Common TOML package records |
| go.sum | Module and version checksums deduplicated by module/version |

Non-npm lockfile processing is a conservative subset of these formats, not a full YAML/TOML/Python dependency resolver. Includes, VCS/URL dependencies, extended syntax, workspace roots and package relationships that cannot be established are not resolved. Other ecosystems are not yet supported. Scan each monorepo root separately where needed. An empty inventory is not evidence that dependencies or cryptographic code are absent.

Every entry has `cryptoUsage: "unknown"`. Known package-name patterns may add a `cryptoIndicator` and confidence `package-name-indicator`, but do not establish what cryptography is called, vulnerable or present at runtime. npm graph links reflect best-effort installed-path resolution, not runtime imports. npm v1 root entries may be hoisted transitive packages, so direct status is unknown. No external package URLs or credential-bearing version values are returned.

The inventory rejects symlinked or oversized manifests (32 MiB each), and limits total entries. It errors on malformed JSON rather than returning a misleading successful empty npm inventory.

## CycloneDX CBOM

`cbom(report, { dependencies })` produces CycloneDX 1.6 JSON using static indicator metadata, grouped by algorithm, observed key size and curve. Component references are content-derived; BOM serial number and timestamp are generated per export. Cryptographic assets preserve indication counts, status, confidence and available key-size evidence. Recognized unknown certificate and key-material indicators use their corresponding asset types. Dependency components preserve package provenance and known npm graph edges; no algorithm-to-library relationship is invented.

`validateCbom(bom)` validates offline against the vendored official CycloneDX 1.6 JSON Schema and its referenced schemas. It returns `{ valid, errors }`. Schema validation is not cryptographic or signature verification and does not prove the contents accurately describe runtime assets.

`importCbom(json)` accepts an object, JSON string or Buffer, validates it and returns the source BOM; it rejects unsupported versions/malformed documents.

`compareCboms(before, after)` validates and compares component multisets using component identity rather than volatile BOM references or timestamps. It returns added, removed and unchanged arrays. It includes nested components, versions, asset type, parameter and key-size information. It does not compare signatures, dependency relationships or arbitrary properties. Removing an indicator is not proof the corresponding runtime cryptography was removed.

## Policy

Default policy evaluation denies `migration-candidate` findings. Configure strict JSON policy files, for example:

```json
{
  "deny": ["migration-candidate", "weak-crypto"],
  "allowAlgorithms": [],
  "minimumConfidence": "contextual"
}
```

Recognized statuses: `migration-candidate`, `weak-crypto`, `review-context`, `pqc-indicator` and `unknown`. `allowAlgorithms` is an exact case-insensitive exception list; it does not accept regular expressions. Confidence `contextual` excludes literal-only or missing-confidence findings. Other confidence values remain indicators and do not guarantee correctness.

Unknown policy fields and invalid values are errors. Do not interpret a passing policy as readiness certification.

## Migration plans

`buildMigrationPlan(report, { dependencies, context })` groups occurrences into evidence-linked review tasks. Its priority is heuristic: weak crypto and classical public-key candidates trigger earlier review. Optional system-wide owner context may elevate priority for sensitive long-lived data or critical assets:

```json
{
  "retentionYears": 10,
  "sensitivity": "high",
  "assetCriticality": "critical",
  "internetFacing": true
}
```

The five-year threshold is an internal planning convention, not a quantum forecast or mandated deadline. Context applies to the whole scanned system; confirm each asset role. Plans do not change files, generate keys, rewrite protocol code or prescribe incompatible primitive substitutions.

An offline curated advisory database supplies algorithm families, migration guidance and links to primary standards; use `getAdvisories()`, `lookupAlgorithm(name)` or `queryAdvisories(query)`. This is not a live CVE feed, a compliance database or a security guarantee. Always check current primary guidance, supported protocol profiles and implementation assurance.

The browser report viewer accepts CycloneDX component lists as well as scan JSON. It only visualizes metadata, not schema conformance; use `pqready cbom-validate` for official offline schema validation. Advisory source publication dates are included where verified, and missing dates remain null; catalog updates are curated, not an automatically asserted vulnerability feed.
