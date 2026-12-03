# Static discovery scanner

The scanner runs locally and never executes project source or sends it to a remote service. It reports algorithm names, relative locations, confidence and evidence labels, and optional key parameters. It never includes code snippets or key bytes. Results are inventory signals, not a cryptographic security assessment or proof of post-quantum readiness.

## Detection coverage

- JS/TS, JSX/TSX and Node variants: TypeScript syntax tree, algorithm literals, common Node crypto and WebCrypto operations, selected JOSE/crypto modules, aliases and CommonJS destructuring. API arguments are distinguished from payload arguments where practical.
- Go, Python, Java, Rust, C/C++, C#, and additional language/configuration formats: conservative lexical detection of exact algorithm names and selected library/API namespaces. These are not full semantic analysis.
- SSH and TLS configuration: classical public-key names, hybrid PQ indicators, and symmetric cipher suites. TLS 1.3 cipher suites do not establish the negotiated key exchange.
- PEM key and certificate headers: private key bodies are not parsed; supported public keys and certificate subject public keys can be parsed locally, including RSA modulus length and supported EC curves.

Typical statuses are `migration-candidate` (classical asymmetric cryptography), `review-context` (symmetric cryptography requiring contextual review), `weak-crypto` (deprecated algorithm indicators; not necessarily security-sensitive use), `unknown` (unresolved API algorithm), and `pqc-indicator` (PQC or hybrid names that still require runtime verification).

Confidence labels include `literal-indicator`, `crypto-api-indicator`, `crypto-import-indicator`, `config-indicator`, `key-header-indicator`, and `parsed-key`. The `verification` field is `heuristic` except when a supported public key was actually parsed. A parsed certificate subject key is not evidence of its signature algorithm or deployment behavior. A literal or API match can be a false positive; absence of a match may be a false negative.

## Exclusions and monorepos

The scanner traverses nested source trees in deterministic order, including monorepos. It ignores common generated/dependency directories by default and skips symbolic links. A root-level `.pqreadyignore` can exclude more paths:

```text
# one pattern per line
generated/
**/*.test.ts
/packages/demo/
```

Literal path components, `*`, `?` and the complete path component `**` are supported. Slash-containing patterns or patterns beginning with a slash are root-relative; patterns without a slash match any path component. Negation, brace expansion and character classes are intentionally unsupported; invalid exclusion files produce an error rather than silently omitting findings.

## Programmatic use

```js
import { scanDirectory, scanSource } from 'pqready/scanner';

const cache = new Map();
const report = await scanDirectory('.', {
  exclude: ['**/fixtures/**'],
  maxFileBytes: 2 * 1024 * 1024,
  maxFiles: 20_000,
  maxTotalBytes: 256 * 1024 * 1024,
  maxDepth: 64,
  maxFindings: 100_000,
  maxEntries: 100_000,
  cache,
});
const next = await scanDirectory('.', { cache });
const indicators = scanSource('const alg = "RSA"', 'example.ts');
```

The optional, trusted in-memory cache uses a content hash and file type, not timestamps. It avoids reparsing repeated content but still reads every eligible file for correctness. Cached findings omit source paths and the scanner keeps at most 256 entries. No persistent cache is written by default.

The report includes counts of scanned/considered files, excluded paths, bytes, cache hits, findings and errors. Oversized, binary/invalid UTF-8 files and reached limits are reported as errors/incomplete discovery. Reports can still reveal sensitive file names and should be handled accordingly. Scan a stable authorized working tree rather than an actively adversarial or concurrently modified filesystem. Static symlinks are skipped, but filesystem races are not an isolation boundary.

## Standards and review references

- [NIST post-quantum FIPS standards announcement](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST SP 800-131A Rev. 2: Transitioning cryptographic algorithms and key lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)

These references inform the indicators. They do not establish compliance of an application or configuration.
