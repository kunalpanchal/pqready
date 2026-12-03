const statuses = new Set(['migration-candidate', 'pqc-indicator', 'review-context', 'weak-crypto', 'unknown']);
const defaultPolicy = Object.freeze({ deny: ['migration-candidate'] });

export function recommendationFor(finding) {
  const a = String(finding.algorithm ?? '').toLowerCase();
  if (finding.status === 'pqc-indicator') {
    return 'Verify actual implementation, parameters, provider provenance, protocol negotiation and interoperability. A name alone does not establish quantum readiness.';
  }
  if (finding.status === 'migration-candidate') {
    if (/rsa|^(?:rs|ps)\d+/.test(a)) {
      return 'Determine whether RSA is used for signatures, encryption or key transport. Plan protocol-compatible migration with standardized ML-DSA or SLH-DSA for signatures, or ML-KEM for key establishment as applicable. Never substitute one primitive for another.';
    }
    if (/ecdh|x25519|x448|diffie|^(?:dh|ec)$/.test(a)) {
      return 'Inventory key agreement consumers and negotiate a standards-based ML-KEM or hybrid key establishment profile supported by both parties; test downgrade behavior and interoperability.';
    }
    if (/ecdsa|ed25519|ed448|eddsa|^(?:es)\d+/.test(a)) {
      return 'Inventory signing and verification consumers, certificate formats and trust chains. Evaluate standardized ML-DSA or SLH-DSA signature profiles and test compatibility before migration.';
    }
    return 'Identify cryptographic purpose, protocol consumers, supported PQC alternatives and interoperability requirements before migration.';
  }
  if (finding.status === 'weak-crypto' || /^(?:des|3des|rc4|md5|sha-?1)$/.test(a)) {
    return 'Confirm the primitive is security-sensitive and replace deprecated cryptography with an appropriate approved modern construction after compatibility review.';
  }
  return 'Review key size, mode, parameters and threat model. Symmetric primitives and hashes require a different quantum-risk assessment from public-key algorithms.';
}
export function assess(report) {
  if (!report || !Array.isArray(report.findings)) throw new TypeError('Invalid scanner report');
  return report.findings.map(f => ({ ...f, recommendation: recommendationFor(f) }));
}

/**
 * Strictly validated, intentionally small policy surface. Exact algorithm
 * exclusions use case-insensitive matching; they are not regular expressions.
 */
export function validatePolicy(policy = defaultPolicy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new TypeError('Policy must be an object');
  const unknown = Object.keys(policy).filter(k => !['deny', 'allowAlgorithms', 'minimumConfidence'].includes(k));
  if (unknown.length) throw new TypeError(`Unknown policy field: ${unknown[0]}`);
  const deny = policy.deny ?? defaultPolicy.deny;
  const allowAlgorithms = policy.allowAlgorithms ?? [];
  if (!Array.isArray(deny) || deny.some(s => typeof s !== 'string' || !statuses.has(s))) throw new TypeError('Policy deny must be an array of known statuses');
  if (!Array.isArray(allowAlgorithms) || allowAlgorithms.some(a => typeof a !== 'string' || !a.trim())) throw new TypeError('Policy allowAlgorithms must be an array of non-empty strings');
  if (policy.minimumConfidence !== undefined && !['any', 'contextual'].includes(policy.minimumConfidence)) throw new TypeError('Policy minimumConfidence must be any or contextual');
  return { deny: [...new Set(deny)], allowAlgorithms: allowAlgorithms.map(a => a.trim().toLowerCase()), minimumConfidence: policy.minimumConfidence ?? 'any' };
}
export function check(report, policy) {
  if (!report || !Array.isArray(report.findings)) throw new TypeError('Invalid scanner report');
  const rules = validatePolicy(policy);
  return report.findings.filter(f =>
    rules.deny.includes(f.status) &&
    !rules.allowAlgorithms.includes(String(f.algorithm).toLowerCase()) &&
    (rules.minimumConfidence === 'any' || (f.confidence && f.confidence !== 'literal-indicator'))
  );
}
