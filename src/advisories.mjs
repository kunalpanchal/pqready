/**
 * Curated, offline standards guidance. This intentionally is not a live CVE
 * database, does not imply exploitability, and never claims compliance.
 * Each reference names a primary specification for verification.
 */
const references = {
  transition: { title: 'NIST IR 8547, Transition to Post-Quantum Cryptography Standards', url: 'https://csrc.nist.gov/pubs/ir/8547/final' },
  kem: { title: 'FIPS 203, ML-KEM', url: 'https://csrc.nist.gov/pubs/fips/203/final' },
  dsa: { title: 'FIPS 204, ML-DSA', url: 'https://csrc.nist.gov/pubs/fips/204/final' },
  slhdsa: { title: 'FIPS 205, SLH-DSA', url: 'https://csrc.nist.gov/pubs/fips/205/final' },
  legacy: { title: 'NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths', url: 'https://csrc.nist.gov/pubs/sp/800/131/a/r2/final' },
  aes: { title: 'FIPS 197, Advanced Encryption Standard (AES)', url: 'https://csrc.nist.gov/pubs/fips/197/final' },
  sha: { title: 'FIPS 180-4, Secure Hash Standard', url: 'https://csrc.nist.gov/pubs/fips/180-4/final' },
  tlsHybrid: { title: 'RFC 10024, Post-Quantum Traditional Hybrid Key Agreement Mechanisms for TLS 1.3', url: 'https://www.rfc-editor.org/rfc/rfc10024.html' },
  sshHybrid: { title: 'RFC 10042, Post-Quantum/Traditional Hybrid Key Exchange with ML-KEM for SSH', url:'https://www.rfc-editor.org/rfc/rfc10042.html' },
  sshNtru: { title: 'RFC 9941, SSH Hybrid Streamlined NTRU Prime sntrup761 and X25519 with SHA-512', url:'https://datatracker.ietf.org/doc/html/rfc9941' },
};
const entries = [
  {
    id:'PQR-001', title:'Classical RSA public-key cryptography',
    algorithms:['RSA','RSA-PSS','RSA-OAEP','PKCS1','RS256','RS384','RS512','PS256','PS384','PS512'],
    status:'migration-candidate', purpose:'signature, encryption or key transport',
    summary:'RSA is quantum-vulnerable under a sufficiently capable fault-tolerant quantum computer. This does not establish a practical present-day break.',
    recommendation:'Determine the application role first. Evaluate interoperable ML-DSA/SLH-DSA for signatures or ML-KEM based key establishment as appropriate; ML-KEM is not a drop-in RSA encryption replacement.',
    references:[references.transition,references.kem,references.dsa,references.slhdsa],
    pattern:/^(?:rsa(?:[-_ ].*)?|(?:rs|ps)\d+|pkcs1.*|ssh-rsa|sha(?:1|224|256|384|512)withrsa.*|rsassa.*)$/i,
  },
  {
    id:'PQR-002',title:'Classical discrete-log key agreement',
    algorithms:['ECDH','X25519','X448','DH','Diffie-Hellman','curve25519','secp256r1','secp384r1','prime256v1'],
    status:'migration-candidate', purpose:'key agreement',
    summary:'Classical elliptic-curve and finite-field discrete-logarithm based key agreement are quantum-vulnerable. Curve names alone do not establish a particular protocol role.',
    recommendation:'Identify negotiated groups and both peers. Evaluate a protocol-supported ML-KEM or hybrid classical/PQC key establishment profile, never a bespoke combination.',
    references:[references.transition,references.kem],
    pattern:/^(?:ecdh.*|x25519|x448|dh|diffie[-_ ]hellman.*|curve25519.*|secp\d+[kr]\d|prime256v1|p[-_]?(?:256|384|521)|ec)$/i,
  },
  {
    id:'PQR-003',title:'Classical digital signatures',
    algorithms:['ECDSA','DSA','Ed25519','Ed448','EdDSA','ES256','ES384','ES512'],
    status:'migration-candidate',purpose:'digital signature',
    summary:'Classical discrete-log based signing algorithms do not provide the intended security against a cryptographically relevant quantum computer.',
    recommendation:'Plan signature and trust-chain migration using interoperable ML-DSA or SLH-DSA profiles. Review verifiers, signing authorities, certificate lifecycle and code-signing workflows.',
    references:[references.transition,references.dsa,references.slhdsa],
    pattern:/^(?:ecdsa.*|dsa|ed25519.*|ed448.*|eddsa|es\d+k?|ssh-(?:ed25519|dss)|sha(?:1|224|256|384|512)withecdsa)$/i,
  },
  {
    id:'PQR-004',title:'ML-KEM key encapsulation',
    algorithms:['ML-KEM','ML-KEM-512','ML-KEM-768','ML-KEM-1024','Kyber'],
    status:'pqc-indicator',purpose:'key establishment',
    summary:'FIPS 203 defines ML-KEM. A Kyber name or draft implementation does not establish conformance to final FIPS 203.',
    recommendation:'Verify the exact standardized variant, implementation assurance, negotiated protocol, interoperability and security review.',
    references:[references.kem,references.transition],
    pattern:/^(?:ml[-_]?kem|(?:crystals[-_])?kyber)(?:[-_]?.*)?$/i,
  },
  {
    id:'PQR-005',title:'ML-DSA digital signatures',
    algorithms:['ML-DSA','ML-DSA-44','ML-DSA-65','ML-DSA-87','Dilithium'],
    status:'pqc-indicator',purpose:'digital signature',
    summary:'FIPS 204 defines ML-DSA. A Dilithium name alone does not establish conformance to final ML-DSA.',
    recommendation:'Verify exact parameter set and implementation provenance; test signature size, certificate profile and verifier compatibility.',
    references:[references.dsa,references.transition],
    pattern:/^(?:ml[-_]?dsa|(?:crystals[-_])?dilithium)(?:[-_]?.*)?$/i,
  },
  {
    id:'PQR-006',title:'SLH-DSA digital signatures',
    algorithms:['SLH-DSA','SPHINCS+'],
    status:'pqc-indicator',purpose:'digital signature',
    summary:'FIPS 205 defines stateless hash-based SLH-DSA signatures. A SPHINCS+ name alone does not establish conformance to the final standard.',
    recommendation:'Review parameter set, signing and verification performance, signature sizes and protocol support.',
    references:[references.slhdsa,references.transition],
    pattern:/^(?:slh[-_]?dsa|sphincs\+?)(?:[-_]?.*)?$/i,
  },
  {
    id:'PQR-007',title:'Symmetric encryption',
    algorithms:['AES','AES-128','AES-192','AES-256','ChaCha20'],
    status:'review-context',purpose:'symmetric encryption',
    summary:'Symmetric algorithms require a different quantum-threat assessment than classical public-key cryptography. A symmetric primitive name alone does not identify an unsafe mode or key length.',
    recommendation:'Review key size, mode, nonce handling, authentication and policy. Do not indiscriminately replace approved symmetric algorithms with public-key PQC algorithms.',
    references:[references.aes,references.transition],
    pattern:/^(?:aes.*|chacha20.*)$/i,
  },
  {
    id:'PQR-008',title:'Legacy cryptographic constructions',
    algorithms:['DES','3DES','TDEA','RC4','MD5','SHA-1'],
    status:'review-context',purpose:'legacy cipher or hash',
    summary:'Legacy cryptography can pose conventional security concerns independently of the quantum transition. The severity depends on whether and how it protects security-sensitive data.',
    recommendation:'Review current approved algorithm policy and application purpose. Migrate deprecated uses to appropriate modern constructions; distinguish hashes, MACs, signatures and encryption.',
    references:[references.legacy],
    pattern:/^(?:des(?:[-_].*)?|3des|tdea|des-ede.*|rc4|md5|sha[-_]?1)$/i,
  },
  {
    id:'PQR-009',title:'Modern hash functions',
    algorithms:['SHA-256','SHA-384','SHA-512','SHA-3','SHAKE','HMAC'],
    status:'review-context',purpose:'hash, extendable-output or message authentication',
    summary:'Hash and MAC security must be assessed according to their role, output length, key strength and construction. Post-quantum migration does not imply replacing all hashes.',
    recommendation:'Review algorithm, construction, parameters and threat model. Avoid treating use of a digest as evidence of use in digital signatures.',
    references:[references.sha,references.transition],
    pattern:/^(?:sha[-_]?(?:2|3|224|256|384|512).*|shake.*|hmac.*)$/i,
  },
  {
    id:'PQR-010',title:'TLS and SSH hybrid key establishment',
    algorithms:['X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','mlkem768x25519-sha256','sntrup761x25519-sha512','sntrup761x25519-sha512@openssh.com'],
    status:'pqc-indicator',purpose:'hybrid key agreement',
    summary:'Standardized hybrid key establishment profiles combine classical and post-quantum components. Key agreement, server authentication and signatures are distinct concerns; observing a hybrid group does not certify the entire protocol connection as quantum-safe.',
    recommendation:'Verify actual negotiation, both implementations, downgrade behavior and interoperability using protocol-specific RFC profiles. Review the separate authentication and certificate mechanisms.',
    references:[references.tlsHybrid,references.sshHybrid,references.sshNtru,references.transition],
    pattern:/^(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)$/i,
  },
];
const publication = new Map([
  [references.transition.url,'2026-10-27'],[references.kem.url,'2024-08-13'],[references.dsa.url,'2024-08-13'],[references.slhdsa.url,'2024-08-13'],[references.legacy.url,'2019-03'],[references.aes.url,'2023-05'],[references.sha.url,'2015-08'],[references.tlsHybrid.url,'2026-08'],[references.sshHybrid.url,'2026-08']
]);
const plain = entry => ({...structuredClone(Object.fromEntries(Object.entries(entry).filter(([key])=>key!=='pattern'))), confidence:'standards-backed-guidance', references:entry.references.map(r=>({...r, publicationDate:publication.get(r.url)??null}))});
function queryString(query) {
  if (typeof query !== 'string' || query.length > 256) throw new TypeError('Advisory query must be a string up to 256 characters');
  return query.trim().toLowerCase();
}
export function getAdvisories() { return entries.map(plain); }
export function lookupAlgorithm(query) {
  const value = queryString(query);
  return entries.filter(e => e.pattern.test(value) || e.algorithms.some(a=>a.toLowerCase() === value)).map(plain);
}
export function queryAdvisories(query = '') {
  const value = queryString(query);
  if (!value) return getAdvisories();
  const direct = new Set(lookupAlgorithm(value).map(e=>e.id));
  return entries.filter(e => direct.has(e.id) || [e.id,e.title,...e.algorithms,e.status,e.purpose,e.summary].some(t=>t.toLowerCase().includes(value))).map(plain);
}
