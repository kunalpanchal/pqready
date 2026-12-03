import tls from 'node:tls';
import { isIP } from 'node:net';
import { X509Certificate } from 'node:crypto';
import { validateEndpoint, validateTimeout } from './endpoint.mjs';

const HYBRID_GROUPS = new Set(['x25519mlkem768', 'secp256r1mlkem768', 'secp384r1mlkem1024', 'x25519kyber768draft00']);
const PQ_GROUPS = new Set(['mlkem512', 'mlkem768', 'mlkem1024']);
const CLASSICAL_GROUPS = new Set(['x25519', 'x448', 'prime256v1', 'secp256r1', 'secp384r1', 'secp521r1', 'p-256', 'p-384', 'p-521', 'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192']);

export function classifyTLSGroup(info) {
  const group = String(info?.name ?? '').toLowerCase();
  if (HYBRID_GROUPS.has(group)) return 'hybrid-observed';
  if (PQ_GROUPS.has(group)) return 'pqc-observed';
  if (info?.type === 'DH' || CLASSICAL_GROUPS.has(group)) return 'classical-observed';
  return 'unknown';
}

/**
 * Perform one CA- and hostname-authenticated TLS handshake. No HTTP requests.
 * Results are specific to this client/runtime and do not enumerate server support.
 */
export async function probe(host, port = 443, options = {}) {
  ({ host, port } = validateEndpoint(host, port));
  const timeoutMs = validateTimeout(options.timeoutMs);
  // Only use a numeric address for an explicitly pinned connection; the original
  // hostname remains the SNI and certificate identity, not the resolved address.
  const address = options.address ?? host;
  if (options.address !== undefined && !isIP(options.address)) throw new Error('Pinned TLS address must be an IP address');
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    const socket = tls.connect({
      host: address, port,
      ...(isIP(host) ? {} : { servername: host.replace(/\.$/, '') }),
      ...(options.ca === undefined ? {} : { ca: options.ca }),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      // Verify against the user-provided endpoint even when SNI is absent.
      checkServerIdentity: (_servername, cert) => tls.checkServerIdentity(host.replace(/\.$/, ''), cert),
    });
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    };
    timer = setTimeout(() => finish(new Error('TLS probe timed out')), timeoutMs);
    socket.once('error', error => finish(error));
    socket.once('close', () => finish(new Error('TLS connection closed before handshake completed')));
    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate();
        const ephemeralKey = socket.getEphemeralKeyInfo();
        const pqcStatus = classifyTLSGroup(ephemeralKey);
        let certificate = null;
        if (cert?.raw) {
          const x509 = new X509Certificate(cert.raw);
          const publicKey = x509.publicKey;
          certificate = {
            subject: cert.subject, issuer: cert.issuer, validFrom: cert.valid_from, validTo: cert.valid_to,
            fingerprint256: cert.fingerprint256,
            signatureAlgorithm: x509.signatureAlgorithm ?? null,
            signatureAlgorithmOid: x509.signatureAlgorithmOid ?? null,
            publicKeyType: publicKey.asymmetricKeyType,
            publicKeyDetails: Object.fromEntries(Object.entries(publicKey.asymmetricKeyDetails ?? {}).map(([key, value]) => [key, typeof value === 'bigint' ? value.toString() : value])),
          };
        }
        finish(null, {
          host, port, ...(options.address ? { address } : {}), protocol: socket.getProtocol(), cipher: socket.getCipher(), ephemeralKey,
          certificate, authorized: socket.authorized, pqcStatus,
          supportedVersions: null, supportedGroups: null,
          recommendations: [pqcStatus === 'classical-observed' ? 'Review availability of standards-based hybrid key exchange with compatible clients.' : 'Verify the observed group and client/server interoperability; one handshake is not comprehensive.', 'Review certificate signature algorithm independently from key exchange and consult certificate authority support.'],
          runtime: { node: process.versions.node, openssl: process.versions.openssl },
          note: 'One verified handshake only. Key exchange classification is not certificate-signature readiness or evidence of every supported server group. Missing or unrecognized group metadata is unknown.',
        });
      } catch (error) { finish(error); }
    });
  });
}
