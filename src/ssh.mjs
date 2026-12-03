import net from 'node:net';
import { randomBytes } from 'node:crypto';
import { validateEndpoint, validateTimeout } from './endpoint.mjs';

const MAX_PACKET = 35000;
const MAX_BYTES = 65536;
const MAX_BANNER_BYTES = 8192;
const HYBRID_KEX = new Set(['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com']);
const LIST_FIELDS = [
  'keyExchange', 'hostKey', 'encryptionClientToServer', 'encryptionServerToClient',
  'macClientToServer', 'macServerToClient', 'compressionClientToServer', 'compressionServerToClient',
  'languagesClientToServer', 'languagesServerToClient',
];

// RFC 4253 requires each side to send KEXINIT; some servers wait for ours.
function clientKexInit() {
  const lists = [
    'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256',
    'ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256',
    'aes256-ctr,aes128-ctr', 'aes256-ctr,aes128-ctr',
    'hmac-sha2-256,hmac-sha2-512', 'hmac-sha2-256,hmac-sha2-512',
    'none', 'none', '', '',
  ];
  const payload = Buffer.concat([Buffer.from([20]), randomBytes(16), ...lists.flatMap(value => {
    const bytes = Buffer.from(value, 'ascii');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return [length, bytes];
  }), Buffer.alloc(5)]);
  const paddingLength = (8 - (payload.length + 5) % 8) % 8;
  const padding = randomBytes(paddingLength < 4 ? paddingLength + 8 : paddingLength);
  const header = Buffer.alloc(5);
  header.writeUInt32BE(payload.length + padding.length + 1);
  header[4] = padding.length;
  return Buffer.concat([header, payload, padding]);
}

/** Parse unencrypted SSH_MSG_KEXINIT (RFC 4253 §7.1). */
export function parseKexInit(payload) {
  if (!Buffer.isBuffer(payload) || payload.length < 62 || payload[0] !== 20) throw new Error('Invalid SSH KEXINIT payload');
  let offset = 17;
  const algorithms = {};
  for (const key of LIST_FIELDS) {
    if (offset + 4 > payload.length) throw new Error('Truncated SSH algorithm list');
    const length = payload.readUInt32BE(offset);
    offset += 4;
    if (offset + length > payload.length) throw new Error('Truncated SSH algorithm list');
    const raw = payload.subarray(offset, offset + length);
    if (raw.some(byte => byte < 33 || byte > 126)) throw new Error('Invalid SSH algorithm name');
    const names = raw.length ? raw.toString('ascii').split(',') : [];
    if (names.some(name => !name.length)) throw new Error('Invalid SSH algorithm name-list');
    algorithms[key] = names;
    offset += length;
  }
  if (offset + 5 !== payload.length || payload[offset] > 1 || payload.readUInt32BE(offset + 1) !== 0) throw new Error('Invalid SSH KEXINIT trailer');
  return { ...algorithms, firstKexPacketFollows: Boolean(payload[offset]) };
}

/**
 * Read server identification and initial advertised algorithms. Does not complete
 * key exchange, authenticate the server, send credentials, or enumerate beyond KEXINIT.
 */
export async function probeSSH(host, port = 22, options = {}) {
  ({ host, port } = validateEndpoint(host, port));
  const timeoutMs = validateTimeout(options.timeoutMs);
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    let pending = Buffer.alloc(0);
    let bannerBytes = 0, totalBytes = 0, identification = null, settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error('SSH probe timed out')), timeoutMs);
    socket.once('connect', () => socket.write('SSH-2.0-pqready\r\n'));
    socket.once('error', error => finish(error));
    socket.once('close', () => finish(new Error('SSH connection closed before KEXINIT')));
    socket.on('data', chunk => {
      try {
        totalBytes += chunk.length;
        if (totalBytes > MAX_BYTES) throw new Error('SSH response exceeds probe limit');
        pending = Buffer.concat([pending, chunk]);
        while (!identification) {
          const newline = pending.indexOf(10);
          if (newline < 0) {
            if (pending.length + bannerBytes > MAX_BANNER_BYTES) throw new Error('SSH banner exceeds probe limit');
            return;
          }
          const line = pending.subarray(0, newline + 1);
          pending = pending.subarray(newline + 1);
          bannerBytes += line.length;
          if (bannerBytes > MAX_BANNER_BYTES) throw new Error('SSH banner exceeds probe limit');
          if (line.subarray(0, 4).toString('ascii') !== 'SSH-') continue;
          const crlf = line[line.length - 2] === 13;
          const content = line.subarray(0, crlf ? -2 : -1);
          if (line.length > 255 || content.some(byte => byte < 32 || byte > 126)) throw new Error('Invalid SSH identification');
          identification = content.toString('ascii');
          if (!/^SSH-(?:2\.0|1\.99)-[^ ]+/.test(identification)) throw new Error('SSH protocol version not supported');
          if (!crlf && !identification.startsWith('SSH-1.99-')) throw new Error('Invalid SSH identification');
          socket.write(clientKexInit());
        }
        while (pending.length >= 5) {
          const length = pending.readUInt32BE(0);
          const padding = pending[4];
          if (length > MAX_PACKET || length < 6 || padding < 4 || padding > length - 2 || (length + 4) % 8 !== 0) throw new Error('Invalid SSH packet framing');
          if (pending.length < length + 4) return;
          const payload = pending.subarray(5, length + 4 - padding);
          pending = pending.subarray(length + 4);
          if (payload[0] === 1) throw new Error('SSH server disconnected');
          if (payload[0] === 2 || payload[0] === 4) continue; // IGNORE or DEBUG
          const algorithms = parseKexInit(payload);
          const hybridOffered = algorithms.keyExchange.filter(name => HYBRID_KEX.has(name));
          finish(null, {
            host, port, identification, algorithms, hybridOffered,
            pqcStatus: hybridOffered.length ? 'hybrid-offered' : 'no-known-hybrid-offered',
            serverAuthenticated: false,
            note: 'Unauthenticated advertisement only; no completed key exchange or host-key verification. Hybrid KEX availability does not establish post-quantum host authentication.',
          });
          return;
        }
      } catch (error) { finish(error); }
    });
  });
}
