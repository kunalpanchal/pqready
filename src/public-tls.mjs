import { Resolver } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { validateEndpoint } from './endpoint.mjs';
import { probe } from './tls.mjs';

// Deliberately exclude all special-purpose ranges, including globally reachable
// protocol anycast addresses. IANA IPv4/IPv6 special-purpose registries:
// https://www.iana.org/assignments/iana-ipv4-special-registry
// https://www.iana.org/assignments/iana-ipv6-special-registry
const ipv4Blocked = new BlockList();
for (const [network, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.31.196.0', 24], ['192.52.193.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['192.175.48.0', 24], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 3],
  ['168.63.129.16', 32], // Azure platform virtual IP, not a public service target
]) ipv4Blocked.addSubnet(network, bits, 'ipv4');
const ipv6Global = new BlockList();
ipv6Global.addSubnet('2000::', 3, 'ipv6');
const ipv6Blocked = new BlockList();
for (const [network, bits] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['2620:4f:8000::', 48],
  ['3fff::', 20],
]) ipv6Blocked.addSubnet(network, bits, 'ipv6');

const unsupportedCodes = new Set(['EACCES', 'EPERM', 'ENOSYS', 'ERR_ACCESS_DENIED', 'ERR_NOT_IMPLEMENTED', 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM', 'ERR_METHOD_NOT_IMPLEMENTED']);

function unsupportedRuntime() {
  return new PublicTLSError('unsupported_runtime', 'The hosting runtime does not support this TLS probe. Use the local pqready TLS command instead.', 503);
}

export class PublicTLSError extends Error {
  constructor(code, message, status) {
    super(message);
    this.name = 'PublicTLSError';
    this.code = code;
    this.status = status;
  }
}

export function isPublicAddress(address) {
  const family = typeof address === 'string' ? isIP(address) : 0;
  if (family === 4) return !ipv4Blocked.check(address, 'ipv4');
  // Mapped IPv4, transition prefixes, ULA, link local and multicast are excluded
  // by requiring global unicast and rejecting special-purpose subnets.
  if (family === 6 && !address.includes('%')) return ipv6Global.check(address, 'ipv6') && !ipv6Blocked.check(address, 'ipv6');
  return false;
}

export function validatePublicHostname(value) {
  let host;
  try {
    if (typeof value !== 'string' || value.length > 253 || isIP(value)) throw new Error();
    ({ host } = validateEndpoint(value, 443));
    host = host.replace(/\.$/, '').toLowerCase();
    if (isIP(host) || !host.includes('.') || !/\.[a-z][a-z0-9-]*$/.test(host) ||
      /(?:^|\.)(localhost|local|internal|intranet|home|lan|corp|test|invalid|example|onion|alt)$/.test(host)) throw new Error();
  } catch {
    throw new PublicTLSError('invalid_hostname', 'Enter a publicly resolvable DNS hostname without scheme, credentials, port or path.', 400);
  }
  return host;
}

export async function resolvePublicDNS(host) {
  const resolver = new Resolver({ timeout: 1500, tries: 1 });
  const absolute = host + '.'; // bypass local search domains
  const deadline = setTimeout(() => resolver.cancel(), 2000);
  try {
    const results = await Promise.allSettled([resolver.resolve4(absolute), resolver.resolve6(absolute)]);
    if (results.some(result => result.status === 'rejected' && unsupportedCodes.has(result.reason?.code))) throw unsupportedRuntime();
    if (results.some(result => result.status === 'rejected' && !['ENODATA', 'ENOTFOUND'].includes(result.reason?.code))) {
      throw new PublicTLSError('dns_unavailable', 'DNS lookup could not be completed; try again later.', 502);
    }
    return results.flatMap(result => result.status === 'fulfilled' ? result.value : []);
  } finally { clearTimeout(deadline); }
}

/**
 * Resolve and validate all returned addresses, then make exactly one
 * authenticated TLS handshake to a numeric, individually validated address.
 * The caller must not expose custom resolver/probe dependencies to clients.
 */
export async function publicTLSCheck(value, { resolve = resolvePublicDNS, handshake = probe } = {}) {
  const host = validatePublicHostname(value);
  let addresses;
  try { addresses = await resolve(host); }
  catch (error) {
    if (error instanceof PublicTLSError) throw error;
    if (unsupportedCodes.has(error?.code)) throw unsupportedRuntime();
    throw new PublicTLSError('dns_unavailable', 'DNS lookup could not be completed; try again later.', 502);
  }
  if (!Array.isArray(addresses) || addresses.length > 128) throw new PublicTLSError('dns_unavailable', 'DNS lookup returned an unsupported result.', 502);
  if (addresses.length === 0) throw new PublicTLSError('not_found', 'This hostname has no public A or AAAA records.', 400);
  if (addresses.some(address => !isPublicAddress(address))) {
    throw new PublicTLSError('restricted_destination', 'Only public Internet destinations are supported.', 400);
  }
  const address = addresses.find(ip => isIP(ip) === 4) ?? addresses[0];
  try { return await handshake(host, 443, { address, timeoutMs: 4500 }); }
  catch (error) {
    if (unsupportedCodes.has(error?.code)) throw unsupportedRuntime();
    throw new PublicTLSError('tls_unavailable', 'A trusted TLS connection could not be completed from this hosting region. Try the local pqready TLS command.', 502);
  }
}

/** Bounded per-process limiter. Not a distributed account or firewall quota. */
export function createPublicTLSLimiter({ clientLimit = 4, globalLimit = 40, concurrency = 4, windowMs = 60000, clock = Date.now } = {}) {
  let requests = 0, active = 0, start = clock();
  const clients = new Map();
  return clientKey => {
    const now = clock();
    if (now - start >= windowMs || now < start) {
      start = now;
      requests = 0;
      clients.clear();
    }
    const key = typeof clientKey === 'string' && isIP(clientKey) ? clientKey : 'anonymous';
    const count = clients.get(key) ?? 0;
    if (active >= concurrency || requests >= globalLimit || count >= clientLimit) {
      throw new PublicTLSError('rate_limited', 'Too many TLS probes. Please wait and try again.', 429);
    }
    requests++;
    active++;
    clients.set(key, count + 1);
    let released = false;
    return () => { if (!released) { released = true; active--; } };
  };
}
export const publicTLSRateLimit = createPublicTLSLimiter();
