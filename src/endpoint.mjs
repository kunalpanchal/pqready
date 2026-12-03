import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

export function validateEndpoint(host, port) {
  if (typeof host !== 'string' || !host || /[\s\x00-\x1f\x7f]/.test(host)) throw new Error('Invalid endpoint hostname');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Port must be an integer from 1 to 65535');
  if (isIP(host)) return { host, port };
  // Reject URL syntax and zone identifiers, not just invalid DNS labels.
  if (/[:/@?#%\\\[\]]/.test(host)) throw new Error('Expected a hostname or IP address');
  const ascii = domainToASCII(host);
  const labels = ascii.replace(/\.$/, '').split('.');
  if (!ascii || ascii.length > 254 || labels.some(x => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x))) {
    throw new Error('Invalid endpoint hostname');
  }
  return { host: ascii, port };
}

export function parseEndpoint(target, defaultPort) {
  if (typeof target !== 'string') throw new Error('Expected a hostname or IP address');
  if (isIP(target)) return validateEndpoint(target, defaultPort);
  const bracketed = target.match(/^\[([^\]]+)\](?::([0-9]+))?$/);
  if (bracketed) {
    if (isIP(bracketed[1]) !== 6) throw new Error('Brackets are only valid for IPv6 addresses');
    return validateEndpoint(bracketed[1], bracketed[2] === undefined ? defaultPort : Number(bracketed[2]));
  }
  const match = target.match(/^([^:]+)(?::([0-9]+))?$/);
  if (!match) throw new Error('Expected hostname[:port] or [IPv6]:port');
  return validateEndpoint(match[1], match[2] === undefined ? defaultPort : Number(match[2]));
}

export function validateTimeout(timeoutMs = 10000) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000) throw new Error('Timeout must be an integer from 1 to 60000 ms');
  return timeoutMs;
}
