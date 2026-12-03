import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import { probe } from '../src/tls.mjs';
import { isPublicAddress, validatePublicHostname, publicTLSCheck, createPublicTLSLimiter } from '../src/public-tls.mjs';
import { POST } from '../apps/web/app/api/tls/route.js';

test('public checker excludes private, special, transition and cloud platform IPs', () => {
  for (const blocked of [
    '0.0.0.0','10.1.2.3','100.100.100.200','100.127.255.255','127.0.0.1','127.255.255.255',
    '169.254.169.254','172.16.0.0','172.31.255.255','192.0.0.8','192.0.2.1','192.168.1.1',
    '192.31.196.1','192.52.193.1','192.88.99.1','192.175.48.1','198.18.0.1','198.51.100.1','203.0.113.1',
    '224.0.0.1','239.1.1.1','240.0.0.1','255.255.255.255','168.63.129.16',
    '::','::1','::ffff:127.0.0.1','::ffff:8.8.8.8','::ffff:7f00:1','64:ff9b::7f00:1',
    '2001::1','2001:db8::1','2002:7f00:1::','3fff::1','2620:4f:8000::1',
    'fc00::1','fd00::1','fe80::1','fe80::1%eth0','ff02::1','5f00::1',
    '127.1','0177.0.0.1','0x7f000001','2130706433','bad','8.8.8.8:443',null,
  ]) assert.equal(isPublicAddress(blocked), false, String(blocked));
  for (const allowed of ['8.8.8.8','1.1.1.1','172.32.1.1','100.128.1.1','2606:4700:4700::1111','2001:4860:4860::8888']) {
    assert.equal(isPublicAddress(allowed), true, allowed);
  }
});

test('public host input accepts fully qualified DNS names only', () => {
  assert.equal(validatePublicHostname('WWW.Example.COM.'), 'www.example.com');
  assert.equal(validatePublicHostname('münchen.de'), 'xn--mnchen-3ya.de');
  for (const value of [
    'localhost', 'foo.localhost', 'foo.local', 'metadata.google.internal', 'foo.test', 'foo.home',
    'https://example.com', 'example.com:443', 'example.com/path', 'a@b.com', 'example.com#x',
    'example.com?x', 'example.com\\x', 'example.com%00', '  example.com', 'foo..com',
    '127.0.0.1', '127.1', '2130706433', '0x7f000001', '[::1]', '8.8.8.8', null, {},
  ]) assert.throws(() => validatePublicHostname(value), { code: 'invalid_hostname' });
});

test('mixed DNS answers fail closed; never initiate restricted-destination handshake', async () => {
  for (const addresses of [
    ['8.8.8.8', '127.0.0.1'],
    ['2606:4700:4700::1111', '::ffff:7f00:1'],
    ['8.8.8.8','168.63.129.16'],
  ]) {
    let connected = false;
    await assert.rejects(publicTLSCheck('example.com', {
      resolve: async () => addresses,
      handshake: async () => { connected = true; },
    }), { code: 'restricted_destination' });
    assert.equal(connected, false);
  }
});

test('one vetted numeric address is passed to TLS while hostname remains the identity', async () => {
  let lookups = 0, connections = 0;
  const result = await publicTLSCheck('Example.COM.', {
    resolve: async host => {
      assert.equal(host, 'example.com');
      lookups++;
      return ['2606:4700:4700::1111', '8.8.8.8'];
    },
    handshake: async (host, port, opts) => {
      connections++;
      assert.equal(host, 'example.com');
      assert.equal(port, 443);
      assert.deepEqual(opts, { address: '8.8.8.8', timeoutMs: 4500 });
      return { authorized: true };
    },
  });
  assert.deepEqual(result, { authorized: true });
  assert.equal(lookups, 1);
  assert.equal(connections, 1);
});

test('public checker sanitizes resolver and runtime errors', async () => {
  await assert.rejects(publicTLSCheck('example.com', { resolve: async () => { throw new Error('sensitive runtime error'); } }), {
    code: 'dns_unavailable', status: 502,
  });
  await assert.rejects(publicTLSCheck('example.com', { resolve: async () => [] }), { code: 'not_found' });
  await assert.rejects(publicTLSCheck('example.com', {
    resolve: async () => ['8.8.8.8'],
    handshake: async () => { throw Object.assign(new Error('private details'), { code: 'EPERM' }); },
  }), { code: 'unsupported_runtime', status: 503 });
  await assert.rejects(publicTLSCheck('example.com', {
    resolve: async () => ['8.8.8.8'],
    handshake: async () => { throw new Error('private details'); },
  }), { code: 'tls_unavailable', status: 502 });
});

test('pinned TLS does not resolve hostname and verifies original certificate identity/SNI', async t => {
  const key = readFileSync(new URL('./fixtures/tls/test-key.pem', import.meta.url));
  const cert = readFileSync(new URL('./fixtures/tls/test-cert.pem', import.meta.url));
  let receivedSNI;
  const server = tls.createServer({
    key, cert,
    SNICallback(name, callback) {
      receivedSNI = name;
      callback(null, tls.createSecureContext({ key, cert }));
    },
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const port = server.address().port;
  const result = await probe('localhost', port, { address: '127.0.0.1', ca: cert, timeoutMs: 2000 });
  assert.equal(receivedSNI, 'localhost');
  assert.equal(result.host, 'localhost');
  assert.equal(result.address, '127.0.0.1');
  assert.equal(result.authorized, true);
  await assert.rejects(probe('different.example', port, { address: '127.0.0.1', ca: cert, timeoutMs: 2000 }), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
  assert.equal(receivedSNI, 'different.example');
  await assert.rejects(probe('localhost', port, { address: 'example.com' }), /numeric|IP address/);
});

test('public rate limiter enforces concurrency, per-client and aggregate quotas', () => {
  let now = 0;
  const limit = createPublicTLSLimiter({ clientLimit: 2, globalLimit: 3, concurrency: 1, windowMs: 1000, clock: () => now });
  const release = limit('1.1.1.1');
  assert.throws(() => limit('8.8.8.8'), { code: 'rate_limited' });
  release();
  release();
  limit('1.1.1.1')();
  assert.throws(() => limit('1.1.1.1'), { code: 'rate_limited' });
  limit('8.8.8.8')();
  assert.throws(() => limit('9.9.9.9'), { code: 'rate_limited' });
  now = 1000;
  limit('1.1.1.1')();
});

test('public API rejects malformed requests without connecting to network', async () => {
  const invalid = [
    new Request('https://pqready.test/api/tls', { method: 'POST', body: 'foo' }),
    new Request('https://pqready.test/api/tls', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"hostname":"127.0.0.1"}' }),
    new Request('https://pqready.test/api/tls', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"hostname":"example.com","port":22}' }),
    new Request('https://pqready.test/api/tls', { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(1025) }),
  ];
  for (const request of invalid) {
    const result = await POST(request);
    assert.equal(result.status, 400);
    assert.equal(result.headers.get('cache-control'), 'no-store');
    assert.equal((await result.json()).ok, false);
  }
});
