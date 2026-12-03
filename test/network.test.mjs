import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import { parseEndpoint, validateTimeout } from '../src/endpoint.mjs';
import { classifyTLSGroup, probe } from '../src/tls.mjs';
import { parseKexInit, probeSSH } from '../src/ssh.mjs';

const addr = '127.0.0.1';

test('endpoints support names, IDNs, IPv4 and IPv6 with strict ports', () => {
  assert.deepEqual(parseEndpoint('example.com:444', 443), { host: 'example.com', port: 444 });
  assert.deepEqual(parseEndpoint('münchen.example', 443), { host: 'xn--mnchen-3ya.example', port: 443 });
  assert.deepEqual(parseEndpoint('[::1]:2222', 22), { host: '::1', port: 2222 });
  assert.deepEqual(parseEndpoint('::1', 443), { host: '::1', port: 443 });
  assert.deepEqual(parseEndpoint('127.0.0.1', 443), { host: '127.0.0.1', port: 443 });
  for (const endpoint of ['https://example.com', 'name:0', 'name:65536', 'name:-1', 'name:abc', ' user', 'a/b', 'name..example', '[host]:22', 'a@b', 'a%2eb']) {
    assert.throws(() => parseEndpoint(endpoint, 443), /endpoint|hostname|Port|Brackets/i);
  }
  assert.throws(() => validateTimeout(60001));
  assert.throws(() => validateTimeout(0));
});

test('TLS readiness is based only on known group metadata', () => {
  assert.equal(classifyTLSGroup({ type: 'TLSGroup', name: 'X25519MLKEM768' }), 'hybrid-observed');
  assert.equal(classifyTLSGroup({ type: 'TLSGroup', name: 'MLKEM768' }), 'pqc-observed');
  assert.equal(classifyTLSGroup({ type: 'ECDH', name: 'X25519' }), 'classical-observed');
  assert.equal(classifyTLSGroup({ type: 'TLSGroup', name: 'not-registered' }), 'unknown');
  assert.equal(classifyTLSGroup({}), 'unknown');
});

const key = readFileSync(new URL('./fixtures/tls/test-key.pem', import.meta.url));
const cert = readFileSync(new URL('./fixtures/tls/test-cert.pem', import.meta.url));

async function listening(t, server) {
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.listen(0, addr);
  await once(server, 'listening');
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  return server.address().port;
}

test('TLS verifies trust, returns JSON-safe certificate metadata and sends no application data', async t => {
  const server = tls.createServer({ key, cert, maxVersion: 'TLSv1.2' }, socket => {
    socket.on('data', () => assert.fail('unexpected TLS application data'));
  });
  const port = await listening(t, server);
  const result = await probe(addr, port, { ca: cert, timeoutMs: 2000 });
  assert.equal(result.protocol, 'TLSv1.2');
  assert.equal(result.authorized, true);
  assert.equal(result.certificate.publicKeyType, 'rsa');
  assert.ok(result.certificate.signatureAlgorithm === null || typeof result.certificate.signatureAlgorithm === 'string');
  assert.equal(result.supportedGroups,null);
  assert.equal(result.supportedVersions,null);
  assert.equal(result.certificate.publicKeyDetails.modulusLength, 2048);
  assert.doesNotThrow(() => JSON.stringify(result));
  await assert.rejects(probe(addr, port, { timeoutMs: 2000 }), /self.signed|certificate/i);
});

test('TLS has an absolute deadline for unresponsive servers', async t => {
  const port = await listening(t, net.createServer());
  await assert.rejects(probe(addr, port, { timeoutMs: 30 }), /timed out/);
});

function nameList(value) {
  const data = Buffer.from(value);
  const header = Buffer.alloc(4);
  header.writeUInt32BE(data.length);
  return Buffer.concat([header, data]);
}
function kexPayload(kex = 'mlkem768x25519-sha256,curve25519-sha256') {
  const names = [kex, 'ssh-ed25519', 'aes256-ctr', 'aes256-ctr', 'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', ''];
  return Buffer.concat([Buffer.from([20]), Buffer.alloc(16), ...names.map(nameList), Buffer.alloc(5)]);
}
function frame(payload) {
  const padding = (16 - (payload.length + 5) % 8) % 8 + 8;
  const header = Buffer.alloc(5);
  header.writeUInt32BE(payload.length + 1 + padding);
  header[4] = padding;
  return Buffer.concat([header, payload, Buffer.alloc(padding)]);
}

test('SSH parser extracts advertised algorithms and rejects malformed lists', () => {
  assert.deepEqual(parseKexInit(kexPayload()).keyExchange, ['mlkem768x25519-sha256', 'curve25519-sha256']);
  assert.throws(() => parseKexInit(kexPayload().subarray(0, 40)));
  assert.throws(() => parseKexInit(kexPayload('a,,b')), /name-list/);
  assert.throws(() => parseKexInit(kexPayload('a\nb')), /name/);
});

test('SSH handles fragmented banners and packets, without authenticating', async t => {
  const port = await listening(t, net.createServer(socket => {
    socket.once('data', data => {
      assert.match(data.toString(), /^SSH-2.0-pqready\r\n$/);
      const msg = Buffer.concat([Buffer.from('Welcome\r\nSSH-2.0-test\r\n'), frame(kexPayload())]);
      socket.write(msg.subarray(0, 8));
      socket.write(msg.subarray(8, 25));
      socket.write(msg.subarray(25));
    });
  }));
  const result = await probeSSH(addr, port, { timeoutMs: 2000 });
  assert.equal(result.identification, 'SSH-2.0-test');
  assert.deepEqual(result.hybridOffered, ['mlkem768x25519-sha256']);
  assert.equal(result.pqcStatus, 'hybrid-offered');
  assert.equal(result.serverAuthenticated, false);
  assert.deepEqual(result.algorithms.hostKey, ['ssh-ed25519']);
});

test('SSH distinguishes absent known hybrid offer, invalid frame and timeout', async t => {
  const classical = await listening(t, net.createServer(socket => socket.write(Buffer.concat([Buffer.from('SSH-2.0-test\r\n'), frame(kexPayload('curve25519-sha256'))]))));
  assert.equal((await probeSSH(addr, classical, { timeoutMs: 2000 })).pqcStatus, 'no-known-hybrid-offered');
  const malformed = await listening(t, net.createServer(socket => socket.write(Buffer.concat([Buffer.from('SSH-2.0-test\r\n'), Buffer.from([255, 255, 255, 255, 4])]))));
  await assert.rejects(probeSSH(addr, malformed, { timeoutMs: 2000 }), /framing/);
  const stalled = await listening(t, net.createServer());
  await assert.rejects(probeSSH(addr, stalled, { timeoutMs: 30 }), /timed out/);
});

test('SSH sends valid client KEXINIT to servers that wait for it and supports SSH 1.99 identification', async t => {
  const port = await listening(t, net.createServer(socket => {
    socket.write('SSH-1.99-test\n');
    let pending = Buffer.alloc(0);
    let receivedBanner = false;
    socket.on('data', chunk => {
      pending = Buffer.concat([pending, chunk]);
      if (!receivedBanner) {
        const i = pending.indexOf(10);
        if (i < 0) return;
        assert.equal(pending.subarray(0, i + 1).toString(), 'SSH-2.0-pqready\r\n');
        receivedBanner = true;
        pending = pending.subarray(i + 1);
      }
      if (pending.length < 5) return;
      const length = pending.readUInt32BE(0);
      if (pending.length < length + 4) return;
      const parsed = parseKexInit(pending.subarray(5, length + 4 - pending[4]));
      assert.ok(parsed.keyExchange.includes('mlkem768x25519-sha256'));
      socket.write(frame(kexPayload()));
    });
  }));
  assert.equal((await probeSSH(addr, port, { timeoutMs: 2000 })).identification, 'SSH-1.99-test');
});
