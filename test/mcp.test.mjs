import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { spawnSync } from 'node:child_process';
import { runMcpServer } from '../src/mcp.mjs';

const request = (id, method, params) => ({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
const initialize = request(1, 'initialize', {
  protocolVersion: '2025-11-25',
  clientInfo: { name: 'test-client', version: '1.0.0' },
  capabilities: {},
});
const initialized = { jsonrpc: '2.0', method: 'notifications/initialized' };
const tool = (id, name, args) => request(id, 'tools/call', { name, arguments: args });
const handshake = [initialize, initialized];
const serialize = message => JSON.stringify(message) + '\n';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'pqready-mcp-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'nested'));
  await writeFile(join(root, 'nested', 'crypto.mjs'), "import { generateKeyPairSync } from 'node:crypto';\ngenerateKeyPairSync('rsa', { modulusLength: 2048 });\n");
  await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'example', dependencies: { 'node-forge': '1.3.1' } }));
  await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'example', dependencies: { 'node-forge': '1.3.1' } }, 'node_modules/node-forge': { version: '1.3.1' } } }));
  return root;
}

async function exchange(root, messages, raw = false) {
  const chunks = raw ? messages : messages.map(serialize);
  const emitted = [];
  await runMcpServer({
    root,
    input: Readable.from(chunks),
    output: new Writable({ write(chunk, _encoding, callback) { emitted.push(chunk.toString()); callback(); } }),
  });
  return emitted.join('').trim().split('\n').filter(Boolean).map(JSON.parse);
}

test('MCP handshake, ping, and tool discovery', async t => {
  const root = await fixture(t);
  const results = await exchange(root, [request(0, 'tools/list'), ...handshake, request(2, 'ping'), request(3, 'tools/list')]);
  assert.equal(results[0].error.code, -32002);
  assert.equal(results[1].result.protocolVersion, '2025-11-25');
  assert.equal(results[1].result.serverInfo.name, 'pqready');
  assert.equal(results[1].result.capabilities.tools.listChanged, false);
  assert.deepEqual(results[2].result, {});
  assert.equal(results.length, 4);
  const tools = results[3].result.tools;
  assert.deepEqual(tools.map(item => item.name), ['pqready_scan', 'pqready_dependencies', 'pqready_cbom', 'pqready_plan', 'pqready_findings', 'pqready_check', 'pqready_lookup_algorithm', 'pqready_advisories']);
  assert.ok(tools.every(item => item.annotations.readOnlyHint && !item.annotations.openWorldHint));
});

test('MCP invokes analysis tools and returns JSON text content', async t => {
  const root = await fixture(t);
  const results = await exchange(root, [...handshake, tool(2, 'pqready_scan', { path: 'nested' }), tool(3, 'pqready_cbom', {}), tool(4, 'pqready_plan', {}), tool(5, 'pqready_dependencies', {})]);
  for (const response of results.slice(1)) {
    assert.ok(!response.result.isError, JSON.stringify(response));
    assert.equal(response.result.content[0].type, 'text');
    assert.doesNotThrow(() => JSON.parse(response.result.content[0].text));
  }
  const scan = JSON.parse(results[1].result.content[0].text);
  assert.ok(scan.findings.some(finding => /rsa/i.test(finding.algorithm)));
  const bom = JSON.parse(results[2].result.content[0].text);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.ok(bom.components.some(component => component.name === 'node-forge'));
  assert.ok(bom.components.some(component => component.type === 'cryptographic-asset'));
  const plan = JSON.parse(results[3].result.content[0].text);
  assert.ok(plan.tasks.length > 0);
  assert.equal(plan.dependencyReview[0].name, 'node-forge');
  assert.match(results[4].result.content[0].text, /node-forge/);
});

test('MCP refuses traversal, absolute paths, invalid arguments and symlinks', async t => {
  const root = await fixture(t);
  const outside = await mkdtemp(join(tmpdir(), 'pqready-outside-'));
  t.after(() => rm(outside, { recursive: true, force: true }));
  await symlink(outside, join(root, 'external'), 'junction');
  await symlink(join(root, 'nested'), join(root, 'alias'), 'junction');
  const args = [{ path: '..' }, { path: 'nested/../../' }, { path: outside }, { path: 'C:\\Users' }, { path: 'external' }, { path: 'alias' }, { path: 'package.json' }, { path: 2 }, { unexpected: true }, null];
  const results = await exchange(root, [...handshake, ...args.map((arg, index) => tool(index + 2, 'pqready_scan', arg))]);
  for (const response of results.slice(1)) {
    assert.equal(response.result.isError, true, JSON.stringify(response));
    assert.ok(!response.result.content[0].text.includes(outside));
  }
});

test('MCP handles split lines, malformed/oversized frames and unknown methods', async t => {
  const root = await fixture(t);
  const initFrame = Buffer.from(serialize(initialize));
  const results = await exchange(root, [
    initFrame.subarray(0, 7), initFrame.subarray(7),
    serialize(initialized), 'not json\n', 'x'.repeat(70 * 1024), '\n',
    serialize(request(3, 'unknown/method')), serialize(tool(4, 'fake', {})),
    JSON.stringify(request(5, 'ping')), // EOF without newline
  ], true);
  assert.equal(results[1].error.code, -32700);
  assert.equal(results[2].error.code, -32600);
  assert.equal(results[3].error.code, -32601);
  assert.equal(results[4].error.code, -32602);
  assert.deepEqual(results[5].result, {});
});

test('MCP requires an explicit root and CLI keeps stdout protocol-only', async t => {
  const root = await fixture(t);
  await assert.rejects(runMcpServer(), /explicit --root/);
  const noRoot = spawnSync(process.execPath, ['src/mcp.mjs'], { encoding: 'utf8' });
  assert.equal(noRoot.status, 2);
  assert.equal(noRoot.stdout, '');
  const execution = spawnSync(process.execPath, ['src/mcp.mjs', '--root', root], {
    encoding: 'utf8', input: [...handshake, request(3, 'tools/list')].map(serialize).join(''),
  });
  assert.equal(execution.status, 0, execution.stderr);
  assert.equal(execution.stderr, '');
  if (process.platform !== 'win32') {
    const binLink = join(root, 'pqready-mcp');
    await symlink(resolve('src/mcp.mjs'), binLink);
    const linked = spawnSync(process.execPath, [binLink, '--root', root], {
      encoding: 'utf8', input: [...handshake, request(3, 'tools/list')].map(serialize).join(''),
    });
    assert.equal(linked.status, 0, linked.stderr);
    assert.equal(linked.stdout.trim().split('\n').map(JSON.parse).length, 2);
  }
  assert.equal(execution.stdout.trim().split('\n').map(JSON.parse).length, 2);
});

test('MCP filters findings and checks inline policy', async t => {
  const root = await fixture(t);
  const results = await exchange(root, [...handshake,
    tool(2, 'pqready_findings', { algorithm: 'RSA', limit: 1 }),
    tool(3, 'pqready_findings', { algorithm: 'not-present' }),
    tool(4, 'pqready_check', { policy: { deny: ['migration-candidate'] } }),
    tool(5, 'pqready_check', { policy: { deny: [] } }),
    tool(6, 'pqready_findings', { limit: 501 }),
    tool(7, 'pqready_check', { policy: { deny: ['invalid'] } }),
  ]);
  const [filtered, empty, denied, permitted] = results.slice(1, 5).map(response => JSON.parse(response.result.content[0].text));
  assert.ok(filtered.total >= 1);
  assert.equal(filtered.findings.length, 1);
  assert.equal(empty.total, 0);
  assert.equal(denied.passed, false);
  assert.ok(denied.violations.length > 0);
  assert.equal(permitted.passed, true);
  assert.equal(results[5].result.isError, true);
  assert.equal(results[6].result.isError, true);
});

test('MCP looks up bundled algorithm and advisory guidance', async t => {
  const root = await fixture(t);
  const results = await exchange(root, [...handshake,
    tool(2, 'pqready_lookup_algorithm', { query: 'RSA' }),
    tool(3, 'pqready_advisories', {}),
    tool(4, 'pqready_lookup_algorithm', {}),
    tool(5, 'pqready_advisories', { query: 5 }),
  ]);
  assert.ok(!results[1].result.isError);
  assert.match(results[1].result.content[0].text, /RSA/i);
  assert.ok(!results[2].result.isError);
  assert.ok(JSON.parse(results[2].result.content[0].text));
  assert.equal(results[3].result.isError, true);
  assert.equal(results[4].result.isError, true);
});

test('MCP negotiates a supported handshake revision and refuses repeated initialization', async t => {
  const root = await fixture(t);
  for (const requested of ['2025-06-18', 'unsupported']) {
    const init = { ...initialize, params: { ...initialize.params, protocolVersion: requested } };
    const results = await exchange(root, [init, initialized, { ...init, id: 4 }]);
    assert.equal(results[0].result.protocolVersion, requested === 'unsupported' ? '2025-11-25' : requested);
    assert.equal(results[1].error.code, -32600);
  }
});

test('MCP large scan responses are bounded; paginated findings remain available', async t => {
  const root = await fixture(t);
  await writeFile(join(root, 'many.mjs'), "'rsa';\n".repeat(9000));
  const results = await exchange(root, [...handshake,
    tool(2, 'pqready_scan', {}),
    tool(3, 'pqready_findings', { algorithm: 'rsa', offset: 100, limit: 2 }),
  ]);
  assert.equal(results[1].result.isError, true);
  assert.match(results[1].result.content[0].text, /output limit/);
  const page = JSON.parse(results[2].result.content[0].text);
  assert.ok(page.total >= 9000);
  assert.equal(page.offset, 100);
  assert.equal(page.nextOffset, 102);
  assert.equal(page.findings.length, 2);
});
