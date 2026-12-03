import test from 'node:test';
import assert from 'node:assert/strict';
import {scanSource} from '../src/scanner.mjs';
test('detects literal algorithms and locations',()=>{
 const result=scanSource('// RSA\nconst a = "RS256";\nconst b = "ML-KEM-768";','example.ts');
 assert.equal(result.length,2);
 assert.equal(result[0].line,2);
 assert.equal(result[0].status,'migration-candidate');
 assert.equal(result[1].status,'pqc-indicator');
});
test('ignores comments and unrelated strings',()=>{
 assert.deepEqual(scanSource('// "RSA"\nconst a="hello";','example.js'),[]);
});
test('does not label AES as quantum safe',()=>{
 assert.equal(scanSource('const a="aes-256-gcm"','example.js')[0].status,'review-context');
});

import {scanDirectory} from '../src/scanner.mjs';
import {mkdtemp, mkdir, writeFile, symlink, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync} from 'node:crypto';

test('contextual crypto API detection with aliases, WebCrypto and dynamic algorithms', () => {
  const findings = scanSource(`
import {generateKeyPairSync as gen} from 'node:crypto';
import * as c from 'crypto';
const {createHash: hash} = require('crypto');
gen('rsa', {modulusLength: 3072});
c.publicEncrypt(key, Buffer.from('RSA'));
hash(value);
crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, false, ['encrypt']);
`, 'src.ts');
  assert.equal(findings.find(f => f.line === 5).keySize, 3072);
  assert.equal(findings.find(f => f.line === 5).confidence, 'crypto-api-indicator');
  assert.deepEqual(findings.filter(f => f.line === 6).map(f => f.confidence), ['crypto-api-indicator','literal-indicator']);
  assert.equal(findings.find(f => f.line === 7).algorithm, 'Unresolved algorithm');
  assert.equal(findings.find(f => f.line === 8).keySize, 256);
  assert.ok(findings.every(f => f.verification === 'heuristic'));
});

test('does not infer PQ key exchange from TLS 1.3 cipher suite or treat AES as quantum safe', () => {
  const f = scanSource('TLS_AES_256_GCM_SHA384\nTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\nmlkem768x25519-sha256\nssh-rsa', 'sshd_config');
  assert.deepEqual(f.map(x => x.status), ['review-context', 'migration-candidate', 'pqc-indicator', 'migration-candidate']);
});

test('detects conservative indicators in Go, Python, Java and configuration', () => {
  assert.deepEqual(scanSource('package main\nimport "crypto/rsa"\nfunc test(){ rsa.GenerateKey(nil,2048) }\n// ed25519.Sign()', 'main.go').map(f => f.confidence), ['crypto-import-indicator','crypto-api-indicator']);
  assert.equal(scanSource('# rsa.generate_private_key()\nkey = rsa.generate_private_key()', 'app.py').length, 1);
  assert.equal(scanSource('Signature.getInstance("SHA256withRSA");', 'Main.java')[0].family, 'RSA');
  assert.equal(scanSource('kex: [x25519, ML-KEM-768] # ssh-rsa', 'config.yml').length, 2);
});

test('parses public PEM without returning key bytes; private PEM only reveals header kind', () => {
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
  const pem = publicKey.export({type:'spki',format:'pem'});
  const finding = scanSource(pem, 'public.pem')[0];
  assert.equal(finding.confidence, 'parsed-key');
  assert.equal(finding.keySize, 2048);
  assert.equal(finding.verification, 'parsed-public-key');
  assert.ok(!JSON.stringify(finding).includes(pem.split('\n')[1]));
  const privatePem = privateKey.export({type:'pkcs1',format:'pem'});
  const privateFinding = scanSource(privatePem,'private.key')[0];
  assert.equal(privateFinding.confidence, 'key-header-indicator');
  assert.ok(!JSON.stringify(privateFinding).includes(privatePem.split('\n')[1]));
});

test('directory scan excludes symlinks, generated paths, ignore patterns and reports limits', async (t) => {
  const root = await mkdtemp(join(tmpdir(),'pqready-scan-'));
  t.after(() => rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'packages','app'),{recursive:true});
  await mkdir(join(root,'node_modules'));
  await mkdir(join(root,'generated'));
  await writeFile(join(root,'node_modules','dep.js'),'const a="RSA"');
  await writeFile(join(root,'generated','gen.ts'),'const a="RSA"');
  await writeFile(join(root,'packages','app','a.ts'),'const a="RSA"');
  await writeFile(join(root,'packages','app','skip.test.ts'),'const a="RSA"');
  await writeFile(join(root,'root.ts'),'const a="RSA"');
  await writeFile(join(root,'.pqreadyignore'),'# comment\ngenerated/\n**/*.test.ts\n');
  if (process.platform !== 'win32') await symlink(join(root,'packages','app'),join(root,'alias'));
  const cache = new Map();
  const first = await scanDirectory(root,{cache});
  assert.deepEqual(first.findings.map(f => f.file), ['packages/app/a.ts','root.ts']);
  assert.equal(first.filesScanned, 2);
  assert.equal(first.excludedPaths, 2);
  const next = await scanDirectory(root,{cache});
  assert.equal(next.cacheHits, 2);
  assert.deepEqual(next.findings,first.findings);
  await writeFile(join(root,'root.ts'),'const a="ML-KEM-768"');
  const changed = await scanDirectory(root,{cache});
  assert.equal(changed.cacheHits, 1);
  assert.equal(changed.findings.at(-1).status,'pqc-indicator');
  const limited = await scanDirectory(root,{maxFileBytes:4});
  assert.equal(limited.filesScanned,0);
  assert.equal(limited.errors.length,2);
  const bounded = await scanDirectory(root,{maxFiles:1});
  assert.equal(bounded.filesScanned,1);
  assert.equal(bounded.errors.length,1);
  assert.equal((await scanDirectory(join(root,'root.ts'))).findings[0].file,'root.ts');
});

test('legacy and unresolved algorithm indicators can be gated independently', () => {
  const findings = scanSource("import {createHash} from 'node:crypto'; createHash('MD5'); createHash(algorithm);", 'app.js');
  assert.deepEqual(findings.map(f => f.status), ['weak-crypto','unknown']);
});

test('counts unsuccessful reads against limits, rejects unsafe roots and invalid ignore syntax', async t => {
  const root = await mkdtemp(join(tmpdir(),'pqready-limit-'));
  t.after(() => rm(root,{recursive:true,force:true}));
  await writeFile(join(root,'a.ts'),Buffer.from([0,1,2,3]));
  await writeFile(join(root,'b.ts'),'const a="RSA"');
  const bounded = await scanDirectory(root,{maxFiles:1});
  assert.equal(bounded.filesConsidered,1);
  assert.equal(bounded.filesScanned,0);
  assert.equal(bounded.errors.length,2);
  assert.match(bounded.errors[1].message,/limit/);
  const bytes = await scanDirectory(root,{maxTotalBytes:4});
  assert.equal(bytes.bytesRead,4);
  assert.equal(bytes.filesScanned,0);
  if (process.platform !== 'win32') {
    await symlink(join(root,'b.ts'),join(root,'linked.ts'));
    await assert.rejects(scanDirectory(join(root,'linked.ts')),/symbolic link/);
    assert.equal((await scanDirectory(root)).findings.length,1);
  }
  await writeFile(join(root,'.pqreadyignore'),'!b.ts');
  await assert.rejects(scanDirectory(root),/negation/);
});
