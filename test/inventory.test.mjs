import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inventory } from '../src/dependencies.mjs';
import { cbom, validateCbom, importCbom, compareCboms } from '../src/cbom.mjs';
import { getAdvisories, lookupAlgorithm, queryAdvisories } from '../src/advisories.mjs';
import { assess, check, validatePolicy } from '../src/policy.mjs';
import { buildMigrationPlan } from '../src/migration.mjs';

async function fixture(t, files) {
  const root = await mkdtemp(join(tmpdir(), 'pqready-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [name, body] of Object.entries(files)) {
    await writeFile(join(root, name), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}

test('npm inventory resolves local and hoisted dependencies and marks unknowns accurately', async t => {
  const root = await fixture(t, { 'package-lock.json': { lockfileVersion: 3, packages: {
    '': { dependencies: { app: '1.0.0' } },
    'node_modules/app': { version:'1.0.0', dependencies: { 'crypto-js': '^4.0', jose: '^5', missing: '*' } },
    'node_modules/app/node_modules/crypto-js': { version:'4.2.0' },
    'node_modules/jose': { version:'5.1.0' },
    'node_modules/app/node_modules/jose': { version:'5.0.0' },
  } } });
  const deps = await inventory(root);
  const app = deps.find(d => d.name === 'app');
  assert.equal(app.direct, true);
  assert.deepEqual(app.dependencyPaths, ['node_modules/app/node_modules/crypto-js','node_modules/app/node_modules/jose']);
  assert.deepEqual(app.unresolvedDependencies, ['missing']);
  const crypto = deps.find(d => d.name === 'crypto-js');
  assert.equal(crypto.cryptoUsage, 'unknown');
  assert.equal(crypto.cryptoIndicator, 'cryptography-library');
  assert.equal(crypto.direct, false);
  const bom = cbom({findings:[]}, {dependencies: deps});
  const ref = bom.components.find(d=> d.name === 'app')['bom-ref'];
  assert.equal(bom.dependencies.find(d=>d.ref===ref).dependsOn.length, 2);
  assert.equal(new Set(bom.components.map(c=>c['bom-ref'])).size, deps.length);
});

test('npm v1 nested and hoisted dependency resolution', async t => {
  const root = await fixture(t, { 'package-lock.json': { lockfileVersion:1, dependencies:{
    parent:{ version:'1.0.0', requires:{ jose:'5.0.0', child:'2.0.0' }, dependencies:{child:{version:'2.0.0'}}},
    jose:{version:'5.0.0'},
  } } });
  const deps = await inventory(root);
  assert.equal(deps.length, 3);
  assert.deepEqual(deps.find(d=>d.name==='parent').dependencyPaths,['node_modules/jose','node_modules/parent/node_modules/child']);
});

test('npm manifest fallback does not claim resolved versions or leak credentials', async t => {
  const root = await fixture(t, { 'package.json': { dependencies:{ jose:'^5.0.0', private:'https://user:secrettoken@example.invalid/pkg' }, devDependencies:{typescript:'^5.0.0'} } });
  const deps = await inventory(root);
  assert.equal(deps.find(d=>d.name==='jose').version, null);
  assert.equal(deps.find(d=>d.name==='typescript').dev, true);
  assert.equal(deps.find(d=>d.name==='jose').versionConstraint, '^5.0.0');
  assert.ok(!JSON.stringify(deps).includes('secrettoken'));
});

test('multiple ecosystems: pnpm, yarn, requirements, Cargo, Poetry, Go', async t => {
  const root = await fixture(t, {
    'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  '@noble/hashes@1.6.0':\n    resolution: {}\n  jose@5.0.0:\n    resolution: {}\nsnapshots:\n  jose@5.0.0:\n    dependencies: {}\n",
    'yarn.lock': '# yarn lockfile v1\n"@noble/curves@^1.0.0":\n  version "1.4.0"\n  resolved "https://example.invalid"\n',
    'requirements.txt': 'cryptography==42.0.0\npyjwt>=2.0\n# comment\n-r external.txt\nprivate @ https://user:secret@host/pkg\n',
    'poetry.lock':'[[package]]\nname = "pycryptodome"\nversion = "3.0.0"\n',
    'Cargo.lock':'[[package]]\nname = "ring"\nversion = "0.17.7"\n',
    'go.sum':'golang.org/x/crypto v0.1.0 h1:abc=\ngolang.org/x/crypto v0.1.0/go.mod h1:abc=\n',
  });
  const deps = await inventory(root);
  assert.equal(deps.length, 8);
  assert.ok(deps.every(d=>d.cryptoUsage==='unknown'));
  assert.equal(deps.find(d=>d.name==='pyjwt').version, null);
  assert.equal(deps.find(d=>d.name==='cryptography').version, '42.0.0');
  assert.ok(!JSON.stringify(deps).includes('secret'));
});

test('malformed npm lockfile errors rather than returning a clean inventory', async t => {
  const root = await fixture(t, { 'package-lock.json':'not json' });
  await assert.rejects(inventory(root), /Cannot parse package-lock.json/);
});

test('symlinked manifests are rejected', async t => {
  const root = await fixture(t, {'elsewhere.json':'{}'});
  await symlink(join(root,'elsewhere.json'),join(root,'package-lock.json'));
  await assert.rejects(inventory(root),/Not a regular manifest/);
});

test('missing manifests are an empty inventory', async t => {
  const root = await fixture(t, {});
  assert.deepEqual(await inventory(root), []);
});

const report = {findings:[
  {algorithm:'AES-256-GCM', status:'review-context', file:'a.ts', line:1, confidence:'literal-indicator'},
  {algorithm:'RSA', status:'migration-candidate', file:'a.ts', line:3, confidence:'literal-indicator'},
  {algorithm:'rsa', status:'migration-candidate', file:'b.ts', line:4, confidence:'api-context'},
  {algorithm:'ML-KEM-768', status:'pqc-indicator', file:'a.ts', line:9},
], errors:[{file:'invalid.ts'}]};
test('policy strict validation, default check, exact case-insensitive exceptions, contextual check', () => {
  assert.equal(check(report).length,2);
  assert.equal(check(report,{allowAlgorithms:['rSa']}).length,0);
  assert.equal(check(report,{minimumConfidence:'contextual'}).length,1);
  assert.throws(()=>validatePolicy({deny:'migration-candidate'}));
  assert.throws(()=>validatePolicy({deny:['typo']}));
  assert.throws(()=>validatePolicy({denyy:['migration-candidate']}));
  assert.throws(()=>validatePolicy({allowAlgorithms:['']}));
  assert.throws(()=>validatePolicy({minimumConfidence:'imaginary'}));
  assert.match(assess(report)[1].recommendation,/Never substitute/);
});
test('migration plan aggregates and prioritizes advisory tasks, preserving evidence', () => {
  const plan = buildMigrationPlan(report,{dependencies:[{name:'jose',cryptoIndicator:'crypto-related-package'}]});
  assert.equal(plan.summary.findings,4);
  assert.equal(plan.summary.tasks,3);
  assert.equal(plan.summary.scanErrors,1);
  assert.equal(plan.summary.dependenciesRequiringReview,1);
  assert.equal(plan.tasks[0].algorithm,'RSA');
  assert.equal(plan.tasks[0].occurrences,2);
  assert.deepEqual(plan.tasks[0].evidence.map(e=>e.line),[3,4]);
  assert.match(plan.caveats.join(' '), /No automatic source changes/);
});
test('CBOM retains indicator status and confidence, stable refs, and scan errors', () => {
  const bom = cbom(report);
  assert.equal(bom.bomFormat,'CycloneDX');
  assert.equal(bom.specVersion,'1.6');
  assert.equal(bom.components.length,3);
  assert.equal(bom.components.find(c=>c.name==='RSA').properties.find(p=>p.name==='pqready:occurrences').value,'2');
  assert.equal(bom.metadata.properties.find(p=>p.name==='pqready:sourceScanErrors').value,'1');
  assert.deepEqual(bom.components.map(c=>c['bom-ref']),cbom(report).components.map(c=>c['bom-ref']));
  assert.match(bom.serialNumber,/^urn:uuid:/);
});

test('migration context raises review priority for critical or long-lived sensitive assets', () => {
  const plan = buildMigrationPlan(report, {context:{retentionYears:10,sensitivity:'high',assetCriticality:'normal'}});
  const task = plan.tasks.find(t=>t.algorithm==='RSA');
  assert.equal(task.priority,1);
  assert.match(task.priorityReasons[0], /harvest-now/);
  assert.ok(task.advisories.length);
  assert.throws(()=>buildMigrationPlan(report,{context:{retentionYears:-1}}));
  assert.throws(()=>buildMigrationPlan(report,{context:{internetFacing:'yes'}}));
});


test('exported CBOM validates offline against official CycloneDX 1.6 schema', () => {
  const bom = cbom(report, {dependencies:[{ecosystem:'npm',name:'@noble/hashes',version:'1.6.0',source:'package-lock.json',path:'node_modules/@noble/hashes',dependencyPaths:[]}]});
  assert.deepEqual(validateCbom(bom),{valid:true,errors:[]});
  assert.deepEqual(importCbom(JSON.stringify(bom)), bom);
  assert.equal(validateCbom({...bom,specVersion:'1.5'}).valid,false);
  assert.equal(validateCbom({...bom,components:[{type:'algorithm',name:'RSA'}]}).valid,false);
  assert.throws(()=>importCbom('{"specVersion":"1.6"}'),/Invalid CBOM/);
  const cyclic = {...bom}; cyclic.self=cyclic;
  assert.equal(validateCbom(cyclic).valid,false);
});

test('CBOM comparison ignores random refs but identifies added and removed assets', () => {
  const a = cbom({findings:[{algorithm:'RSA'},{algorithm:'AES'}]});
  const b = cbom({findings:[{algorithm:'ML-KEM-768'},{algorithm:'aes'}]});
  const changes = compareCboms(a,b);
  assert.deepEqual(changes.added.map(c=>c.name),['ml-kem-768']);
  assert.deepEqual(changes.removed.map(c=>c.name),['rsa']);
  assert.deepEqual(changes.unchanged.map(c=>c.name),['aes']);
  assert.equal(compareCboms(a,a).removed.length,0);
  assert.throws(()=>compareCboms({},a),/Invalid CBOM/);
});

test('advisory database is sourced, alias-aware, case-insensitive and immutable by callers', () => {
  assert.equal(lookupAlgorithm('RSA-PSS')[0].id,'PQR-001');
  assert.equal(lookupAlgorithm('kyber768')[0].id,'PQR-004');
  assert.equal(lookupAlgorithm('unknown-algorithm').length,0);
  assert.ok(queryAdvisories('signature').length >= 3);
  assert.ok(getAdvisories().every(a=>a.references.every(r=>r.url.startsWith('https://'))));
  const original = getAdvisories(); original[0].references[0].title = 'changed';
  assert.notEqual(getAdvisories()[0].references[0].title,'changed');
  assert.throws(()=>queryAdvisories('x'.repeat(257)));
});

test('CBOM preserves distinct observed key sizes and unknown key material types', () => {
  const bom = cbom({findings:[{algorithm:'RSA',keySize:2048,keySizeSource:'explicit-parameter'},{algorithm:'RSA',keySize:4096},{algorithm:'Unknown key format'},{algorithm:'Unknown certificate algorithm'}]});
  assert.equal(bom.components.filter(c=>c.name==='RSA').length,2);
  assert.equal(bom.components.find(c=>c.name==='Unknown key format').cryptoProperties.assetType,'related-crypto-material');
  assert.equal(bom.components.find(c=>c.name==='Unknown certificate algorithm').cryptoProperties.assetType,'certificate');
  assert.equal(validateCbom(bom).valid,true);
});
