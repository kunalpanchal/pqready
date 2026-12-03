import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
const cli=fileURLToPath(new URL('../src/cli.mjs',import.meta.url));
const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:15000});
test('help, version and argument errors',()=>{
 assert.equal(run('--help').status,0);assert.match(run('--help').stdout,/mcp/);
 assert.match(run('--version').stdout,/0\.2\.0/);
 assert.equal(run('tls').status,2);assert.equal(run('ssh','https://example.com').status,2);
 assert.equal(run('scan','--bad').status,2);assert.equal(run('mcp').status,2);
});
test('local CLI commands emit structured JSON',()=>{
 const root=mkdtempSync(join(tmpdir(),'pqready-cli-'));
 try {
  writeFileSync(join(root,'app.js'),"import crypto from 'node:crypto'; crypto.generateKeyPairSync('rsa', {modulusLength:2048});");
  for(const cmd of ['scan','dependencies','cbom','plan']) {const result=run(cmd,root,'--json');assert.equal(result.status,0,result.stderr);assert.doesNotThrow(()=>JSON.parse(result.stdout));}
  const result=run('check',root);assert.equal(result.status,1,result.stderr);assert.ok(JSON.parse(result.stdout).length);
  writeFileSync(join(root,'policy.json'),'{');assert.equal(run('check',root,'--policy',join(root,'policy.json')).status,2);
 } finally {rmSync(root,{recursive:true,force:true});}
});
