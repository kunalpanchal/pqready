import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { parseReport, summarize, filterFindings, paginate, statusLabel, sampleReport, MAX_FINDINGS, MAX_REPORT_BYTES, PAGE_SIZE } from '../packages/ui/report.mjs';

test('website sample contains synthetic migration and PQC indicators', () => {
  assert.deepEqual(summarize(sampleReport), {total:3,migration:2,pqc:1,review:0,files:3});
  assert.equal(filterFindings(sampleReport.findings, 'x25519', 'migration-candidate').length, 1);
  assert.equal(filterFindings(sampleReport.findings, 'kem.ts', 'pqc-indicator').length, 1);
  assert.equal(filterFindings(sampleReport.findings, 'x25519', 'pqc-indicator').length, 0);
});

test('report validation rejects malformed, oversized and unexpected input', () => {
  for (const input of ['{', 'null', '{}', '{"findings": [null]}', '{"findings": [{}]}']) {
    assert.throws(() => parseReport(input));
  }
  assert.throws(() => parseReport(' '.repeat(MAX_REPORT_BYTES + 1)), /10 MiB/);
  assert.throws(() => parseReport(JSON.stringify({findings: Array(MAX_FINDINGS + 1).fill(0)})), /100,000/);
});

test('untrusted strings remain data, unknown fields are not treated as verified', () => {
  const report = parseReport(JSON.stringify({findings:[{algorithm:'<img src=x onerror=alert(1)>',status:'toString',line:-1,confidence:12}],filesScanned:-4}));
  assert.equal(report.findings[0].algorithm,'<img src=x onerror=alert(1)>');
  assert.equal(report.findings[0].line, null);
  assert.equal(report.findings[0].confidence, 'Unspecified confidence');
  assert.equal(report.filesScanned, null);
  assert.equal(report.errors, null);
  assert.equal(statusLabel('toString'), 'toString');
});

test('pagination caps DOM rendering and clamps boundaries', () => {
  const findings = Array.from({length: PAGE_SIZE + 1}, (_, i) => i);
  assert.deepEqual(paginate(findings, 99), {items:[PAGE_SIZE],page:2,totalPages:2});
  assert.deepEqual(paginate([], -5), {items:[],page:1,totalPages:1});
});

test('site declares local-only connection policy and defensive headers', async () => {
  const config = (await import('../apps/web/next.config.mjs')).default;
  const headers = await config.headers();
  const csp = headers[0].headers.find(x => x.key === 'Content-Security-Policy').value;
  assert.match(csp, /connect-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
});

test('browser-local viewer supports CycloneDX components without inventing evidence',()=>{
 const report=parseReport(JSON.stringify({bomFormat:'CycloneDX',components:[{name:'RSA',type:'cryptographic-asset',cryptoProperties:{assetType:'algorithm'},properties:[{name:'pqready:status',value:'migration-candidate'}]},{name:'library-name',type:'library'}]}));
 assert.equal(report.findings.length,2);assert.equal(report.filesScanned,null);assert.equal(report.findings.find(f=>f.algorithm==='RSA').status,'migration-candidate');assert.equal(report.findings.find(f=>f.algorithm==='library-name').status,'unknown');
});
