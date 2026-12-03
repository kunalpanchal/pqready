import { expect, test } from 'vitest';
import { scanSource } from '../../packages/scanner/index.js';
import { validateCbom, cbom } from '../../packages/cbom/index.js';
test('workspace scanner and CBOM interoperate',()=>{
 const findings = scanSource("import {generateKeyPairSync} from 'node:crypto'; generateKeyPairSync('rsa',{modulusLength:2048});",'app.ts');
 expect(findings.some(f=>f.algorithm.toUpperCase()==='RSA')).toBe(true);
 expect(validateCbom(cbom({findings})).valid).toBe(true);
});
