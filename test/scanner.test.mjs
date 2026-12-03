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
