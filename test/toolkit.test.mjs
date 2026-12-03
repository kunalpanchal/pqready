import test from 'node:test';
import assert from 'node:assert/strict';
import {assess,check} from '../src/policy.mjs';
import {cbom} from '../src/cbom.mjs';
const report={findings:[{algorithm:'RSA',status:'migration-candidate'},{algorithm:'RSA',status:'migration-candidate'},{algorithm:'ML-KEM-768',status:'pqc-indicator'}]};
test('policy reports candidates',()=>assert.equal(check(report).length,2));
test('recommendations preserve uncertainty',()=>assert.match(assess(report)[2].recommendation,/Verify/));
test('CBOM deduplicates indicators',()=>assert.equal(cbom(report).components.length,2));
