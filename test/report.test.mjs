import test from 'node:test';
import assert from 'node:assert/strict';
import {formatReport,compareReports} from '../src/report.mjs';
const fixture={filesScanned:1,errors:[],findings:[{file:'src/a b.js',line:1,column:2,algorithm:'RSA',status:'migration-candidate',confidence:'literal-indicator'}]};
test('SARIF physical locations and rules',()=>{const s=JSON.parse(formatReport(fixture,'sarif'));assert.equal(s.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,'src/a%20b.js');assert.equal(s.version,'2.1.0');});
test('Markdown and baseline compare',()=>{assert.match(formatReport(fixture,'markdown'),/RSA/);assert.equal(compareReports(fixture,fixture).added.length,0);assert.equal(compareReports(fixture,{findings:[]}).added.length,1);});
