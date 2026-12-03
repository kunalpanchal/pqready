#!/usr/bin/env node
import {scanDirectory} from './scanner.mjs';
import {assess,check} from './policy.mjs';
import {cbom} from './cbom.mjs';
import {probe} from './tls.mjs';
import {inventory} from './dependencies.mjs';
import {readFile} from 'node:fs/promises';
const [command='help',target='.',policyPath]=process.argv.slice(2);
try{
 let output;
 if(command==='tls')output=await probe(target);
 else if(command==='dependencies')output=await inventory(target);
 else if(['scan','plan','cbom','check'].includes(command)){
 const report=await scanDirectory(target);
 if(command==='scan')output=report;
 if(command==='plan')output=assess(report);
 if(command==='cbom')output=cbom(report);
 if(command==='check'){output=check(report,policyPath?JSON.parse(await readFile(policyPath,'utf8')):undefined);if(output.length)process.exitCode=1;}
 if(report.errors.length)process.exitCode=2;
 }else{console.log('pqready <scan|plan|cbom|check|dependencies|tls> [directory or hostname] [policy.json]');process.exit(command==='help'?0:2);}
 console.log(JSON.stringify(output,null,2));
}catch(e){console.error(e.message);process.exitCode=2;}
