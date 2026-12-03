#!/usr/bin/env node
import {scanDirectory} from './scanner.mjs';
const args=process.argv.slice(2);
if(args.includes('--help')){console.log('Usage: npm run scan -- [directory] [--json]');process.exit(0);}
const positional=args.filter(a=>!a.startsWith('-'));
if(positional.length>1||args.some(a=>a.startsWith('-')&&a!=='--json')){console.error('Invalid arguments');process.exit(2);}
try{
 const report=await scanDirectory(positional[0]??'.');
 if(args.includes('--json'))console.log(JSON.stringify(report,null,2));
 else{
  for(const f of report.findings)console.log(JSON.stringify(f.file)+':'+f.line+':'+f.column+' '+f.algorithm+' '+f.status);
  console.log('Scanned '+report.filesScanned+' files; '+report.findings.length+' indicators. Manual review required.');
  for(const e of report.errors)console.error(JSON.stringify(e));
 }
 if(report.errors.length)process.exitCode=2;
}catch(error){console.error(error.message);process.exitCode=2;}
