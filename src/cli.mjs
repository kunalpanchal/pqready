#!/usr/bin/env node
import { scanDirectory } from './scanner.mjs';
import { check } from './policy.mjs';
import { cbom, validateCbom, compareCboms } from './cbom.mjs';
import { probe } from './tls.mjs';
import { probeSSH } from './ssh.mjs';
import { parseEndpoint } from './endpoint.mjs';
import { inventory } from './dependencies.mjs';
import { buildMigrationPlan } from './migration.mjs';
import { runMcpServer } from './mcp.mjs';
import { getAdvisories, queryAdvisories } from './advisories.mjs';
import { formatReport, compareReports, dashboardReport } from './report.mjs';
import { readFile, stat, writeFile } from 'node:fs/promises';

const help = `pqready — local cryptographic discovery
Usage: pqready <command> [target] [options]
  scan [directory]          Scan source for cryptographic indicators
  dependencies [directory] Inspect dependency manifests and lockfiles
  cbom [directory]          Export CycloneDX cryptographic inventory
  plan [directory]          Generate migration review plan
  check [directory]        Evaluate policy (exit 1 on violations)
  tls <host[:port]>         Inspect one authorized TLS endpoint
  ssh <host[:port]>         Inspect one authorized SSH endpoint
  advisories [query]        Search curated crypto guidance
  cbom-validate <file>      Validate CycloneDX 1.6 inventory
  cbom-compare <a> <b>      Compare inventories
  report [directory]        Generate a scan report (JSON, SARIF, Markdown)
  init [directory]          Create a local policy configuration
  dashboard [directory]     Generate browser-local report HTML
  completion <bash|zsh>      Print shell completion script
  mcp --root <directory>    Start local read-only MCP stdio server
Options: --json, --format <json|sarif|markdown|text>, --baseline <report>, --compare <cbom>, --exclude <glob>, --threshold <count>, --policy <file> (check only), --help, --version
Exit codes: 0 success, 1 policy violation, 2 error or incomplete scan`;
async function readBounded(path) { const info=await stat(path);if(!info.isFile()||info.size>16*1024*1024)throw Error('Invalid input file');return readFile(path,'utf8'); }
async function readPolicy(path,optional) { try { const info=await stat(path); if(!info.isFile()||info.size>1024*1024)throw Error('Invalid policy file'); return JSON.parse(await readFile(path,'utf8')); } catch(e) { if(optional&&e.code==='ENOENT')return undefined;throw e; } }
const commands = new Set(['scan','dependencies','cbom','plan','check','tls','ssh','mcp','report','init','dashboard','completion','advisories','cbom-validate','cbom-compare']);
export async function main(args = process.argv.slice(2), io = console) {
  try {
    if (!args.length || args.includes('--help') || args[0] === 'help') { io.log(help); return 0; }
    if (args.length === 1 && args[0] === '--version') { io.log(JSON.parse(await readFile(new URL('../package.json', import.meta.url),'utf8')).version); return 0; }
    const command = commands.has(args[0]) ? args.shift() : 'scan';
    let json = false, policyPath, root, format, baseline, compare, context, threshold=0; const positional = [], exclude=[];
    while (args.length) {
      const arg = args.shift();
      if (arg === '--json') json = true;
      else if (['--policy','--root','--format','--baseline','--exclude','--threshold','--compare','--context'].includes(arg)) {
        const value = args.shift(); if (!value || value.startsWith('-')) throw Error(`Missing value for ${arg}`);
        if (arg === '--policy') { if (policyPath) throw Error('Duplicate --policy'); policyPath = value; }
        else if (arg === '--format') { if (!['json','sarif','markdown','text'].includes(value)) throw Error('Unknown output format'); format=value; }
        else if (arg === '--baseline') baseline=value;
        else if (arg === '--compare') compare=value;
        else if (arg === '--context') context=value;
        else if (arg === '--exclude') exclude.push(value);
        else if (arg === '--threshold') { threshold=Number(value); if(!Number.isSafeInteger(threshold)||threshold<0)throw Error('Invalid threshold'); }
        else { if (root) throw Error('Duplicate --root'); root = value; }
      } else if (arg.startsWith('-')) throw Error(`Unknown option ${arg}`);
      else positional.push(arg);
    }
    if(compare && command!=='cbom')throw Error('--compare requires cbom');
    if (baseline && !['scan','report','check'].includes(command) || format && !['scan','report'].includes(command) || threshold && command!=='check') throw Error('Option is not valid for this command');
    if (root && command !== 'mcp' || policyPath && command !== 'check') throw Error('Option is not valid for this command');
    if (command === 'check' && positional.length === 2 && !policyPath) policyPath = positional.pop();
    if(context && command!=='plan')throw Error('--context requires plan');
    if (command==='cbom-compare') { if(positional.length!==2)throw Error('Provide two CBOM files'); const [a,b]=await Promise.all(positional.map(readBounded));io.log(JSON.stringify(compareCboms(a,b),null,2));return 0; }
    if (positional.length > 1) throw Error('Too many positional arguments');
    if(command==='advisories'){io.log(JSON.stringify(positional.length?queryAdvisories(positional[0]):getAdvisories(),null,2));return 0;}
    if(command==='cbom-validate'){if(!positional.length)throw Error('Provide CBOM file');const result=validateCbom(JSON.parse(await readBounded(positional[0])));io.log(JSON.stringify(result,null,2));return result.valid?0:2;}
    if (command === 'completion') { if (!['bash','zsh'].includes(positional[0])) throw Error('Choose bash or zsh'); io.log(positional[0]==='bash' ? `complete -W '${[...commands].join(' ')}' pqready` : `#compdef pqready\n_arguments '1:command:(${[...commands].join(' ')})'`); return 0; }
    if (command === 'mcp') { if (!root || positional.length || json) throw Error('MCP requires --root <directory>'); await runMcpServer({root}); return 0; }
    const target = positional[0] ?? '.';
    let output, status = 0;
    if (command === 'tls' || command === 'ssh') {
      if (!positional.length) throw Error('Endpoint required');
      const {host,port} = parseEndpoint(target,command === 'tls' ? 443 : 22);
      output = await (command === 'tls' ? probe : probeSSH)(host,port);
      if (output.error) status = 2;
    } else {
      if (!(await stat(target)).isDirectory()) throw Error('Target must be a directory');
      if (command === 'init') { await writeFile((await import('node:path')).join(target,'pqready.policy.json'),JSON.stringify({deny:['migration-candidate','weak-crypto'],minimumConfidence:'contextual'},null,2)+'\n',{flag:'wx'}); io.log('Created pqready.policy.json'); return 0; }
      if (command === 'dependencies') output = await inventory(target);
      else {
        const report = await scanDirectory(target,{exclude});
        if (['scan','report','dashboard'].includes(command)) output = report;
        if (baseline) { if (!(await stat(baseline)).isFile() || (await stat(baseline)).size>16*1024*1024) throw Error('Invalid baseline'); const prior=JSON.parse(await readFile(baseline,'utf8')); output={...report,comparison:compareReports(report,prior)}; }
        if (command === 'plan' || command === 'cbom') {
          const dependencies = await inventory(target);
          output = command === 'plan' ? buildMigrationPlan(report,{dependencies,...(context?{context:JSON.parse(await readBounded(context))}:{})}) : cbom(report,{dependencies});
          if(command==='cbom'){const validation=validateCbom(output); if(!validation.valid)throw Error('Generated CBOM failed schema validation: '+validation.errors.join('; ')); if(compare){const info=await stat(compare);if(!info.isFile()||info.size>16*1024*1024)throw Error('Invalid CBOM baseline');output=compareCboms(await readFile(compare,'utf8'),output);}}
        }
        if (command === 'check') {
          if (policyPath && (await stat(policyPath)).size > 1024 * 1024) throw Error('Policy exceeds 1 MiB');
          const effectivePolicy = await readPolicy(policyPath ?? (await import('node:path')).join(target,'pqready.policy.json'),!policyPath);
          output = check(baseline ? {...report,findings:compareReports(report,JSON.parse(await readFile(baseline,'utf8'))).added}:report,effectivePolicy);
          if (output.length > threshold) status = 1;
        }
        if (report.errors.length) { status = 2; if(command !== 'scan') for(const error of report.errors) io.error(JSON.stringify(error)); }
      }
    }
    if (command === 'dashboard') {
      io.log(dashboardReport(output));
    } else if (['scan','report'].includes(command)) {
      io.log(formatReport(output, format ?? (json || command==='report'?'json':'text')));
      for(const error of output.errors) io.error(JSON.stringify(error));
    } else io.log(JSON.stringify(output,null,2));
    return status;
  } catch (error) { io.error(JSON.stringify(error.message)); return 2; }
}
import { fileURLToPath } from 'node:url';
import { realpathSync } from 'node:fs';
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();
