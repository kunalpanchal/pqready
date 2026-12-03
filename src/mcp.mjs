#!/usr/bin/env node
import { realpath, stat } from 'node:fs/promises';
import { realpathSync, readFileSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { scanDirectory } from './scanner.mjs';
import { inventory } from './dependencies.mjs';
import { cbom } from './cbom.mjs';
import { buildMigrationPlan } from './migration.mjs';
import { check, validatePolicy } from './policy.mjs';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const PROTOCOLS = ['2025-11-25', '2025-06-18'];
const MAX_REQUEST_BYTES = 64 * 1024;
const MAX_RESULT_BYTES = 1024 * 1024;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const schema = {
  type: 'object',
  properties: {
    path: { type: 'string', description: 'Optional directory relative to the explicitly configured root. Defaults to the root.', maxLength: 4096 },
  },
  additionalProperties: false,
};
const statuses = ['migration-candidate', 'pqc-indicator', 'review-context', 'weak-crypto', 'unknown'];
const findingsSchema = {
  ...schema,
  properties: {
    ...schema.properties,
    algorithm: { type: 'string', maxLength: 256, description: 'Case-insensitive exact algorithm match.' },
    status: { type: 'string', enum: statuses },
    file: { type: 'string', maxLength: 4096, description: 'Exact relative finding path.' },
    offset: { type: 'integer', minimum: 0, default: 0 },
    limit: { type: 'integer', minimum: 1, maximum: 500, default: 100 },
  },
};
const policySchema = {
  ...schema,
  properties: {
    ...schema.properties,
    policy: {
      type: 'object', additionalProperties: false,
      properties: {
        deny: { type: 'array', items: { type: 'string', enum: statuses } },
        allowAlgorithms: { type: 'array', items: { type: 'string' } },
        minimumConfidence: { type: 'string', enum: ['any', 'contextual'] },
      },
    },
  },
};
const algorithmSchema = {
  type: 'object', additionalProperties: false, required: ['query'],
  properties: {
    query: { type: 'string', minLength: 1, maxLength: 256, description: 'Algorithm name to look up in the bundled reference inventory.' },
  },
};
const advisorySchema = {
  type: 'object', additionalProperties: false,
  properties: {
    query: { type: 'string', maxLength: 256, description: 'Optional search query for the bundled advisory catalog.' },
  },
};
const annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const toolDefinitions = [
  ['pqready_scan', 'Find cryptographic usage indicators in local source files. Heuristic findings require review; absence is not proof of safety.'],
  ['pqready_dependencies', 'Inventory dependencies and crypto-related indicators from local package manifests and lockfiles.'],
  ['pqready_cbom', 'Generate a CycloneDX cryptographic inventory from local scan indicators.'],
  ['pqready_plan', 'Produce review-oriented migration recommendations from local scan indicators. Does not edit files.'],
  ['pqready_findings', 'Inspect a paginated subset of local crypto findings, with optional exact filters.', findingsSchema],
  ['pqready_check', 'Evaluate a local scan against an explicit or default policy, without editing files.', policySchema],
  ['pqready_lookup_algorithm', 'Look up an algorithm in the bundled cryptography reference catalog. Not a live vulnerability feed.', algorithmSchema],
  ['pqready_advisories', 'Search the bundled post-quantum migration advisory catalog, including references. Not a live vulnerability feed.', advisorySchema],
].map(([name, description, inputSchema = schema]) => ({ name, description, inputSchema, annotations }));

function rpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function toolError(message) {
  return { isError: true, content: [{ type: 'text', text: message }] };
}

function contains(root, candidate) {
  const rel = relative(root, candidate);
  return rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
}

async function confinedDirectory(root, path = '.') {
  if (typeof path !== 'string' || !path || path.length > 4096 || path.includes('\0') ||
      isAbsolute(path) || /^[a-z]:|^\\/i.test(path) || path.split(/[\\/]/).includes('..')) {
    throw new Error('path must be a directory relative to the configured root without parent traversal');
  }
  const candidate = resolve(root, path);
  if (!contains(root, candidate)) throw new Error('path is outside the configured root');
  // A canonical root allows intentional startup with a symlink, but tool calls may
  // never select a path through a symlink (including one pointing back into root).
  const canonical = await realpath(candidate);
  if (!contains(root, canonical) || canonical !== candidate) {
    throw new Error('path traverses a symlink or is outside the configured root');
  }
  if (!(await stat(canonical)).isDirectory()) throw new Error('path must select a directory');
  return canonical;
}

async function callTool(root, name, args) {
  const definition = toolDefinitions.find(tool => tool.name === name);
  if (!record(args) || Object.keys(args).some(key => !Object.hasOwn(definition.inputSchema.properties, key))) {
    return toolError('Unexpected tool arguments. Consult tools/list for the input schema.');
  }
  if (name === 'pqready_lookup_algorithm' || name === 'pqready_advisories') {
    if (name === 'pqready_lookup_algorithm' && (typeof args.query !== 'string' || !args.query.trim()) ||
        args.query !== undefined && (typeof args.query !== 'string' || args.query.length > 256)) {
      return toolError('Expected a valid query string of up to 256 characters.');
    }
    try {
      const { lookupAlgorithm, queryAdvisories } = await import('./advisories.mjs');
      const result = name === 'pqready_lookup_algorithm' ? lookupAlgorithm(args.query) : queryAdvisories(args.query);
      return { content: [{ type: 'text', text: JSON.stringify(result ?? null) }] };
    } catch {
      return toolError('Unable to query the bundled advisory catalog.');
    }
  }
  if (name === 'pqready_findings') {
    for (const [key, max] of [['algorithm', 256], ['file', 4096]]) {
      if (args[key] !== undefined && (typeof args[key] !== 'string' || !args[key] || args[key].length > max)) {
        return toolError('Invalid ' + key + ' filter.');
      }
    }
    if (args.status !== undefined && !statuses.includes(args.status)) return toolError('Invalid status filter.');
    if (args.offset !== undefined && (!Number.isSafeInteger(args.offset) || args.offset < 0) ||
        args.limit !== undefined && (!Number.isSafeInteger(args.limit) || args.limit < 1 || args.limit > 500)) {
      return toolError('Invalid offset or limit; limit must be between 1 and 500.');
    }
  }
  if (name === 'pqready_check') {
    try { validatePolicy(args.policy); }
    catch { return toolError('Invalid policy; consult tools/list for the policy schema.'); }
  }
  let directory;
  try {
    directory = await confinedDirectory(root, args.path);
  } catch (error) {
    // Avoid returning filesystem error messages containing absolute paths.
    return toolError(error.code ? 'Unable to access the requested directory.' : error.message);
  }
  try {
    let result;
    if (name === 'pqready_dependencies') {
      result = await inventory(directory);
    } else {
      const report = await scanDirectory(directory, {
        maxFiles: 5000, maxTotalBytes: 32 * 1024 * 1024, maxFindings: 10000,
      });
      if (name === 'pqready_scan') result = report;
      else if (name === 'pqready_findings') {
        const filtered = report.findings.filter(finding =>
          (args.algorithm === undefined || String(finding.algorithm).toLowerCase() === args.algorithm.toLowerCase()) &&
          (args.status === undefined || finding.status === args.status) &&
          (args.file === undefined || finding.file === args.file));
        const offset = args.offset ?? 0;
        const limit = args.limit ?? 100;
        result = {
          total: filtered.length, offset, limit,
          nextOffset: offset + limit < filtered.length ? offset + limit : null,
          findings: filtered.slice(offset, offset + limit), errors: report.errors, filesScanned: report.filesScanned,
          skippedFiles: report.skippedFiles, excludedPaths: report.excludedPaths,
        };
      } else if (name === 'pqready_check') {
        const violations = check(report, args.policy);
        result = { passed: report.errors.length === 0 && violations.length === 0, violations, errors: report.errors, filesScanned: report.filesScanned,
          skippedFiles: report.skippedFiles, excludedPaths: report.excludedPaths,
          caveat: 'A passed indicator policy is not a security or post-quantum readiness certification.' };
      } else {
        if (report.errors?.length) {
          return toolError('Scan was incomplete. Run pqready_scan for details before generating derived reports.');
        }
        const dependencies = await inventory(directory);
        result = name === 'pqready_cbom'
          ? cbom(report, { dependencies })
          : buildMigrationPlan(report, { dependencies });
      }
    }
    const text = JSON.stringify(result);
    if (Buffer.byteLength(text, 'utf8') > MAX_RESULT_BYTES) {
      return toolError('Result exceeds the server output limit. Select a smaller directory.');
    }
    return { content: [{ type: 'text', text }] };
  } catch {
    return toolError('Unable to complete the requested analysis. Check the directory and required input files.');
  }
}

/**
 * Run a local MCP server over newline-delimited stdio. Only the configured root
 * is exposed. Do not use with a directory actively modified by untrusted users:
 * filesystem validation is not an operating-system sandbox.
 */
export async function runMcpServer({ root, input = process.stdin, output = process.stdout } = {}) {
  if (typeof root !== 'string' || !root) throw new Error('An explicit --root directory is required.');
  const canonicalRoot = await realpath(root);
  if (!(await stat(canonicalRoot)).isDirectory()) throw new Error('--root must be a directory.');

  let initialized = false;
  let handshakeDone = false;

  async function handle(message) {
    if (!record(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      return rpcError(null, -32600, 'Invalid Request');
    }
    const hasId = Object.hasOwn(message, 'id');
    if (hasId && !(typeof message.id === 'string' || Number.isSafeInteger(message.id))) {
      return rpcError(null, -32600, 'Invalid Request id');
    }
    const { id, method, params } = message;
    // Notifications never receive responses. There are no server-initiated
    // requests, or concurrent tool calls that require cancellation bookkeeping.
    if (!hasId) {
      if (method === 'notifications/initialized' && handshakeDone) initialized = true;
      return null;
    }
    if (params !== undefined && !record(params)) return rpcError(id, -32602, 'Invalid params');
    if (method === 'ping') return rpcResult(id, {});
    if (method === 'initialize') {
      if (handshakeDone) return rpcError(id, -32600, 'Already initialized');
      if (!record(params) || typeof params.protocolVersion !== 'string' ||
        !record(params.capabilities) || !record(params.clientInfo) ||
        typeof params.clientInfo.name !== 'string' || typeof params.clientInfo.version !== 'string') {
        return rpcError(id, -32602, 'Invalid initialization parameters');
      }
      handshakeDone = true;
      return rpcResult(id, {
        protocolVersion: PROTOCOLS.includes(params.protocolVersion) ? params.protocolVersion : PROTOCOLS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'pqready', version: VERSION },
        instructions: 'Read-only local crypto inventory and migration recommendations. Findings are heuristic indicators; no cryptographic compliance or quantum-safety guarantees.',
      });
    }
    if (!initialized) return rpcError(id, -32002, 'Server not initialized');
    if (method === 'tools/list') {
      if (params?.cursor !== undefined) return rpcError(id, -32602, 'Invalid cursor');
      return rpcResult(id, { tools: toolDefinitions });
    }
    if (method === 'tools/call') {
      if (!record(params) || !toolDefinitions.some(tool => tool.name === params.name)) {
        return rpcError(id, -32602, 'Unknown or invalid tool name');
      }
      return rpcResult(id, await callTool(canonicalRoot, params.name, params.arguments === undefined ? {} : params.arguments));
    }
    return rpcError(id, -32601, 'Method not found');
  }

  // Serialize requests and await writes to apply backpressure. The stdio protocol
  // uses one UTF-8 JSON-RPC message per line, never Content-Length framing.
  async function send(message) {
    if (message !== null) {
      await new Promise((resolve, reject) => {
        output.write(JSON.stringify(message) + '\n', error => error ? reject(error) : resolve());
      });
    }
  }

  async function receive(line) {
    let message;
    try {
      message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(line));
    } catch {
      await send(rpcError(null, -32700, 'Parse error'));
      return;
    }
    await send(await handle(message));
  }

  let buffered = [];
  let length = 0;
  let discard = false;
  for await (const raw of input) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    let offset = 0;
    while (offset < chunk.length) {
      const newline = chunk.indexOf(10, offset);
      const part = chunk.subarray(offset, newline === -1 ? chunk.length : newline);
      if (!discard) {
        length += part.length;
        if (length > MAX_REQUEST_BYTES) {
          buffered = [];
          discard = true;
        } else if (part.length) buffered.push(part);
      }
      if (newline === -1) break;
      if (discard) {
        await send(rpcError(null, -32600, 'Request exceeds input limit'));
      } else if (length) {
        await receive(Buffer.concat(buffered, length));
      }
      buffered = [];
      length = 0;
      discard = false;
      offset = newline + 1;
    }
  }
  // A valid last message may arrive without a final newline on EOF.
  if (discard) await send(rpcError(null, -32600, 'Request exceeds input limit'));
  else if (length) await receive(Buffer.concat(buffered, length));
}

async function main() {
  const { values } = parseArgs({
    options: { root: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
  });
  if (values.help) {
    process.stdout.write('Usage: pqready-mcp --root <directory>\n');
    return;
  }
  await runMcpServer({ root: values.root });
}

function isMain() {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch { return false; }
}

if (isMain()) {
  main().catch(error => {
    process.stderr.write('pqready-mcp: ' + error.message + '\n');
    process.exitCode = 2;
  });
}
