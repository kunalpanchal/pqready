import { open, lstat } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, posix } from 'node:path';

/** Package-name indicators are not evidence that a cryptographic API is used. */
const hints = [
  [/^(?:@noble\/|@oqs\/|@open-quantum-safe\/|liboqs|oqs|oqs-provider|pqcrypto|ml-kem|ml-dsa|crystals-)/i, 'cryptography-library'],
  [/^(?:node-forge|forge|crypto-js|tweetnacl|libsodium|sodium-native|bcrypt|argon2|elliptic|jsencrypt|openpgp|cryptography|pycryptodome|pynacl|rsa|ecdsa|ring|rustls|openssl|webpki|ed25519-dalek|x25519-dalek|rsa|aes|sha2|sha3|chacha20poly1305|bouncycastle|bcprov|com\.google\.crypto\.tink|tink)(?:$|[-_/])/i, 'cryptography-library'],
  [/^(?:jsonwebtoken|jose|jws|node-jose|ssh2|paramiko|tls|https|grpc|@grpc\/|passport|pyjwt|go\.crypto|golang\.org\/x\/crypto|crypto\/)/i, 'crypto-related-package'],
];

const MAX_BYTES = 32 * 1024 * 1024;
const MAX_ENTRIES = 100000;

async function readManifest(root, file) {
  const path = join(root, file);
  let stat;
  try { stat = await lstat(path); }
  catch (err) { if (err.code === 'ENOENT') return null; throw err; }
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Not a regular manifest: ${file}`);
  if (stat.size > MAX_BYTES) throw new Error(`Manifest exceeds size limit: ${file}`);
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const actual = await handle.stat();
    if (!actual.isFile() || actual.size > MAX_BYTES) throw new Error(`Invalid manifest: ${file}`);
    const chunks = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.alloc(Math.min(65536, MAX_BYTES + 1 - total));
      const { bytesRead } = await handle.read(chunk);
      if (!bytesRead) break;
      total += bytesRead;
      if (total > MAX_BYTES) throw new Error(`Manifest exceeds size limit: ${file}`);
      chunks.push(chunk.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally { await handle.close(); }
}

function safeVersion(value) {
  // Never echo credential-bearing dependency URLs or local filesystem paths.
  return typeof value === 'string' && /^[a-zA-Z0-9.*+_~^<>=!|, -]{1,200}$/.test(value) ? value : null;
}
function record(name, version, source, ecosystem, details = {}) {
  if (typeof name !== 'string' || !name || name.length > 1024 || /[\x00-\x1f]/.test(name)) {
    throw new Error(`Invalid package name in ${source}`);
  }
  const indication = hints.find(([pattern]) => pattern.test(name))?.[1];
  return {
    name,
    version: safeVersion(version),
    ecosystem, source,
    ...details,
    cryptoUsage: 'unknown',
    ...(indication ? { cryptoIndicator: indication, confidence: 'package-name-indicator' } : {}),
  };
}

function npmName(path) { return path.split('node_modules/').at(-1); }
function validMap(value, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Invalid ${field}`);
  return value;
}
function dependencyNames(p) {
  return [...new Set(['dependencies', 'optionalDependencies', 'peerDependencies'].flatMap(key => Object.keys(p[key] ?? {})))].sort();
}
function npmResolve(path, dependency, paths) {
  let base = path;
  for (;;) {
    const candidate = (base ? base + '/' : '') + 'node_modules/' + dependency;
    if (paths.has(candidate)) return candidate;
    if (!base) return null;
    const cut = base.lastIndexOf('/node_modules/');
    base = cut >= 0 ? base.slice(0, cut) : path.startsWith('node_modules/') ? '' : posix.dirname(base);
    if (base === '.') base = '';
  }
}
function npmLock(text) {
  const lock = validMap(JSON.parse(text), 'npm lockfile');
  const source = 'package-lock.json';
  if (lock.packages) {
    const packages = validMap(lock.packages, 'npm packages');
    const paths = new Set(Object.keys(packages).filter(Boolean));
    const directNames = new Set([...Object.keys(packages['']?.dependencies ?? {}), ...Object.keys(packages['']?.devDependencies ?? {}), ...Object.keys(packages['']?.optionalDependencies ?? {})]);
    return [...paths].map(path => {
      const p = validMap(packages[path], 'npm package');
      const name = p.name ?? npmName(path);
      const dependencies = dependencyNames(p);
      return record(name, p.version, source, 'npm', {
        path, direct: !path.slice('node_modules/'.length).includes('/node_modules/') && directNames.has(npmName(path)) && path === 'node_modules/' + npmName(path),
        dev: p.dev === true, link: p.link === true, dependencies,
        dependencyPaths: dependencies.map(d => npmResolve(path, d, paths)).filter(Boolean).sort(),
        unresolvedDependencies: dependencies.filter(d => npmResolve(path, d, paths) === null),
      });
    });
  }
  if (lock.lockfileVersion !== 1 || !lock.dependencies) throw new Error('Unsupported npm lockfile structure');
  const rows = [];
  function walk(map, prefix = '', depth = 0) {
    if (depth > 100 || rows.length > MAX_ENTRIES) throw new Error('npm lockfile exceeds inventory limits');
    for (const [name, p] of Object.entries(validMap(map, 'npm dependencies'))) {
      validMap(p, 'npm package');
      const path = prefix + 'node_modules/' + name;
      rows.push(record(name, p.version, source, 'npm', {
        path, direct: depth === 0 ? null : false, dev: p.dev === true, dependencies: Object.keys(p.requires ?? {}).sort(),
      }));
      if (p.dependencies) walk(p.dependencies, path + '/', depth + 1);
    }
  }
  walk(lock.dependencies);
  const paths = new Set(rows.map(r => r.path));
  for (const row of rows) {
    row.dependencyPaths = row.dependencies.map(d => npmResolve(row.path, d, paths)).filter(Boolean).sort();
    row.unresolvedDependencies = row.dependencies.filter(d => npmResolve(row.path, d, paths) === null);
  }
  return rows;
}
function npmManifest(text) {
  const manifest = validMap(JSON.parse(text), 'package.json');
  const names = [...new Set(['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies'].flatMap(key => Object.keys(manifest[key] ?? {})))];
  return names.map(name => record(name, null, 'package.json', 'npm', {
    direct: true,
    versionConstraint: safeVersion(manifest.dependencies?.[name] ?? manifest.optionalDependencies?.[name] ?? manifest.peerDependencies?.[name] ?? manifest.devDependencies?.[name]),
    dev: !manifest.dependencies?.[name] && !manifest.optionalDependencies?.[name] && !!manifest.devDependencies?.[name],
  }));
}
function unquote(s) { return s.replace(/^['"]|['"]$/g, ''); }
function pnpmLock(text) {
  const rows = [];
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) inPackages = /^packages:\s*$/.test(line);
    if (!inPackages) continue;
    const m = /^ {2}(\S.*):\s*$/.exec(line);
    if (!m) continue;
    const entry = unquote(m[1]).replace(/^\//, '');
    const modern = /^((?:@[^/]+\/)?[^@/]+)@([^(_]+)(?:[(_].*)?$/.exec(entry);
    const legacy = /^((?:@[^/]+\/)?[^/]+)\/([^(_]+)(?:[(_].*)?$/.exec(entry);
    const match = modern ?? legacy;
    if (match) rows.push(record(match[1], match[2], 'pnpm-lock.yaml', 'npm', { direct: null }));
  }
  return rows;
}
function yarnLock(text) {
  const rows = [];
  let names = [];
  for (const line of text.split(/\r?\n/)) {
    if (/^[^#\s].*:\s*$/.test(line)) {
      names = [...new Set(line.slice(0, -1).split(/,\s*/).map(s => /^((?:@[^/]+\/)?[^@\s"]+)@/.exec(unquote(s))?.[1]).filter(Boolean))];
    } else {
      const version = /^ {2}version:?\s+["']?([^"'\s]+)/.exec(line)?.[1];
      if (version && names.length) {
        for (const name of names) rows.push(record(name, version, 'yarn.lock', 'npm', { direct: null }));
        names = [];
      }
    }
  }
  return rows;
}
function tomlPackages(text, source, ecosystem) {
  return text.split(/^\[\[package\]\]\s*$/m).slice(1).flatMap(block => {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    return name && version ? [record(name, version, source, ecosystem, { direct: null })] : [];
  });
}
function requirements(text) {
  return text.split(/\r?\n/).flatMap(line => {
    const m = /^\s*([a-z\d][a-z\d._-]*)(?:\[[\w.,-]+\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([^\s;#]+))?/i.exec(line);
    if (!m || !/^\s*(?:[;#\n]|$|--hash=)/.test(line.slice(m[0].length))) return [];
    return [record(m[1], m[2] === '==' && /^[a-zA-Z0-9.+_-]+$/.test(m[3]) ? m[3] : null, 'requirements.txt', 'pypi', { direct: null, ...(m[2] ? {versionConstraint: safeVersion(m[2]+m[3])} : {}) })];
  });
}
function goSum(text) {
  return text.split(/\r?\n/).flatMap(line => {
    const m = /^(\S+)\s+(v\S+)\s+h1:[A-Za-z0-9+/=]+$/.exec(line);
    return m ? [record(m[1], m[2].replace(/\/go\.mod$/, ''), 'go.sum', 'golang', { direct: null })] : [];
  });
}

/**
 * Read existing dependency metadata only. No package installs, hooks, network,
 * or arbitrary YAML/TOML execution. Partial-format parsers intentionally omit
 * relationships they cannot establish. Multiple lockfiles may be present.
 */
export async function inventory(root = '.') {
  const rows = [];
  const manifests = [
    ['package-lock.json', npmLock],
    ['pnpm-lock.yaml', pnpmLock],
    ['yarn.lock', yarnLock],
    ['requirements.txt', requirements],
    ['poetry.lock', text => tomlPackages(text, 'poetry.lock', 'pypi')],
    ['Cargo.lock', text => tomlPackages(text, 'Cargo.lock', 'cargo')],
    ['go.sum', goSum],
  ];
  let npmLockFound = false;
  for (const [file, parse] of manifests) {
    const body = await readManifest(root, file);
    if (body === null) continue;
    if (/^(?:package-lock|pnpm-lock|yarn)/.test(file)) npmLockFound = true;
    try { rows.push(...parse(body)); }
    catch (err) { throw new Error(`Cannot parse ${file}: ${err.message}`); }
    if (rows.length > MAX_ENTRIES) throw new Error('Dependency inventory exceeds entry limit');
  }
  if (!npmLockFound) {
    const body = await readManifest(root, 'package.json');
    if (body !== null) rows.push(...npmManifest(body));
  }
  const unique = new Map(rows.map(r => [JSON.stringify([r.source, r.path ?? r.name, r.version, r.versionConstraint]), r]));
  return [...unique.values()].sort((a,b) => a.source.localeCompare(b.source) || a.name.localeCompare(b.name) || (a.version ?? '').localeCompare(b.version ?? '') || (a.path ?? '').localeCompare(b.path ?? ''));
}
