import ts from 'typescript';
import { constants } from 'node:fs';
import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { open, lstat, readdir } from 'node:fs/promises';
import { join, extname, relative, resolve, basename, sep } from 'node:path';

const ignored = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', 'vendor', 'target', '.venv', 'venv', '__pycache__', '.cache']);
const jsExtensions = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const textExtensions = new Set(['.py', '.go', '.java', '.kt', '.kts', '.rs', '.cs', '.c', '.h', '.cpp', '.hpp', '.rb', '.php', '.swift', '.scala', '.sh', '.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.properties', '.pem', '.crt', '.cer', '.pub', '.key']);
const specialNames = new Set(['ssh_config', 'sshd_config', 'Dockerfile']);
const rules = [
  [/^(?:rsa(?:[-_]?\d+)?|rs(?:256|384|512)|ps(?:256|384|512)|rsa[-_]sha(?:1|224|256|384|512)|sha(?:1|224|256|384|512)withrsa(?:andmgf1)?|rsa[-_]?oaep(?:[-_](?:sha)?(?:1|256|384|512))?|rsa1_5|rsa[-_]?pss|rsassa[-_]pkcs1[-_]v1_5|ssh-rsa|rsa-sha2-(?:256|512))$/i, 'RSA', 'migration-candidate'],
  [/^(?:TLS_(?:ECDHE|DHE|ECDH|DH|RSA)_(?:[A-Z0-9]+_)*WITH_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|DH)-(?:RSA|ECDSA|DSS)-[A-Z0-9-]+)$/i, 'Classical TLS key exchange', 'migration-candidate'],
  [/^(?:ecdsa|ec|ecdh|es(?:256|384|512|256k)|ed25519|ed448|eddsa|x25519|x448|secp(?:256k1|256r1|384r1|521r1)|prime256v1|p-(?:256|384|521)|dh|dsa|diffie[-_]hellman(?:[-_]group(?:1|14|16|18)(?:[-_]sha(?:1|256|512))?)?|curve25519-sha256(?:@libssh\.org)?|ssh-(?:ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|ecdh-sha2-nistp(?:256|384|521)|sha(?:1|224|256|384|512)withecdsa)$/i, 'Classical public-key', 'migration-candidate'],
  [/^(?:ml[-_]?kem(?:[-_]?(?:512|768|1024))?|ml[-_]?dsa(?:[-_]?(?:44|65|87))?|slh[-_]?dsa(?:[-_](?:sha2|shake)[-_](?:128|192|256)[fs])?|kyber(?:[-_]?(?:512|768|1024))?|dilithium(?:[-_]?[235])?|sphincs\+|x25519mlkem768|secp256r1mlkem768|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)$/i, 'Post-quantum', 'pqc-indicator'],
  [/^TLS_(?:AES_(?:128|256)_(?:GCM|CCM(?:_8)?)_SHA(?:256|384)|CHACHA20_POLY1305_SHA256)$/i, 'TLS symmetric cipher', 'review-context'],
  [/^aes(?:[-_]?(?:128|192|256))?(?:[-_/](?:gcm|cbc|ctr|ccm|kw|ecb|cfb|ofb)(?:[/](?:NoPadding|PKCS5Padding|PKCS7Padding))?)?$/i, 'AES', 'review-context'],
  [/^(?:sha[-_]?(?:224|256|384|512|3[-_]?(?:224|256|384|512))|shake[-_]?(?:128|256)|blake2[bs](?:[-_]?\d+)?|chacha20(?:[-_]poly1305)?|hmac(?:[-_]sha(?:1|224|256|384|512))?)$/i, 'Symmetric/hash', 'review-context'],
  [/^(?:md[245]|sha[-_]?1|des(?:[-_]?(?:ede3?|cbc|ecb))?|3des|tripledes|rc[24])$/i, 'Legacy cryptography', 'weak-crypto'],
];
const keyHeaders = new Map([['RSA PRIVATE KEY', 'RSA'], ['RSA PUBLIC KEY', 'RSA'], ['EC PRIVATE KEY', 'EC'], ['DSA PRIVATE KEY', 'DSA'], ['OPENSSH PRIVATE KEY', 'Unknown key format'], ['PRIVATE KEY', 'Unknown key format'], ['ENCRYPTED PRIVATE KEY', 'Unknown key format'], ['PUBLIC KEY', 'Unknown key format'], ['CERTIFICATE', 'Unknown certificate algorithm']]);
const cryptoModules = new Set(['crypto', 'node:crypto', 'jsonwebtoken', 'jose', 'node-forge', 'crypto-js']);
const cryptoMethods = new Set(['generateKeyPair', 'generateKeyPairSync', 'generateKey', 'generateKeySync', 'createCipher', 'createCipheriv', 'createDecipher', 'createDecipheriv', 'createHash', 'createHmac', 'createSign', 'createVerify', 'createECDH', 'createDiffieHellman', 'getDiffieHellman', 'publicEncrypt', 'privateEncrypt', 'publicDecrypt', 'privateDecrypt', 'sign', 'verify', 'encrypt', 'decrypt', 'deriveBits', 'deriveKey', 'importKey', 'exportKey', 'digest', 'encapsulate', 'decapsulate', 'encapsulateSync', 'decapsulateSync', 'SignJWT', 'jwtVerify', 'importSPKI', 'importPKCS8', 'compactVerify', 'CompactSign']);
const implicitAlgorithms = new Map([['createECDH', 'ECDH'], ['createDiffieHellman', 'DH'], ['getDiffieHellman', 'DH'], ['publicEncrypt', 'RSA'], ['privateEncrypt', 'RSA'], ['publicDecrypt', 'RSA'], ['privateDecrypt', 'RSA']]);
// Select arguments that carry algorithms rather than indiscriminately treating payload as crypto configuration.
const algorithmArgs = new Map([
  ['importKey', [2]], ['deriveKey', [0, 2]], ['exportKey', []],
  ['publicEncrypt', []], ['privateEncrypt', []], ['publicDecrypt', []], ['privateDecrypt', []],
  ['jwtVerify', [2]], ['compactVerify', [2]], ['SignJWT', []], ['CompactSign', []],
  ['importSPKI', [1]], ['importPKCS8', [1]], ['encapsulate', []], ['encapsulateSync', []], ['decapsulate', []], ['decapsulateSync', []]
]);
const defaults = { maxFileBytes: 2 * 1024 * 1024, maxFiles: 20000, maxTotalBytes: 256 * 1024 * 1024, maxDepth: 64, maxFindings: 100000, maxEntries: 100000 };

function identify(value) {
  if (typeof value !== 'string') return null;
  const rule = rules.find(([pattern]) => pattern.test(value));
  return rule ? { algorithm: value, family: rule[1], status: rule[2] } : null;
}
function emit(out, file, position, value, confidence) {
  const details = typeof value === 'string' ? identify(value) : value;
  if (!details) return;
  const size = /^(?:aes[-_]?(128|192|256)|p-(256|384|521))/i.exec(details.algorithm);
  out.push({ file, ...position, ...details, ...(size ? { keySize: Number(size[1] ?? size[2]), keySizeSource: 'algorithm-name' } : {}), confidence,
    evidence: confidence, verification: 'heuristic' });
}
function isScannable(file) {
  const ext = extname(file).toLowerCase();
  return jsExtensions.has(ext) || textExtensions.has(ext) || specialNames.has(basename(file));
}
function quotedModule(node) {
  return node && ts.isStringLiteralLike(node) && cryptoModules.has(node.text) ? node.text : null;
}
function isRequire(node) {
  return node && ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require' && quotedModule(node.arguments[0]);
}
function scanJs(source, file) {
  const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const namespaces = new Set();
  const imported = new Map();
  const findings = [];
  function bind(node) {
    // Collect syntactic import hints only: these do not prove runtime binding or actual use.
    if (ts.isImportDeclaration(node) && quotedModule(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
      const clause = node.importClause;
      if (clause?.name) namespaces.add(clause.name.text);
      if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) namespaces.add(clause.namedBindings.name.text);
      if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const spec of clause.namedBindings.elements) if (!spec.isTypeOnly) imported.set(spec.name.text, (spec.propertyName ?? spec.name).text);
      }
    }
    if (ts.isVariableDeclaration(node) && isRequire(node.initializer)) {
      if (ts.isIdentifier(node.name)) namespaces.add(node.name.text);
      if (ts.isObjectBindingPattern(node.name)) for (const spec of node.name.elements) {
        if (ts.isIdentifier(spec.name) && !spec.dotDotDotToken) imported.set(spec.name.text, (spec.propertyName ?? spec.name).getText(ast));
      }
    }
    ts.forEachChild(node, bind);
  }
  bind(ast);
  const position = node => {
    const { line, character } = ast.getLineAndCharacterOfPosition(node.getStart(ast));
    return { line: line + 1, column: character + 1 };
  };
  function method(node) {
    if (ts.isIdentifier(node)) return imported.get(node.text);
    if (!ts.isPropertyAccessExpression(node)) return undefined;
    const owner = node.expression;
    if (ts.isIdentifier(owner) && namespaces.has(owner.text)) return node.name.text;
    // Global WebCrypto and imported Node crypto.webcrypto.subtle.
    if (ts.isPropertyAccessExpression(owner) && owner.name.text === 'subtle') {
      const base = owner.expression;
      if (ts.isIdentifier(base) && (base.text === 'crypto' || namespaces.has(base.text) || imported.get(base.text) === 'webcrypto')) return node.name.text;
      if (ts.isPropertyAccessExpression(base) && base.name.text === 'webcrypto' && ts.isIdentifier(base.expression) && namespaces.has(base.expression.text)) return node.name.text;
      if (ts.isPropertyAccessExpression(base) && base.name.text === 'crypto' && ts.isIdentifier(base.expression) && ['globalThis', 'window', 'self'].includes(base.expression.text)) return node.name.text;
    }
  }
  function walk(node, inCryptoCall = false) {
    if (ts.isStringLiteralLike(node)) emit(findings, file, position(node), node.text, inCryptoCall ? 'crypto-api-indicator' : 'literal-indicator');
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const name = method(node.expression);
      if (cryptoMethods.has(name)) {
        const before = findings.length;
        const args = node.arguments ?? [];
        const selected = algorithmArgs.get(name) ?? [0];
        for (const [index, arg] of args.entries()) if (selected.includes(index)) walk(arg, true);
        const implicit = implicitAlgorithms.get(name);
        const parameters = args.flatMap(arg => ts.isObjectLiteralExpression(arg) ? [...arg.properties] : []);
        const explicitSize = parameters.find(p => ts.isPropertyAssignment(p) && ['modulusLength', 'length'].includes(p.name.getText(ast).replace(/['"]/g, '')) && ts.isNumericLiteral(p.initializer));
        const bits = explicitSize ? Number(explicitSize.initializer.text) : undefined;
        if (Number.isSafeInteger(bits) && bits > 0 && bits <= 65536) {
          for (const f of findings.slice(before)) {
            if ((explicitSize.name.getText(ast).includes('modulusLength') && f.family === 'RSA') ||
                (explicitSize.name.getText(ast).replace(/['"]/g, '') === 'length' && f.family === 'AES')) {
              f.keySize = bits; f.keySizeSource = 'explicit-parameter';
            }
          }
        }
        if (implicit && !findings.slice(before).some(f => f.family === identify(implicit)?.family)) emit(findings, file, position(node), implicit, 'crypto-api-indicator');
        else if (findings.length === before && !implicit) emit(findings, file, position(node), { algorithm: 'Unresolved algorithm', family: 'Cryptographic API', status: 'unknown' }, 'crypto-api-indicator');
        for (const [index, arg] of args.entries()) if (!selected.includes(index)) walk(arg, inCryptoCall);
        walk(node.expression, inCryptoCall);
        return;
      }
    }
    ts.forEachChild(node, child => walk(child, inCryptoCall));
  }
  walk(ast);
  return findings;
}

// Keep the text scanner conservative: comments are removed and quoted exact algorithm names are indicators, not proven use.
const genericApi = new Map([
  ['rsa', 'RSA'], ['ecdsa', 'ECDSA'], ['ecdh', 'ECDH'], ['ed25519', 'Ed25519'], ['x25519', 'X25519'], ['dsa', 'DSA'], ['dh', 'DH'], ['aes', 'AES'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256'], ['sha512', 'SHA-512'], ['md5', 'MD5'], ['mlkem', 'ML-KEM'], ['mldsa', 'ML-DSA'],
]);
function scanText(source, file) {
  const ext = extname(file).toLowerCase();
  const findings = [];
  const supportsHashComments = ['.py', '.rb', '.sh', '.php', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.properties'].includes(ext) || specialNames.has(basename(file));
  const supportsSlashComments = ['.go', '.java', '.kt', '.kts', '.rs', '.cs', '.c', '.h', '.cpp', '.hpp', '.php', '.swift', '.scala', '.json'].includes(ext);
  const config = ['.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.properties', '.json', '.pub'].includes(ext) || specialNames.has(basename(file));
  // Tokenizing avoids matching most comments or content inside unrelated strings. Keep locations in original source.
  const tokenPatterns = [];
  if (supportsSlashComments) tokenPatterns.push(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/.source);
  if (supportsHashComments) tokenPatterns.push(/#[^\r\n]*/.source);
  tokenPatterns.push(/"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`[^`]*`|[A-Za-z_][\w-]*(?:(?:[./+]|::?)[\w@+-]+)*|\r\n|[\r\n]|./.source);
  const tokens = new RegExp(tokenPatterns.join('|'), 'g');
  let line = 1, column = 1;
  for (const token of source.matchAll(tokens)) {
    const raw = token[0];
    const position = { line, column };
    const parts = raw.split(/\r\n|\n|\r/);
    if (parts.length > 1) { line += parts.length - 1; column = parts.at(-1).length + 1; } else column += raw.length;
    if ((supportsSlashComments && (raw.startsWith('//') || raw.startsWith('/*'))) || (supportsHashComments && raw.startsWith('#'))) continue;
    if (raw.startsWith('"""') || raw.startsWith("'''")) continue;
    if (/^["'`]/.test(raw) && raw.length > 1) {
      const content = raw.slice(1, -1);
      emit(findings, file, position, content, 'literal-indicator');
      // Named crypto module paths, not an assertion that the module is used.
      const module = /^(?:crypto\/|cryptography\.hazmat\.primitives\.(?:asymmetric|ciphers)\.)([\w]+)$/.exec(content);
      if (module && genericApi.has(module[1])) emit(findings, file, position, genericApi.get(module[1]), 'crypto-import-indicator');
    } else if (config) {
      emit(findings, file, position, raw, 'config-indicator');
    } else if (['.go', '.py', '.rs', '.java', '.cs', '.c', '.h', '.cpp', '.hpp'].includes(ext)) {
      const namespace = /^(?:cryptography\.hazmat\.primitives\.asymmetric\.|Crypto\.PublicKey\.|crypto::)?(rsa|ecdsa|ecdh|ed25519|x25519|dsa|dh|aes|sha1|sha256|sha512|md5|mlkem|mldsa)(?:\.|::)[A-Za-z_]/i.exec(raw);
      if (namespace) emit(findings, file, position, genericApi.get(namespace[1].toLowerCase()), 'crypto-api-indicator');
      const cApi = /^(?:EVP_(?:PKEY_)?)?(RSA|ECDSA|ECDH|DSA|DH|AES|MD5|SHA1|SHA256|SHA512)(?:_[A-Za-z_]|$)/i.exec(raw);
      if (cApi && ['.c','.h','.cpp','.hpp'].includes(ext)) emit(findings, file, position, genericApi.get(cApi[1].toLowerCase()), 'crypto-api-indicator');
    }
  }
  return findings;
}
function scanPem(source, file) {
  const findings = [];
  const lines = source.split(/\r\n|\n|\r/);
  for (let index = 0; index < lines.length; index++) {
    const text = lines[index];
    const header = /^\s*-----BEGIN ([A-Z ]+)-----\s*$/.exec(text);
    const algorithm = header && keyHeaders.get(header[1]);
    if (!algorithm) continue;
    const position = { line: index + 1, column: text.indexOf('-----') + 1 };
    const publicType = ['CERTIFICATE', 'PUBLIC KEY', 'RSA PUBLIC KEY'].includes(header[1]);
    if (publicType) {
      let end = -1;
      for (let i = index + 1; i < Math.min(lines.length, index + 1001); i++) {
        const next = lines[i].trim();
        if (next === `-----END ${header[1]}-----`) { end = i; break; }
        if (next.startsWith('-----BEGIN ')) break;
      }
      if (end >= 0) {
        try {
          const pem = lines.slice(index, end + 1).join('\n');
          const key = header[1] === 'CERTIFICATE' ? new X509Certificate(pem).publicKey : createPublicKey(pem);
          const known = identify(key.asymmetricKeyType);
          if (known) {
            const curve = key.asymmetricKeyDetails?.namedCurve;
            const curveSize = { prime256v1: 256, secp256k1: 256, secp384r1: 384, secp521r1: 521 }[curve];
            const bits = key.asymmetricKeyDetails?.modulusLength ?? curveSize;
            findings.push({ file, ...position, ...known, ...(bits ? { keySize: bits, keySizeSource: 'parsed-public-key' } : {}),
              ...(curve ? { namedCurve: curve } : {}), confidence: 'parsed-key', evidence: header[1] === 'CERTIFICATE' ? 'certificate-subject-public-key' : 'public-key', verification: 'parsed-public-key' });
            index = end;
            continue;
          }
        } catch { /* Non-public, unsupported or invalid data remains an unverified header indicator. */ }
      }
    }
    emit(findings, file, position, identify(algorithm) ?? { algorithm, family: 'Key/certificate material', status: 'review-context' }, 'key-header-indicator');
  }
  return findings;
}
export function scanSource(source, file) {
  if (typeof source !== 'string' || typeof file !== 'string') throw new TypeError('source and file must be strings');
  const ext = extname(file).toLowerCase();
  const keyMaterial = ['.pem', '.crt', '.cer', '.key'].includes(ext);
  const results = keyMaterial ? [] : jsExtensions.has(ext) ? scanJs(source, file) : scanText(source, file);
  // PEM headers disclose only kind; never include the body or source snippets in a report.
  const seen = new Set();
  return [...results, ...scanPem(source, file)].sort((a, b) => a.line - b.line || a.column - b.column).filter(f => {
    const key = `${f.line}:${f.column}:${f.algorithm.toLowerCase()}`;
    if (seen.has(key)) return false;
    seen.add(key); return true;
  });
}

function segmentMatches(pattern, segment) {
  // Greedy wildcard matcher with backtracking only to the most recent '*'; no regex expansion.
  let p = 0, s = 0, star = -1, retry = 0;
  while (s < segment.length) {
    if (p < pattern.length && (pattern[p] === '?' || pattern[p] === segment[s])) { p++; s++; }
    else if (pattern[p] === '*') { star = p++; retry = s; }
    else if (star >= 0) { p = star + 1; s = ++retry; }
    else return false;
  }
  while (pattern[p] === '*') p++;
  return p === pattern.length;
}
function compileExclusion(pattern) {
  if (typeof pattern !== 'string' || pattern.length > 1024 || pattern.includes('\0')) throw new TypeError('Invalid exclusion pattern');
  let p = pattern.trim().replace(/\\/g, '/');
  if (!p || p.startsWith('#')) return null;
  if (p.startsWith('!') || p.includes('[') || p.includes(']') || p.includes('{') || p.includes('}')) throw new TypeError('Exclusions support only literal paths, *, ** and ? (no negation or character classes)');
  const anchored = p.startsWith('/') || p.replace(/\/$/, '').includes('/');
  p = p.replace(/^\//, '').replace(/\/$/, '');
  if (!p) return null;
  const patterns = p.split('/');
  if (patterns.length > 64) throw new TypeError('Exclusion has too many path segments');
  return path => {
    const segments = path.split('/');
    if (!anchored) return segments.some(s => segmentMatches(p, s));
    const memo = new Map();
    function match(i, j) {
      if (i === patterns.length) return true; // Excluded parent also excludes its descendants.
      if (j === segments.length) return patterns.slice(i).every(s => s === '**');
      const key = i + ':' + j;
      if (memo.has(key)) return memo.get(key);
      const found = patterns[i] === '**' ? match(i + 1, j) || match(i, j + 1) : segmentMatches(patterns[i], segments[j]) && match(i + 1, j + 1);
      memo.set(key, found); return found;
    }
    return match(0, 0);
  };
}
async function readExclusions(base) {
  const path = join(base, '.pqreadyignore');
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 65536) throw new Error('.pqreadyignore must be a regular file of 64 KiB or less');
    const bytes = Buffer.alloc(stat.size + 1);
    let bytesRead = 0;
    while (bytesRead < bytes.length) {
      const next = await handle.read(bytes, bytesRead, bytes.length - bytesRead, bytesRead);
      if (!next.bytesRead) break;
      bytesRead += next.bytesRead;
    }
    if (bytesRead > stat.size) throw new Error('.pqreadyignore changed during scan');
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, bytesRead)).split(/\r\n|\n|\r/);
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  } finally { await handle?.close(); }
}
export async function scanDirectory(root, options = {}) {
  const limits = { ...defaults, ...options };
  for (const key of Object.keys(defaults)) if (!Number.isSafeInteger(limits[key]) || limits[key] < 1) throw new TypeError(`${key} must be a positive integer`);
  const base = resolve(root);
  const report = { filesScanned: 0, filesConsidered: 0, entriesConsidered: 0, findings: [], errors: [], skippedFiles: 0, excludedPaths: 0, builtinExcludedPaths: 0, bytesScanned: 0, bytesRead: 0, cacheHits: 0 };
  let stopped = false;
  const rootStat = await lstat(base);
  if (options.exclude !== undefined && !Array.isArray(options.exclude)) throw new TypeError('exclude must be an array of glob strings');
  if (options.cache !== undefined && !(options.cache instanceof Map)) throw new TypeError('cache must be a trusted in-memory Map');
  const exclusions = [...(options.exclude ?? []), ...(rootStat.isDirectory() ? await readExclusions(base) : [])];
  if (exclusions.length > 1000) throw new Error('Too many exclusions (maximum 1000)');
  const ignorePatterns = exclusions.map(compileExclusion).filter(Boolean);

  const displayPath = path => (rootStat.isDirectory() ? relative(base, path) : basename(path)).split(sep).join('/') || '.';
  function fail(path, message) { report.errors.push({ file: displayPath(path), message }); }
  function limit(path, message) { fail(path, message); stopped = true; }
  async function scanFile(path) {
    if (!isScannable(path)) return;
    if (report.filesConsidered >= limits.maxFiles) { limit(path, 'File count limit reached; report is incomplete'); return; }
    report.filesConsidered++;
    let handle;
    try {
      handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      const stat = await handle.stat();
      if (!stat.isFile()) { report.skippedFiles++; return; }
      if (stat.size > limits.maxFileBytes) { report.skippedFiles++; fail(path, 'File exceeds size limit; not scanned'); return; }
      // Read with an explicit cap even if the file grows after stat.
      const maxBytes = Math.min(limits.maxFileBytes, limits.maxTotalBytes - report.bytesRead);
      if (stat.size > maxBytes) { limit(path, 'Total byte limit reached; report is incomplete'); return; }
      const buffer = Buffer.alloc(Math.min(maxBytes, stat.size) + 1);
      let bytes = 0;
      while (bytes < buffer.length) {
        const chunk = await handle.read(buffer, bytes, buffer.length - bytes, bytes);
        if (chunk.bytesRead === 0) break;
        bytes += chunk.bytesRead;
      }
      report.bytesRead += bytes;
      if (bytes > Math.min(maxBytes, stat.size)) { report.skippedFiles++; fail(path, 'File changed during scan; not scanned'); return; }
      const data = buffer.subarray(0, bytes);
      if (data.includes(0)) { report.skippedFiles++; fail(path, 'Binary file; not scanned'); return; }
      const source = new TextDecoder('utf-8', { fatal: true }).decode(data);
      const cacheKey = options.cache ? `v1:${extname(path)}:${specialNames.has(basename(path)) ? basename(path) : ''}:${createHash('sha256').update(data).digest('hex')}` : null;
      let findings;
      if (cacheKey && options.cache.has(cacheKey)) {
        findings = options.cache.get(cacheKey).map(f => ({ ...f, file: displayPath(path) }));
        report.cacheHits++;
      } else {
        findings = scanSource(source, displayPath(path));
        if (cacheKey && findings.length < 1000) {
          if (options.cache.size >= 256) options.cache.delete(options.cache.keys().next().value);
          options.cache.set(cacheKey, findings.map(({ file: _file, ...f }) => f));
        }
      }
      report.filesScanned++;
      report.bytesScanned += bytes;
      const remaining = limits.maxFindings - report.findings.length;
      for (const finding of findings.slice(0, remaining)) report.findings.push(finding);
      if (findings.length > remaining) limit(path, 'Finding limit reached; report is incomplete');
    } catch (error) {
      // Avoid leaking absolute paths embedded in OS errors into machine-readable reports.
      fail(path, error.code ? `Cannot scan file (${error.code})` : 'Cannot parse or read file');
    } finally { await handle?.close(); }
  }
  async function walk(dir, depth) {
    if (stopped) return;
    if (depth > limits.maxDepth) { fail(dir, 'Directory depth limit reached; not scanned'); return; }
    let entries;
    try {
      if (!(await lstat(dir)).isDirectory()) { fail(dir, 'Directory changed during scan; not scanned'); return; }
      entries = await readdir(dir, { withFileTypes: true });
    }
    catch (error) { fail(dir, `Cannot read directory (${error.code ?? 'unknown'})`); return; }
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
      if (stopped) break;
      const path = join(dir, entry.name);
      if (report.entriesConsidered >= limits.maxEntries) { limit(path, 'Directory entry limit reached; report is incomplete'); break; }
      report.entriesConsidered++;
      if (ignorePatterns.some(pattern => pattern(displayPath(path)))) { report.excludedPaths++; continue; }
      if (entry.isSymbolicLink()) { report.skippedFiles++; continue; }
      if (entry.isDirectory() && ignored.has(entry.name)) { report.builtinExcludedPaths++; continue; }
      if (entry.isDirectory()) await walk(path, depth + 1);
      else if (entry.isFile()) await scanFile(path);
    }
  }
  if (rootStat.isSymbolicLink()) throw new Error('Scan target must not be a symbolic link');
  if (rootStat.isDirectory()) await walk(base, 0);
  else if (rootStat.isFile()) {
    if (!isScannable(base)) throw new Error('Unsupported scan target file type');
    await scanFile(base);
  } else throw new Error('Scan target must be a directory or regular file');
  return report;
}
