import { randomUUID, createHash } from 'node:crypto';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import addInternationalFormats from 'ajv-formats-draft2019';
import bomSchema from './schemas/bom-1.6.schema.json' with {type:'json'};
import spdxSchema from './schemas/spdx.schema.json' with {type:'json'};
import jsfSchema from './schemas/jsf-0.82.schema.json' with {type:'json'};

const property = (name, value) => ({ name: 'pqready:' + name, value: String(value) });
const stableRef = (prefix, key) => prefix + '-' + createHash('sha256').update(key).digest('hex').slice(0, 32);
const purl = d => {
  if (!d.version || !d.ecosystem || !d.name || !/^[\w./@+-]+$/.test(d.name) || !/^[\w.+-]+$/.test(d.version)) return null;
  return 'pkg:' + d.ecosystem + '/' + d.name.split('/').map(encodeURIComponent).join('/') + '@' + encodeURIComponent(d.version);
};

/**
 * CycloneDX 1.6 inventory of cryptographic indicators, not claims of observed
 * execution. Only fields backed by input evidence are emitted.
 */
export function cbom(report, { dependencies = [] } = {}) {
  if (!report || !Array.isArray(report.findings) || !Array.isArray(dependencies)) throw new TypeError('Invalid CBOM input');
  const groups = new Map();
  for (const f of report.findings) {
    if (typeof f.algorithm !== 'string' || !f.algorithm.trim()) throw new TypeError('Missing algorithm in finding');
    const assetType = f.algorithm === 'Unknown certificate algorithm' ? 'certificate' : f.algorithm === 'Unknown key format' ? 'related-crypto-material' : 'algorithm';
    const bits = Number.isSafeInteger(f.keySize) && f.keySize > 0 ? f.keySize : null;
    const curve = typeof f.namedCurve === 'string' ? f.namedCurve : null;
    const key = JSON.stringify([f.algorithm.toLowerCase(),assetType,bits,curve]);
    if (!groups.has(key)) groups.set(key, {name:f.algorithm,assetType,bits,curve,occurrences:0,statuses:new Set(),confidence:new Set(),sizeSources:new Set()});
    const group = groups.get(key);
    group.occurrences++;
    group.statuses.add(f.status ?? 'unknown');
    group.confidence.add(f.confidence ?? 'unknown');
    if (f.keySizeSource) group.sizeSources.add(f.keySizeSource);
  }
  const cryptoAssets = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, group]) => ({
    type: 'cryptographic-asset',
    'bom-ref': stableRef('algorithm', key),
    name: group.name,
    cryptoProperties: { assetType: group.assetType, ...(group.assetType === 'algorithm' && group.curve ? { algorithmProperties:{curve:group.curve} } : {}) },
    properties: [
      property('confidence', [...group.confidence].sort().join(',')),
      property('status', [...group.statuses].sort().join(',')),
      property('occurrences', group.occurrences),
      ...(group.bits ? [property('keySize',group.bits),property('keySizeSource',[...group.sizeSources].sort().join(',') || 'unknown')] : []),
    ],
  }));
  const depKeys = new Map();
  const libraryComponents = dependencies.map((d, index) => {
    const key = JSON.stringify([d.source, d.path ?? d.name, d.version ?? null, index]);
    const ref = stableRef('library', key);
    if (d.path) depKeys.set(d.source + '\0' + d.path, ref);
    const packageUrl = purl(d);
    return {
      type: 'library', 'bom-ref': ref, name: d.name,
      ...(d.version ? { version: d.version } : {}),
      ...(packageUrl ? { purl: packageUrl } : {}),
      properties: [
        property('source', d.source ?? 'unknown'),
        property('cryptoUsage', 'unknown'),
        ...(d.cryptoIndicator ? [property('cryptoIndicator', d.cryptoIndicator)] : []),
      ],
    };
  });
  const links = dependencies.flatMap((d, index) => {
    if (!Array.isArray(d.dependencyPaths)) return [];
    return [{ ref: libraryComponents[index]['bom-ref'], dependsOn: [...new Set(d.dependencyPaths.map(path => depKeys.get(d.source + '\0' + path)).filter(Boolean))].sort() }];
  });
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'pqready' }] },
      properties: [
        property('scope', 'Static indicators; not verified usage or readiness certification'),
        property('sourceScanErrors', report.errors?.length ?? 0),
      ],
    },
    components: [...cryptoAssets, ...libraryComponents],
    ...(links.length ? { dependencies: links } : {}),
  };
}

const MAX_IMPORT_BYTES = 32 * 1024 * 1024;
let validator;
function getValidator() {
  if (validator) return validator;
  // Schema files are local, immutable dependencies; no remote reference loading.
  const ajv = new Ajv({ strict: false, allErrors: false, validateFormats: true, unicodeRegExp: true });
  addFormats(ajv);
  // CycloneDX includes these internationalized draft-07 formats. Use the
  // international variants rather than silently ignoring unknown formats.
  addInternationalFormats(ajv);
  ajv.addSchema(spdxSchema);
  ajv.addSchema(jsfSchema);
  validator = ajv.compile(bomSchema);
  return validator;
}

export function validateCbom(bom) {
  if (!bom || typeof bom !== 'object' || Array.isArray(bom) || bom.specVersion !== '1.6') return { valid: false, errors: ['Expected a CycloneDX 1.6 BOM object'] };
  // Bound the input graph before invoking recursive schema validators.
  // Imported JSON cannot contain cycles, but JavaScript callers can supply them.
  const stack = [{value:bom, depth:0}];
  const seen = new WeakSet();
  let nodes = 0;
  while (stack.length) {
    const {value, depth} = stack.pop();
    if (++nodes > 250000 || depth > 100) return {valid:false, errors:['CBOM exceeds validation complexity limits']};
    if (!value || typeof value !== 'object') continue;
    if (seen.has(value)) return {valid:false, errors:['CBOM contains repeated or circular object references']};
    seen.add(value);
    for (const child of Object.values(value)) stack.push({value:child,depth:depth+1});
  }
  try {
    const valid = getValidator()(bom);
    return { valid, errors: valid ? [] : getValidator().errors.map(e => (e.instancePath || '/') + ' ' + e.message) };
  } catch (error) {
    if (error instanceof RangeError) return {valid:false, errors:['CBOM exceeds validation complexity limits']};
    throw error;
  }
}

export function importCbom(input) {
  if (typeof input === 'string' || Buffer.isBuffer(input)) {
    if (Buffer.byteLength(input) > MAX_IMPORT_BYTES) throw new RangeError('CBOM input exceeds size limit');
    input = JSON.parse(input.toString());
  }
  const result = validateCbom(input);
  if (!result.valid) throw new Error('Invalid CBOM: ' + result.errors.join('; '));
  return input;
}

// Compare semantic identities rather than random serial numbers or BOM refs.
// Repeated equal components are tracked using counts, not collapsed.
function componentMultiset(bom) {
  const result = new Map();
  const stack = [...(bom.components ?? [])];
  while (stack.length) {
    const c = stack.pop();
    const properties = c.properties ?? [];
    const source = properties.find(p => p.name === 'pqready:source')?.value;
    const identity = {
      type:c.type, name:c.type === 'cryptographic-asset' ? c.name.toLowerCase() : c.name,
      ...(c.group ? {group:c.group} : {}),
      ...(source ? {source} : {}),
      ...(c.cryptoProperties?.assetType ? {assetType:c.cryptoProperties.assetType} : {}),
      ...(properties.find(p=>p.name==='pqready:keySize') ? {keySize:properties.find(p=>p.name==='pqready:keySize').value} : {}),
      ...(c.version ? {version:c.version} : {}),
      ...(c.purl ? {purl:c.purl} : {}),
      ...(c.cryptoProperties?.algorithmProperties ? {parameters: sortObject(c.cryptoProperties.algorithmProperties)} : {}),
    };
    const key = JSON.stringify(identity);
    const item = result.get(key) ?? { ...identity, count:0 };
    item.count++;
    result.set(key, item);
    for (const nested of c.components ?? []) stack.push(nested);
  }
  return result;
}
function sortObject(obj) {
  if (Array.isArray(obj)) return obj.map(x => typeof x === 'object' && x ? sortObject(x) : x);
  return Object.fromEntries(Object.keys(obj).sort().map(key => [key, obj[key] && typeof obj[key] === 'object' ? sortObject(obj[key]) : obj[key]]));
}
export function compareCboms(before, after) {
  const a = componentMultiset(importCbom(before));
  const b = componentMultiset(importCbom(after));
  const added = [], removed = [], unchanged = [];
  for (const key of [...new Set([...a.keys(), ...b.keys()])].sort()) {
    const left = a.get(key)?.count ?? 0;
    const right = b.get(key)?.count ?? 0;
    if (right > left) added.push({...b.get(key), count:right-left});
    if (left > right) removed.push({...a.get(key), count:left-right});
    if (left && right) unchanged.push({...a.get(key), count:Math.min(left,right)});
  }
  return {
    added, removed, unchanged,
    caveat: 'Component inventory comparison only. A removed indicator does not prove cryptography has been removed from runtime systems. BOM references, signatures, timestamps and dependencies are not compared.',
  };
}
