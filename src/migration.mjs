import { recommendationFor } from './policy.mjs';
import { lookupAlgorithm } from './advisories.mjs';

const priority = {
  'weak-crypto': 1,
  'migration-candidate': 2,
  'review-context': 3,
  'pqc-indicator': 4,
};

/** Validate optional owner-supplied context. Unknown is preferable to guessing. */
export function validateMigrationContext(context = {}) {
  if (!context || typeof context !== 'object' || Array.isArray(context)) throw new TypeError('Migration context must be an object');
  const fields = ['retentionYears','sensitivity','assetCriticality','internetFacing'];
  if (Object.keys(context).some(k=>!fields.includes(k))) throw new TypeError('Unknown migration context field');
  const {retentionYears = null, sensitivity = 'unknown', assetCriticality = 'unknown', internetFacing = null} = context;
  if (retentionYears !== null && (typeof retentionYears !== 'number' || !Number.isFinite(retentionYears) || retentionYears < 0 || retentionYears > 200)) throw new TypeError('retentionYears must be a number between 0 and 200');
  if (!['restricted','high','moderate','low','unknown'].includes(sensitivity)) throw new TypeError('Invalid migration sensitivity');
  if (!['critical','normal','unknown'].includes(assetCriticality)) throw new TypeError('Invalid migration assetCriticality');
  if (internetFacing !== null && typeof internetFacing !== 'boolean') throw new TypeError('internetFacing must be boolean');
  return {retentionYears, sensitivity, assetCriticality, internetFacing};
}
function prioritize(f, context) {
  let value = priority[f.status] ?? 3;
  const reasons = [];
  if (f.status === 'migration-candidate') {
    if (context.retentionYears !== null && context.retentionYears >= 5 && ['restricted','high'].includes(context.sensitivity)) {
      reasons.push('Owner reports high-sensitivity data with at least five years of retention; assess harvest-now/decrypt-later exposure.');
    }
    if (context.assetCriticality === 'critical') reasons.push('Owner identifies a critical asset; prioritize continuity and trust-path review.');
    if (context.internetFacing && ['restricted','high'].includes(context.sensitivity)) reasons.push('Owner reports an internet-facing sensitive system; prioritize protocol and data exposure review.');
    if (reasons.length) value = 1;
  }
  return { priority:value, priorityReasons: reasons };
}

/** Build an evidence-linked review plan, never an automatic crypto rewrite. */
export function buildMigrationPlan(report, { dependencies = [], context = {} } = {}) {
  if (!report || !Array.isArray(report.findings) || !Array.isArray(dependencies)) throw new TypeError('Invalid migration input');
  const ownerContext = validateMigrationContext(context);
  const groups = new Map();
  for (const f of report.findings) {
    const key = JSON.stringify([f.status, String(f.algorithm).toLowerCase()]);
    if (!groups.has(key)) {
      groups.set(key, {
        algorithm: f.algorithm, status: f.status,
        ...prioritize(f, ownerContext),
        advisories: lookupAlgorithm(f.algorithm).map(({id,title,references})=>({id,title,references})),
        recommendation: recommendationFor(f), occurrences: 0,
        evidence: [],
      });
    }
    const group = groups.get(key);
    group.occurrences++;
    group.evidence.push({ file: f.file, line: f.line, column: f.column, confidence: f.confidence ?? 'unknown' });
  }
  const tasks = [...groups.values()]
    .sort((a, b) => a.priority - b.priority || String(a.algorithm).localeCompare(String(b.algorithm)))
    .map((task, index) => ({
      id: `CRYPTO-${String(index + 1).padStart(3, '0')}`, ...task,
      phase: task.priority <= 2 ? 'inventory-and-design' : 'review-and-validation',
      acceptanceCriteria: task.status === 'pqc-indicator'
        ? ['Confirm implementation and parameters', 'Verify actual protocol negotiation with interoperability tests']
        : ['Confirm cryptographic usage and purpose with the system owner', 'Document supported standards and consumer compatibility', 'Validate deployment, downgrade protections, performance and rollback before release'],
    }));
  const dependencyReview = dependencies.filter(d => d.cryptoIndicator).map(d => ({
    name: d.name, version: d.version ?? null, ecosystem: d.ecosystem,
    source: d.source, confidence: d.confidence ?? 'package-name-indicator',
    recommendation: 'Identify callers and deployed version; inspect upstream cryptographic capabilities and migration notes. Dependency presence does not imply use or vulnerability.',
  }));
  return {
    formatVersion: 1,
    ownerContext,
    summary: {
      findings: report.findings.length, tasks: tasks.length,
      dependenciesRequiringReview: dependencyReview.length,
      scanErrors: report.errors?.length ?? 0,
    },
    caveats: [
      'This is a prioritized review plan, not a verified vulnerability assessment or readiness certification.',
      'Priority is heuristic, not an exposure or exploitability score. The five-year retention threshold is a planning convention, not a quantum-computer forecast or external deadline. Owner context applies to the whole scanned system; validate individual asset roles and trust lifetimes.',
      'No automatic source changes are made. Cryptographic migrations need protocol-specific design, interoperability and security review.',
      'An empty inventory does not prove cryptography is absent.',
    ],
    stages: [
      { name: 'Inventory and classify', goal: 'Identify owners, cryptographic purpose, asset lifetimes, trust dependencies and externally exposed protocols.' },
      { name: 'Design and select', goal: 'Evaluate NIST FIPS 203, 204, 205 and protocol-specific implementation profiles; assess provider maturity and migration constraints.' },
      { name: 'Validate', goal: 'Test interoperability, performance, certificate/key lifecycle, rollback and downgrade resistance in representative environments.' },
      { name: 'Deploy and monitor', goal: 'Roll out with operational owners and measurement, retiring legacy paths only when safe and compatible.' },
    ],
    tasks,
    dependencyReview,
  };
}
