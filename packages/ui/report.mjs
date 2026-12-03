export const MAX_REPORT_BYTES = 10 * 1024 * 1024;
export const MAX_FINDINGS = 100_000;
export const PAGE_SIZE = 50;
const label = {
  "migration-candidate": "Migration candidate",
  "pqc-indicator": "PQC indicator",
  "review-context": "Review context",
  "weak-crypto": "Weak cryptography",
  unknown: "Unknown",
};

export function statusLabel(status) {
  return Object.hasOwn(label, status) ? label[status] : status;
}

function shortString(value, fallback) {
  return typeof value === "string" && value.trim()
    ? value.slice(0, 2048)
    : fallback;
}
function position(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

/** Treat imported reports as untrusted, constructing data-only records for rendering. */
export function parseReport(source) {
  if (typeof source !== "string")
    throw new Error("Expected a JSON text report.");
  if (new TextEncoder().encode(source).byteLength > MAX_REPORT_BYTES) {
    throw new Error("Report exceeds the 10 MiB limit.");
  }
  let data;
  try {
    data = JSON.parse(source);
  } catch {
    throw new Error("Could not parse JSON. Select a scan report.");
  }
  if (data?.bomFormat === "CycloneDX" && Array.isArray(data.components)) {
    const components = [],
      pending = [...data.components];
    while (pending.length) {
      const c = pending.pop();
      if (components.length >= MAX_FINDINGS)
        throw new Error("Inventory exceeds the component limit.");
      if (
        !c ||
        typeof c !== "object" ||
        typeof c.name !== "string" ||
        !c.name.trim()
      )
        throw new Error("Invalid CBOM component.");
      components.push(c);
      if (Array.isArray(c.components))
        for (const child of c.components) pending.push(child);
    }
    const property = (c, name) =>
      Array.isArray(c.properties)
        ? c.properties.find((p) => p?.name === name)?.value
        : undefined;
    data = {
      findings: components.map((c) => ({
        algorithm: c.name,
        family: c.cryptoProperties?.assetType ?? c.type,
        file: property(c, "pqready:source") ?? "Inventory component",
        status: property(c, "pqready:status") ?? "unknown",
        confidence: property(c, "pqready:confidence") ?? "Inventory only",
      })),
    };
  }
  if (!data || typeof data !== "object" || !Array.isArray(data.findings)) {
    throw new Error("Expected a pqready scan report or CycloneDX inventory.");
  }
  if (data.findings.length > MAX_FINDINGS)
    throw new Error("Report exceeds the 100,000 finding limit.");
  const findings = data.findings.map((item, i) => {
    if (
      !item ||
      typeof item !== "object" ||
      Array.isArray(item) ||
      typeof item.algorithm !== "string" ||
      !item.algorithm.trim() ||
      typeof item.status !== "string" ||
      !item.status.trim()
    ) {
      throw new Error("Invalid finding at position " + (i + 1) + ".");
    }
    return {
      algorithm: shortString(item.algorithm, "Unknown"),
      file: shortString(item.file, "Unknown location"),
      family: shortString(item.family, "Unknown family"),
      status: shortString(item.status, "Unknown status"),
      confidence: shortString(item.confidence, "Unspecified confidence"),
      line: position(item.line),
      column: position(item.column),
    };
  });
  return {
    findings,
    filesScanned:
      Number.isSafeInteger(data.filesScanned) && data.filesScanned >= 0
        ? data.filesScanned
        : null,
    errors: Array.isArray(data.errors) ? data.errors.length : null,
  };
}

export function summarize(report) {
  let migration = 0;
  let pqc = 0;
  let review = 0;
  for (const item of report.findings) {
    if (item.status === "migration-candidate") migration++;
    if (item.status === "pqc-indicator") pqc++;
    if (item.status === "review-context") review++;
  }
  return {
    total: report.findings.length,
    migration,
    pqc,
    review,
    files: report.filesScanned,
  };
}

export function filterFindings(findings, query, status) {
  const term = query.trim().toLowerCase();
  return findings.filter(
    (item) =>
      (!status || item.status === status) &&
      (!term ||
        [
          item.algorithm,
          item.file,
          item.family,
          item.confidence,
          statusLabel(item.status),
        ].some((value) => value.toLowerCase().includes(term))),
  );
}

export function paginate(findings, requestedPage) {
  const totalPages = Math.max(1, Math.ceil(findings.length / PAGE_SIZE));
  const page = Math.min(
    totalPages,
    Math.max(1, Number.isInteger(requestedPage) ? requestedPage : 1),
  );
  return {
    items: findings.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
    page,
    totalPages,
  };
}

export const sampleReport = parseReport(
  JSON.stringify({
    filesScanned: 3,
    errors: [],
    findings: [
      {
        file: "crypto/sign.ts",
        line: 14,
        column: 17,
        algorithm: "RSA",
        family: "RSA",
        status: "migration-candidate",
        confidence: "literal-indicator",
      },
      {
        file: "crypto/keys.ts",
        line: 21,
        column: 12,
        algorithm: "X25519",
        family: "Classical public-key",
        status: "migration-candidate",
        confidence: "literal-indicator",
      },
      {
        file: "crypto/kem.ts",
        line: 8,
        column: 9,
        algorithm: "ML-KEM-768",
        family: "Post-quantum",
        status: "pqc-indicator",
        confidence: "literal-indicator",
      },
    ],
  }),
);
