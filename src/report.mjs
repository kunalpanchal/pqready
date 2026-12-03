const safe = value => String(value ?? '').replace(/[\r\n|`]/g, ' ');
export function formatReport(report, format = 'json') {
  if (!report || !Array.isArray(report.findings)) throw Error('Invalid scan report');
  if (format === 'json') return JSON.stringify(report,null,2);
  if (format === 'sarif') {
    const ids = [...new Set(report.findings.map(f=>f.status))];
    return JSON.stringify({version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{tool:{driver:{name:'pqready',informationUri:'https://github.com/kunalpanchal/pqready',rules:ids.map(id=>({id,shortDescription:{text:id}}))}},results:report.findings.map(f=>({ruleId:f.status,level:['weak-crypto','migration-candidate'].includes(f.status)?'warning':'note',message:{text:`${f.algorithm}: ${f.status} (heuristic; manual review required)`},locations:[{physicalLocation:{artifactLocation:{uri:f.file.split('/').map(encodeURIComponent).join('/')},region:{startLine:f.line,startColumn:f.column}}}]})),invocations:[{executionSuccessful:!report.errors?.length}]}]},null,2);
  }
  if (format === 'markdown') return ['# pqready scan report','','Indicators only; manual review required.','','| Location | Algorithm | Classification | Confidence |','| --- | --- | --- | --- |',...report.findings.map(f=>`| ${safe(f.file)}:${f.line}:${f.column} | ${safe(f.algorithm)} | ${safe(f.status)} | ${safe(f.confidence)} |`),'',`Files scanned: ${report.filesScanned}; errors: ${report.errors?.length ?? 0}.`].join('\n');
  if(format==='text')return [...report.findings.map(f=>`${JSON.stringify(f.file)}:${f.line}:${f.column} ${f.algorithm} ${f.status}`),`Scanned ${report.filesScanned} files; ${report.findings.length} indicators. Manual review required.`].join('\n');
  throw Error('Unsupported format');
}
export function compareReports(current,baseline) {
  const key=f=>JSON.stringify([f.file,f.algorithm,f.status,f.line,f.column]);
  const old=new Set(baseline.findings.map(key)); const now=new Set(current.findings.map(key));
  return {added:current.findings.filter(f=>!old.has(key(f))),removed:baseline.findings.filter(f=>!now.has(key(f)))};
}

export function dashboardReport(report) {
  const esc = v => String(v ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
  const groups = Object.entries(report.findings.reduce((a,f)=>{a[f.status]=(a[f.status]??0)+1;return a;},Object.create(null)));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>pqready local inventory</title><style>body{font:16px system-ui;color:#e7edf4;background:#111923;margin:0;padding:2rem}main{max-width:1100px;margin:auto}h1{font-size:2.5rem}p{color:#b5c3d4}section{display:flex;gap:1rem;flex-wrap:wrap}article,details{background:#202e3d;border:1px solid #385069;border-radius:.65rem;padding:1rem}article strong{display:block;font-size:1.7rem}table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}td,th{text-align:left;border-bottom:1px solid #385069;padding:.7rem;overflow-wrap:anywhere}th{color:#b5c3d4}summary{cursor:pointer}.scroll{overflow-x:auto}pre{white-space:pre-wrap;font-size:.8rem}</style></head><body><main><h1>pqready <small>local inventory</small></h1><p>Cryptographic indicators, not a readiness certification. No source or report data leaves this page.</p><section><article>Files scanned<strong>${esc(report.filesScanned)}</strong></article><article>Findings<strong>${report.findings.length}</strong></article><article>Errors<strong>${report.errors?.length??0}</strong></article>${groups.map(([k,v])=>`<article>${esc(k)}<strong>${v}</strong></article>`).join('')}</section><h2>Findings</h2><div class="scroll"><table><thead><tr><th>Algorithm</th><th>Classification</th><th>Confidence</th><th>Location</th></tr></thead><tbody>${report.findings.map(f=>`<tr><td>${esc(f.algorithm)}</td><td>${esc(f.status)}</td><td>${esc(f.confidence)}</td><td>${esc(f.file)}:${esc(f.line)}:${esc(f.column)}</td></tr>`).join('')}</tbody></table></div><details><summary>Raw report</summary><pre>${esc(JSON.stringify(report,null,2))}</pre></details></main></body></html>`;
}
