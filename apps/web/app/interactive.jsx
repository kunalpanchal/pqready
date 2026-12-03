'use client';

import { useMemo, useRef, useState } from 'react';
import { getAdvisories } from '../../../src/advisories.mjs';
import { StatusPill,SectionHeading } from '../../../packages/ui/index.jsx';
import { MAX_REPORT_BYTES,parseReport,summarize,filterFindings,paginate,statusLabel,sampleReport } from '../../../packages/ui/report.mjs';

export function CopyButton({target}) {
  const [label,setLabel] = useState('Copy');
  async function copy() {
    const content = document.getElementById(target);
    if (!content) return;
    try {
      await navigator.clipboard.writeText(content.textContent);
      setLabel('Copied!');
    } catch {
      const range = document.createRange();range.selectNodeContents(content);
      const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);
      setLabel('Selected');
    }
  }
  return <button type="button" className="copy" onClick={copy}>{label}</button>;
}

export function ReportViewer() {
  const [report,setReport]=useState(sampleReport);
  const [name,setName]=useState('Illustrative sample');
  const [sample,setSample]=useState(true);
  const [query,setQuery]=useState('');
  const [status,setStatus]=useState('');
  const [page,setPage]=useState(1);
  const [notice,setNotice]=useState('Sample report loaded. Open your own scan JSON to review real findings.');
  const [error,setError]=useState(false);
  const generation=useRef(0), fileInput=useRef(null);
  const counts=useMemo(()=>summarize(report),[report]);
  const matches=useMemo(()=>filterFindings(report.findings,query,status),[report,query,status]);
  const current=paginate(matches,page);
  function resetFilters(){setQuery('');setStatus('');setPage(1);}
  function loadSample(){
    generation.current++;if(fileInput.current)fileInput.current.value='';
    setReport(sampleReport);setName('Illustrative sample');setSample(true);setNotice('Sample report loaded. Open your own scan JSON to review real findings.');setError(false);resetFilters();
  }
  async function loadFile(event){
    const input=event.currentTarget,file=input.files[0];
    if(!file)return;
    const currentGeneration=++generation.current;input.value='';
    try {
      if(file.size>MAX_REPORT_BYTES) throw new Error('Report exceeds the 10 MiB limit.');
      const candidate=parseReport(await file.text());
      if(currentGeneration!==generation.current)return;
      setReport(candidate);setName(file.name);setSample(false);resetFilters();setError(false);
      setNotice(candidate.errors===0?'Report loaded. Indicators require manual verification.':candidate.errors===null?'Report loaded. Scan error count is unknown; review original scan output.':'Report loaded with '+candidate.errors+' scan errors. Review errors before drawing conclusions.');
    }catch(err){
      if(currentGeneration===generation.current){setNotice(err.message+' The previous report remains visible.');setError(true);}
    }
  }
  return <section className="section container" id="viewer">
    <SectionHeading eyebrow="LOCAL REPORT VIEWER" title={<>Turn evidence<br/>into a real inventory.</>} description="Explore the sample or open a JSON scan report or CycloneDX inventory. Your file is parsed locally in this browser. Nothing is uploaded or stored."/>
    <div className="viewer"><div className="viewer-toolbar"><div><p className="eyebrow light">REPORT</p><h3>{name}</h3><small>{sample?'Synthetic data · Not a real scan':'Local JSON file · Nothing uploaded'}</small></div>
      <div className="viewer-actions"><button className="button subtle" type="button" onClick={loadSample}>Load sample</button><label className="button dark" htmlFor="report-file">Open JSON / CBOM <span aria-hidden="true">↑</span></label><input ref={fileInput} id="report-file" type="file" accept=".json,application/json" className="visually-hidden" onChange={loadFile}/></div></div>
      <p className={'notice'+(error?' error':'')} role="status" aria-live="polite">{notice}</p>
      <div className="metrics" aria-label="Report statistics">{[['Total indicators','total'],['Migration candidates','migration'],['PQC indicators','pqc'],['Files scanned','files']].map(([label,key])=><div key={key}><span>{label}</span><strong>{counts[key]===null?'—':counts[key].toString()}</strong></div>)}</div>
      <div className="filters"><div><label htmlFor="report-search">Search findings</label><input id="report-search" type="search" placeholder="Algorithm, file or family" value={query} onChange={e=>{setQuery(e.target.value);setPage(1);}}/></div><div><label htmlFor="report-status">Status</label><select id="report-status" value={status} onChange={e=>{setStatus(e.target.value);setPage(1);}}><option value="">All statuses</option><option value="migration-candidate">Migration candidates</option><option value="pqc-indicator">PQC indicators</option><option value="review-context">Review context</option><option value="weak-crypto">Weak cryptography</option><option value="unknown">Unknown</option></select></div></div>
      <div className="table-scroll" tabIndex="0" aria-label="Scrollable findings table"><table><thead><tr><th scope="col">Algorithm / confidence</th><th scope="col">Location</th><th scope="col">Status</th></tr></thead><tbody>
        {current.items.map((item,i)=><tr key={i}><td><strong>{item.algorithm}</strong><small>{item.family} · {item.confidence}</small></td><td>{item.file}{item.line!==null?':'+item.line:''}{item.column!==null?':'+item.column:''}</td><td><StatusPill status={item.status}>{statusLabel(item.status)}</StatusPill></td></tr>)}
        {!current.items.length&&<tr><td colSpan="3">No matching indicators. Try a different search or status.</td></tr>}
      </tbody></table></div>
      <div className="pagination"><p aria-live="polite">{matches.length} matching indicators · page {current.page} of {current.totalPages}</p><div><button className="button subtle" disabled={current.page===1} onClick={()=>setPage(current.page-1)}>Previous</button><button className="button subtle" disabled={current.page===current.totalPages} onClick={()=>setPage(current.page+1)}>Next</button></div></div>
      <noscript><p>JavaScript is required for the interactive report viewer.</p></noscript>
    </div>
  </section>;
}

const algorithms=getAdvisories();
export function Explorer(){
  const [filter,setFilter]=useState('');
  const [text,setText]=useState('');
  const results=algorithms.filter(a=>(!filter||a.status===filter)&&[a.id,a.title,a.purpose,a.summary,a.recommendation,...a.algorithms].join(' ').toLowerCase().includes(text.toLowerCase().trim()));
  return <section className="section explorer" id="explorer"><div className="container">
    <SectionHeading eyebrow="ALGORITHM & ADVISORY EXPLORER" title="Interpret your findings." description="An educational quick reference for common algorithm families. General migration guidance, not a live vulnerability feed or an exhaustive standards catalog."/>
    <div className="viewer"><div className="filters"><div><label htmlFor="algorithm-search">Search algorithms</label><input id="algorithm-search" type="search" placeholder="e.g. ML-KEM" value={text} onChange={e=>setText(e.target.value)}/></div><div><label htmlFor="algorithm-status">Review status</label><select id="algorithm-status" value={filter} onChange={e=>setFilter(e.target.value)}><option value="">All statuses</option>{['migration-candidate','pqc-indicator','review-context','weak-crypto'].map(s=><option key={s} value={s}>{statusLabel(s)}</option>)}</select></div></div>
    <div className="table-scroll" tabIndex="0"><table><thead><tr><th scope="col">Algorithm</th><th scope="col">Review guidance</th><th scope="col">Reference</th></tr></thead><tbody>{results.map(a=><tr key={a.id}><td><small>{a.id}</small><strong>{a.title}</strong><small>{a.algorithms.join(", ")}</small><StatusPill status={a.status}>{statusLabel(a.status)}</StatusPill></td><td>{a.summary}<p className="advisory-recommendation">{a.recommendation}</p></td><td>{a.references.map(r=><p key={r.url} className="advisory-reference"><a href={r.url} className="inline-link">{r.title} ↗</a>{r.publicationDate&&<small>{r.publicationDate}</small>}</p>)}</td></tr>)}{!results.length&&<tr><td colSpan="3">No matching algorithms.</td></tr>}</tbody></table></div></div>
  </div></section>;
}

export function TLSChecker(){
  const [hostname,setHostname]=useState('');
  const [authorized,setAuthorized]=useState(false);
  const [state,setState]=useState({type:'idle'});
  async function submit(event){
    event.preventDefault();if(!authorized||!hostname.trim()||state.type==='pending')return;
    setState({type:'pending'});
    try{
      const response=await fetch('/api/tls',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hostname:hostname.trim()}),signal:AbortSignal.timeout(15000)});
      const payload=await response.json();
      if(!response.ok||!payload.ok){setState({type:'error',message:typeof payload.error==='string'?payload.error:'TLS check could not complete.'});return;}
      setState({type:'result',result:payload.result});
    }catch{setState({type:'error',message:'The public TLS check is unavailable or timed out. You can still use the local CLI.'});}
  }
  return <section className="section container" id="tls"><SectionHeading eyebrow="PUBLIC TLS CHECKER" title="Observe a TLS connection." description="Inspect one public HTTPS endpoint (port 443). The result is an authenticated handshake observation from this server and does not establish complete support for any cryptographic algorithm."/>
    <div className="checker viewer"><form onSubmit={submit}><label htmlFor="hostname">Public hostname</label><div className="checker-field"><input id="hostname" value={hostname} onChange={e=>setHostname(e.target.value)} placeholder="example.com" required maxLength={253} disabled={state.type==='pending'}/><button className="button dark" disabled={!authorized||!hostname.trim()||state.type==='pending'}>{state.type==='pending'?'Checking…':'Check TLS →'}</button></div><label className="consent"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)}/> I have permission to probe this endpoint.</label><p className="fine">The hostname is sent to our server for this check. <a href="/privacy" className="inline-link">Privacy details</a>.</p></form>
    {state.type==='error'&&<p className="notice error" role="alert">{state.message} Try <code>pqready tls &lt;hostname&gt;</code> locally.</p>}
    {state.type==='result'&&<div className="checker-result" role="status"><h3>Observed handshake data</h3><p className="fine">One verified connection. Server-wide support and whole-site readiness are not established.</p><dl className="tls-details">{[['TLS version',state.result.protocol],['Observed key exchange',state.result.ephemeralKey?.name],['Key exchange classification',state.result.pqcStatus],['Certificate signature',state.result.certificate?.signatureAlgorithm],['Certificate public key',state.result.certificate?.publicKeyType],['Certificate expiration',state.result.certificate?.validTo],['Supported TLS versions','Not enumerated'],['Supported groups','Not enumerated']].map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value??'Unknown / unsupported'}</dd></div>)}</dl><h3>Review recommendations</h3><ul>{(state.result.recommendations??[]).map(item=><li key={item}>{item}</li>)}</ul><details><summary>View raw handshake evidence</summary><pre>{JSON.stringify(state.result,null,2)}</pre></details></div>}
    {state.type==='pending'&&<p className="notice" role="status">Attempting an authorized TLS connection…</p>}
    </div>
  </section>;
}
