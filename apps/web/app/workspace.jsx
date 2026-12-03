'use client';
import {useEffect,useState} from 'react';
import {ReportViewer,TLSChecker,Explorer,CopyButton} from './interactive.jsx';

const panels=['tls','viewer','explorer','quickstart'];
const commands=[
 ['Discover cryptography','pqready scan . --json > report.json'],
 ['Inventory dependencies','pqready dependencies .'],
 ['Inspect SSH','pqready ssh example.com'],
 ['Export CycloneDX','pqready cbom . > cbom.json'],
 ['Plan migration','pqready plan .'],
 ['Enforce policy','pqready check . --policy policy.json'],
 ['Start MCP server','pqready mcp --root .'],
];
function CLI(){return <section id="quickstart" className="section container"><div className="section-head"><div><p className="eyebrow">Local environment</p><h1>CLI &amp; integrations</h1></div><p>Run discovery where your source lives. Requires Node.js 22+.</p></div><div className="viewer cli-panel"><h2>Install from source</h2><div className="codeblock"><pre id="install-code">{'git clone https://github.com/kunalpanchal/pqready.git\ncd pqready\nnpm ci --ignore-scripts\nnpm link'}</pre><CopyButton target="install-code"/></div><p className="fine">npm registry publication is pending account authorization.</p></div><div className="viewer cli-panel"><h2>Command reference</h2>{commands.map(([label,cmd],i)=><div className="command-row" key={cmd}><span>{label}</span><div className="codeblock"><pre id={'cmd-'+i}>{cmd}</pre><CopyButton target={'cmd-'+i}/></div></div>)}</div><a className="inline-link" href="/docs">Full documentation →</a></section>}
export function Workspace(){
 const [active,setActive]=useState('tls');
 useEffect(()=>{function update(){const h=window.location.hash.slice(1);if(panels.includes(h))setActive(h);else if(!h)setActive('tls');}update();window.addEventListener('hashchange',update);return()=>window.removeEventListener('hashchange',update)},[]);
 return <div className="workspace"><div hidden={active!=='tls'}><TLSChecker/></div><div hidden={active!=='viewer'}><ReportViewer/></div><div hidden={active!=='explorer'}><Explorer/></div><div hidden={active!=='quickstart'}><CLI/></div><footer className="workspace-footer"><span>Cryptography will change. Your codebase should be ready.</span><a href="/docs">Documentation ↗</a></footer></div>
}
