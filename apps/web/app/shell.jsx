'use client';
import {useEffect,useState} from 'react';
import {usePathname} from 'next/navigation';

const links=[
 {label:'TLS inspector',href:'/#tls',icon:'shield'},
 {label:'Report viewer',href:'/#viewer',icon:'file'},
 {label:'Algorithm registry',href:'/#explorer',icon:'layers'},
 {label:'CLI & integrations',href:'/#quickstart',icon:'terminal'},
];
function Glyph({name}) {
 const paths={shield:'M12 3 3 7v5c0 5 4 8 9 10 5-2 9-5 9-10V7l-9-4Zm-4 9 3 3 5-6',file:'M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6',layers:'m12 3 9 5-9 5-9-5 9-5ZM3 12l9 5 9-5M3 16l9 5 9-5',terminal:'M4 5h16v14H4zM7 9l3 3-3 3m5 0h5',book:'M4 5h7v14H4zm9 0h7v14h-7',external:'M7 17 17 7M8 7h9v9',sun:'M12 4v2m0 12v2M4 12h2m12 0h2M6 6l2 2m8 8 2 2M6 18l2-2m8-8 2-2M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8',moon:'M20 15A9 9 0 0 1 9 4 9 9 0 1 0 20 15'};
 return <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]||paths.file}/></svg>;
}
export function Shell({children}){
 const pathname=usePathname();
 const [hash,setHash]=useState('#tls');
 const [theme,setTheme]=useState('dark');
 useEffect(()=>{const update=()=>setHash(window.location.hash||'#tls');update();window.addEventListener('hashchange',update);return()=>window.removeEventListener('hashchange',update)},[pathname]);
 useEffect(()=>{try{const value=localStorage.getItem('pqready-theme');if(value==='light'||value==='dark'){setTheme(value);document.documentElement.dataset.theme=value;}}catch{}},[]);
 function toggle(){const next=theme==='dark'?'light':'dark';setTheme(next);document.documentElement.dataset.theme=next;try{localStorage.setItem('pqready-theme',next)}catch{}}
 const active=pathname==='/'?links.find(x=>x.href==='/'+hash)?.label||'TLS inspector':pathname==='/docs'?'Documentation':pathname==='/privacy'?'Privacy':'Changelog';
 return <div className="app-shell">
  <aside className="sidebar">
   <a className="brand" href="/" aria-label="pqready home"><svg viewBox="0 0 32 32" width="28" height="28" aria-hidden="true"><rect width="32" height="32" rx="7" fill="var(--accent-bg)"/><path d="M6 16 16 6l10 10-10 10L6 16ZM11 16h10m-5-5v10" fill="none" stroke="var(--accent)" strokeWidth="1.8"/></svg><span>pqready</span><span className="version">0.2.0</span></a>
   <div className="workspace-label">WORKSPACE</div>
   <nav aria-label="Main navigation" className="workspace-nav">{links.map(link=><a key={link.href} href={link.href} aria-current={pathname==='/'&&link.href==='/'+hash?'page':undefined}><Glyph name={link.icon}/><span>{link.label}</span></a>)}</nav>
   <div className="workspace-label secondary-label">RESOURCES</div>
   <nav className="workspace-nav" aria-label="Resources"><a href="/docs" aria-current={pathname==='/docs'?'page':undefined}><Glyph name="book"/>Docs</a><a href="/changelog" aria-current={pathname==='/changelog'?'page':undefined}><Glyph name="file"/>Changelog</a><a href="https://github.com/kunalpanchal/pqready"><Glyph name="external"/>GitHub</a></nav>
   <div className="sidebar-bottom"><div><span className="online-dot"/> Local-first toolkit</div><a href="/privacy">Privacy &amp; security</a><small>Apache-2.0 · Open source</small></div>
  </aside>
  <div className="app-body"><header className="topbar"><div className="breadcrumb"><span>pqready</span><span className="crumb-slash">/</span><strong>{active}</strong></div><div className="top-actions"><span className="local-badge"><span className="online-dot"/> No account required</span><button className="theme-toggle" type="button" aria-label={theme==='dark'?'Switch to light mode':'Switch to dark mode'} onClick={toggle}><Glyph name={theme==='dark'?'sun':'moon'}/><span>{theme==='dark'?'Light':'Dark'}</span></button></div></header>{children}</div>
 </div>;
}
