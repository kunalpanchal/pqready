import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import './globals.css';

export const metadata: Metadata = {
  metadataBase: new URL(`https://${process.env.VERCEL_PROJECT_PRODUCTION_URL ?? 'pqready-kays-projects-5719c5cd.vercel.app'}`),
  title: {default:'pqready — Cryptography will change.', template:'%s · pqready'},
  description: 'Open-source cryptographic discovery, dependency inventory and practical post-quantum migration planning.',
  applicationName:'pqready',
  openGraph:{type:'website',title:'pqready — Know your cryptography.',description:'A local-first toolkit for cryptographic discovery and post-quantum migration planning.'},
  robots:{index:true,follow:true}
};

export default function RootLayout({children}: {children: ReactNode}) {
  return <html lang="en"><body><a className="skip" href="#main">Skip to content</a>
    <header className="site-header"><div className="container nav"><a href="/" className="brand" aria-label="pqready home"><svg viewBox="0 0 32 32" width="32" height="32" aria-hidden="true"><path d="M3 16 16 3l13 13-13 13L3 16Z" fill="none" stroke="currentColor" strokeWidth="2.4"/><path d="M9 16h14M16 9v14" stroke="currentColor" strokeWidth="2.4"/></svg><span>pq<span className="brand-accent">ready</span></span></a>
    <nav aria-label="Main navigation"><a href="/#tools">Toolkit</a><a href="/docs">Docs</a><a href="/#viewer">Report viewer</a><a href="/#tls">TLS checker</a></nav>
    <a className="nav-github" href="https://github.com/kunalpanchal/pqready">GitHub <span aria-hidden="true">↗</span></a></div></header>
    {children}
    <footer className="container footer"><div><a href="/" className="brand"><span>pq<span className="brand-accent">ready</span></span></a><p>Open-source cryptographic discovery.</p></div><nav aria-label="Footer"><a href="/privacy">Privacy</a><a href="/changelog">Changelog</a><a href="https://github.com/kunalpanchal/pqready/blob/main/SECURITY.md">Security</a><a href="https://github.com/kunalpanchal/pqready/blob/main/CONTRIBUTING.md">Contribute</a></nav><p>Apache-2.0 license</p></footer>
  </body></html>;
}
