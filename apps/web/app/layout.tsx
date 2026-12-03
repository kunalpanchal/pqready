import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import './globals.css';
import { Shell } from './shell.jsx';

export const metadata: Metadata = {
  metadataBase: new URL(`https://${process.env.VERCEL_PROJECT_PRODUCTION_URL ?? 'pqready-kays-projects-5719c5cd.vercel.app'}`),
  title: {default:'pqready — Cryptography will change.', template:'%s · pqready'},
  description: 'Open-source cryptographic discovery, dependency inventory and practical post-quantum migration planning.',
  applicationName:'pqready',
  openGraph:{type:'website',title:'pqready — Know your cryptography.',description:'A local-first toolkit for cryptographic discovery and post-quantum migration planning.'},
  robots:{index:true,follow:true}
};

export default function RootLayout({children}: {children: ReactNode}) {
  return <html lang="en" data-theme="dark" suppressHydrationWarning><body><a className="skip" href="#main">Skip to content</a><Shell>{children}</Shell></body></html>;
}
