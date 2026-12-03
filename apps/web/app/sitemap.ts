import type { MetadataRoute } from 'next';
export default function sitemap(): MetadataRoute.Sitemap {
  const base = `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL ?? 'pqready-kays-projects-5719c5cd.vercel.app'}`;
  return ['', '/docs', '/privacy', '/changelog'].map(path => ({ url: base + path }));
}
