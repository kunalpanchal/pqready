export default function robots() {
  const host=process.env.VERCEL_PROJECT_PRODUCTION_URL ?? 'pqready-kays-projects-5719c5cd.vercel.app';
  return {rules:{userAgent:'*',allow:'/',disallow:'/api/'},sitemap:`https://${host}/sitemap.xml`};
}
