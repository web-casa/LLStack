/**
 * Cloudflare Workers Static Assets configuration for LLStack v2.0 docs & website.
 * Deploy via native Cloudflare CLI: `CLOUDFLARE_ACCOUNT_ID=... cf deploy dist`
 */
const config = {
  accountId: 'd21ea03ded5500cc6d6bb84f8f27b7d0',
  worker: {
    name: 'llstack-website',
    compatibilityDate: '2026-12-01',
    workersDev: false,
    previewUrls: false,
    domains: ['www.llstack.com'],
    assets: {
      htmlHandling: 'force-trailing-slash',
      notFoundHandling: '404-page',
    },
  },
} as const;

export default config;
