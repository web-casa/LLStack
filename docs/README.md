# LLStack v2.0 Official Website & Documentation (Fumadocs)

Built with **Next.js 16 (App Router, `output: 'export'`) + Fumadocs 17 (`fumadocs-ui` Notebook & HomeLayout + `fumadocs-mdx/macro`) + Tailwind CSS v4**.

## Commands

```bash
npm install
npm run dev       # Local development server (http://localhost:3000)
npm run typecheck # TypeScript strict check
npm run build     # Static export to out/ and mirrored to dist/ (Cloudflare Pages compatible)
npm run verify    # Verify all 54 bilingual HTML pages, search index, sitemap, llms.txt & screenshots
```

## Structure

- `content/docs/guide/` & `content/docs/reference/`: Bilingual MDX content (`*.mdx` for Simplified Chinese at `/`, `*.en.mdx` for English at `/en/`).
- `public/screenshots/{zh,en}/`: 45 bilingual light/dark real-OS console captures.
- `public/_redirects`: Preserved legacy 301 SEO redirects for Cloudflare Pages.
- `src/app/api/search/route.ts`: Static full-text search index (`staticGET`).
- `src/app/llms.txt/` & `src/app/llms-full.txt/`: AI-ready Markdown documentation endpoints.
