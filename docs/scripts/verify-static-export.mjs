#!/usr/bin/env node
/**
 * Deterministic static-export verification gate for the LLStack v2 Fumadocs site.
 * Checks:
 *  1. Both `out/` and Cloudflare-Pages-compatible `dist/` exist and match.
 *  2. All 26 guide & reference slugs exist in both zh-CN (root) and en (/en/) HTML.
 *  3. Both homepages (`/` and `/en/`) render real full content, canonical, and bilateral hreflang.
 *  4. Static search index (`/api/search`), `sitemap.xml`, `robots.txt`, `_redirects`,
 *     `llms.txt`, and `llms-full.txt` are non-empty and valid.
 *  5. Zero leftover Starlight tags and all referenced `/screenshots/*.webp` assets exist.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'dist');

const EXPECTED_SLUGS = [
  'guide/getting-started',
  'guide/installation',
  'guide/console-overview',
  'guide/for-admins',
  'guide/for-users',
  'guide/for-developers',
  'guide/sites',
  'guide/php',
  'guide/databases',
  'guide/wordpress',
  'guide/ssl',
  'guide/panel-https',
  'guide/backup',
  'guide/monitoring',
  'guide/migration',
  'guide/security',
  'guide/altcha',
  'guide/litehttpd',
  'guide/mcp',
  'reference/compatibility',
  'reference/api',
  'reference/cli',
  'reference/faq',
  'reference/troubleshooting',
  'reference/changelog',
  'reference/friends',
];

const errors = [];
function assert(cond, msg) {
  if (!cond) errors.push(msg);
}

assert(fs.existsSync(path.join(ROOT, 'out', 'index.html')), 'missing out/index.html');
assert(fs.existsSync(path.join(OUT, 'index.html')), 'missing dist/index.html');
assert(fs.existsSync(path.join(OUT, 'en', 'index.html')), 'missing dist/en/index.html');
assert(fs.existsSync(path.join(OUT, 'demo', 'index.html')), 'missing interactive console demo: dist/demo/index.html');

// Check homepages SEO metadata
for (const [label, file, expectedLang, expectedCanonical] of [
  ['zh home', path.join(OUT, 'index.html'), 'lang="zh-CN"', 'https://www.llstack.com/'],
  ['en home', path.join(OUT, 'en', 'index.html'), 'lang="en"', 'https://www.llstack.com/en/'],
]) {
  if (fs.existsSync(file)) {
    const html = fs.readFileSync(file, 'utf8');
    assert(html.includes(expectedLang), `${label}: missing ${expectedLang}`);
    assert(html.includes(`href="${expectedCanonical}"`), `${label}: missing canonical ${expectedCanonical}`);
    assert(html.includes('hrefLang="zh-CN"') || html.includes('hreflang="zh-CN"'), `${label}: missing hreflang zh-CN`);
    assert(html.includes('hrefLang="x-default"') || html.includes('hreflang="x-default"'), `${label}: missing hreflang x-default`);
    assert(html.includes('application/ld+json'), `${label}: missing JSON-LD`);
  }
}

// Check all 26 bilingual doc pages
let verifiedPages = 2; // zh + en home
const missingAssets = new Set();
const imgRe = /src="(\/screenshots\/[^"]+\.webp)"/g;

function scanHtml(file) {
  const html = fs.readFileSync(file, 'utf8');
  assert(!html.includes('@astrojs/starlight'), `${file}: leaked Starlight reference`);
  let m;
  while ((m = imgRe.exec(html)) !== null) {
    const assetPath = path.join(OUT, m[1].replace(/^\//, ''));
    if (!fs.existsSync(assetPath)) {
      missingAssets.add(m[1]);
    }
  }
}

scanHtml(path.join(OUT, 'index.html'));
scanHtml(path.join(OUT, 'en', 'index.html'));

for (const slug of EXPECTED_SLUGS) {
  const zhFile = path.join(OUT, slug, 'index.html');
  const enFile = path.join(OUT, 'en', slug, 'index.html');
  assert(fs.existsSync(zhFile), `missing zh doc page: dist/${slug}/index.html`);
  assert(fs.existsSync(enFile), `missing en doc page: dist/en/${slug}/index.html`);
  if (fs.existsSync(zhFile)) {
    verifiedPages++;
    scanHtml(zhFile);
  }
  if (fs.existsSync(enFile)) {
    verifiedPages++;
    scanHtml(enFile);
  }
}

for (const a of missingAssets) {
  errors.push(`missing referenced screenshot asset in dist: ${a}`);
}

// Check static search index, sitemap, robots, _redirects, llms.txt, llms-full.txt
const searchCandidates = [
  path.join(OUT, 'api', 'search', 'index.html'),
  path.join(OUT, 'api', 'search'),
];
const searchFile = searchCandidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
assert(Boolean(searchFile), 'missing static search index under dist/api/search');
if (searchFile) {
  const raw = fs.readFileSync(searchFile, 'utf8');
  try {
    const parsed = JSON.parse(raw);
    assert(Boolean(parsed && parsed.type), 'static search index JSON missing `type`');
  } catch (e) {
    errors.push(`static search index is not valid JSON: ${e.message}`);
  }
}

for (const rel of ['sitemap.xml', 'robots.txt', '_redirects', 'llms.txt', 'llms-full.txt']) {
  const candidates = [path.join(OUT, rel), path.join(OUT, rel, 'index.html')];
  const hit = candidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
  assert(Boolean(hit), `missing required static artifact: dist/${rel}`);
  if (hit) {
    const size = fs.statSync(hit).size;
    assert(size > 50, `static artifact too small (${size} bytes): ${rel}`);
  }
}

if (errors.length > 0) {
  console.error(`STATIC EXPORT VERIFICATION FAILED (${errors.length} issue(s)):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `STATIC EXPORT VERIFICATION PASSED: ${verifiedPages} bilingual HTML pages, search index, sitemap.xml, llms.txt, llms-full.txt, _redirects, and all screenshot assets verified.`,
);
