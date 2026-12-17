#!/usr/bin/env node
/**
 * Deterministic static-export verification gate for the LLStack v2 Fumadocs site.
 * Checks:
 *  1. Both `out/` and Cloudflare-Pages-compatible `dist/` exist with identical file sets & sizes.
 *  2. All MDX pages under `content/docs` exist in both zh-CN (root) and en (/en/) HTML.
 *  3. Homepages and ALL inner doc pages render valid canonical, bilateral hreflang, and parseable JSON-LD.
 *  4. Static search index (`/api/search`), `sitemap.xml`, `robots.txt`, `_redirects`,
 *     `llms.txt`, `llms-full.txt`, and interactive `/demo/` assets are valid and complete.
 *  5. Zero leftover Starlight tags and all referenced `/screenshots/*.webp` assets exist.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const OUT_ORIG = path.join(ROOT, 'out');
const OUT = path.join(ROOT, 'dist');
const CONTENT_DIR = path.join(ROOT, 'content', 'docs');

const errors = [];
function assert(cond, msg) {
  if (!cond) errors.push(msg);
}

// 1. Verify out/ and dist/ match recursively (file list & byte sizes)
function walkFiles(baseDir, curDir = baseDir, map = new Map()) {
  if (!fs.existsSync(curDir)) return map;
  for (const entry of fs.readdirSync(curDir, { withFileTypes: true })) {
    const full = path.join(curDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(baseDir, full, map);
    } else if (entry.isFile()) {
      map.set(path.relative(baseDir, full), fs.statSync(full).size);
    }
  }
  return map;
}

const outFiles = walkFiles(OUT_ORIG);
const distFiles = walkFiles(OUT);
assert(outFiles.size > 0, 'out/ directory is empty or missing');
assert(distFiles.size > 0, 'dist/ directory is empty or missing');
if (outFiles.size !== distFiles.size) {
  errors.push(`out/ (${outFiles.size} files) and dist/ (${distFiles.size} files) file counts differ`);
} else {
  for (const [rel, size] of outFiles.entries()) {
    if (!distFiles.has(rel)) {
      errors.push(`dist/ missing file present in out/: ${rel}`);
      break;
    }
    if (distFiles.get(rel) !== size) {
      errors.push(`size mismatch between out/ and dist/ for ${rel}`);
      break;
    }
  }
}

assert(fs.existsSync(path.join(OUT, 'index.html')), 'missing dist/index.html');
assert(fs.existsSync(path.join(OUT, 'en', 'index.html')), 'missing dist/en/index.html');
assert(fs.existsSync(path.join(OUT, 'og-image-zh.png')), 'missing dist/og-image-zh.png');
assert(fs.existsSync(path.join(OUT, 'og-image-en.png')), 'missing dist/og-image-en.png');
assert(fs.existsSync(path.join(OUT, 'favicon.ico')), 'missing dist/favicon.ico');
assert(fs.existsSync(path.join(OUT, 'apple-touch-icon.png')), 'missing dist/apple-touch-icon.png');
assert(fs.existsSync(path.join(OUT, 'demo', 'index.html')), 'missing interactive console demo: dist/demo/index.html');
if (fs.existsSync(path.join(OUT, 'demo', 'index.html'))) {
  const demoHtml = fs.readFileSync(path.join(OUT, 'demo', 'index.html'), 'utf8');
  assert(
    demoHtml.includes('name="robots" content="noindex, nofollow"'),
    'dist/demo/index.html missing robots noindex, nofollow meta tag',
  );
}
const demoAssetsDir = path.join(OUT, 'demo', 'assets');
assert(
  fs.existsSync(demoAssetsDir) && fs.readdirSync(demoAssetsDir).some((f) => f.endsWith('.js')),
  'missing JS bundle under dist/demo/assets/',
);

// 2. Dynamically derive all bilingual doc slugs from content/docs/**/*.mdx
const zhSlugs = new Set();
const enSlugs = new Set();
function collectMdx(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectMdx(full);
    } else if (entry.isFile() && entry.name.endsWith('.mdx')) {
      const rel = path.relative(CONTENT_DIR, full).replace(/\\/g, '/');
      if (rel.endsWith('.en.mdx')) {
        enSlugs.add(rel.slice(0, -'.en.mdx'.length));
      } else {
        zhSlugs.add(rel.slice(0, -'.mdx'.length));
      }
    }
  }
}
collectMdx(CONTENT_DIR);
assert(zhSlugs.size >= 26, `expected >= 26 zh MDX docs, found ${zhSlugs.size}`);
assert(enSlugs.size === zhSlugs.size, `zh (${zhSlugs.size}) and en (${enSlugs.size}) MDX counts diverge`);
for (const s of zhSlugs) {
  assert(enSlugs.has(s), `missing English MDX translation for slug: ${s}`);
}

const missingAssets = new Set();
const imgRe = /src="(\/screenshots\/[^"]+\.webp)"/g;
const jsonLdRe = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g;

function verifyHtmlPage(label, file, expectedLang, expectedCanonical, expectedTypes = []) {
  if (!fs.existsSync(file)) {
    errors.push(`missing HTML page: ${label} (${path.relative(ROOT, file)})`);
    return false;
  }
  const html = fs.readFileSync(file, 'utf8');
  assert(!html.includes('@astrojs/starlight'), `${label}: leaked Starlight reference`);
  assert(html.includes(expectedLang), `${label}: missing ${expectedLang}`);
  assert(html.includes(`href="${expectedCanonical}"`), `${label}: missing canonical ${expectedCanonical}`);
  assert(
    html.includes('hrefLang="zh-CN"') || html.includes('hreflang="zh-CN"'),
    `${label}: missing hreflang zh-CN`,
  );
  assert(
    html.includes('hrefLang="x-default"') || html.includes('hreflang="x-default"'),
    `${label}: missing hreflang x-default`,
  );
  assert(
    html.includes('content="summary_large_image"'),
    `${label}: missing twitter:card summary_large_image`,
  );
  const expectedOgImg = expectedLang === 'lang="en"'
    ? 'https://www.llstack.com/og-image-en.png'
    : 'https://www.llstack.com/og-image-zh.png';
  assert(
    html.includes(`content="${expectedOgImg}"`),
    `${label}: missing PNG og:image ${expectedOgImg}`,
  );
  assert(
    !html.includes('og-image.svg'),
    `${label}: still referencing SVG og-image.svg instead of PNG`,
  );
  assert(
    !/href="https?:\/\/llstack\.com(?:\/|")/.test(html),
    `${label}: contains non-canonical apex link to llstack.com instead of www.llstack.com`,
  );

  // Verify JSON-LD parses cleanly and contains expected schema types
  let jsonLdCount = 0;
  const foundTypes = new Set();
  jsonLdRe.lastIndex = 0;
  let jm;
  while ((jm = jsonLdRe.exec(html)) !== null) {
    jsonLdCount++;
    try {
      const obj = JSON.parse(jm[1]);
      assert(Boolean(obj && obj['@context']), `${label}: JSON-LD missing @context`);
      if (Array.isArray(obj['@graph'])) {
        for (const node of obj['@graph']) {
          if (node && node['@type']) foundTypes.add(node['@type']);
        }
      } else if (obj['@type']) {
        foundTypes.add(obj['@type']);
      }
    } catch (e) {
      errors.push(`${label}: invalid JSON-LD (${e.message})`);
    }
  }
  assert(jsonLdCount > 0, `${label}: missing application/ld+json script`);
  for (const t of expectedTypes) {
    assert(foundTypes.has(t), `${label}: JSON-LD missing required @type "${t}"`);
  }

  // Verify referenced screenshots exist in dist/
  imgRe.lastIndex = 0;
  let m;
  while ((m = imgRe.exec(html)) !== null) {
    const assetPath = path.join(OUT, m[1].replace(/^\//, ''));
    if (!fs.existsSync(assetPath)) {
      missingAssets.add(m[1]);
    }
  }
  return true;
}

let verifiedPages = 0;
if (
  verifyHtmlPage(
    'zh home',
    path.join(OUT, 'index.html'),
    'lang="zh-CN"',
    'https://www.llstack.com/',
    ['Organization', 'WebSite', 'SoftwareApplication'],
  )
) {
  verifiedPages++;
}
if (
  verifyHtmlPage(
    'en home',
    path.join(OUT, 'en', 'index.html'),
    'lang="en"',
    'https://www.llstack.com/en/',
    ['Organization', 'WebSite', 'SoftwareApplication'],
  )
) {
  verifiedPages++;
}

for (const slug of Array.from(zhSlugs).sort()) {
  const docTypes =
    slug === 'reference/faq' ? ['TechArticle', 'BreadcrumbList', 'FAQPage'] : ['TechArticle', 'BreadcrumbList'];
  if (
    verifyHtmlPage(
      `zh/${slug}`,
      path.join(OUT, slug, 'index.html'),
      'lang="zh-CN"',
      `https://www.llstack.com/${slug}/`,
      docTypes,
    )
  ) {
    verifiedPages++;
  }
  if (
    verifyHtmlPage(
      `en/${slug}`,
      path.join(OUT, 'en', slug, 'index.html'),
      'lang="en"',
      `https://www.llstack.com/en/${slug}/`,
      docTypes,
    )
  ) {
    verifiedPages++;
  }
}

for (const a of missingAssets) {
  errors.push(`missing referenced screenshot asset in dist: ${a}`);
}

// 3. Validate static search index JSON
const searchCandidates = [
  path.join(OUT, 'api', 'search', 'index.html'),
  path.join(OUT, 'api', 'search'),
];
const searchFile = searchCandidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
assert(Boolean(searchFile), 'missing static search index under dist/api/search');
if (searchFile) {
  try {
    const parsed = JSON.parse(fs.readFileSync(searchFile, 'utf8'));
    assert(Boolean(parsed && parsed.type), 'static search index JSON missing `type`');
  } catch (e) {
    errors.push(`static search index is not valid JSON: ${e.message}`);
  }
}

// 4. Semantic validation for sitemap.xml, robots.txt, _redirects, llms.txt, llms-full.txt
function findArtifact(rel) {
  return [path.join(OUT, rel), path.join(OUT, rel, 'index.html')].find(
    (p) => fs.existsSync(p) && fs.statSync(p).isFile(),
  );
}

const sitemapFile = findArtifact('sitemap.xml');
assert(Boolean(sitemapFile), 'missing dist/sitemap.xml');
if (sitemapFile) {
  const xml = fs.readFileSync(sitemapFile, 'utf8');
  assert(xml.includes('<urlset') && xml.includes('</urlset>'), 'sitemap.xml missing <urlset> envelope');
  assert(xml.includes('<loc>https://www.llstack.com/</loc>'), 'sitemap.xml missing zh home URL');
  assert(xml.includes('<loc>https://www.llstack.com/en/</loc>'), 'sitemap.xml missing en home URL');
  for (const slug of zhSlugs) {
    assert(xml.includes(`<loc>https://www.llstack.com/${slug}/</loc>`), `sitemap.xml missing zh/${slug}`);
    assert(xml.includes(`<loc>https://www.llstack.com/en/${slug}/</loc>`), `sitemap.xml missing en/${slug}`);
  }
}

const robotsFile = findArtifact('robots.txt');
assert(Boolean(robotsFile), 'missing dist/robots.txt');
if (robotsFile) {
  const txt = fs.readFileSync(robotsFile, 'utf8');
  assert(txt.includes('Sitemap: https://www.llstack.com/sitemap.xml'), 'robots.txt missing Sitemap directive');
  assert(txt.includes('Disallow: /demo/'), 'robots.txt missing Disallow: /demo/');
  assert(txt.includes('Disallow: /api/'), 'robots.txt missing Disallow: /api/');
}

const headersFile = findArtifact('_headers');
assert(Boolean(headersFile), 'missing dist/_headers');
if (headersFile) {
  const txt = fs.readFileSync(headersFile, 'utf8');
  assert(txt.includes('X-Robots-Tag: noindex, nofollow'), '_headers missing X-Robots-Tag noindex for /demo & /api');
  assert(txt.includes("frame-ancestors 'self'"), "_headers missing same-origin frame-ancestors 'self' for /demo");
  assert(txt.includes('Strict-Transport-Security'), '_headers missing Strict-Transport-Security');
}

const redirectsFile = findArtifact('_redirects');
assert(Boolean(redirectsFile), 'missing dist/_redirects');
let redirectSummary = '0 rules';
if (redirectsFile) {
  const txt = fs.readFileSync(redirectsFile, 'utf8');
  for (const required of ['/sitemap-index.xml', '/sitemap-0.xml', '/docs/*', '/zh/Introduction/*', '/lsws/litespeed/*', '/vhost/https']) {
    assert(txt.includes(required), `_redirects missing required legacy rule: ${required}`);
  }
  let staticCount = 0;
  let dynamicCount = 0;
  let seenDynamic = false;
  const splatPrefixes = [];
  for (const rawLine of txt.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3) {
      errors.push(`_redirects malformed rule: ${line}`);
      continue;
    }
    const [src, dst, code] = parts;
    assert(code === '301', `_redirects expected 301 status for ${src}, got ${code}`);
    const isWildcard = src.includes('*') || src.includes(':');
    if (isWildcard) {
      seenDynamic = true;
      dynamicCount++;
      if (src.endsWith('/*')) {
        splatPrefixes.push(src.slice(0, -1)); // keep trailing slash e.g. "/zh/"
      }
    } else if (seenDynamic) {
      // Cloudflare counts any rule placed after the first dynamic rule toward the 100-rule dynamic limit.
      errors.push(`_redirects static rule placed after a dynamic rule (move above wildcards): ${src}`);
      dynamicCount++;
    } else {
      staticCount++;
    }
    if (!dst.includes(':splat') && !dst.startsWith('http://') && !dst.startsWith('https://')) {
      const rel = dst.replace(/^\//, '');
      const exists =
        dst === '/'
          ? fs.existsSync(path.join(OUT, 'index.html'))
          : fs.existsSync(path.join(OUT, rel)) || fs.existsSync(path.join(OUT, rel, 'index.html'));
      assert(exists, `_redirects broken 301 destination (404 in dist): ${src} -> ${dst}`);
    }
  }
  for (const a of splatPrefixes) {
    for (const b of splatPrefixes) {
      if (a !== b && b.startsWith(a)) {
        errors.push(`_redirects parent splat "${a}*" shadows child splat "${b}*" under Cloudflare BTreeMap sorting`);
      }
    }
  }
  assert(staticCount <= 2000, `_redirects static rule count (${staticCount}) exceeds CF Pages 2000 limit`);
  assert(dynamicCount <= 100, `_redirects dynamic rule count (${dynamicCount}) exceeds CF Pages 100 limit`);
  redirectSummary = `${staticCount} static + ${dynamicCount} dynamic (all destinations verified)`;
}

const llmsFile = findArtifact('llms.txt');
assert(Boolean(llmsFile), 'missing dist/llms.txt');
if (llmsFile) {
  const txt = fs.readFileSync(llmsFile, 'utf8');
  assert(txt.includes('https://www.llstack.com/llms-full.txt'), 'llms.txt missing llms-full.txt pointer');
  for (const slug of zhSlugs) {
    assert(txt.includes(`https://www.llstack.com/${slug}/`), `llms.txt missing zh/${slug}`);
    assert(txt.includes(`https://www.llstack.com/en/${slug}/`), `llms.txt missing en/${slug}`);
  }
}

const llmsFullFile = findArtifact('llms-full.txt');
assert(Boolean(llmsFullFile), 'missing dist/llms-full.txt');
if (llmsFullFile) {
  const size = fs.statSync(llmsFullFile).size;
  assert(size > 50_000, `llms-full.txt unexpectedly small (${size} bytes)`);
}

if (errors.length > 0) {
  console.error(`STATIC EXPORT VERIFICATION FAILED (${errors.length} issue(s)):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `STATIC EXPORT VERIFICATION PASSED: ${verifiedPages} bilingual HTML pages (SEO + PNG OG + Twitter + JSON-LD @graph), matching out/dist (${distFiles.size} files), /demo/ noindex SPA, search index, sitemap.xml, robots.txt, _headers, _redirects (${redirectSummary}), llms.txt, llms-full.txt, and all screenshot assets verified.`,
);
