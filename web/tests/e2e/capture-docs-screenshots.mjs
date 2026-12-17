#!/usr/bin/env node
/**
 * LLStack Panel v2 — Bilingual Documentation Screenshot Studio
 *
 * Captures deterministic, leak-checked ZH + EN screenshots (39 Light pairs + 6 Dark core pairs = 90 WebP images)
 * from a live seeded LLStack Panel v2 instance, saves 2x PNG masters to RAW_OUT_DIR,
 * converts retina-sharp WebP assets into docs/src/assets/screenshots/{zh,en}/,
 * writes docs/src/assets/screenshots/manifest.json, and generates a local side-by-side HTML review gallery.
 *
 * Usage:
 *   LLSTACK_BASE_URL=http://127.0.0.1:18880 LLSTACK_ADMIN_USER=admin LLSTACK_ADMIN_PASS=... \
 *     node web/tests/e2e/capture-docs-screenshots.mjs [--pilot]
 */
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const require = createRequire(path.join(REPO_ROOT, 'web', 'package.json'));
const { chromium } = require('@playwright/test');

const BASE_URL = (process.env.LLSTACK_BASE_URL || 'http://127.0.0.1:18880').replace(/\/$/, '');
const ADMIN_USER = process.env.LLSTACK_ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.LLSTACK_ADMIN_PASS || '';
if (!ADMIN_PASS) {
  console.error('ERROR: LLSTACK_ADMIN_PASS environment variable is required (no hardcoded default password).');
  process.exit(2);
}
const RAW_OUT_DIR = process.env.LLSTACK_RAW_SHOTS_DIR || path.join(process.env.HOME, '.cache/qa-verify/llstack-ovh-20261217/screenshots');
const DOCS_ASSETS_DIR = path.join(REPO_ROOT, 'docs', 'public', 'screenshots');
const PILOT_MODE = process.argv.includes('--pilot');
const ONLY_ARG = (process.argv.find((a) => a.startsWith('--only=')) || '').slice('--only='.length);
const ONLY_IDS = ONLY_ARG ? new Set(ONLY_ARG.split(',').map((s) => s.trim()).filter(Boolean)) : null;

// Named leak-detection rules (never embed real credentials or print matched raw secret text)
const FORBIDDEN_PATTERNS = [
  { name: 'personal_access_token', re: /\bllp_[A-Za-z0-9_-]{12,}\b/ },
  { name: 'private_key_header', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'untranslated_turkish_ui', re: /Yönetimi|Bağlı Değil|Kaydediliyor|Doğrulanıyor/ },
  ...(process.env.LLSTACK_FORBIDDEN_HOST_RE
    ? [{ name: 'forbidden_host_env', re: new RegExp(process.env.LLSTACK_FORBIDDEN_HOST_RE, 'i') }]
    : []),
];

const SHOTS = [
  { id: '01-login', route: '/login', theme: 'light', auth: false, title_zh: '登录界面', title_en: 'Sign In' },
  { id: '02-dashboard', route: '/', theme: 'light', auth: true, title_zh: '控制台总览', title_en: 'Console Dashboard', pilot: true },
  { id: '03-whm-directory', route: '/whm', theme: 'light', auth: true, title_zh: 'WHM 宿主机运维目录', title_en: 'Host WHM Operations Directory' },
  { id: '04-sites', route: '/sites', theme: 'light', auth: true, title_zh: '站点列表', title_en: 'Sites Overview' },
  { id: '05-site-dashboard', route: '/sites/shop/dashboard', theme: 'light', auth: true, title_zh: '站点仪表盘（WordPress 电商站）', title_en: 'Site Dashboard (WordPress Commerce)', pilot: true },
  { id: '06-site-hosting-domains', route: '/sites/shop/hosting', theme: 'light', auth: true, title_zh: '主机管理：域名与别名', title_en: 'Site Hosting: Domains & Aliases' },
  { id: '07-site-hosting-php', route: '/sites/shop/hosting', theme: 'light', auth: true, tabIndex: 4, title_zh: '主机管理：MultiPHP INI 与扩展', title_en: 'Site Hosting: MultiPHP INI & Extensions' },
  { id: '08-site-git-deploy', route: '/sites/shop/git', theme: 'light', auth: true, title_zh: 'Git 自动部署', title_en: 'Git Deploy' },
  { id: '09-site-nodejs', route: '/sites/app/nodejs', theme: 'light', auth: true, title_zh: 'Node.js 应用托管', title_en: 'Node.js Applications' },
  { id: '10-site-staging', route: '/sites/shop/staging', theme: 'light', auth: true, title_zh: 'Staging 预发布环境', title_en: 'Staging Environment' },
  { id: '11-site-cdn-lscache', route: '/sites/shop/cdn', theme: 'light', auth: true, title_zh: 'CDN 与 LSCache 源站缓存', title_en: 'CDN & LSCache Origin Cache' },
  { id: '12-site-cloudflare', route: '/sites/shop/cloudflare', theme: 'light', auth: true, title_zh: '站点 Cloudflare 集成', title_en: 'Site Cloudflare Integration' },
  { id: '13-file-manager', route: '/files', theme: 'light', auth: true, title_zh: '安全文件管理器（os.Root 沙箱）', title_en: 'File Manager (os.Root Sandbox)' },
  { id: '14-databases', route: '/databases', theme: 'light', auth: true, title_zh: '多引擎数据库管理（MariaDB / PostgreSQL）', title_en: 'Multi-Engine Databases (MariaDB / PostgreSQL)' },
  { id: '15-ssl', route: '/ssl', theme: 'light', auth: true, title_zh: 'SSL/TLS 证书管理', title_en: 'SSL/TLS Certificates' },
  { id: '16-sftp', route: '/sftp', theme: 'light', auth: true, title_zh: '独立纯 Go SFTP 账号管理', title_en: 'Standalone Pure-Go SFTP Accounts' },
  { id: '17-cron', route: '/cron', theme: 'light', auth: true, title_zh: 'Systemd 定时器计划任务', title_en: 'Systemd Timer Cron Jobs' },
  { id: '18-security-profiles', route: '/security', theme: 'light', auth: true, title_zh: '站点安全档案（SELinux / open_basedir）', title_en: 'Site Security Profiles' },
  { id: '19-litehttpd-audit', route: '/litehttpd', theme: 'light', auth: true, selectSite: 'shop', tabIndex: 0, clickPrimary: true, title_zh: 'LiteHTTPD 原生控制台：.htaccess 审计', title_en: 'LiteHTTPD Console: .htaccess Audit', pilot: true },
  { id: '20-litehttpd-explain', route: '/litehttpd', theme: 'light', auth: true, selectSite: 'shop', tabIndex: 1, clickPrimary: true, title_zh: 'LiteHTTPD：请求路由追踪', title_en: 'LiteHTTPD: Route Explain' },
  { id: '21-litehttpd-bot-challenge', route: '/litehttpd', theme: 'light', auth: true, selectSite: 'shop', tabIndex: 2, title_zh: 'LiteHTTPD：Bot Challenge 防护', title_en: 'LiteHTTPD: Bot Challenge' },
  { id: '22-litehttpd-security', route: '/litehttpd', theme: 'light', auth: true, selectSite: 'shop', tabIndex: 4, title_zh: 'LiteHTTPD：高级安全与 AI 策略', title_en: 'LiteHTTPD: Advanced Security & AI Policy' },
  { id: '23-wordpress-overview', route: '/wordpress', theme: 'light', auth: true, title_zh: 'WordPress 工具箱总览', title_en: 'WordPress Toolkit Overview' },
  { id: '24-wordpress-extensions', route: '/wordpress', theme: 'light', auth: true, wpScanTab: 1, scrollY: 430, title_zh: 'WordPress 深度插件与主题管理（10 插件）', title_en: 'WordPress Extensions (10 Active Plugins & Themes)', pilot: true },
  { id: '25-optimizer', route: '/optimizer', theme: 'light', auth: true, title_zh: '5 服务 6 档位性能调优器', title_en: '5-Service Configuration Optimizer' },
  { id: '26-terminal', route: '/terminal', theme: 'light', auth: true, title_zh: '沙箱 Web Terminal（默认关闭守卫）', title_en: 'Sandboxed Web Terminal (Default-Disabled Guard)' },
  { id: '27-logs', route: '/logs', theme: 'light', auth: true, title_zh: '实时日志查看器', title_en: 'Live Log Viewer' },
  { id: '28-backups', route: '/backups', theme: 'light', auth: true, title_zh: 'Ed25519 签名加密备份与 L1/L2 恢复演练', title_en: 'Signed Encrypted Backups & Rehearsals' },
  { id: '29-cloudflare', route: '/cloudflare', theme: 'light', auth: true, title_zh: '全局 Cloudflare 集成', title_en: 'Global Cloudflare Integration' },
  { id: '30-drift', route: '/drift', theme: 'light', auth: true, title_zh: '配置漂移监测与自动修复', title_en: 'Configuration Drift Monitoring' },
  { id: '31-audit-jobs', route: '/audit', theme: 'light', auth: true, title_zh: '防篡改审计链与持久化任务队列', title_en: 'Tamper-Evident Audit Chain & Durable Jobs' },
  { id: '32-advisor', route: '/advisor', theme: 'light', auth: true, title_zh: 'LLStack 安全与健康巡检顾问', title_en: 'LLStack Security & Health Advisor' },
  { id: '33-plans', route: '/plans', theme: 'light', auth: true, title_zh: '服务套餐与配额计划', title_en: 'Service Plans & Quotas' },
  { id: '34-alerts', route: '/alerts', theme: 'light', auth: true, title_zh: '告警通知与出站邮件中继', title_en: 'Alerting & Outbound SMTP Relay' },
  { id: '35-mcp-hub', route: '/mcp-hub', theme: 'light', auth: true, title_zh: 'MCP 与 Agent Skills 调度中心', title_en: 'MCP & Agent Skills Hub' },
  { id: '36-migrate-v1', route: '/migrate', theme: 'light', auth: true, title_zh: 'LLStack v1 → v2 迁移向导', title_en: 'LLStack v1 → v2 Migration Wizard' },
  { id: '37-settings', route: '/settings', theme: 'light', auth: true, title_zh: '系统设置、面板 HTTPS 与升级中心', title_en: 'Settings, Panel HTTPS & Upgrade Center' },
  { id: '38-server-dashboard', route: '/server/dashboard', theme: 'light', auth: true, title_zh: '服务器监控与防火墙', title_en: 'Server Telemetry & Firewall' },
  { id: '39-users', route: '/users', theme: 'light', auth: true, title_zh: '多租户用户与角色管理', title_en: 'Multi-Tenant Users & Roles' },
  // 6 Core Dark-Mode Shots
  { id: '02-dashboard-dark', route: '/', theme: 'dark', auth: true, title_zh: '控制台总览（深色主题）', title_en: 'Console Dashboard (Dark Mode)', pilot: true },
  { id: '05-site-dashboard-dark', route: '/sites/shop/dashboard', theme: 'dark', auth: true, title_zh: '站点仪表盘（深色主题）', title_en: 'Site Dashboard (Dark Mode)' },
  { id: '19-litehttpd-audit-dark', route: '/litehttpd', theme: 'dark', auth: true, selectSite: 'shop', tabIndex: 0, clickPrimary: true, title_zh: 'LiteHTTPD 原生控制台（深色主题）', title_en: 'LiteHTTPD Console (Dark Mode)' },
  { id: '23-wordpress-overview-dark', route: '/wordpress', theme: 'dark', auth: true, title_zh: 'WordPress 工具箱（深色主题）', title_en: 'WordPress Toolkit (Dark Mode)' },
  { id: '32-advisor-dark', route: '/advisor', theme: 'dark', auth: true, title_zh: 'LLStack 顾问（深色主题）', title_en: 'LLStack Advisor (Dark Mode)' },
  { id: '35-mcp-hub-dark', route: '/mcp-hub', theme: 'dark', auth: true, title_zh: 'MCP 调度中心（深色主题）', title_en: 'MCP & Agent Skills Hub (Dark Mode)' },
];

async function gotoRetry(page, url, attempts = 3) {
  let lastErr;
  for (let i = 1; i <= attempts; i++) {
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 35000 });
      return;
    } catch (e) {
      lastErr = e;
      console.warn(`  [RETRY ${i}/${attempts}] goto ${url}: ${e.message.split('\n')[0]}`);
      await page.waitForTimeout(1500 * i);
    }
  }
  throw lastErr;
}

async function settle(page, ms = 600) {
  await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
  await page.waitForTimeout(ms);
}

async function applyPrefs(page, lang, theme) {
  await page.evaluate(({ l, th }) => {
    localStorage.setItem('llstack_lang', l);
    localStorage.setItem('llstack_theme', th);
    localStorage.setItem('llstack_active_site_id', 'shop');
    document.documentElement.dataset.theme = th;
    document.documentElement.classList.toggle('dark', th === 'dark');
    document.documentElement.style.colorScheme = th;
  }, { l: lang, th: theme });
}

async function assertCleanDOM(page, shotId, lang) {
  const info = await page.evaluate(() => {
    const bodyText = document.body?.innerText || '';
    const inputVals = [...document.querySelectorAll('input, textarea')].map((el) => el.value || '').join('\n');
    const overflowX = document.documentElement.scrollWidth - window.innerWidth;
    return { text: bodyText + '\n' + inputVals, textLen: bodyText.trim().length, overflowX };
  });
  if (info.textLen < 40) throw new Error(`[${lang}/${shotId}] Empty body (${info.textLen} chars)`);
  if (info.overflowX > 2) throw new Error(`[${lang}/${shotId}] Horizontal overflow: ${info.overflowX}px`);
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.re.test(info.text)) {
      throw new Error(`[${lang}/${shotId}] Sensitive/forbidden leak rule triggered: ${rule.name}`);
    }
  }
  if (ADMIN_PASS.length >= 6 && info.text.includes(ADMIN_PASS)) {
    throw new Error(`[${lang}/${shotId}] Sensitive/forbidden leak rule triggered: admin_password_echo`);
  }
}

function convertPngToWebp(pngPath, webpPath) {
  const py = `
from PIL import Image
import sys
im = Image.open(sys.argv[1]).convert("RGB")
im.save(sys.argv[2], "WEBP", lossless=True, quality=100, method=6)
`;
  execFileSync('python3', ['-c', py, pngPath, webpPath]);
}

async function saveShot(page, s, lang) {
  await assertCleanDOM(page, s.id, lang);
  const rawPng = path.join(RAW_OUT_DIR, lang, `${s.id}.png`);
  const webpOut = path.join(DOCS_ASSETS_DIR, lang, `${s.id}.webp`);
  await page.screenshot({ path: rawPng, fullPage: false, animations: 'disabled' });
  convertPngToWebp(rawPng, webpOut);
  const bytes = fs.statSync(webpOut).size;
  console.log(`[CAPTURED] ${lang}/${s.id}.webp (${(bytes / 1024).toFixed(1)} KiB)`);
  return { ...s, lang, file: `${lang}/${s.id}.webp`, bytes };
}

function writeReviewGallery(manifest) {
  const rows = manifest.pairs.map((p) => `
    <div class="pair">
      <h3>${p.id} — ${p.title_zh} / ${p.title_en} <small>(${p.route}, ${p.theme})</small></h3>
      <div class="grid">
        <figure><img src="file://${path.join(DOCS_ASSETS_DIR, p.zh.file)}" loading="lazy" /><figcaption>ZH (${(p.zh.bytes / 1024).toFixed(1)} KiB)</figcaption></figure>
        <figure><img src="file://${path.join(DOCS_ASSETS_DIR, p.en.file)}" loading="lazy" /><figcaption>EN (${(p.en.bytes / 1024).toFixed(1)} KiB)</figcaption></figure>
      </div>
    </div>`).join('\n');
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>LLStack v2 Bilingual Screenshot Review Gallery</title>
  <style>body{font-family:system-ui,sans-serif;margin:24px;background:#f8fafc;color:#0f172a}.pair{margin-bottom:28px;background:#fff;padding:16px;border-radius:10px;border:1px solid #e2e8f0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}figure{margin:0}img{width:100%;border:1px solid #cbd5e1;border-radius:6px}figcaption{font-size:12px;color:#475569;margin-top:6px}</style></head>
  <body><h1>LLStack v2 Bilingual Docs Screenshots (${manifest.pairs.length} pairs, ${(manifest.total_bytes / 1048576).toFixed(2)} MiB total)</h1>${rows}</body></html>`;
  fs.writeFileSync(path.join(path.dirname(RAW_OUT_DIR), 'gallery.html'), html);
}

async function main() {
  const targetShots = PILOT_MODE
    ? SHOTS.filter((s) => s.pilot)
    : ONLY_IDS
      ? SHOTS.filter((s) => ONLY_IDS.has(s.id))
      : SHOTS;
  for (const l of ['zh', 'en']) {
    fs.mkdirSync(path.join(RAW_OUT_DIR, l), { recursive: true });
    fs.mkdirSync(path.join(DOCS_ASSETS_DIR, l), { recursive: true });
  }
  console.log(`=== LLStack Screenshot Studio (${PILOT_MODE ? 'PILOT' : 'FULL'}: ${targetShots.length} shots x 2 locales = ${targetShots.length * 2} WebP images) ===`);

  const browser = await chromium.launch({ headless: true });
  const results = { zh: [], en: [] };

  try {
    // 1. Single browser context for ALL unauthenticated + authenticated shots across BOTH locales (caches Vite bundles!)
    const ctx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 2,
      locale: 'zh-CN',
      timezoneId: 'UTC',
    });
    const page = await ctx.newPage();
    const errs = [];
    page.on('pageerror', (e) => errs.push(e.message));
    page.on('response', (res) => { if (res.status() >= 500) errs.push(`HTTP ${res.status()} ${res.url()}`); });

    // 1a. Public shots (ZH then EN) before signing in
    const pubShots = targetShots.filter((s) => !s.auth);
    for (const lang of ['zh', 'en']) {
      for (const s of pubShots) {
        const errBefore = errs.length;
        await gotoRetry(page, `${BASE_URL}${s.route}`);
        await applyPrefs(page, lang, s.theme);
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 35000 });
        await settle(page, 600);
        if (s.route === '/login') {
          await page.locator('[data-testid="altcha-verified"]').waitFor({ state: 'visible', timeout: 10000 }).catch(() => {});
          await page.waitForTimeout(150);
        }
        if (errs.length > errBefore) {
          throw new Error(`[${lang}/${s.id}] Runtime/5xx errors: ${errs.slice(errBefore).join('; ')}`);
        }
        results[lang].push(await saveShot(page, s, lang));
      }
    }

    // 1b. Authenticate ONCE
    const authShots = targetShots.filter((s) => s.auth);
    if (authShots.length) {
      await gotoRetry(page, `${BASE_URL}/login`);
      await applyPrefs(page, 'zh', 'light');
      await page.reload({ waitUntil: 'domcontentloaded', timeout: 35000 });
      await settle(page, 500);
      await page.fill('input[type="text"], input[name="username"], input:not([type="password"])', ADMIN_USER);
      await page.fill('input[type="password"]', ADMIN_PASS);
      await page.click('button[type="submit"]');
      await page.waitForURL((u) => !u.pathname.includes('/login'), { timeout: 25000 });
      await settle(page, 800);

      for (const lang of ['zh', 'en']) {
        // Switch locale cleanly via header select (updates vue-i18n live) + localStorage
        await applyPrefs(page, lang, 'light');
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 35000 });
        await settle(page, 600);

        let lastTheme = 'light';
        for (const s of authShots) {
          const errBefore = errs.length;
          if (s.theme !== lastTheme) {
            await applyPrefs(page, lang, s.theme);
            await page.reload({ waitUntil: 'domcontentloaded', timeout: 35000 });
            lastTheme = s.theme;
          }
          await gotoRetry(page, `${BASE_URL}${s.route}`);
          await applyPrefs(page, lang, s.theme);
          await settle(page, 650);

          if (s.selectSite) {
            // Target the page's site-picker select (NOT the header language dropdown!)
            const sel = page.locator('.site-picker select, .page select').first();
            if (await sel.count()) {
              await sel.selectOption(s.selectSite).catch(() => {});
              await settle(page, 500);
            }
          }
          if (typeof s.tabIndex === 'number') {
            const btn = page.locator('.tab-btn').nth(s.tabIndex);
            if (await btn.count()) {
              await btn.click();
              await settle(page, 500);
            }
          }
          if (s.clickPrimary) {
            const runBtn = page.locator('.page section button.primary, .page button.primary').first();
            if (await runBtn.count()) {
              await runBtn.click().catch(() => {});
              await settle(page, 900);
            }
          }
          if (typeof s.wpScanTab === 'number') {
            const inspectBtn = page.locator('table tbody tr button').first();
            if (await inspectBtn.count()) {
              await inspectBtn.click();
              await settle(page, 1200);
            }
            const subBtn = page.locator('.tab-btn').nth(s.wpScanTab);
            if (await subBtn.count()) {
              await subBtn.click();
              await settle(page, 550);
            }
          }
          if (typeof s.scrollY === 'number') {
            await page.evaluate((y) => window.scrollTo(0, y), s.scrollY);
            await page.waitForTimeout(250);
          }

          if (errs.length > errBefore) {
            throw new Error(`[${lang}/${s.id}] Runtime/5xx errors: ${errs.slice(errBefore).join('; ')}`);
          }
          results[lang].push(await saveShot(page, s, lang));
        }
      }
    }
    await ctx.close();

    const pairs = targetShots.map((s) => {
      const zh = results.zh.find((c) => c.id === s.id);
      const en = results.en.find((c) => c.id === s.id);
      return {
        id: s.id,
        route: s.route,
        theme: s.theme,
        title_zh: s.title_zh,
        title_en: s.title_en,
        zh: { file: zh.file, bytes: zh.bytes },
        en: { file: en.file, bytes: en.bytes },
      };
    });
    const totalBytes = pairs.reduce((acc, p) => acc + p.zh.bytes + p.en.bytes, 0);
    const maxBytes = Math.max(...pairs.flatMap((p) => [p.zh.bytes, p.en.bytes]));
    const manifest = {
      generated_at: new Date().toISOString(),
      mode: PILOT_MODE ? 'pilot' : 'full',
      viewport: '1440x900@2x->1920x1200 WebP q84',
      total_pairs: pairs.length,
      total_images: pairs.length * 2,
      total_bytes: totalBytes,
      max_image_bytes: maxBytes,
      pairs,
    };
    if (!PILOT_MODE && !ONLY_IDS) {
      fs.writeFileSync(path.join(DOCS_ASSETS_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2));
      writeReviewGallery(manifest);
    } else if (ONLY_IDS) {
      // Refresh manifest.json sizes from all existing WebP files on disk
      const allPairs = SHOTS.filter((s) =>
        fs.existsSync(path.join(DOCS_ASSETS_DIR, 'zh', `${s.id}.webp`)) &&
        fs.existsSync(path.join(DOCS_ASSETS_DIR, 'en', `${s.id}.webp`)),
      ).map((s) => {
        const zhFile = path.join(DOCS_ASSETS_DIR, 'zh', `${s.id}.webp`);
        const enFile = path.join(DOCS_ASSETS_DIR, 'en', `${s.id}.webp`);
        return {
          id: s.id,
          route: s.route,
          theme: s.theme,
          title_zh: s.title_zh,
          title_en: s.title_en,
          zh: { file: `zh/${s.id}.webp`, bytes: fs.statSync(zhFile).size },
          en: { file: `en/${s.id}.webp`, bytes: fs.statSync(enFile).size },
        };
      });
      const fullBytes = allPairs.reduce((acc, p) => acc + p.zh.bytes + p.en.bytes, 0);
      const fullMax = Math.max(...allPairs.flatMap((p) => [p.zh.bytes, p.en.bytes]));
      const fullManifest = {
        generated_at: new Date().toISOString(),
        mode: 'full',
        viewport: '1440x900@2x->1920x1200 WebP q84',
        total_pairs: allPairs.length,
        total_images: allPairs.length * 2,
        total_bytes: fullBytes,
        max_image_bytes: fullMax,
        pairs: allPairs,
      };
      fs.writeFileSync(path.join(DOCS_ASSETS_DIR, 'manifest.json'), JSON.stringify(fullManifest, null, 2));
      writeReviewGallery(fullManifest);
    }
    console.log(`\n=== DONE: ${pairs.length * 2} WebP images | total=${(totalBytes / 1048576).toFixed(2)} MiB | max=${(maxBytes / 1024).toFixed(1)} KiB ===`);
  } finally {
    await browser.close();
  }
}

main().catch((e) => {
  console.error('SCREENSHOT STUDIO FAILED:', e);
  process.exit(1);
});
