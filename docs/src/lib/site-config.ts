import type { Locale } from './i18n';

export const SITE_URL = 'https://www.llstack.com';
export const GITHUB_URL = 'https://github.com/web-casa/LLStack';
export const GITHUB_V2_URL = 'https://github.com/web-casa/LLStack/tree/v2';
export const LITEHTTPD_URL = 'https://litehttpd.com/';
export const DEMO_URL = '/demo/';

export function demoHref(locale: Locale, opts?: { embed?: boolean; theme?: 'light' | 'dark'; route?: string }): string {
  const params = new URLSearchParams();
  params.set('lang', locale === 'en' ? 'en' : 'zh');
  if (opts?.embed) params.set('embed', '1');
  if (opts?.theme) params.set('theme', opts.theme);
  const hash = opts?.route ? `#${opts.route}` : '#/';
  return `/demo/?${params.toString()}${hash}`;
}

export function canonicalUrl(pathname: string): string {
  const normalized = pathname === '/' ? '/' : pathname.endsWith('/') ? pathname : `${pathname}/`;
  return `${SITE_URL}${normalized}`;
}

/**
 * Safely serializes a JSON-LD object for injection inside `<script type="application/ld+json">`.
 * Escapes `<`, `>`, `&`, and Unicode line separators to prevent script-tag breakout XSS.
 */
export function safeJsonLd(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function alternatesFor(slugPath: string) {
  // slugPath is '' for home, or 'guide/getting-started' for inner pages.
  const zhPath = slugPath ? `/${slugPath}/` : '/';
  const enPath = slugPath ? `/en/${slugPath}/` : '/en/';
  return {
    zh: `${SITE_URL}${zhPath}`,
    en: `${SITE_URL}${enPath}`,
    languages: {
      'zh-CN': `${SITE_URL}${zhPath}`,
      en: `${SITE_URL}${enPath}`,
      'x-default': `${SITE_URL}${enPath}`,
    },
  };
}

export function ogImageFor(locale: Locale) {
  const filename = locale === 'en' ? 'og-image-en.png' : 'og-image-zh.png';
  const alt =
    locale === 'en'
      ? 'LLStack v2.0 — Security-First Open-Source Control Panel for Enterprise Linux'
      : 'LLStack v2.0 — 面向 Enterprise Linux 的安全优先开源服务器管理面板';
  return {
    url: `${SITE_URL}/${filename}`,
    width: 1200,
    height: 630,
    alt,
  };
}

export const SITE_META: Record<
  Locale,
  {
    name: string;
    tagline: string;
    description: string;
    htmlLang: string;
  }
> = {
  zh: {
    name: 'LLStack',
    tagline: '基于 Go + Vue 3 + LiteHTTPD 的安全优先开源服务器管理面板',
    description:
      'LLStack v2.0 面向 Enterprise Linux 9/10，采用纯 Go 零 sudo 双进程权限分离、SELinux Enforcing、兼容 .htaccess 的 LiteHTTPD、内置 ALTCHA PoW 与原生 MCP 调度。',
    htmlLang: 'zh-CN',
  },
  en: {
    name: 'LLStack',
    tagline: 'Security-First Open-Source Server Control Panel Powered by Go & LiteHTTPD',
    description:
      'Open-source EL9/EL10 server panel with zero-sudo Go privilege separation, SELinux Enforcing, Apache-compatible LiteHTTPD, ALTCHA PoW & native MCP.',
    htmlLang: 'en',
  },
};
