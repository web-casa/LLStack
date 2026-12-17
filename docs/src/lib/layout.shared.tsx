import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import { BookOpen, Cpu, ExternalLink, Rocket, ShieldCheck, TableProperties } from 'lucide-react';
import { BrandMark } from '@/components/brand-mark';
import { LanguageSwitcher } from '@/components/language-switcher';
import { demoHref, GITHUB_URL, LITEHTTPD_URL } from './site-config';
import type { Locale } from './i18n';
import { localeHref } from './i18n';

export function baseOptions(locale: Locale): BaseLayoutProps {
  const isEn = locale === 'en';
  return {
    nav: {
      title: <BrandMark />,
      url: isEn ? '/en/' : '/',
      transparentMode: 'top',
    },
    githubUrl: GITHUB_URL,
    links: [
      {
        icon: <BookOpen className="size-4" />,
        text: isEn ? 'Docs' : '文档',
        url: localeHref(locale, '/guide/getting-started/'),
        active: 'nested-url',
      },
      {
        icon: <ShieldCheck className="size-4" />,
        text: isEn ? 'Security' : '安全与 ALTCHA',
        url: localeHref(locale, '/guide/security/'),
      },
      {
        icon: <Cpu className="size-4" />,
        text: 'AI & MCP',
        url: localeHref(locale, '/guide/mcp/'),
      },
      {
        icon: <TableProperties className="size-4" />,
        text: isEn ? 'Compatibility' : '兼容性矩阵',
        url: localeHref(locale, '/reference/compatibility/'),
      },
      {
        icon: <ExternalLink className="size-4" />,
        text: isEn ? 'Live Demo' : '在线演示',
        url: demoHref(locale),
        external: true,
      },
      {
        icon: <Rocket className="size-4" />,
        text: 'LiteHTTPD',
        url: LITEHTTPD_URL,
        external: true,
      },
      {
        type: 'custom',
        children: <LanguageSwitcher locale={locale} />,
        secondary: true,
      },
    ],
  };
}

/** Compact header links for Notebook DocsLayout to prevent top-bar wrapping beside the search bar */
export function docsOptions(locale: Locale): BaseLayoutProps {
  const isEn = locale === 'en';
  return {
    nav: {
      title: <BrandMark />,
      url: isEn ? '/en/' : '/',
    },
    githubUrl: GITHUB_URL,
    links: [
      {
        icon: <Rocket className="size-4" />,
        text: 'LiteHTTPD',
        url: LITEHTTPD_URL,
        external: true,
      },
      {
        icon: <ExternalLink className="size-4" />,
        text: isEn ? 'Demo' : '在线演示',
        url: demoHref(locale),
        external: true,
      },
      {
        type: 'custom',
        children: <LanguageSwitcher locale={locale} />,
        secondary: true,
      },
    ],
  };
}
