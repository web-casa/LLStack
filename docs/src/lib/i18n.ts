import { defineI18n } from 'fumadocs-core/i18n';

export type Locale = 'zh' | 'en';

export const i18n = defineI18n({
  defaultLanguage: 'zh',
  languages: ['zh', 'en'],
  hideLocale: 'default-locale',
});

export function isLocale(v: string | undefined): v is Locale {
  return v === 'zh' || v === 'en';
}

export function withTrailingSlash(path: string): string {
  if (!path || path === '/') return '/';
  const [clean, hash] = path.split('#');
  const normalized = clean.endsWith('/') ? clean : `${clean}/`;
  return hash ? `${normalized}#${hash}` : normalized;
}

export function localeHref(locale: Locale, path: string): string {
  const clean = path.startsWith('/') ? path : `/${path}`;
  if (locale === 'en') {
    if (clean === '/' || clean === '/en' || clean === '/en/') return '/en/';
    if (clean.startsWith('/en/')) return withTrailingSlash(clean);
    return withTrailingSlash(`/en${clean}`);
  }
  const stripped = clean.startsWith('/en/') ? clean.slice(3) : clean === '/en' ? '/' : clean;
  return withTrailingSlash(stripped);
}
