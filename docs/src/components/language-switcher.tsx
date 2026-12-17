'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import { Languages } from 'lucide-react';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';

export function LanguageSwitcher({ locale }: { locale: Locale }) {
  const pathname = usePathname() || (locale === 'en' ? '/en/' : '/');
  const targetLocale: Locale = locale === 'zh' ? 'en' : 'zh';
  const targetHref = localeHref(targetLocale, pathname);

  return (
    <Link
      href={targetHref}
      aria-label={locale === 'zh' ? 'Switch to English' : '切换至简体中文'}
      title={locale === 'zh' ? 'Switch to English' : '切换至简体中文'}
      className="inline-flex items-center gap-1.5 rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-xs font-medium text-fd-muted-foreground transition-colors hover:bg-fd-accent hover:text-fd-accent-foreground"
    >
      <Languages className="size-3.5 shrink-0" />
      <span>{locale === 'zh' ? 'EN' : '中文'}</span>
    </Link>
  );
}
