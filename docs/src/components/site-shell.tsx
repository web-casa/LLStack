import type { ReactNode } from 'react';
import { RootProvider } from 'fumadocs-ui/provider/next';
import StaticSearchDialog from '@/components/static-search-dialog';
import { i18nUI } from '@/lib/i18n-ui';
import type { Locale } from '@/lib/i18n';
import '@/app/global.css';

export function SiteShell({
  locale,
  children,
}: {
  locale: Locale;
  children: ReactNode;
}) {
  return (
    <html lang={locale === 'en' ? 'en' : 'zh-CN'} suppressHydrationWarning>
      <body className="flex min-h-screen flex-col antialiased selection:bg-fd-primary/15 selection:text-fd-foreground">
        <RootProvider
          i18n={{ ...i18nUI.provider(locale), locales: undefined }}
          search={{
            SearchDialog: StaticSearchDialog,
          }}
        >
          {children}
        </RootProvider>
      </body>
    </html>
  );
}
