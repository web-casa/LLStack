import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import { SiteShell } from '@/components/site-shell';
import { SITE_META, SITE_URL } from '@/lib/site-config';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: `${SITE_META.en.name} v2.0 — Open-Source Server Management Panel`,
  description: SITE_META.en.description,
  icons: { icon: '/favicon.svg' },
};

export default function EnRootLayout({ children }: { children: ReactNode }) {
  return <SiteShell locale="en">{children}</SiteShell>;
}
