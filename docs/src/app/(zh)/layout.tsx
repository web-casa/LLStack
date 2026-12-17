import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import { SiteShell } from '@/components/site-shell';
import { SITE_META, SITE_URL } from '@/lib/site-config';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: `${SITE_META.zh.name} v2.0 — 开源服务器管理面板`,
  description: SITE_META.zh.description,
  icons: { icon: '/favicon.svg' },
};

export default function ZhRootLayout({ children }: { children: ReactNode }) {
  return <SiteShell locale="zh">{children}</SiteShell>;
}
