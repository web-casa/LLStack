import type { Metadata } from 'next';
import { HomePageView } from '@/components/home/home-page';
import { alternatesFor, SITE_META, SITE_URL } from '@/lib/site-config';

const alt = alternatesFor('');

export const metadata: Metadata = {
  title: 'LLStack v2.0 — 开源 Enterprise Linux 服务器管理面板',
  description: SITE_META.zh.description,
  alternates: {
    canonical: alt.zh,
    languages: alt.languages,
  },
  openGraph: {
    title: 'LLStack v2.0 — 开源 Enterprise Linux 服务器管理面板',
    description: SITE_META.zh.description,
    url: alt.zh,
    siteName: 'LLStack',
    type: 'website',
    locale: 'zh_CN',
    images: [`${SITE_URL}/og-image.svg`],
  },
};

export default function ZhHomePage() {
  return <HomePageView locale="zh" />;
}
