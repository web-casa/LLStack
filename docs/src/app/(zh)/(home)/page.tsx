import type { Metadata } from 'next';
import { HomePageView } from '@/components/home/home-page';
import { alternatesFor, ogImageFor, SITE_META } from '@/lib/site-config';

const alt = alternatesFor('');
const ogImg = ogImageFor('zh');
const title = 'LLStack v2.0 — 开源 Enterprise Linux 服务器管理面板';

export const metadata: Metadata = {
  title,
  description: SITE_META.zh.description,
  alternates: {
    canonical: alt.zh,
    languages: alt.languages,
  },
  openGraph: {
    title,
    description: SITE_META.zh.description,
    url: alt.zh,
    siteName: 'LLStack',
    type: 'website',
    locale: 'zh_CN',
    alternateLocale: ['en_US'],
    images: [ogImg],
  },
  twitter: {
    card: 'summary_large_image',
    title,
    description: SITE_META.zh.description,
    images: [ogImg.url],
  },
};

export default function ZhHomePage() {
  return <HomePageView locale="zh" />;
}
