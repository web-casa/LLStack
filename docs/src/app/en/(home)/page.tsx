import type { Metadata } from 'next';
import { HomePageView } from '@/components/home/home-page';
import { alternatesFor, SITE_META, SITE_URL } from '@/lib/site-config';

const alt = alternatesFor('');

export const metadata: Metadata = {
  title: 'LLStack v2.0 — Open-Source Enterprise Linux Server Control Panel',
  description: SITE_META.en.description,
  alternates: {
    canonical: alt.en,
    languages: alt.languages,
  },
  openGraph: {
    title: 'LLStack v2.0 — Open-Source Enterprise Linux Server Control Panel',
    description: SITE_META.en.description,
    url: alt.en,
    siteName: 'LLStack',
    type: 'website',
    locale: 'en_US',
    images: [`${SITE_URL}/og-image.svg`],
  },
};

export default function EnHomePage() {
  return <HomePageView locale="en" />;
}
