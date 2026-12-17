import type { Metadata } from 'next';
import { HomePageView } from '@/components/home/home-page';
import { alternatesFor, ogImageFor, SITE_META } from '@/lib/site-config';

const alt = alternatesFor('');
const ogImg = ogImageFor('en');
const title = 'LLStack v2.0 — Open-Source Enterprise Linux Control Panel';

export const metadata: Metadata = {
  title,
  description: SITE_META.en.description,
  alternates: {
    canonical: alt.en,
    languages: alt.languages,
  },
  openGraph: {
    title,
    description: SITE_META.en.description,
    url: alt.en,
    siteName: 'LLStack',
    type: 'website',
    locale: 'en_US',
    alternateLocale: ['zh_CN'],
    images: [ogImg],
  },
  twitter: {
    card: 'summary_large_image',
    title,
    description: SITE_META.en.description,
    images: [ogImg.url],
  },
};

export default function EnHomePage() {
  return <HomePageView locale="en" />;
}
