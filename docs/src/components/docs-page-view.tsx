import { notFound } from 'next/navigation';
import type { Metadata } from 'next';
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from 'fumadocs-ui/layouts/notebook/page';
import { createRelativeLink } from 'fumadocs-ui/mdx';
import { getLLMText, source } from '@/lib/source';
import { getMDXComponents } from '@/components/mdx/mdx-components';
import { DocPageActions } from '@/components/mdx/page-actions';
import type { Locale } from '@/lib/i18n';
import { alternatesFor, canonicalUrl, GITHUB_URL, safeJsonLd, SITE_URL } from '@/lib/site-config';

export async function generateDocMetadata(locale: Locale, slug: string[]): Promise<Metadata> {
  const page = source.getPage(slug, locale);
  if (!page) return {};

  const slugPath = slug.join('/');
  const alt = alternatesFor(slugPath);
  const url = locale === 'en' ? alt.en : alt.zh;

  return {
    title: `${page.data.title} — LLStack`,
    description: page.data.description,
    alternates: {
      canonical: url,
      languages: alt.languages,
    },
    openGraph: {
      title: `${page.data.title} — LLStack`,
      description: page.data.description,
      url,
      siteName: 'LLStack',
      type: 'article',
      locale: locale === 'en' ? 'en_US' : 'zh_CN',
      images: [`${SITE_URL}/og-image.svg`],
    },
  };
}

export async function DocPageView({ locale, slug }: { locale: Locale; slug: string[] }) {
  const page = source.getPage(slug, locale);
  if (!page) notFound();

  const data = await page.data.load();
  const MDX = data.body;
  const markdown = await getLLMText(page);
  const slugPath = slug.join('/');
  const pageUrl = canonicalUrl(locale === 'en' ? `/en/${slugPath}/` : `/${slugPath}/`);
  const githubEditUrl = `${GITHUB_URL}/edit/v2/docs/content/docs/${page.path}`;

  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: page.data.title,
    description: page.data.description,
    url: pageUrl,
    inLanguage: locale === 'en' ? 'en' : 'zh-CN',
    publisher: {
      '@type': 'Organization',
      name: 'LLStack',
      url: SITE_URL,
    },
  };

  return (
    <DocsPage toc={data.toc} full={page.data.full}>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: safeJsonLd(jsonLd) }}
      />
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription className="mb-2">{page.data.description}</DocsDescription>
      <DocPageActions locale={locale} markdown={markdown} githubEditUrl={githubEditUrl} />
      <DocsBody>
        <MDX
          components={getMDXComponents({
            a: createRelativeLink(source, page),
          })}
        />
      </DocsBody>
    </DocsPage>
  );
}
