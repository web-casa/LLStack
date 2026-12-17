import fs from 'node:fs';
import path from 'node:path';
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
import { getDocLastModified } from '@/lib/git-lastmod';
import {
  alternatesFor,
  canonicalUrl,
  GITHUB_URL,
  ogImageFor,
  safeJsonLd,
  SITE_URL,
} from '@/lib/site-config';

const DOCS_CONTENT_ROOT = path.join(process.cwd(), 'content', 'docs');

function extractFaqEntities(relFilePath: string | undefined): Array<{ question: string; answer: string }> {
  if (!relFilePath) return [];
  try {
    const raw = fs.readFileSync(path.join(DOCS_CONTENT_ROOT, relFilePath), 'utf8');
    const re = /<Accordion\s+title="([^"]+)">([\s\S]*?)<\/Accordion>/g;
    const items: Array<{ question: string; answer: string }> = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(raw)) !== null) {
      const question = m[1].trim();
      const answer = m[2]
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .replace(/[*`]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
      if (question && answer) {
        items.push({ question, answer });
      }
    }
    return items;
  } catch {
    return [];
  }
}

export async function generateDocMetadata(locale: Locale, slug: string[]): Promise<Metadata> {
  const page = source.getPage(slug, locale);
  if (!page) return {};

  const slugPath = slug.join('/');
  const alt = alternatesFor(slugPath);
  const url = locale === 'en' ? alt.en : alt.zh;
  const ogImg = ogImageFor(locale);
  const fullTitle = `${page.data.title} — LLStack`;

  return {
    title: fullTitle,
    description: page.data.description,
    alternates: {
      canonical: url,
      languages: alt.languages,
    },
    openGraph: {
      title: fullTitle,
      description: page.data.description,
      url,
      siteName: 'LLStack',
      type: 'article',
      locale: locale === 'en' ? 'en_US' : 'zh_CN',
      alternateLocale: [locale === 'en' ? 'zh_CN' : 'en_US'],
      images: [ogImg],
    },
    twitter: {
      card: 'summary_large_image',
      title: fullTitle,
      description: page.data.description,
      images: [ogImg.url],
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
  const isEn = locale === 'en';
  const homeUrl = isEn ? `${SITE_URL}/en/` : `${SITE_URL}/`;
  const pageUrl = canonicalUrl(isEn ? `/en/${slugPath}/` : `/${slugPath}/`);
  const githubEditUrl = `${GITHUB_URL}/edit/v2/docs/content/docs/${page.path}`;
  const ogImg = ogImageFor(locale);
  const lastModifiedIso = getDocLastModified(page.path, new Date()).toISOString();

  const sectionKey = slug[0];
  const sectionLabel =
    sectionKey === 'reference'
      ? isEn
        ? 'Reference'
        : '参考文档'
      : isEn
        ? 'Guide'
        : '使用指南';
  const sectionUrl =
    sectionKey === 'reference'
      ? canonicalUrl(isEn ? '/en/reference/compatibility/' : '/reference/compatibility/')
      : canonicalUrl(isEn ? '/en/guide/getting-started/' : '/guide/getting-started/');

  const graph: Record<string, unknown>[] = [
    {
      '@type': 'TechArticle',
      headline: page.data.title,
      description: page.data.description,
      url: pageUrl,
      image: ogImg.url,
      dateModified: lastModifiedIso,
      inLanguage: isEn ? 'en' : 'zh-CN',
      mainEntityOfPage: {
        '@type': 'WebPage',
        '@id': pageUrl,
      },
      publisher: {
        '@type': 'Organization',
        name: 'LLStack',
        url: `${SITE_URL}/`,
        logo: {
          '@type': 'ImageObject',
          url: `${SITE_URL}/apple-touch-icon.png`,
          width: 180,
          height: 180,
        },
      },
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: [
        {
          '@type': 'ListItem',
          position: 1,
          name: isEn ? 'Home' : '首页',
          item: homeUrl,
        },
        {
          '@type': 'ListItem',
          position: 2,
          name: sectionLabel,
          item: sectionUrl,
        },
        {
          '@type': 'ListItem',
          position: 3,
          name: page.data.title,
          item: pageUrl,
        },
      ],
    },
  ];

  if (slugPath === 'reference/faq') {
    const faqItems = extractFaqEntities(page.path);
    if (faqItems.length > 0) {
      graph.push({
        '@type': 'FAQPage',
        mainEntity: faqItems.map((item) => ({
          '@type': 'Question',
          name: item.question,
          acceptedAnswer: {
            '@type': 'Answer',
            text: item.answer,
          },
        })),
      });
    }
  }

  const jsonLd = {
    '@context': 'https://schema.org',
    '@graph': graph,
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
