import type { Metadata } from 'next';
import { DocPageView, generateDocMetadata } from '@/components/docs-page-view';
import { source } from '@/lib/source';

export function generateStaticParams() {
  return source
    .getPages('en')
    .filter((p) => p.slugs.length > 0)
    .map((p) => ({ slug: p.slugs }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ slug: string[] }>;
}): Promise<Metadata> {
  const { slug } = await params;
  return generateDocMetadata('en', slug);
}

export default async function EnDocPage({
  params,
}: {
  params: Promise<{ slug: string[] }>;
}) {
  const { slug } = await params;
  return <DocPageView locale="en" slug={slug} />;
}
