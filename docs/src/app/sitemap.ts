import type { MetadataRoute } from 'next';
import { source } from '@/lib/source';
import { alternatesFor } from '@/lib/site-config';

export const dynamic = 'force-static';

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date();
  const entries: MetadataRoute.Sitemap = [];

  // Bilingual homepages
  const homeAlt = alternatesFor('');
  entries.push(
    {
      url: homeAlt.zh,
      lastModified: now,
      changeFrequency: 'weekly',
      priority: 1.0,
      alternates: { languages: homeAlt.languages },
    },
    {
      url: homeAlt.en,
      lastModified: now,
      changeFrequency: 'weekly',
      priority: 1.0,
      alternates: { languages: homeAlt.languages },
    },
  );

  // Deduplicate slugs across zh + en and emit bilateral hreflang alternates
  const slugSet = new Set<string>();
  for (const p of source.getPages('zh')) {
    if (p.slugs.length > 0) slugSet.add(p.slugs.join('/'));
  }
  for (const p of source.getPages('en')) {
    if (p.slugs.length > 0) slugSet.add(p.slugs.join('/'));
  }

  for (const slugPath of Array.from(slugSet).sort()) {
    const alt = alternatesFor(slugPath);
    entries.push(
      {
        url: alt.zh,
        lastModified: now,
        changeFrequency: 'weekly',
        priority: 0.8,
        alternates: { languages: alt.languages },
      },
      {
        url: alt.en,
        lastModified: now,
        changeFrequency: 'weekly',
        priority: 0.8,
        alternates: { languages: alt.languages },
      },
    );
  }

  return entries;
}
