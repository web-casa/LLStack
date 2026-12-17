import type { MetadataRoute } from 'next';
import { source } from '@/lib/source';
import { alternatesFor } from '@/lib/site-config';
import { getDocLastModified } from '@/lib/git-lastmod';

export const dynamic = 'force-static';

export default function sitemap(): MetadataRoute.Sitemap {
  const buildFallback = new Date();
  const entries: MetadataRoute.Sitemap = [];

  const zhMap = new Map<string, { file?: string }>();
  const enMap = new Map<string, { file?: string }>();
  let latestMtime = 0;

  for (const p of source.getPages('zh')) {
    if (p.slugs.length > 0) {
      zhMap.set(p.slugs.join('/'), { file: p.path });
      const m = getDocLastModified(p.path, buildFallback).getTime();
      if (m > latestMtime) latestMtime = m;
    }
  }
  for (const p of source.getPages('en')) {
    if (p.slugs.length > 0) {
      enMap.set(p.slugs.join('/'), { file: p.path });
      const m = getDocLastModified(p.path, buildFallback).getTime();
      if (m > latestMtime) latestMtime = m;
    }
  }

  const homeLastMod = latestMtime > 0 ? new Date(latestMtime) : buildFallback;
  const homeAlt = alternatesFor('');
  entries.push(
    {
      url: homeAlt.zh,
      lastModified: homeLastMod,
      changeFrequency: 'weekly',
      priority: 1.0,
      alternates: { languages: homeAlt.languages },
    },
    {
      url: homeAlt.en,
      lastModified: homeLastMod,
      changeFrequency: 'weekly',
      priority: 1.0,
      alternates: { languages: homeAlt.languages },
    },
  );

  const allSlugs = Array.from(new Set([...zhMap.keys(), ...enMap.keys()])).sort();
  for (const slugPath of allSlugs) {
    const hasZh = zhMap.has(slugPath);
    const hasEn = enMap.has(slugPath);
    const alt = alternatesFor(slugPath);

    const languages: Record<string, string> = {};
    if (hasZh) languages['zh-CN'] = alt.zh;
    if (hasEn) languages.en = alt.en;
    languages['x-default'] = hasEn ? alt.en : alt.zh;

    if (hasZh) {
      entries.push({
        url: alt.zh,
        lastModified: getDocLastModified(zhMap.get(slugPath)?.file, buildFallback),
        changeFrequency: 'weekly',
        priority: 0.8,
        alternates: { languages },
      });
    }
    if (hasEn) {
      entries.push({
        url: alt.en,
        lastModified: getDocLastModified(enMap.get(slugPath)?.file, buildFallback),
        changeFrequency: 'weekly',
        priority: 0.8,
        alternates: { languages },
      });
    }
  }

  return entries;
}
