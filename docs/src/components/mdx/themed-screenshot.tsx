'use client';

import { ImageZoom } from 'fumadocs-ui/components/image-zoom';
import { useI18n } from 'fumadocs-ui/contexts/i18n';

interface ThemedScreenshotProps {
  /** Base screenshot ID without extension, e.g. "02-dashboard" or "19-litehttpd-audit" */
  name: string;
  alt: string;
  caption?: string;
  /** Set true when a matching `${name}-dark.webp` exists under /screenshots/{lang}/ */
  hasDark?: boolean;
  /** Optional explicit locale override */
  lang?: 'zh' | 'en';
}

export function ThemedScreenshot({
  name,
  alt,
  caption,
  hasDark = false,
  lang,
}: ThemedScreenshotProps) {
  const { locale } = useI18n();
  const effectiveLang = lang ?? (locale === 'en' ? 'en' : 'zh');
  const lightSrc = `/screenshots/${effectiveLang}/${name}.webp`;
  const darkSrc = `/screenshots/${effectiveLang}/${name}-dark.webp`;

  return (
    <figure className="my-6 overflow-hidden rounded-xl border border-fd-border bg-fd-card">
      <div className="bg-fd-muted/30 p-1.5 sm:p-2">
        {hasDark ? (
          <>
            <div className="ll-shot-light">
              <ImageZoom
                src={lightSrc}
                alt={alt}
                width={1920}
                height={1200}
                loading="lazy"
                className="m-0! w-full rounded-lg border border-fd-border/70"
              />
            </div>
            <div className="ll-shot-dark">
              <ImageZoom
                src={darkSrc}
                alt={alt}
                width={1920}
                height={1200}
                loading="lazy"
                className="m-0! w-full rounded-lg border border-fd-border/70"
              />
            </div>
          </>
        ) : (
          <ImageZoom
            src={lightSrc}
            alt={alt}
            width={1920}
            height={1200}
            loading="lazy"
            className="m-0! w-full rounded-lg border border-fd-border/70"
          />
        )}
      </div>
      {(caption || alt) && (
        <figcaption className="border-t border-fd-border bg-fd-card px-4 py-2.5 text-xs text-fd-muted-foreground">
          {caption || alt}
        </figcaption>
      )}
    </figure>
  );
}
