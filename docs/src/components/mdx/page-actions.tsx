'use client';

import { useEffect, useRef, useState } from 'react';
import { Check, Copy, ExternalLink, Sparkles } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

export function DocPageActions({
  locale,
  markdown,
  githubEditUrl,
}: {
  locale: Locale;
  markdown: string;
  githubEditUrl: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const isEn = locale === 'en';

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  async function copyMarkdown() {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        setCopied(false);
        timerRef.current = null;
      }, 1800);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-fd-border pb-4 pt-1">
      <button
        type="button"
        onClick={copyMarkdown}
        className="inline-flex items-center gap-1.5 rounded-md border border-fd-border bg-fd-secondary/60 px-2.5 py-1 text-xs font-medium text-fd-foreground transition-colors hover:bg-fd-accent"
      >
        {copied ? (
          <Check className="size-3.5 text-fd-primary" />
        ) : (
          <Copy className="size-3.5 text-fd-muted-foreground" />
        )}
        <span>
          {copied
            ? isEn
              ? 'Copied Markdown'
              : '已复制 Markdown'
            : isEn
              ? 'Copy Markdown'
              : '复制 Markdown'}
        </span>
      </button>

      <a
        href="/llms.txt"
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1.5 rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-xs font-medium text-fd-muted-foreground transition-colors hover:bg-fd-accent hover:text-fd-foreground"
      >
        <Sparkles className="size-3.5" />
        <span>llms.txt</span>
      </a>

      <a
        href={githubEditUrl}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1.5 rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-xs font-medium text-fd-muted-foreground transition-colors hover:bg-fd-accent hover:text-fd-foreground"
      >
        <ExternalLink className="size-3.5" />
        <span>{isEn ? 'Edit on GitHub' : '在 GitHub 编辑'}</span>
      </a>
    </div>
  );
}
