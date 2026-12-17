'use client';

import { useState } from 'react';
import { Check } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const CASES = [
  {
    id: 'rewrite',
    label: 'RewriteRule',
    rule: `RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^api/(.*)$ index.php?route=$1 [L,QSA]`,
    verdict: { zh: '与 Apache 2.4 一致 · 200 OK', en: 'Matches Apache 2.4 · 200 OK' },
  },
  {
    id: 'filesmatch',
    label: 'FilesMatch',
    rule: `<FilesMatch "^(\\.env|wp-config\\.php)$">\n  Require all denied\n</FilesMatch>`,
    verdict: { zh: '敏感文件已严格拦截 · 403', en: 'Secrets strictly blocked · 403' },
  },
  {
    id: 'lscache',
    label: 'LSCache',
    rule: `CacheLookup on\nRewriteCond %{HTTP_COOKIE} wordpress_logged_in_\nRewriteRule .* - [E=Cache-Control:no-cache]`,
    verdict: { zh: '登录会话自动绕过 · 匿名高速命中', en: 'Bypassed for logged-in · HIT for anon' },
  },
];

export function HtaccessLivePreview({ locale }: { locale: Locale }) {
  const [idx, setIdx] = useState(0);
  const current = CASES[idx];

  return (
    <div className="mt-6 overflow-hidden rounded-xl border border-fd-border bg-fd-background">
      <div className="flex flex-wrap items-center gap-1.5 border-b border-fd-border bg-fd-muted/30 px-3.5 py-2.5">
        {CASES.map((item, i) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setIdx(i)}
            className={`rounded-md px-3 py-1 font-mono text-[13px] transition-colors ${
              idx === i
                ? 'bg-fd-background font-semibold text-fd-foreground ring-1 ring-fd-border'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      <pre className="overflow-x-auto border-b border-fd-border px-4 py-3.5 font-mono text-[13px] leading-relaxed text-fd-foreground">
        <code>{current.rule}</code>
      </pre>

      <div className="flex items-center justify-between gap-2 px-4 py-3 text-[13px]">
        <span className="inline-flex items-center gap-1.5 font-medium text-fd-primary">
          <Check className="size-4 shrink-0" />
          <span>{current.verdict[locale]}</span>
        </span>
        <span className="font-mono text-[13px] text-fd-muted-foreground">30/30 PASS</span>
      </div>
    </div>
  );
}
