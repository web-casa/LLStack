'use client';

import { useState } from 'react';
import { Check } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const CASES = [
  {
    id: 'rewrite',
    label: 'RewriteRule + QSA',
    rule: `RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^api/(.*)$ index.php?route=$1 [L,QSA]`,
    apache: '200 OK · route=v2&page=1',
    litehttpd: '200 OK · route=v2&page=1',
    audit: 'PASS · 0 warnings',
  },
  {
    id: 'filesmatch',
    label: 'FilesMatch .env',
    rule: `<FilesMatch "^(\\.env|wp-config\\.php)$">\n  Require all denied\n</FilesMatch>`,
    apache: '403 Forbidden (blocked)',
    litehttpd: '403 Forbidden (blocked)',
    audit: 'PASS · strict guard',
  },
  {
    id: 'auth',
    label: 'AuthType Basic',
    rule: `AuthType Basic\nAuthName "Admin Zone"\nAuthUserFile /srv/llstack/sites/shop/home/.htpasswd\nRequire valid-user`,
    apache: '401 → 200 OK (valid user)',
    litehttpd: '401 → 200 OK (docroot jailed)',
    audit: 'PASS · LFI-safe',
  },
  {
    id: 'lscache',
    label: 'LSCache Bypass',
    rule: `CacheLookup on\nRewriteCond %{HTTP_COOKIE} wordpress_logged_in_\nRewriteRule .* - [E=Cache-Control:no-cache]`,
    apache: 'N/A (LiteHTTPD Native)',
    litehttpd: 'MISS (private session) / HIT (anon)',
    audit: 'EXTENSION PASS',
  },
];

export function HtaccessLivePreview({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [idx, setIdx] = useState(0);
  const current = CASES[idx];

  return (
    <div className="mt-5 overflow-hidden rounded-xl border border-fd-border bg-fd-background">
      <div className="flex flex-wrap items-center gap-1 border-b border-fd-border bg-fd-muted/35 px-2.5 py-2">
        {CASES.map((item, i) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setIdx(i)}
            className={`rounded-md px-2 py-0.5 font-mono text-[11px] transition-colors ${
              idx === i
                ? 'bg-fd-background font-semibold text-fd-foreground ring-1 ring-fd-border'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      <pre className="overflow-x-auto border-b border-fd-border px-3.5 py-3 font-mono text-[11.5px] leading-relaxed text-fd-foreground">
        <code>{current.rule}</code>
      </pre>

      <div className="grid grid-cols-1 gap-2 px-3.5 py-2.5 font-mono text-[11px] sm:grid-cols-3">
        <div>
          <div className="text-[10px] text-fd-muted-foreground">Apache 2.4</div>
          <div className="mt-0.5 text-fd-foreground">{current.apache}</div>
        </div>
        <div>
          <div className="text-[10px] text-fd-muted-foreground">LiteHTTPD</div>
          <div className="mt-0.5 text-fd-foreground">{current.litehttpd}</div>
        </div>
        <div className="sm:text-right">
          <div className="text-[10px] text-fd-muted-foreground">
            {isEn ? 'Audit Verdict' : '差分审计结论'}
          </div>
          <div className="mt-0.5 inline-flex items-center gap-1 font-semibold text-fd-primary">
            <Check className="size-3" />
            <span>{current.audit}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
