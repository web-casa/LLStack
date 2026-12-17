'use client';

import { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const COMMANDS = {
  zh: [
    {
      id: 'install',
      label: 'EL9 / EL10 安装',
      cmd: 'sudo dnf install -y llstack llstack-selinux && sudo systemctl enable --now llstack-priv llstack',
    },
    {
      id: 'verify',
      label: '体检与审计链校验',
      cmd: 'sudo -u llstack llstack-ctl doctor && sudo -u llstack llstack-ctl audit-verify',
    },
  ],
  en: [
    {
      id: 'install',
      label: 'EL9 / EL10 Install',
      cmd: 'sudo dnf install -y llstack llstack-selinux && sudo systemctl enable --now llstack-priv llstack',
    },
    {
      id: 'verify',
      label: 'Health & Audit Check',
      cmd: 'sudo -u llstack llstack-ctl doctor && sudo -u llstack llstack-ctl audit-verify',
    },
  ],
};

export function InstallCommandBar({ locale }: { locale: Locale }) {
  const items = COMMANDS[locale];
  const [active, setActive] = useState(0);
  const [copied, setCopied] = useState(false);

  const current = items[active];

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(current.cmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  }

  return (
    <div className="mx-auto mt-8 max-w-2xl overflow-hidden rounded-xl border border-fd-border bg-fd-card text-left shadow-xs">
      <div className="flex items-center justify-between border-b border-fd-border bg-fd-muted/40 px-3 py-2">
        <div className="flex items-center gap-1.5">
          <Terminal className="size-3.5 text-fd-muted-foreground" />
          {items.map((item, idx) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActive(idx)}
              className={`rounded-md px-2 py-0.5 text-xs font-medium transition-colors ${
                active === idx
                  ? 'bg-fd-background text-fd-foreground shadow-2xs ring-1 ring-fd-border'
                  : 'text-fd-muted-foreground hover:text-fd-foreground'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={onCopy}
          aria-label={locale === 'en' ? 'Copy command' : '复制命令'}
          className="inline-flex items-center gap-1 rounded-md border border-fd-border bg-fd-background px-2 py-0.5 text-xs font-medium text-fd-muted-foreground transition-colors hover:bg-fd-accent hover:text-fd-foreground"
        >
          {copied ? (
            <>
              <Check className="size-3 text-fd-primary" />
              <span className="text-fd-primary">{locale === 'en' ? 'Copied' : '已复制'}</span>
            </>
          ) : (
            <>
              <Copy className="size-3" />
              <span>{locale === 'en' ? 'Copy' : '复制'}</span>
            </>
          )}
        </button>
      </div>
      <div className="overflow-x-auto px-4 py-3 font-mono text-xs leading-relaxed text-fd-foreground sm:text-[13px]">
        <span className="mr-2 select-none text-fd-primary">$</span>
        <span>{current.cmd}</span>
      </div>
    </div>
  );
}
