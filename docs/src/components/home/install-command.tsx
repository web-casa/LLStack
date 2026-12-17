'use client';

import { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const COMMANDS = {
  zh: [
    {
      id: 'install',
      label: 'EL9 / EL10 安装',
      shortLabel: 'EL9/10 安装',
      cmd: 'sudo dnf install -y llstack llstack-selinux && sudo systemctl enable --now llstack-priv llstack',
    },
    {
      id: 'verify',
      label: '体检与审计链校验',
      shortLabel: '健康体检',
      cmd: 'sudo -u llstack llstack-ctl doctor && sudo -u llstack llstack-ctl audit-verify',
    },
  ],
  en: [
    {
      id: 'install',
      label: 'EL9 / EL10 Install',
      shortLabel: 'EL9/10 Install',
      cmd: 'sudo dnf install -y llstack llstack-selinux && sudo systemctl enable --now llstack-priv llstack',
    },
    {
      id: 'verify',
      label: 'Health & Audit Check',
      shortLabel: 'Health Check',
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
    <div className="mx-auto mt-9 w-full max-w-[840px] rounded-[14px] border border-fd-border bg-fd-muted/45 p-1 text-left">
      <div className="overflow-hidden rounded-[10px] border border-fd-border bg-fd-card">
        <div className="flex items-center justify-between gap-2 border-b border-fd-border bg-fd-muted/35 px-3 py-2">
          <div className="flex min-w-0 items-center gap-1.5">
            <Terminal className="hidden size-3.5 shrink-0 text-fd-primary sm:block" />
            {items.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActive(idx)}
                className={`ll-spring shrink-0 whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  active === idx
                    ? 'bg-fd-background text-fd-foreground ring-1 ring-fd-border'
                    : 'text-fd-muted-foreground hover:text-fd-foreground'
                }`}
              >
                <span className="sm:hidden">{item.shortLabel}</span>
                <span className="hidden sm:inline">{item.label}</span>
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={onCopy}
            aria-label={locale === 'en' ? 'Copy command' : '复制命令'}
            className="ll-spring inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-xs font-medium text-fd-muted-foreground transition-all hover:bg-fd-accent hover:text-fd-foreground active:scale-[0.97]"
          >
            {copied ? (
              <>
                <Check className="size-3 shrink-0 text-fd-primary" />
                <span className="text-fd-primary">{locale === 'en' ? 'Copied' : '已复制'}</span>
              </>
            ) : (
              <>
                <Copy className="size-3 shrink-0" />
                <span>{locale === 'en' ? 'Copy' : '复制'}</span>
              </>
            )}
          </button>
        </div>
        <div className="overflow-x-auto px-4 py-3 font-mono text-[12px] leading-relaxed text-fd-foreground sm:text-[12.5px]">
          <span className="mr-2 select-none font-semibold text-fd-primary">$</span>
          <span className="whitespace-nowrap">{current.cmd}</span>
        </div>
      </div>
    </div>
  );
}
