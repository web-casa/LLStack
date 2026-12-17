'use client';

import { useEffect, useRef, useState } from 'react';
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
      label: '安装后体检',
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
      label: 'Health Check',
      shortLabel: 'Health Check',
      cmd: 'sudo -u llstack llstack-ctl doctor && sudo -u llstack llstack-ctl audit-verify',
    },
  ],
};

export function InstallCommandBar({ locale }: { locale: Locale }) {
  const items = COMMANDS[locale];
  const [active, setActive] = useState(0);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const current = items[active];

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  function selectTab(idx: number) {
    setActive(idx);
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setCopied(false);
  }

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(current.cmd);
      setCopied(true);
      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        setCopied(false);
        timerRef.current = null;
      }, 1800);
    } catch {
      // ignore
    }
  }

  return (
    <div className="mx-auto mt-10 w-full max-w-[860px] overflow-hidden rounded-xl border border-fd-border bg-fd-card text-left">
      <div className="flex items-center justify-between gap-2 border-b border-fd-border bg-fd-muted/30 px-4 py-2.5">
        <div className="flex min-w-0 items-center gap-1.5">
          <Terminal className="hidden size-4 shrink-0 text-fd-primary sm:block" />
          {items.map((item, idx) => (
            <button
              key={item.id}
              type="button"
              onClick={() => selectTab(idx)}
              className={`ll-spring shrink-0 whitespace-nowrap rounded-md px-3 py-1 text-[13px] font-medium transition-colors ${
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
          className="ll-spring inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-fd-border bg-fd-background px-3 py-1 text-[13px] font-medium text-fd-muted-foreground transition-all hover:bg-fd-accent hover:text-fd-foreground active:scale-[0.97]"
        >
          {copied ? (
            <>
              <Check className="size-3.5 shrink-0 text-fd-primary" />
              <span className="text-fd-primary">{locale === 'en' ? 'Copied' : '已复制'}</span>
            </>
          ) : (
            <>
              <Copy className="size-3.5 shrink-0" />
              <span>{locale === 'en' ? 'Copy' : '复制'}</span>
            </>
          )}
        </button>
      </div>
      <div className="overflow-x-auto px-5 py-3.5 font-mono text-[13px] leading-relaxed text-fd-foreground">
        <span className="mr-2.5 select-none font-semibold text-fd-primary">$</span>
        <span className="whitespace-nowrap">{current.cmd}</span>
      </div>
    </div>
  );
}
