'use client';

import { useState } from 'react';
import Link from 'next/link';
import {
  Check,
  Cpu,
  HardDriveDownload,
  Package,
  Rocket,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  Workflow,
  Zap,
} from 'lucide-react';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';

const STACK_UPGRADES = [
  { name: 'php', prev: '8.3', next: '8.6', pct: '82%' },
  { name: 'pg', prev: '16', next: '19', pct: '86%' },
  { name: 'mariadb', prev: '11.4', next: '12.3', pct: '90%' },
];

export function V2BentoShowcase({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [altchaOn, setAltchaOn] = useState(true);

  const cardBase =
    'll-spring group relative flex flex-col justify-between overflow-hidden rounded-2xl border border-fd-border bg-fd-card/75 p-6 transition-all hover:border-fd-primary/40 hover:bg-fd-card sm:p-7';

  return (
    <div className="p-5 sm:p-8">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3 md:gap-5">
        {/* 1. Hero 2x2 Feature Card — LLStack 2.0 */}
        <Link
          href={localeHref(locale, '/reference/changelog/')}
          style={{ backgroundImage: 'var(--ll-bento-hero-bg)' }}
          className={`${cardBase} min-h-[340px] md:col-span-2 md:row-span-2 md:min-h-[520px]`}
        >
          <div className="flex flex-1 items-center justify-center py-8">
            <span className="ll-nums select-none font-sans text-[6.75rem] font-extrabold leading-none tracking-[-0.06em] text-fd-primary transition-transform duration-300 group-hover:scale-[1.03] sm:text-[9.5rem] lg:text-[11.5rem]">
              2.0
            </span>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground sm:text-lg">
              <Sparkles className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'LLStack 2.0 "Twin Pillar"' : 'LLStack 2.0 “Twin Pillar”'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'Built for EL9 / EL10 with Go 1.27, Vue 3, and native LiteHTTPD'
                : '面向 EL9 / EL10，基于 Go 1.27、Vue 3 与 LiteHTTPD 全面重构'}
            </p>
          </div>
        </Link>

        {/* 2. Zero-sudo Privilege Boundary (crossed-out old -> new) */}
        <Link
          href={localeHref(locale, '/guide/security/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 items-center justify-center py-6">
            <div className="flex items-center gap-3 font-mono text-lg tracking-tight sm:text-xl">
              <span className="text-fd-muted-foreground/75 line-through decoration-fd-primary decoration-2">
                sudo
              </span>
              <span className="text-fd-muted-foreground" aria-hidden="true">
                →
              </span>
              <span className="font-bold text-fd-foreground">priv.sock</span>
            </div>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <TerminalSquare className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Zero-sudo Isolation' : '零 sudo 权限分离'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'SO_PEERCRED allowlisted IPC with Go os.Root'
                : 'SO_PEERCRED 白名单通信与 os.Root 沙箱'}
            </p>
          </div>
        </Link>

        {/* 3. Modern Runtime Stack Upgrades (3 crisp bars) */}
        <Link
          href={localeHref(locale, '/guide/php/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 flex-col justify-center gap-3.5 py-4">
            {STACK_UPGRADES.map((row) => (
              <div
                key={row.name}
                className="grid grid-cols-[62px_1fr_auto] items-center gap-3 font-mono text-[13px]"
              >
                <span className="text-fd-muted-foreground">{row.name}</span>
                <div className="h-2 overflow-hidden rounded-full bg-fd-border/75">
                  <div
                    className="h-full rounded-full bg-fd-primary transition-all duration-300 group-hover:opacity-90"
                    style={{ width: row.pct }}
                  />
                </div>
                <span className="ll-nums whitespace-nowrap text-right text-fd-muted-foreground">
                  {row.prev} <span className="text-fd-primary">→</span>{' '}
                  <strong className="font-semibold text-fd-foreground">{row.next}</strong>
                </span>
              </div>
            ))}
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <Package className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Modern Runtime Stack' : '企业级栈全面焕新'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'REMI PHP 8.6, PostgreSQL 19 & MariaDB 12.3 LTS'
                : '原生托管 PHP 8.6、PostgreSQL 19 与 MariaDB 12.3 LTS'}
            </p>
          </div>
        </Link>

        {/* 4. SELinux Enforcing Shield Medallion */}
        <Link
          href={localeHref(locale, '/guide/security/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 items-center justify-center py-6">
            <div
              className="flex size-20 items-center justify-center rounded-full border border-fd-primary/25 transition-transform duration-300 group-hover:scale-105"
              style={{ boxShadow: '0 0 0 9px var(--ll-bento-ring), 0 12px 28px -10px var(--ll-bento-glow)' }}
            >
              <div className="flex size-14 items-center justify-center rounded-full bg-fd-primary text-fd-primary-foreground">
                <ShieldCheck className="size-7" />
              </div>
            </div>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <ShieldCheck className="size-4 shrink-0 text-fd-primary" />
              <span>SELinux Enforcing</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'Enforcing by default · 25/25 gates with 0 AVC'
                : '全链路强制模式运行，实测 25/25 零 AVC'}
            </p>
          </div>
        </Link>

        {/* 5. Dual-Arch Native RPM Chip Medallion */}
        <Link
          href={localeHref(locale, '/guide/installation/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 flex-col items-center justify-center gap-3 py-5">
            <div
              className="flex size-16 items-center justify-center rounded-2xl border border-fd-primary/35 bg-fd-background text-fd-primary transition-transform duration-300 group-hover:scale-105"
              style={{ boxShadow: '0 0 0 7px var(--ll-bento-ring), 0 12px 24px -10px var(--ll-bento-glow)' }}
            >
              <Cpu className="size-7" />
            </div>
            <span className="font-mono text-[13px] font-medium text-fd-muted-foreground">
              amd64 · arm64
            </span>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <Cpu className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Native Dual-Arch RPM' : '双架构原生 RPM'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'GPG-signed DNF repos for x86_64 & ARM64'
                : 'GPG 签名仓库，原生支持 x86_64 与 ARM64'}
            </p>
          </div>
        </Link>

        {/* 6. Built-in ALTCHA PoW Interactive Toggle */}
        <div className={`${cardBase} min-h-[248px]`}>
          <div className="flex flex-1 items-center justify-center py-6">
            <div className="flex items-center gap-4">
              <span className="font-mono text-base font-medium text-fd-muted-foreground">
                ALTCHA
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={altchaOn}
                aria-label={isEn ? 'Toggle ALTCHA Proof-of-Work preview' : '切换 ALTCHA 算力防护演示开关'}
                onClick={() => setAltchaOn((v) => !v)}
                className={`ll-spring relative inline-flex h-11 w-20 shrink-0 cursor-pointer items-center rounded-full p-1.5 transition-colors ${
                  altchaOn ? 'bg-fd-primary' : 'bg-fd-muted-foreground/30'
                }`}
              >
                <span
                  className={`ll-spring inline-block size-8 rounded-full bg-white shadow-sm transition-transform ${
                    altchaOn ? 'translate-x-9' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          </div>

          <Link href={localeHref(locale, '/guide/altcha/')} className="block">
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground transition-colors group-hover:text-fd-primary">
              <Zap className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Built-in ALTCHA PoW' : '默认内置 ALTCHA'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {altchaOn
                ? isEn
                  ? 'Zero-CDN adaptive PoW active out of the box'
                  : '零外联自适应算力防护，防撞库无追踪'
                : isEn
                  ? 'Switch anytime to Turnstile or reCAPTCHA'
                  : '随时可按需切换为 Turnstile 或 reCAPTCHA'}
            </p>
          </Link>
        </div>

        {/* 7. LiteHTTPD .htaccess Compatibility Stamp */}
        <Link
          href={localeHref(locale, '/guide/litehttpd/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 items-center justify-center py-6">
            <div className="inline-flex items-center gap-3 rounded-xl border border-fd-border bg-fd-background px-4 py-3 font-mono">
              <span className="text-base font-semibold text-fd-foreground">.htaccess</span>
              <span className="ll-nums inline-flex items-center gap-1 rounded-md bg-fd-primary/12 px-2 py-0.5 text-[13px] font-semibold text-fd-primary">
                <Check className="size-3.5" />
                30/30
              </span>
            </div>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <Rocket className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'LiteHTTPD Engine' : 'LiteHTTPD 原生引擎'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'Apache 2.4 diff-verified with strict audit & LSCache'
                : 'Apache 2.4 差分兼容，内置严格审计与 LSCache'}
            </p>
          </div>
        </Link>

        {/* 8. Cross-OS Encrypted DR 7.82s */}
        <Link
          href={localeHref(locale, '/guide/backup/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 flex-col items-center justify-center py-5">
            <span className="ll-nums font-mono text-4xl font-bold tracking-[-0.04em] text-fd-primary transition-transform duration-300 group-hover:scale-105 sm:text-[2.75rem]">
              7.82s
            </span>
            <span className="mt-1.5 font-mono text-[13px] text-fd-muted-foreground">
              EL9 → EL10 L3 DR
            </span>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <HardDriveDownload className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Signed AEAD Recovery' : '签名加密容灾'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'XChaCha20 + Ed25519 verified cross-OS restore'
                : 'XChaCha20 + Ed25519 验签，跨系统秒级恢复'}
            </p>
          </div>
        </Link>

        {/* 9. Native MCP Protocol Endpoint */}
        <Link
          href={localeHref(locale, '/guide/mcp/')}
          className={`${cardBase} min-h-[248px]`}
        >
          <div className="flex flex-1 items-center justify-center py-6">
            <div className="inline-flex items-center gap-3 rounded-xl border border-fd-border bg-fd-background px-4 py-3 font-mono">
              <span className="inline-flex items-center gap-2 text-base font-semibold text-fd-foreground">
                <span className="size-2.5 rounded-full bg-fd-primary" aria-hidden="true" />
                /mcp
              </span>
              <span className="ll-nums rounded-md bg-fd-secondary px-2 py-0.5 text-[13px] font-medium text-fd-muted-foreground">
                26 tools
              </span>
            </div>
          </div>

          <div>
            <div className="inline-flex items-center gap-2 text-base font-semibold tracking-tight text-fd-foreground">
              <Workflow className="size-4 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Native MCP Protocol' : '原生 MCP 调度'}</span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-fd-muted-foreground">
              {isEn
                ? 'Two-phase confirm for Claude Code & Codex'
                : '两阶段安全确认，直连 Claude Code 与 Codex'}
            </p>
          </div>
        </Link>
      </div>
    </div>
  );
}
