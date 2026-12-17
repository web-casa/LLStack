import Link from 'next/link';
import {
  ArrowRight,
  ArrowUpRight,
  Cpu,
  HardDriveDownload,
  KeyRound,
  Rocket,
  ShieldCheck,
} from 'lucide-react';
import { HtaccessLivePreview } from './htaccess-preview';
import { LiveAltchaDemo } from './live-altcha-demo';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';
import { LITEHTTPD_URL } from '@/lib/site-config';

export function FeatureBento({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12">
      {/* 1. LiteHTTPD Native Engine (7 cols) */}
      <div className="flex flex-col justify-between border-b border-fd-border p-8 sm:p-10 lg:col-span-7 lg:border-r">
        <div>
          <div className="flex items-center justify-between gap-4">
            <h3 className="inline-flex items-center gap-2.5 text-lg font-semibold tracking-tight text-fd-foreground sm:text-xl">
              <Rocket className="size-5 shrink-0 text-fd-primary" />
              <span>{isEn ? 'LiteHTTPD Native Engine' : 'LiteHTTPD 原生兼容引擎'}</span>
            </h3>
            <div className="flex shrink-0 items-center gap-3">
              <a
                href={LITEHTTPD_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="group inline-flex items-center gap-1 text-sm font-medium text-fd-primary transition-opacity hover:opacity-85"
              >
                <span>litehttpd.com</span>
                <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </a>
              <span aria-hidden="true" className="text-fd-border">·</span>
              <Link
                href={localeHref(locale, '/guide/litehttpd/')}
                className="group inline-flex items-center gap-1 text-sm font-medium text-fd-muted-foreground transition-colors hover:text-fd-primary"
              >
                <span>{isEn ? 'Details' : '详情'}</span>
                <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </Link>
            </div>
          </div>
          <p className="mt-3 max-w-xl text-[15px] leading-[1.7] text-fd-muted-foreground">
            {isEn
              ? 'Apache .htaccess compatibility paired with LiteSpeed event-driven throughput, pre-reload static audit, and LSCache.'
              : '兼容 Apache .htaccess 语法并具备 LiteSpeed 级并发性能，内置上线前严格静态审计与 LSCache。'}
          </p>
        </div>
        <HtaccessLivePreview locale={locale} />
      </div>

      {/* 2. Built-in Adaptive ALTCHA PoW (5 cols) */}
      <div className="flex flex-col justify-between border-b border-fd-border bg-fd-card/30 p-8 sm:p-10 lg:col-span-5">
        <div>
          <div className="flex items-center justify-between gap-4">
            <h3 className="inline-flex items-center gap-2.5 text-lg font-semibold tracking-tight text-fd-foreground sm:text-xl">
              <KeyRound className="size-5 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Built-in Adaptive ALTCHA' : '内置 ALTCHA 自适应防护'}</span>
            </h3>
            <Link
              href={localeHref(locale, '/guide/altcha/')}
              className="group inline-flex shrink-0 items-center gap-1 text-sm font-medium text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>{isEn ? 'Guide' : '原理'}</span>
              <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-3 text-[15px] leading-[1.7] text-fd-muted-foreground">
            {isEn
              ? 'Zero external CDNs, works in air-gapped networks. Escalates PoW difficulty automatically when brute-force hits.'
              : '默认开启且零外网依赖，内网主机无障碍运行；遭遇撞库时自动阶梯提升算力难度。'}
          </p>
        </div>
        <LiveAltchaDemo locale={locale} />
      </div>

      {/* 3. Zero-sudo Privilege Separation (6 cols) */}
      <div className="flex flex-col justify-between border-b border-fd-border bg-fd-card/30 p-8 sm:p-10 lg:col-span-6 lg:border-b-0 lg:border-r">
        <div>
          <div className="flex items-center justify-between gap-4">
            <h3 className="inline-flex items-center gap-2.5 text-lg font-semibold tracking-tight text-fd-foreground sm:text-xl">
              <ShieldCheck className="size-5 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Zero-sudo Privilege Separation' : '零 sudo 权限分离与 SELinux'}</span>
            </h3>
            <Link
              href={localeHref(locale, '/guide/security/')}
              className="group inline-flex shrink-0 items-center gap-1 text-sm font-medium text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>{isEn ? 'Security' : '安全架构'}</span>
              <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-3 text-[15px] leading-[1.7] text-fd-muted-foreground">
            {isEn
              ? 'The Go panel runs unprivileged and never invokes sudo. Host actions cross a SO_PEERCRED Unix socket under SELinux Enforcing.'
              : '面板主进程以非特权运行、彻底告别 sudo；所有系统操作经白名单 Unix Socket 与独立 UID 隔离执行。'}
          </p>
        </div>

        {/* Clean, generous 3-step boundary strip (no tiny illegible SVG text) */}
        <div className="mt-7 grid grid-cols-1 gap-3 sm:grid-cols-[1fr_auto_1fr_auto_1fr] sm:items-center">
          <div className="rounded-xl border border-fd-border bg-fd-background px-4 py-3.5">
            <div className="font-mono text-sm font-semibold text-fd-foreground">llstack</div>
            <div className="mt-1 text-[13px] text-fd-muted-foreground">
              {isEn ? 'Unprivileged UI & API' : '非特权主进程'}
            </div>
          </div>

          <ArrowRight className="mx-auto hidden size-4 text-fd-primary sm:block" aria-hidden="true" />

          <div className="rounded-xl border border-dashed border-fd-primary/50 bg-fd-primary/5 px-4 py-3.5">
            <div className="font-mono text-sm font-semibold text-fd-primary">SO_PEERCRED</div>
            <div className="mt-1 text-[13px] text-fd-muted-foreground">
              {isEn ? 'Allowlisted RPC' : '白名单 Unix Socket'}
            </div>
          </div>

          <ArrowRight className="mx-auto hidden size-4 text-fd-primary sm:block" aria-hidden="true" />

          <div className="rounded-xl border border-fd-border bg-fd-background px-4 py-3.5">
            <div className="font-mono text-sm font-semibold text-fd-foreground">llstack-priv</div>
            <div className="mt-1 text-[13px] text-fd-muted-foreground">
              {isEn ? 'os.Root · SELinux' : 'os.Root · 零 AVC'}
            </div>
          </div>
        </div>
      </div>

      {/* 4. Signed Backups, Pure-Go SFTP & Native MCP (6 cols) */}
      <div className="flex flex-col justify-between p-8 sm:p-10 lg:col-span-6">
        <div>
          <div className="flex items-center justify-between gap-4">
            <h3 className="inline-flex items-center gap-2.5 text-lg font-semibold tracking-tight text-fd-foreground sm:text-xl">
              <HardDriveDownload className="size-5 shrink-0 text-fd-primary" />
              <span>{isEn ? 'Encrypted DR & Native MCP' : '加密容灾备份与原生 MCP'}</span>
            </h3>
            <Link
              href={localeHref(locale, '/guide/mcp/')}
              className="group inline-flex shrink-0 items-center gap-1 text-sm font-medium text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>MCP &amp; DR</span>
              <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-3 text-[15px] leading-[1.7] text-fd-muted-foreground">
            {isEn
              ? 'Ed25519-signed AEAD backups with non-destructive rehearsals, standalone pure-Go SFTP, and built-in MCP for Claude Code & Codex.'
              : '内置 Ed25519 签名加密备份、独立纯 Go SFTP，并原生提供面向 Claude Code 与 Codex 的安全 MCP 端点。'}
          </p>
        </div>

        <div className="mt-7 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Link
            href={localeHref(locale, '/guide/backup/')}
            className="ll-spring group rounded-xl border border-fd-border bg-fd-background p-4 transition-colors hover:border-fd-primary/40"
          >
            <div className="ll-nums font-mono text-xl font-bold text-fd-primary">7.82 s</div>
            <div className="mt-1 text-sm font-medium text-fd-foreground">
              {isEn ? 'EL9 → EL10 Cross-OS L3 Restore' : 'EL9 → EL10 跨系统容灾恢复'}
            </div>
            <div className="mt-1 text-[13px] text-fd-muted-foreground">
              {isEn ? 'XChaCha20-Poly1305 + Ed25519' : 'AEAD 加密 + 独立签名校验'}
            </div>
          </Link>

          <Link
            href={localeHref(locale, '/guide/mcp/')}
            className="ll-spring group rounded-xl border border-fd-border bg-fd-background p-4 transition-colors hover:border-fd-primary/40"
          >
            <div className="inline-flex items-center gap-1.5 font-mono text-xl font-bold text-fd-foreground">
              <Cpu className="size-5 text-fd-primary" />
              <span className="ll-nums">26 Tools</span>
            </div>
            <div className="mt-1 text-sm font-medium text-fd-foreground">
              {isEn ? 'MCP Streamable HTTP' : '原生 MCP 运维工具集'}
            </div>
            <div className="mt-1 text-[13px] text-fd-muted-foreground">
              {isEn ? 'Two-phase Propose → Confirm' : '写操作强制两阶段确认'}
            </div>
          </Link>
        </div>
      </div>
    </div>
  );
}
