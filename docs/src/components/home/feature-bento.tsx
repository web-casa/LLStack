import Link from 'next/link';
import {
  ArrowUpRight,
  Cpu,
  Database,
  HardDriveDownload,
  KeyRound,
  Rocket,
  ShieldCheck,
} from 'lucide-react';
import { HtaccessLivePreview } from './htaccess-preview';
import { LiveAltchaDemo } from './live-altcha-demo';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';

export function FeatureBento({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12">
      {/* Row 1 · Cell 1 (7 cols): Flagship LiteHTTPD + interactive .htaccess diff viewer */}
      <div className="flex flex-col justify-between border-b border-fd-border p-6 sm:p-8 lg:col-span-7 lg:border-r">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <Rocket className="size-4 text-fd-primary" />
              <span>{isEn ? 'LiteHTTPD Native Engine' : 'LiteHTTPD 深度兼容引擎'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/litehttpd/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>30/30 Diff</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 max-w-xl text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'Apache-grade .htaccess semantics backed by LiteSpeed event-driven throughput. Audit every directive before reload, explain effective routes, and sign active policies with Ed25519.'
              : '兼具 Apache 级 .htaccess 语义与 LiteSpeed 级高并发吞吐。发布前经 litehttpd-audit 严格校验、路由可视化解释，并以 Ed25519 策略签名防止未授权篡改。'}
          </p>
        </div>
        <HtaccessLivePreview locale={locale} />
      </div>

      {/* Row 1 · Cell 2 (5 cols): Live in-browser ALTCHA v1 PoW sandbox */}
      <div className="flex flex-col justify-between border-b border-fd-border bg-fd-card/35 p-6 sm:p-8 lg:col-span-5">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <KeyRound className="size-4 text-fd-primary" />
              <span>{isEn ? 'Built-in Adaptive ALTCHA PoW' : '内置 ALTCHA v1 自适应防护'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/altcha/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>{isEn ? 'Guide' : '原理'}</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'Zero third-party CDNs, zero user tracking. Same-origin static Web Worker solves Tier 0 silently while SQLite persists replay guards across restarts.'
              : '零外网依赖、零第三方追踪。同源静态 Web Worker 无感求解，SQLite 跨重启持久化防重放；遭遇撞库时在 Argon2id 前自动爬升 4 档算力难度。'}
          </p>
        </div>
        <LiveAltchaDemo locale={locale} />
      </div>

      {/* Row 2 · Cell 3 (5 cols): Zero-sudo Privilege Separation + animated boundary wire */}
      <div className="flex flex-col justify-between border-b border-fd-border bg-fd-card/35 p-6 sm:p-8 lg:col-span-5 lg:border-r">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <ShieldCheck className="size-4 text-fd-primary" />
              <span>{isEn ? 'Zero-sudo Privilege Separation' : '零 sudo 双进程权限分离'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/security/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>0 AVC</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'Unprivileged Go daemon (`llstack_t`) crosses a 0660 SO_PEERCRED socket to allowlisted `llstack-priv`, enforcing Go 1.27 os.Root jails, per-site UIDs, and SELinux Enforcing.'
              : '非特权 Go 主进程经 0660 SO_PEERCRED Unix Socket 调用白名单特权助手 llstack-priv，以 Go 1.27 os.Root、独立 www-<site> UID 与 SELinux Enforcing 锁定边界。'}
          </p>
        </div>

        {/* Crisp minimal animated SVG trust-boundary wire */}
        <div className="mt-5 rounded-xl border border-fd-border bg-fd-background p-3.5">
          <svg
            viewBox="0 0 440 76"
            className="h-auto w-full"
            role="img"
            aria-label={isEn ? 'llstack to llstack-priv SO_PEERCRED isolation boundary' : 'llstack 到 llstack-priv 的 SO_PEERCRED 隔离边界'}
          >
            <rect x="2" y="10" width="124" height="56" rx="8" fill="none" stroke="currentColor" className="text-fd-border" strokeWidth="1.2" />
            <text x="16" y="32" className="fill-fd-foreground font-mono text-[11.5px] font-semibold">llstack</text>
            <text x="16" y="51" className="fill-fd-muted-foreground font-mono text-[9.5px]">uid=llstack_t</text>

            <line x1="128" y1="38" x2="162" y2="38" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />

            <rect x="162" y="14" width="116" height="48" rx="7" fill="color-mix(in oklab, var(--color-fd-primary) 10%, transparent)" stroke="var(--color-fd-primary)" strokeWidth="1" strokeDasharray="3 3" />
            <text x="220" y="34" textAnchor="middle" className="fill-fd-primary font-mono text-[10px] font-semibold">SO_PEERCRED</text>
            <text x="220" y="50" textAnchor="middle" className="fill-fd-muted-foreground font-mono text-[9px]">priv.sock 0660</text>

            <line x1="280" y1="38" x2="312" y2="38" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />

            <rect x="314" y="10" width="124" height="56" rx="8" fill="none" stroke="currentColor" className="text-fd-border" strokeWidth="1.2" />
            <text x="328" y="32" className="fill-fd-foreground font-mono text-[11.5px] font-semibold">llstack-priv</text>
            <text x="328" y="51" className="fill-fd-muted-foreground font-mono text-[9.5px]">os.Root · SELinux</text>
          </svg>
        </div>
      </div>

      {/* Row 2 · Cell 4 (7 cols): Signed AEAD Backups & measured L3 DR timeline */}
      <div className="flex flex-col justify-between border-b border-fd-border p-6 sm:p-8 lg:col-span-7">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <HardDriveDownload className="size-4 text-fd-primary" />
              <span>{isEn ? 'Signed AEAD Backups & Cross-OS L3 DR' : '签名加密备份与跨系统 L3 容灾演练'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/backup/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>RTO 7.82s</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 max-w-xl text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'XChaCha20-Poly1305 encryption paired with a separated Ed25519 signing keyring and streaming S3/Cloudflare R2 uploads. Verify archives via non-destructive L1/L2 rehearsals and offline L3 drills.'
              : 'XChaCha20-Poly1305 AEAD 加密 + 独立 Ed25519 密钥环签名，支持 S3/R2 流式上传与 1 字节篡改拒收；内置非破坏性 L1/L2 沙箱演练及实测验证的 EL9 → EL10 异机离线恢复。'}
          </p>
        </div>

        {/* Measured EL9 -> EL10 L3 DR breakdown strip */}
        <div className="mt-5 rounded-xl border border-fd-border bg-fd-background p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-medium text-fd-foreground">
              {isEn ? 'EL9 → EL10 WordPress + MariaDB (4,707 files · 137.5 MB)' : '实测 EL9 → EL10 异机恢复（4,707 文件 · 137.5 MB）'}
            </span>
            <span className="ll-nums font-mono text-fd-primary font-semibold">HTTP 200 OK</span>
          </div>
          <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-[11px]">
            <div className="rounded-lg border border-fd-border bg-fd-card px-3 py-2">
              <div className="text-[10px] text-fd-muted-foreground">L1 Ed25519 + AEAD</div>
              <div className="ll-nums mt-0.5 text-sm font-semibold text-fd-foreground">416 ms</div>
            </div>
            <div className="rounded-lg border border-fd-border bg-fd-card px-3 py-2">
              <div className="text-[10px] text-fd-muted-foreground">dr-restore Engine</div>
              <div className="ll-nums mt-0.5 text-sm font-semibold text-fd-foreground">1,681 ms</div>
            </div>
            <div className="rounded-lg border border-fd-primary/40 bg-fd-primary/5 px-3 py-2">
              <div className="text-[10px] text-fd-primary">End-to-End RTO</div>
              <div className="ll-nums mt-0.5 text-sm font-semibold text-fd-primary">7,822 ms</div>
            </div>
          </div>
        </div>
      </div>

      {/* Row 3 · Cell 5 (6 cols): Standalone Pure-Go SFTP & Multi-Engine Data */}
      <div className="flex flex-col justify-between border-b border-fd-border p-6 sm:p-8 lg:col-span-6 lg:border-b-0 lg:border-r">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <Database className="size-4 text-fd-primary" />
              <span>{isEn ? 'Pure-Go SFTP & Multi-Engine Data Layer' : '独立纯 Go SFTP 与多引擎数据层'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/databases/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>:2222</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'Built-in Go SSH/SFTP server (Argon2id + SSH pubkey) never edits host sshd_config. Manage MariaDB 12.3 LTS, MySQL, PostgreSQL 16–19, REMI PHP 8.5, and per-site Valkey.'
              : '内置纯 Go SFTP 守护进程（Argon2id 与 SSH 公钥认证）绝不修改宿主机 sshd_config；统一托管 MariaDB / MySQL / PostgreSQL、REMI PHP 8.5 与单站点隔离 Valkey。'}
          </p>
        </div>
        <div className="mt-5 flex flex-wrap gap-1.5 font-mono text-[11px] text-fd-muted-foreground">
          {['Pure-Go SFTP :2222', 'MariaDB 12.3 LTS', 'PostgreSQL 16–19', 'REMI PHP 8.5', 'Per-Site Valkey'].map((tag) => (
            <span key={tag} className="rounded-md border border-fd-border bg-fd-background px-2.5 py-1">
              {tag}
            </span>
          ))}
        </div>
      </div>

      {/* Row 3 · Cell 6 (6 cols): Native MCP & Two-Phase Propose-then-Confirm */}
      <div className="flex flex-col justify-between bg-fd-card/35 p-6 sm:p-8 lg:col-span-6">
        <div>
          <div className="flex items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 text-sm font-semibold text-fd-foreground">
              <Cpu className="size-4 text-fd-primary" />
              <span>{isEn ? 'Native MCP & Agent Skills' : '原生 MCP 调度与 Agent Skills'}</span>
            </span>
            <Link
              href={localeHref(locale, '/guide/mcp/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>26 Tools</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <p className="mt-2.5 text-sm leading-relaxed text-fd-muted-foreground">
            {isEn
              ? 'Embedded MCP Streamable HTTP (2025-03-26) for Claude Code, Codex, and Cursor. Enforces scoped PAT isolation and atomic two-phase Propose-then-Confirm on every write.'
              : 'Go 进程内置符合 MCP 2025-03-26 的 Streamable HTTP 端点，开箱对接 Claude Code、Codex 与 Cursor；受限 PAT 隔离且所有写操作均经两阶段预案确认与审计链留痕。'}
          </p>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-fd-foreground">
            1. propose → proposal_token
          </span>
          <span className="text-fd-muted-foreground">→</span>
          <span className="rounded-md border border-fd-primary/40 bg-fd-primary/10 px-2.5 py-1 font-semibold text-fd-primary">
            2. confirm_action (args_sha256)
          </span>
        </div>
      </div>
    </div>
  );
}
