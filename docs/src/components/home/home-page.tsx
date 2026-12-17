import Link from 'next/link';
import {
  ArrowRight,
  ArrowUpRight,
  ExternalLink,
  Server,
  Terminal,
  UserCheck,
  Wrench,
} from 'lucide-react';
import { BrandMark } from '@/components/brand-mark';
import { InstallCommandBar } from './install-command';
import { ConsoleShowcase } from './console-showcase';
import { FeatureBento } from './feature-bento';
import { ArchitectureTabs } from './architecture-tabs';
import { VerificationLedger } from './verification-ledger';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';
import { DEMO_URL, GITHUB_URL, GITHUB_V2_URL, SITE_URL } from '@/lib/site-config';

/**
 * Bespoke Twin-Pillar 12° geometric signal field for the Hero section.
 * Echoes the LLStack #07 Twin-Pillar slanted glyph geometry while remaining
 * strictly within Fumadocs' restrained monochrome + emerald visual grammar.
 */
function TwinPillarSignalField() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 1280 560"
      preserveAspectRatio="xMidYMid slice"
      className="pointer-events-none absolute inset-0 h-full w-full select-none"
    >
      <defs>
        <linearGradient id="ll-pillar-a" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="var(--ll-beam-a)" stopOpacity="0" />
          <stop offset="35%" stopColor="var(--ll-beam-a)" stopOpacity="1" />
          <stop offset="100%" stopColor="var(--ll-beam-a)" stopOpacity="0" />
        </linearGradient>
        <linearGradient id="ll-pillar-b" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="var(--ll-beam-b)" stopOpacity="0" />
          <stop offset="50%" stopColor="var(--ll-beam-b)" stopOpacity="1" />
          <stop offset="100%" stopColor="var(--ll-beam-b)" stopOpacity="0" />
        </linearGradient>
      </defs>

      {/* Architectural vertical hairlines dividing the 1280px frame */}
      <g stroke="var(--ll-contour)" strokeWidth="1">
        <line x1="256" y1="0" x2="256" y2="560" />
        <line x1="1024" y1="0" x2="1024" y2="560" />
        <line x1="0" y1="140" x2="1280" y2="140" strokeDasharray="3 6" />
        <line x1="0" y1="420" x2="1280" y2="420" strokeDasharray="3 6" />
      </g>

      {/* Twin-Pillar 12° slanted architectural beams */}
      <polygon points="478,0 598,0 482,560 362,560" fill="url(#ll-pillar-a)" />
      <polygon points="736,0 856,0 740,560 620,560" fill="url(#ll-pillar-b)" />

      {/* Precision diagonal structural guide edges matching the 12° emblem angle */}
      <g stroke="var(--ll-contour)" strokeWidth="1">
        <line x1="478" y1="0" x2="362" y2="560" />
        <line x1="856" y1="0" x2="740" y2="560" />
      </g>
    </svg>
  );
}

/** Subtle architectural + registration crosshairs placed on 1px border intersections */
function SectionCrosshairs() {
  return (
    <>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute -top-[5px] -left-[5px] z-10 hidden size-[9px] items-center justify-center text-fd-muted-foreground/55 sm:flex"
      >
        <svg viewBox="0 0 9 9" className="size-[9px]">
          <path d="M4.5 0V9M0 4.5H9" stroke="currentColor" strokeWidth="1" />
        </svg>
      </span>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute -top-[5px] -right-[5px] z-10 hidden size-[9px] items-center justify-center text-fd-muted-foreground/55 sm:flex"
      >
        <svg viewBox="0 0 9 9" className="size-[9px]">
          <path d="M4.5 0V9M0 4.5H9" stroke="currentColor" strokeWidth="1" />
        </svg>
      </span>
    </>
  );
}

export function HomePageView({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';

  const roles = [
    {
      num: '01',
      icon: Server,
      title: isEn ? 'IT Administrators' : 'IT 管理员',
      tags: isEn ? ['RPM Lifecycle', 'WHM Directory', 'SELinux'] : ['RPM 生命周期', 'WHM 运维目录', 'SELinux'],
      desc: isEn
        ? 'GPG-signed RPM repositories, WHM host directory, panel Auto-HTTPS, multi-tenant quota plans, and config drift remediation.'
        : 'GPG 签名 RPM 仓库、WHM 宿主机运维目录、面板自动 HTTPS、多租户套餐配额、审计链校验与配置漂移自愈。',
      href: '/guide/for-admins/',
    },
    {
      num: '02',
      icon: UserCheck,
      title: isEn ? 'Site Owners' : '站点用户',
      tags: isEn ? ['WordPress Toolkit', 'MultiPHP', 'Pure-Go SFTP'] : ['WordPress 工具箱', 'MultiPHP', '纯 Go SFTP'],
      desc: isEn
        ? 'Per-site workspace with WordPress CVE scanning, MultiPHP INI & extensions, SSL auto-renewal, os.Root File Manager, and isolated SFTP.'
        : '单站点工作台、WordPress 漏洞扫描、MultiPHP 调优、SSL 自动续期、os.Root 文件管理器与独立 SFTP 账号。',
      href: '/guide/for-users/',
    },
    {
      num: '03',
      icon: Wrench,
      title: isEn ? 'Developers & AI Workflows' : '独立开发者与 AI 运维',
      tags: isEn ? ['MCP 2025-03-26', 'Git & Staging', 'Node.js'] : ['MCP 2025-03-26', 'Git 与预发布', 'Node.js'],
      desc: isEn
        ? 'Git webhooks, isolated Node.js port pools, Staging push/pull, REST API (/api/v1), CLI, and native MCP for Claude Code & Codex.'
        : 'Git Webhook 自动部署、隔离端口池 Node.js 托管、Staging 预发布同步、REST API、CLI 与原生 MCP 智能体调度。',
      href: '/guide/for-developers/',
    },
  ];

  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'LLStack Panel v2.0',
    applicationCategory: 'DeveloperApplication',
    operatingSystem: 'Enterprise Linux 9, Enterprise Linux 10 (AlmaLinux, Rocky Linux, RHEL, CentOS Stream)',
    license: 'https://www.gnu.org/licenses/agpl-3.0.html',
    url: isEn ? `${SITE_URL}/en/` : `${SITE_URL}/`,
    downloadUrl: GITHUB_URL,
    softwareVersion: '2.0.0',
    offers: {
      '@type': 'Offer',
      price: '0',
      priceCurrency: 'USD',
    },
  };

  return (
    <div className="flex flex-1 flex-col">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
      />

      {/* Outer Fumadocs architectural container with continuous 1px side hairlines */}
      <div className="mx-auto w-full max-w-[1280px] flex-1 border-x border-fd-border">
        {/* 1. HERO SECTION */}
        <section className="relative overflow-hidden border-b border-fd-border px-6 py-20 text-center sm:px-10 sm:py-28">
          <TwinPillarSignalField />

          <div className="relative z-10 mx-auto max-w-4xl">
            <Link
              href={localeHref(locale, '/reference/changelog/')}
              className="ll-enter group inline-flex items-center gap-2 whitespace-nowrap rounded-full border border-fd-border bg-fd-background/90 px-3.5 py-1 text-xs font-medium text-fd-muted-foreground backdrop-blur-xs transition-colors hover:border-fd-primary/50 hover:text-fd-foreground"
            >
              <span className="size-1.5 shrink-0 rounded-full bg-fd-primary" aria-hidden="true" />
              <span className="font-mono">
                v2.0 · EL9 / EL10 · SELinux Enforcing
                <span className="hidden sm:inline"> · Go 1.27 · AGPLv3</span>
              </span>
              <ArrowRight className="size-3 shrink-0 transition-transform duration-200 group-hover:translate-x-0.5" />
            </Link>

            <h1 className="ll-enter-1 ll-balance mx-auto mt-7 max-w-3xl text-3xl font-bold tracking-[-0.03em] text-fd-foreground sm:text-5xl sm:leading-[1.1] lg:text-[3.35rem]">
              {isEn ? (
                'Security-First Control Panel for Enterprise Linux & LiteHTTPD'
              ) : (
                <>
                  <span className="inline-block">面向企业级 Linux 的</span>
                  <span className="inline-block">安全优先开源服务器面板</span>
                </>
              )}
            </h1>

            <p className="ll-enter-2 ll-balance mx-auto mt-6 max-w-2xl text-base leading-relaxed text-fd-muted-foreground sm:text-lg">
              {isEn ? (
                'Zero-sudo privilege separation in Go 1.27, Apache-compatible LiteHTTPD velocity, built-in adaptive ALTCHA PoW, signed AEAD backups, and native MCP for AI agents.'
              ) : (
                <>
                  <span className="inline-block">纯 Go 零 sudo 权限分离，</span>
                  <span className="inline-block">兼容 Apache .htaccess 的 LiteHTTPD，</span>
                  <span className="inline-block">内置 ALTCHA 自适应算力防护、</span>
                  <span className="inline-block">签名加密备份与原生 MCP 调度。</span>
                </>
              )}
            </p>

            <div className="ll-enter-2 mt-9 flex flex-wrap items-center justify-center gap-3">
              <Link
                href={localeHref(locale, '/guide/getting-started/')}
                className="ll-spring group inline-flex h-11 items-center gap-2.5 rounded-lg bg-fd-primary pl-5 pr-3.5 text-sm font-semibold text-fd-primary-foreground transition-all hover:opacity-92 active:scale-[0.98]"
              >
                <span>{isEn ? 'Get Started' : '快速开始'}</span>
                <span className="inline-flex size-5 items-center justify-center rounded-md bg-fd-primary-foreground/15">
                  <ArrowRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5" />
                </span>
              </Link>
              <a
                href={DEMO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="ll-spring inline-flex h-11 items-center gap-2 rounded-lg border border-fd-border bg-fd-background px-5 text-sm font-medium text-fd-foreground transition-all hover:bg-fd-accent active:scale-[0.98]"
              >
                <span>{isEn ? 'Live Demo' : '在线演示'}</span>
                <ExternalLink className="size-3.5 text-fd-muted-foreground" />
              </a>
              <a
                href={GITHUB_V2_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="ll-spring inline-flex h-11 items-center gap-2 rounded-lg border border-fd-border bg-fd-card px-5 text-sm font-medium text-fd-muted-foreground transition-all hover:bg-fd-accent hover:text-fd-foreground active:scale-[0.98]"
              >
                <Terminal className="size-3.5" />
                <span>GitHub</span>
              </a>
            </div>

            <div className="ll-enter-3">
              <InstallCommandBar locale={locale} />
            </div>
          </div>
        </section>

        {/* 2. INTERACTIVE CONSOLE SHOWCASE (Double-Bezel + Live Light/Dark Switch) */}
        <section className="relative border-b border-fd-border bg-fd-background">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-2 border-b border-fd-border px-6 py-7 sm:flex-row sm:items-end sm:px-8">
            <h2 className="text-xl font-semibold tracking-[-0.02em] text-fd-foreground sm:text-2xl">
              {isEn
                ? 'Plesk Site Workspace + WHM Host Directory, Unified'
                : '站点工作台 + WHM 宿主机目录，一套面板双重视角'}
            </h2>
            <p className="font-mono text-xs text-fd-muted-foreground">
              {isEn
                ? 'Real AlmaLinux 10 captures · Light & Dark toggle built-in'
                : '真实 AlmaLinux 10 实拍 · 内置浅/深色画布实时切换'}
            </p>
          </div>
          <ConsoleShowcase locale={locale} />
        </section>

        {/* 3. ASYMMETRIC 12-COL INTERACTIVE CAPABILITIES BENTO */}
        <section id="features" className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-2 border-b border-fd-border px-6 py-8 sm:flex-row sm:items-end sm:px-8 sm:py-10">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-[1.7rem]">
              {isEn
                ? 'Engineered like infrastructure software, not a script wrapper'
                : '按服务器基础设施标准打造的六大核心能力'}
            </h2>
            <span className="font-mono text-xs text-fd-muted-foreground">
              {isEn ? 'Interactive .htaccess & live SHA-256 PoW' : '支持下方实时交互校验与浏览器算力实测'}
            </span>
          </div>
          <FeatureBento locale={locale} />
        </section>

        {/* 4. DEEP-DIVE INTERACTIVE ARCHITECTURE TABS */}
        <section className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-2 border-b border-fd-border px-6 py-8 sm:flex-row sm:items-end sm:px-8 sm:py-10">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-[1.7rem]">
              {isEn
                ? 'Inspect the security boundaries, PoW math & AI protocol'
                : '深入权限边界、自适应算力模型与原生 MCP 协议'}
            </h2>
            <Link
              href={localeHref(locale, '/guide/security/')}
              className="group inline-flex items-center gap-1 font-mono text-xs text-fd-muted-foreground transition-colors hover:text-fd-primary"
            >
              <span>{isEn ? 'Threat Model' : '安全威胁模型'}</span>
              <ArrowUpRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </Link>
          </div>
          <ArchitectureTabs locale={locale} />
        </section>

        {/* 5. INTERACTIVE REAL-OS VERIFICATION LEDGER */}
        <section className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-4 border-b border-fd-border bg-fd-card/30 px-6 py-8 sm:flex-row sm:items-end sm:px-8 sm:py-10">
            <div>
              <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-[1.7rem]">
                {isEn
                  ? 'Every claim backed by automated EL9 / EL10 VM acceptance'
                  : '每一项指标均经过 EL9 / EL10 真实虚拟机自动化实测'}
              </h2>
              <p className="mt-1.5 text-sm text-fd-muted-foreground">
                {isEn
                  ? 'Rocky Linux 9.9, AlmaLinux 10.3, Rocky 10.3 & CentOS Stream 10 — zero mocks, zero SELinux workarounds.'
                  : '涵盖 Rocky 9.9、AlmaLinux 10.3、Rocky 10.3 与 CentOS Stream 10，全程 SELinux Enforcing 零放宽。'}
              </p>
            </div>
            <Link
              href={localeHref(locale, '/reference/compatibility/')}
              className="ll-spring group inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-fd-border bg-fd-background px-4 py-2 text-xs font-medium text-fd-foreground transition-all hover:bg-fd-accent active:scale-[0.98]"
            >
              <span>{isEn ? 'Full Compatibility Matrix' : '完整兼容性与实测矩阵'}</span>
              <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
          <VerificationLedger locale={locale} />
        </section>

        {/* 6. NUMBERED ROLE PLAYBOOKS */}
        <section className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-2 border-b border-fd-border px-6 py-8 sm:flex-row sm:items-end sm:px-8 sm:py-10">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-[1.7rem]">
              {isEn ? 'Curated operational paths by role' : '为不同角色梳理的实战路径'}
            </h2>
            <span className="font-mono text-xs text-fd-muted-foreground">
              {isEn ? 'Admin · Site Owner · Developer' : '运维管理员 · 站点用户 · 开发者与 AI'}
            </span>
          </div>

          <div className="grid grid-cols-1 divide-y divide-fd-border md:grid-cols-3 md:divide-x md:divide-y-0">
            {roles.map((r) => {
              const Icon = r.icon;
              return (
                <Link
                  key={r.title}
                  href={localeHref(locale, r.href)}
                  className="ll-spring group relative flex flex-col justify-between p-6 transition-colors hover:bg-fd-muted/30 sm:p-8"
                >
                  <span
                    aria-hidden="true"
                    className="ll-spring absolute inset-x-0 top-0 h-0.5 origin-left scale-x-0 bg-fd-primary transition-transform group-hover:scale-x-100"
                  />
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="ll-nums font-mono text-xs font-semibold text-fd-muted-foreground">
                        {r.num}
                      </span>
                      <Icon className="size-4 text-fd-primary" />
                    </div>
                    <h3 className="mt-4 text-base font-semibold tracking-tight text-fd-foreground">
                      {r.title}
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                      {r.desc}
                    </p>
                    <div className="mt-4 flex flex-wrap gap-1.5">
                      {r.tags.map((t) => (
                        <span
                          key={t}
                          className="rounded border border-fd-border bg-fd-card px-2 py-0.5 font-mono text-[10px] text-fd-muted-foreground"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  </div>
                  <span className="mt-6 inline-flex items-center gap-1.5 text-xs font-medium text-fd-primary">
                    <span>{isEn ? 'Open role guide' : '进入角色指南'}</span>
                    <ArrowRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-1" />
                  </span>
                </Link>
              );
            })}
          </div>
        </section>

        {/* 7. MINIMAL ARCHITECTURAL FUMADOCS FOOTER */}
        <footer className="relative bg-fd-card/35 px-6 py-14 sm:px-8">
          <SectionCrosshairs />
          <div className="grid grid-cols-2 gap-8 md:grid-cols-5">
            <div className="col-span-2">
              <BrandMark />
              <p className="mt-3.5 max-w-xs text-xs leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Open-source Enterprise Linux 9/10 server control panel powered by Go 1.27, Vue 3 & LiteHTTPD. Licensed under AGPL-3.0-or-later.'
                  : '面向 Enterprise Linux 9/10 的开源服务器管理面板，由 Go 1.27、Vue 3 与 LiteHTTPD 驱动，遵循 AGPL-3.0-or-later 协议。'}
              </p>
              <div className="mt-4 flex items-center gap-3 font-mono text-xs text-fd-muted-foreground">
                <a href="/llms.txt" className="transition-colors hover:text-fd-foreground hover:underline">
                  llms.txt
                </a>
                <span>·</span>
                <a href="/sitemap.xml" className="transition-colors hover:text-fd-foreground hover:underline">
                  sitemap.xml
                </a>
              </div>
            </div>

            <div>
              <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Documentation' : '核心文档'}
              </h4>
              <ul className="mt-3.5 space-y-2.5 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/guide/getting-started/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Getting Started' : '快速开始'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/installation/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'RPM Installation' : 'RPM 安装部署'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/sites/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Site Management' : '站点管理'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/wordpress/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'WordPress Toolkit' : 'WordPress 工具箱'}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Security & AI' : '安全与 AI'}
              </h4>
              <ul className="mt-3.5 space-y-2.5 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/guide/security/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Security Architecture' : '安全架构与防护'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/altcha/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'ALTCHA Adaptive PoW' : 'ALTCHA 自适应防护'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/mcp/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'MCP & Agent Skills' : '原生 MCP 与 Skills'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/panel-https/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Panel Auto-HTTPS' : '面板自身 HTTPS'}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Resources' : '参考与社区'}
              </h4>
              <ul className="mt-3.5 space-y-2.5 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/reference/compatibility/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Compatibility Matrix' : '兼容性矩阵'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/api/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'API Reference' : 'API 参考'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/changelog/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Changelog' : '更新日志'}
                  </Link>
                </li>
                <li>
                  <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" className="transition-colors hover:text-fd-foreground">
                    GitHub Issues
                  </a>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/friends/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Ecosystem & Links' : '生态与友链'}
                  </Link>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-12 flex flex-col items-center justify-between gap-2 border-t border-fd-border pt-6 text-xs text-fd-muted-foreground sm:flex-row">
            <span>© {new Date().getFullYear()} LLStack. Released under AGPL-3.0-or-later.</span>
            <span className="font-mono text-[11px]">
              {isEn ? 'Built with Fumadocs · Powered by LiteHTTPD' : '使用 Fumadocs 构建 · 由 LiteHTTPD 驱动'}
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
