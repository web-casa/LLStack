import Link from 'next/link';
import {
  ArrowRight,
  Cpu,
  Database,
  ExternalLink,
  HardDriveDownload,
  KeyRound,
  Rocket,
  Server,
  ShieldCheck,
  Terminal,
  UserCheck,
  Wrench,
} from 'lucide-react';
import { BrandMark } from '@/components/brand-mark';
import { InstallCommandBar } from './install-command';
import { ConsoleShowcase } from './console-showcase';
import { ArchitectureTabs } from './architecture-tabs';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';
import { DEMO_URL, GITHUB_URL, GITHUB_V2_URL, SITE_URL } from '@/lib/site-config';

export function HomePageView({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';

  const features = [
    {
      icon: Rocket,
      title: isEn ? 'LiteHTTPD Native Engine' : 'LiteHTTPD 深度驱动',
      desc: isEn
        ? 'Drop-in Apache .htaccess compatibility with strict JSON audit, route explain, Ed25519 policy signing, LSCache, and 5D BotChallenge.'
        : '原生集成 LiteHTTPD，支持 .htaccess 严格审计（litehttpd-audit）、路由解释、Ed25519 策略签名、LSCache 与 5D BotChallenge。',
      href: '/guide/litehttpd/',
    },
    {
      icon: ShieldCheck,
      title: isEn ? 'Zero-sudo Privilege Separation' : '零 sudo 双进程权限分离',
      desc: isEn
        ? 'Unprivileged Go 1.27 daemon (`llstack_t`) communicates via SO_PEERCRED Unix socket with minimal `llstack-priv`, Go os.Root, systemd slices & SELinux Enforcing.'
        : '非特权 Go 1.27 主进程与白名单特权助手通过 SO_PEERCRED Unix Socket 通信，结合 os.Root、独立 www-<site> UID、systemd 切片与 SELinux Enforcing。',
      href: '/guide/security/',
    },
    {
      icon: KeyRound,
      title: isEn ? 'Built-in Adaptive ALTCHA PoW' : '内置 ALTCHA v1 自适应 PoW',
      desc: isEn
        ? 'Zero-CDN Proof-of-Work login guard enabled by default with SQLite replay persistence, 4-tier adaptive escalation, and optional Turnstile / reCAPTCHA.'
        : '开箱默认开启零外联纯 Go 算力防护，SQLite 跨重启防重放、4 档自适应难度爬升，同时兼容切换 Cloudflare Turnstile 与 Google reCAPTCHA。',
      href: '/guide/altcha/',
    },
    {
      icon: HardDriveDownload,
      title: isEn ? 'Signed AEAD Backups & DR Drills' : '加密签名备份与 L1/L2/L3 演练',
      desc: isEn
        ? 'XChaCha20-Poly1305 encryption + separated Ed25519 signing keyring, streaming S3/R2 uploads, non-destructive rehearsals, and 7.8s cross-OS L3 restore.'
        : 'XChaCha20-Poly1305 AEAD 加密 + 独立 Ed25519 密钥环签名，支持 S3/R2 流式备份、非破坏性沙箱演练与 EL9 → EL10 跨系统 7.8 秒端到端容灾恢复。',
      href: '/guide/backup/',
    },
    {
      icon: Database,
      title: isEn ? 'Pure-Go SFTP & Multi-Engine Data' : '独立纯 Go SFTP 与多引擎数据层',
      desc: isEn
        ? 'Standalone SFTP server (:2222) that never touches host sshd_config, paired with MariaDB 12.3 LTS, MySQL, PostgreSQL 16–19, REMI PHP 8.5, and per-site Valkey.'
        : '内置独立纯 Go SFTP 服务（:2222）永不修改宿主机 sshd_config；原生管理 MariaDB / MySQL / PostgreSQL、REMI PHP 8.5 与单站点 Valkey/Redis 隔离。',
      href: '/guide/databases/',
    },
    {
      icon: Cpu,
      title: isEn ? 'Native MCP & AI Agent Skills' : '原生 MCP 与 AI Agent Skills',
      desc: isEn
        ? 'Built-in MCP Streamable HTTP (2025-03-26) endpoint with 26 tools, scoped PAT isolation, and atomic Propose-then-Confirm for Claude Code, Codex & Cursor.'
        : '原生内置符合 MCP 2025-03-26 的 Streamable HTTP 服务端与 26 项运维工具，受限 PAT 隔离与两阶段确认机制，安全赋能 Claude Code / Codex / Cursor。',
      href: '/guide/mcp/',
    },
  ];

  const metrics = [
    {
      value: '7,966 RPS',
      label: isEn ? 'Rocky 9.9 k6 Baseline' : 'Rocky 9.9 本机 k6 吞吐',
      sub: isEn ? '0.00% err · p95 6.77ms · 0 AVC' : '0.00% 错误率 · p95 6.77ms · 0 AVC',
    },
    {
      value: '25 / 25',
      label: isEn ? 'Real-OS Security Acceptance' : 'EL9 / EL10 实机安全验收',
      sub: isEn ? 'SELinux Enforcing · down to 1C/1GiB' : '全程 SELinux Enforcing · 最低 1C/1GiB',
    },
    {
      value: '30 / 30',
      label: isEn ? 'Apache .htaccess Diff Suite' : 'Apache .htaccess 差分实测',
      sub: isEn ? 'Verified vs Apache 2.4 on EL9 & EL10' : 'EL9 / EL10 双机对照 Apache 2.4',
    },
    {
      value: '7.82 s',
      label: isEn ? 'EL9 → EL10 Cross-OS L3 DR' : 'EL9 → EL10 跨系统容灾 RTO',
      sub: isEn ? '4,707 files + MariaDB verified 200 OK' : '4,707 文件 + 数据库离线验签恢复',
    },
  ];

  const roles = [
    {
      icon: Server,
      title: isEn ? 'IT Administrators' : 'IT 管理员',
      desc: isEn
        ? 'RPM lifecycle, WHM operations directory, panel Auto-HTTPS, multi-tenant plans, SELinux & drift remediation.'
        : 'GPG 签名 RPM 生命周期、WHM 宿主机运维目录、面板自动 HTTPS、多租户套餐配额、SELinux 与配置漂移自愈。',
      href: '/guide/for-admins/',
    },
    {
      icon: UserCheck,
      title: isEn ? 'Site Owners' : '站点用户',
      desc: isEn
        ? 'WordPress Toolkit, MultiPHP INI & extensions, SSL auto-renewal, os.Root File Manager, and isolated SFTP.'
        : '站点工作台、WordPress 工具箱、MultiPHP 调优、SSL 自动续期、os.Root 在线文件编辑器与独立 SFTP 账号。',
      href: '/guide/for-users/',
    },
    {
      icon: Wrench,
      title: isEn ? 'Developers & AI Workflows' : '独立开发者与 AI 运维',
      desc: isEn
        ? 'Git webhooks, isolated Node.js port pools, Staging push/pull, REST API (/api/v1), CLI & native MCP.'
        : 'Git Webhook 自动部署、隔离端口池 Node.js 托管、Staging 预发布同步、REST API、CLI 与原生 MCP 调度。',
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
        <section className="ll-grid-bg relative border-b border-fd-border px-6 py-16 text-center sm:px-10 sm:py-24">
          <div className="mx-auto max-w-3xl">
            <Link
              href={localeHref(locale, '/reference/changelog/')}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-full border border-fd-border bg-fd-background/90 px-3 py-1 text-xs font-medium text-fd-muted-foreground transition-colors hover:border-fd-primary/50 hover:text-fd-foreground"
            >
              <span className="size-1.5 shrink-0 rounded-full bg-fd-primary" aria-hidden="true" />
              <span className="font-mono">
                v2.0 · EL9 / EL10 · SELinux Enforcing
                <span className="hidden sm:inline"> · Go 1.27 · AGPLv3</span>
              </span>
              <ArrowRight className="size-3 shrink-0" />
            </Link>

            <h1 className="ll-balance mt-6 text-3xl font-bold tracking-tight text-fd-foreground sm:text-5xl sm:leading-[1.15]">
              {isEn ? (
                'Security-First Control Panel for Enterprise Linux & LiteHTTPD'
              ) : (
                <>
                  <span className="inline-block">面向企业级 Linux 的</span>
                  <span className="inline-block">安全优先开源服务器面板</span>
                </>
              )}
            </h1>

            <p className="ll-balance mx-auto mt-5 max-w-2xl text-base leading-relaxed text-fd-muted-foreground sm:text-lg">
              {isEn
                ? 'Pure-Go privilege separation, Apache-compatible LiteHTTPD performance, built-in adaptive ALTCHA PoW, signed AEAD backups, and native MCP for AI agents — zero sudo, zero bloat.'
                : '纯 Go 零 sudo 权限分离、兼容 Apache .htaccess 的 LiteHTTPD、内置 ALTCHA 自适应防护、签名加密备份与原生 MCP 调度。'}
            </p>

            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Link
                href={localeHref(locale, '/guide/getting-started/')}
                className="inline-flex h-10 items-center gap-2 rounded-lg bg-fd-primary px-5 text-sm font-medium text-fd-primary-foreground transition-opacity hover:opacity-90"
              >
                <span>{isEn ? 'Get Started' : '快速开始'}</span>
                <ArrowRight className="size-4" />
              </Link>
              <a
                href={DEMO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-fd-border bg-fd-background px-5 text-sm font-medium text-fd-foreground transition-colors hover:bg-fd-accent"
              >
                <span>{isEn ? 'Live Demo' : '在线演示'}</span>
                <ExternalLink className="size-3.5 text-fd-muted-foreground" />
              </a>
              <a
                href={GITHUB_V2_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-fd-border bg-fd-card px-5 text-sm font-medium text-fd-muted-foreground transition-colors hover:bg-fd-accent hover:text-fd-foreground"
              >
                <Terminal className="size-3.5" />
                <span>GitHub</span>
              </a>
            </div>

            <InstallCommandBar locale={locale} />
          </div>
        </section>

        {/* 2. INTERACTIVE CONSOLE SHOWCASE */}
        <section className="border-b border-fd-border bg-fd-background">
          <div className="flex flex-col justify-between gap-2 border-b border-fd-border px-6 py-5 sm:flex-row sm:items-end sm:px-8">
            <div>
              <p className="font-mono text-xs font-medium uppercase tracking-wider text-fd-primary">
                {isEn ? 'Interactive Console Preview' : '双视角控制台实机预览'}
              </p>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-fd-foreground sm:text-2xl">
                {isEn
                  ? 'Plesk Site Workspace + WHM Host Directory, Unified'
                  : '站点工作台 + WHM 宿主机目录，一套面板双重视角'}
              </h2>
            </div>
            <p className="text-xs text-fd-muted-foreground">
              {isEn
                ? 'Captured on live AlmaLinux 10 · Switch page theme to preview Dark Mode'
                : '基于真实 AlmaLinux 10 环境实拍 · 切换站点主题即可实时对比深色界面'}
            </p>
          </div>
          <ConsoleShowcase locale={locale} />
        </section>

        {/* 3. CORE CAPABILITIES 6-CELL BORDER BENTO GRID */}
        <section id="features" className="border-b border-fd-border">
          <div className="border-b border-fd-border px-6 py-8 sm:px-8">
            <p className="font-mono text-xs font-medium uppercase tracking-wider text-fd-primary">
              {isEn ? 'Architecture & Capabilities' : '核心能力矩阵'}
            </p>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight text-fd-foreground">
              {isEn
                ? 'Engineered like infrastructure software, not a script wrapper'
                : '按服务器基础设施标准打造的六大核心能力'}
            </h2>
          </div>

          <div className="grid grid-cols-1 divide-y divide-fd-border md:grid-cols-2 md:divide-y-0 lg:grid-cols-3">
            {features.map((f, idx) => {
              const Icon = f.icon;
              return (
                <Link
                  key={f.title}
                  href={localeHref(locale, f.href)}
                  className={`group flex flex-col justify-between p-6 transition-colors hover:bg-fd-muted/35 sm:p-7 ${
                    idx % 3 !== 2 ? 'lg:border-r lg:border-fd-border' : ''
                  } ${idx % 2 !== 1 ? 'md:border-r md:border-fd-border lg:border-r' : 'md:border-r-0'} ${
                    idx < 3 ? 'lg:border-b lg:border-fd-border' : ''
                  } ${idx < 4 ? 'md:border-b md:border-fd-border' : ''}`}
                >
                  <div>
                    <div className="inline-flex size-9 items-center justify-center rounded-lg border border-fd-border bg-fd-card text-fd-primary transition-colors group-hover:border-fd-primary/40 group-hover:bg-fd-primary/10">
                      <Icon className="size-4" />
                    </div>
                    <h3 className="mt-4 text-base font-semibold text-fd-foreground">
                      {f.title}
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                      {f.desc}
                    </p>
                  </div>
                  <span className="mt-5 inline-flex items-center gap-1 text-xs font-medium text-fd-muted-foreground transition-colors group-hover:text-fd-primary">
                    <span>{isEn ? 'Learn more' : '查看详情'}</span>
                    <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
                  </span>
                </Link>
              );
            })}
          </div>
        </section>

        {/* 4. DEEP-DIVE INTERACTIVE ARCHITECTURE TABS */}
        <section className="border-b border-fd-border">
          <div className="border-b border-fd-border px-6 py-8 sm:px-8">
            <p className="font-mono text-xs font-medium uppercase tracking-wider text-fd-primary">
              {isEn ? 'Under the Hood' : '深入核心实现'}
            </p>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight text-fd-foreground">
              {isEn
                ? 'Inspect the security boundaries, PoW math & AI protocol'
                : '从权限隔离、自适应 PoW 到原生 MCP 调度'}
            </h2>
          </div>
          <ArchitectureTabs locale={locale} />
        </section>

        {/* 5. REAL-OS VERIFICATION EVIDENCE STRIP */}
        <section className="ll-dot-bg border-b border-fd-border">
          <div className="flex flex-col justify-between gap-3 border-b border-fd-border bg-fd-background/85 px-6 py-6 sm:flex-row sm:items-center sm:px-8">
            <div>
              <p className="font-mono text-xs font-medium uppercase tracking-wider text-fd-primary">
                {isEn ? 'Verified on Real VMs · Zero Mocks' : '真实虚拟机实测基线 · 非 Mock 估算'}
              </p>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-fd-foreground">
                {isEn
                  ? 'Every claim backed by automated EL9 / EL10 acceptance gates'
                  : '每一项指标均经过 Rocky / AlmaLinux / CentOS Stream 实机验证'}
              </h2>
            </div>
            <Link
              href={localeHref(locale, '/reference/compatibility/')}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-fd-border bg-fd-card px-4 py-2 text-xs font-medium text-fd-foreground transition-colors hover:bg-fd-accent"
            >
              <span>{isEn ? 'Full Compatibility Matrix' : '完整兼容性与实测矩阵'}</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>

          <div className="grid grid-cols-1 divide-y divide-fd-border bg-fd-background/90 sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4">
            {metrics.map((m, idx) => (
              <div
                key={m.label}
                className={`p-6 ${idx < 3 ? 'lg:border-r lg:border-fd-border' : ''} ${
                  idx % 2 === 0 ? 'sm:border-r sm:border-fd-border' : ''
                } ${idx < 2 ? 'sm:border-b sm:border-fd-border lg:border-b-0' : ''}`}
              >
                <div className="font-mono text-2xl font-bold tracking-tight text-fd-foreground sm:text-3xl">
                  {m.value}
                </div>
                <div className="mt-1.5 text-sm font-medium text-fd-foreground">{m.label}</div>
                <div className="mt-1 font-mono text-xs text-fd-muted-foreground">{m.sub}</div>
              </div>
            ))}
          </div>
        </section>

        {/* 6. BY ROLE QUICK ENTRY */}
        <section className="border-b border-fd-border">
          <div className="border-b border-fd-border px-6 py-7 sm:px-8">
            <p className="font-mono text-xs font-medium uppercase tracking-wider text-fd-primary">
              {isEn ? 'Choose Your Path' : '按角色快速上手'}
            </p>
            <h2 className="mt-1 text-xl font-semibold tracking-tight text-fd-foreground sm:text-2xl">
              {isEn ? 'Curated workflows for every operator' : '为不同角色梳理的实战路径'}
            </h2>
          </div>

          <div className="grid grid-cols-1 divide-y divide-fd-border md:grid-cols-3 md:divide-x md:divide-y-0">
            {roles.map((r) => {
              const Icon = r.icon;
              return (
                <Link
                  key={r.title}
                  href={localeHref(locale, r.href)}
                  className="group flex flex-col justify-between p-6 transition-colors hover:bg-fd-muted/35 sm:p-7"
                >
                  <div>
                    <Icon className="size-5 text-fd-primary" />
                    <h3 className="mt-3 text-base font-semibold text-fd-foreground">{r.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                      {r.desc}
                    </p>
                  </div>
                  <span className="mt-5 inline-flex items-center gap-1 text-xs font-medium text-fd-primary">
                    <span>{isEn ? 'Open role guide' : '进入指南'}</span>
                    <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
                  </span>
                </Link>
              );
            })}
          </div>
        </section>

        {/* 7. MINIMAL FUMADOCS FOOTER */}
        <footer className="bg-fd-card/40 px-6 py-12 sm:px-8">
          <div className="grid grid-cols-2 gap-8 md:grid-cols-5">
            <div className="col-span-2">
              <BrandMark />
              <p className="mt-3 max-w-xs text-xs leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Open-source Enterprise Linux 9/10 server control panel powered by Go, Vue 3 & LiteHTTPD. Licensed under AGPL-3.0-or-later.'
                  : '面向 Enterprise Linux 9/10 的开源服务器管理面板，由 Go、Vue 3 与 LiteHTTPD 驱动，遵循 AGPL-3.0-or-later 协议。'}
              </p>
              <div className="mt-4 flex items-center gap-3 font-mono text-xs text-fd-muted-foreground">
                <a href="/llms.txt" className="hover:text-fd-foreground">
                  llms.txt
                </a>
                <span>·</span>
                <a href="/sitemap.xml" className="hover:text-fd-foreground">
                  sitemap.xml
                </a>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Documentation' : '核心文档'}
              </h4>
              <ul className="mt-3 space-y-2 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/guide/getting-started/')} className="hover:text-fd-foreground">
                    {isEn ? 'Getting Started' : '快速开始'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/installation/')} className="hover:text-fd-foreground">
                    {isEn ? 'RPM Installation' : 'RPM 安装部署'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/sites/')} className="hover:text-fd-foreground">
                    {isEn ? 'Site Management' : '站点管理'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/wordpress/')} className="hover:text-fd-foreground">
                    {isEn ? 'WordPress Toolkit' : 'WordPress 工具箱'}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Security & AI' : '安全与 AI'}
              </h4>
              <ul className="mt-3 space-y-2 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/guide/security/')} className="hover:text-fd-foreground">
                    {isEn ? 'Security Architecture' : '安全架构与防护'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/altcha/')} className="hover:text-fd-foreground">
                    {isEn ? 'ALTCHA Adaptive PoW' : 'ALTCHA 自适应防护'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/mcp/')} className="hover:text-fd-foreground">
                    {isEn ? 'MCP & Agent Skills' : '原生 MCP 与 Skills'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/panel-https/')} className="hover:text-fd-foreground">
                    {isEn ? 'Panel Auto-HTTPS' : '面板自身 HTTPS'}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-fd-foreground">
                {isEn ? 'Resources' : '参考与社区'}
              </h4>
              <ul className="mt-3 space-y-2 text-xs text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/reference/compatibility/')} className="hover:text-fd-foreground">
                    {isEn ? 'Compatibility Matrix' : '兼容性矩阵'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/api/')} className="hover:text-fd-foreground">
                    {isEn ? 'API Reference' : 'API 参考'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/changelog/')} className="hover:text-fd-foreground">
                    {isEn ? 'Changelog' : '更新日志'}
                  </Link>
                </li>
                <li>
                  <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" className="hover:text-fd-foreground">
                    GitHub Issues
                  </a>
                </li>
                <li>
                  <Link href={localeHref(locale, '/reference/friends/')} className="hover:text-fd-foreground">
                    {isEn ? 'Ecosystem & Links' : '生态与友链'}
                  </Link>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-10 flex flex-col items-center justify-between gap-2 border-t border-fd-border pt-6 text-xs text-fd-muted-foreground sm:flex-row">
            <span>© {new Date().getFullYear()} LLStack. Released under AGPL-3.0-or-later.</span>
            <span>
              {isEn ? 'Built with Fumadocs · Powered by LiteHTTPD' : '使用 Fumadocs 构建 · 由 LiteHTTPD 驱动'}
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
