import Link from 'next/link';
import {
  ArrowRight,
  Play,
  Server,
  Terminal,
  UserCheck,
  Wrench,
} from 'lucide-react';
import { BrandMark } from '@/components/brand-mark';
import { InstallCommandBar } from './install-command';
import { ConsoleShowcase } from './console-showcase';
import { V2BentoShowcase } from './v2-bento-showcase';
import { FeatureBento } from './feature-bento';
import { VerificationLedger } from './verification-ledger';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';
import { demoHref, GITHUB_URL, GITHUB_V2_URL, LITEHTTPD_URL, ogImageFor, safeJsonLd, SITE_META, SITE_URL } from '@/lib/site-config';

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

      <g stroke="var(--ll-contour)" strokeWidth="1">
        <line x1="256" y1="0" x2="256" y2="560" />
        <line x1="1024" y1="0" x2="1024" y2="560" />
      </g>

      <polygon points="478,0 598,0 482,560 362,560" fill="url(#ll-pillar-a)" />
      <polygon points="736,0 856,0 740,560 620,560" fill="url(#ll-pillar-b)" />

      <g stroke="var(--ll-contour)" strokeWidth="1">
        <line x1="478" y1="0" x2="362" y2="560" />
        <line x1="856" y1="0" x2="740" y2="560" />
      </g>
    </svg>
  );
}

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
      desc: isEn
        ? 'RPM lifecycle, WHM host directory, multi-tenant quotas, SELinux Enforcing, and drift repair.'
        : '管理签名 RPM 仓库、WHM 宿主机运维目录、多租户配额与 SELinux 安全基线。',
      href: '/guide/for-admins/',
    },
    {
      num: '02',
      icon: UserCheck,
      title: isEn ? 'Site Owners' : '站点用户',
      desc: isEn
        ? 'WordPress Toolkit, MultiPHP tuning, automated SSL, os.Root File Manager, and isolated SFTP.'
        : '一站式管理 WordPress、MultiPHP、自动 SSL、沙箱文件编辑器与独立 SFTP。',
      href: '/guide/for-users/',
    },
    {
      num: '03',
      icon: Wrench,
      title: isEn ? 'Developers & AI Workflows' : '开发者与 AI 运维',
      desc: isEn
        ? 'Git webhooks, isolated Node.js ports, Staging push/pull, REST API, and native MCP for AI agents.'
        : '使用 Git 自动部署、Node.js 托管、Staging 预发布与原生 MCP 智能体调度。',
      href: '/guide/for-developers/',
    },
  ];

  const homeUrl = isEn ? `${SITE_URL}/en/` : `${SITE_URL}/`;
  const ogImg = ogImageFor(locale);
  const jsonLd = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Organization',
        '@id': `${SITE_URL}/#organization`,
        name: 'LLStack',
        url: `${SITE_URL}/`,
        logo: {
          '@type': 'ImageObject',
          url: `${SITE_URL}/apple-touch-icon.png`,
          width: 180,
          height: 180,
        },
        sameAs: [GITHUB_URL, 'https://github.com/web-casa'],
      },
      {
        '@type': 'WebSite',
        '@id': `${SITE_URL}/#website`,
        name: 'LLStack',
        url: homeUrl,
        inLanguage: isEn ? 'en' : 'zh-CN',
        description: SITE_META[locale].description,
        publisher: { '@id': `${SITE_URL}/#organization` },
      },
      {
        '@type': 'SoftwareApplication',
        '@id': `${SITE_URL}/#software`,
        name: 'LLStack Panel v2.0',
        applicationCategory: 'DeveloperApplication',
        applicationSubCategory: 'Server Management Control Panel',
        operatingSystem:
          'Enterprise Linux 9, Enterprise Linux 10 (AlmaLinux, Rocky Linux, RHEL, CentOS Stream)',
        license: 'https://www.gnu.org/licenses/agpl-3.0.html',
        url: homeUrl,
        downloadUrl: GITHUB_V2_URL,
        codeRepository: GITHUB_URL,
        softwareVersion: '2.0.0',
        image: ogImg.url,
        description: SITE_META[locale].description,
        author: { '@id': `${SITE_URL}/#organization` },
        softwareRequirements: `LiteHTTPD (${LITEHTTPD_URL}), Enterprise Linux 9 or 10`,
        isBasedOn: {
          '@type': 'SoftwareApplication',
          name: 'LiteHTTPD',
          url: LITEHTTPD_URL,
        },
        featureList: isEn
          ? [
              'Zero-sudo dual-process Go privilege separation with os.Root jail',
              'SELinux Enforcing full policy compliance on EL9 and EL10',
              'Apache .htaccess-compatible LiteHTTPD engine with 5D BotChallenge',
              'Built-in adaptive ALTCHA v1 SHA-256 Proof-of-Work login defense',
              'Native MCP Streamable HTTP (2025-03-26) for AI agent automation',
              'Standalone pure-Go SFTP server, MultiPHP 8.0-8.6, PostgreSQL 16-19, MariaDB 12.3 LTS',
            ]
          : [
              '纯 Go 零 sudo 双进程权限分离与 os.Root 文件系统沙箱',
              'EL9/EL10 全程 SELinux Enforcing 策略原生兼容',
              '兼容 Apache .htaccess 的 LiteHTTPD 引擎与 5D BotChallenge',
              '内置零外网自适应 ALTCHA v1 PoW 登录防爆破',
              '原生 MCP Streamable HTTP (2025-03-26) AI 智能体调度',
              '独立纯 Go SFTP、MultiPHP 8.0-8.6、PostgreSQL 16-19 与 MariaDB 12.3 LTS',
            ],
        offers: {
          '@type': 'Offer',
          price: '0',
          priceCurrency: 'USD',
        },
      },
    ],
  };

  return (
    <div className="flex flex-1 flex-col overflow-x-clip">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: safeJsonLd(jsonLd) }}
      />

      {/* Outer Fumadocs architectural container */}
      <div className="mx-auto w-full max-w-[1280px] flex-1 border-x border-fd-border">
        {/* 1. CALM, SPACIOUS HERO */}
        <section className="relative overflow-hidden border-b border-fd-border px-6 py-20 text-center sm:px-10 sm:py-28">
          <TwinPillarSignalField />

          <div className="relative z-10 mx-auto max-w-4xl">
            <Link
              href={localeHref(locale, '/reference/changelog/')}
              className="ll-enter group inline-flex items-center gap-2 whitespace-nowrap rounded-full border border-fd-border bg-fd-background/90 px-3 py-1.5 text-xs font-medium text-fd-muted-foreground backdrop-blur-xs transition-colors hover:border-fd-primary/50 hover:text-fd-foreground sm:px-4 sm:text-[13px]"
            >
              <span className="size-2 shrink-0 rounded-full bg-fd-primary" aria-hidden="true" />
              <span className="font-mono">
                v2.0 · EL9 / EL10 · SELinux Enforcing
              </span>
              <ArrowRight className="size-3.5 shrink-0 transition-transform duration-200 group-hover:translate-x-0.5" />
            </Link>

            <h1 className="ll-enter-1 ll-balance mx-auto mt-8 max-w-3xl text-3xl font-bold tracking-[-0.03em] text-fd-foreground sm:text-5xl sm:leading-[1.12] lg:text-[3.5rem]">
              {isEn ? (
                'Security-First Control Panel for Enterprise Linux'
              ) : (
                <>
                  <span className="inline-block">面向企业级 Linux 的</span>
                  <span className="inline-block">安全优先开源服务器面板</span>
                </>
              )}
            </h1>

            <p className="ll-enter-2 ll-balance mx-auto mt-6 max-w-2xl text-base leading-[1.75] text-fd-muted-foreground sm:text-lg">
              {isEn ? (
                'Pure-Go zero-sudo privilege separation, Apache-compatible LiteHTTPD speed, built-in ALTCHA PoW, and native MCP for AI agents.'
              ) : (
                <>
                  <span className="inline-block">纯 Go 零 sudo 权限分离，</span>
                  <span className="inline-block">原生驱动兼容 .htaccess 的 LiteHTTPD 与安全 MCP 调度。</span>
                </>
              )}
            </p>

            <div className="ll-enter-2 mt-9 flex flex-wrap items-center justify-center gap-3.5">
              <Link
                href={localeHref(locale, '/guide/getting-started/')}
                className="ll-spring group inline-flex h-12 items-center gap-2.5 rounded-lg bg-fd-primary pl-6 pr-4 text-[15px] font-semibold text-fd-primary-foreground transition-all hover:opacity-92 active:scale-[0.98]"
              >
                <span>{isEn ? 'Get Started' : '快速开始'}</span>
                <span className="inline-flex size-5 items-center justify-center rounded-md bg-fd-primary-foreground/15">
                  <ArrowRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5" />
                </span>
              </Link>
              <a
                href={demoHref(locale)}
                target="_blank"
                rel="noopener noreferrer"
                className="ll-spring inline-flex h-12 items-center gap-2 rounded-lg border border-fd-border bg-fd-background px-6 text-[15px] font-medium text-fd-foreground transition-all hover:bg-fd-accent active:scale-[0.98]"
              >
                <Play className="size-3.5 fill-current text-fd-primary" />
                <span>{isEn ? 'Launch Live Demo' : '全屏体验 Demo'}</span>
              </a>
              <a
                href={GITHUB_V2_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="ll-spring inline-flex h-12 items-center gap-2 rounded-lg border border-fd-border bg-fd-card px-5 text-[15px] font-medium text-fd-muted-foreground transition-all hover:bg-fd-accent hover:text-fd-foreground active:scale-[0.98]"
              >
                <Terminal className="size-4" />
                <span>GitHub</span>
              </a>
            </div>

            <div className="ll-enter-3">
              <InstallCommandBar locale={locale} />
            </div>
          </div>
        </section>

        {/* 2. LIVE INTERACTIVE CONSOLE + RETINA 2880x1800 GALLERY */}
        <section id="demo" className="relative border-b border-fd-border bg-fd-background">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-3 border-b border-fd-border px-6 py-9 sm:flex-row sm:items-end sm:px-8 sm:py-11">
            <div>
              <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-3xl">
                {isEn
                  ? 'Try the Real Console Right Here'
                  : '无需部署，直接体验真实控制台'}
              </h2>
              <p className="mt-2 text-[15px] text-fd-muted-foreground">
                {isEn
                  ? 'Full Vue 3 workspace in your browser — click sites, switch WHM/Site views, or inspect 2880×1800 lossless captures.'
                  : '内置真实 Vue 3 控制台前端，支持自由点击站点与双视角切换，也可切至 2880×1800 无损原图审阅。'}
              </p>
            </div>
          </div>
          <ConsoleShowcase locale={locale} />
        </section>

        {/* 3. AT-A-GLANCE 9-ELEMENT VISUAL BENTO */}
        <section id="highlights" className="relative border-b border-fd-border bg-fd-background">
          <SectionCrosshairs />
          <div className="border-b border-fd-border px-6 py-9 sm:px-8 sm:py-11">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-3xl">
              {isEn ? 'LLStack v2.0 at a Glance' : '九大特性一览 LLStack v2.0'}
            </h2>
            <p className="mt-2 text-[15px] text-fd-muted-foreground">
              {isEn
                ? 'From kernel-enforced isolation and modern runtimes to built-in PoW and AI-native operations.'
                : '从零 sudo 权限边界、全新企业级运行时到内置算力防护与原生 AI 运维，一屏尽览。'}
            </p>
          </div>
          <V2BentoShowcase locale={locale} />
        </section>

        {/* 4. SPACIOUS 4-CELL INTERACTIVE CAPABILITIES */}
        <section id="features" className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="border-b border-fd-border px-6 py-9 sm:px-8 sm:py-11">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-3xl">
              {isEn
                ? 'Built like infrastructure software, not a script wrapper'
                : '按服务器基础设施标准打造的核心能力'}
            </h2>
          </div>
          <FeatureBento locale={locale} />
        </section>

        {/* 4. REAL-OS VERIFICATION EVIDENCE */}
        <section className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="flex flex-col justify-between gap-4 border-b border-fd-border bg-fd-card/30 px-6 py-9 sm:flex-row sm:items-end sm:px-8 sm:py-11">
            <div>
              <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-3xl">
                {isEn
                  ? 'Verified on Real EL9 / EL10 Virtual Machines'
                  : '每一项指标均经过 EL9 / EL10 真机实测'}
              </h2>
              <p className="mt-2 text-[15px] text-fd-muted-foreground">
                {isEn
                  ? 'Automated acceptance across Rocky Linux, AlmaLinux & CentOS Stream under SELinux Enforcing.'
                  : '覆盖 Rocky Linux、AlmaLinux 与 CentOS Stream，全程 SELinux Enforcing 零放宽。'}
              </p>
            </div>
            <Link
              href={localeHref(locale, '/reference/compatibility/')}
              className="ll-spring group inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-fd-border bg-fd-background px-4 py-2.5 text-sm font-medium text-fd-foreground transition-all hover:bg-fd-accent active:scale-[0.98]"
            >
              <span>{isEn ? 'Full Matrix' : '完整实测矩阵'}</span>
              <ArrowRight className="size-4 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
          <VerificationLedger locale={locale} />
        </section>

        {/* 5. BY ROLE QUICK PATHS */}
        <section className="relative border-b border-fd-border">
          <SectionCrosshairs />
          <div className="border-b border-fd-border px-6 py-9 sm:px-8 sm:py-11">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-fd-foreground sm:text-3xl">
              {isEn ? 'Choose Your Documentation Path' : '按角色快速上手'}
            </h2>
          </div>

          <div className="grid grid-cols-1 divide-y divide-fd-border md:grid-cols-3 md:divide-x md:divide-y-0">
            {roles.map((r) => {
              const Icon = r.icon;
              return (
                <Link
                  key={r.title}
                  href={localeHref(locale, r.href)}
                  className="ll-spring group relative flex flex-col justify-between p-8 transition-colors hover:bg-fd-muted/30 sm:p-10"
                >
                  <span
                    aria-hidden="true"
                    className="ll-spring absolute inset-x-0 top-0 h-0.5 origin-left scale-x-0 bg-fd-primary transition-transform group-hover:scale-x-100"
                  />
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="ll-nums font-mono text-sm font-semibold text-fd-muted-foreground">
                        {r.num}
                      </span>
                      <Icon className="size-5 text-fd-primary" />
                    </div>
                    <h3 className="mt-5 text-lg font-semibold tracking-tight text-fd-foreground">
                      {r.title}
                    </h3>
                    <p className="mt-2.5 text-[15px] leading-[1.7] text-fd-muted-foreground">
                      {r.desc}
                    </p>
                  </div>
                  <span className="mt-7 inline-flex items-center gap-1.5 text-sm font-medium text-fd-primary">
                    <span>{isEn ? 'Open guide' : '进入指南'}</span>
                    <ArrowRight className="size-4 transition-transform duration-200 group-hover:translate-x-1" />
                  </span>
                </Link>
              );
            })}
          </div>
        </section>

        {/* 6. CLEAN, LEGIBLE FUMADOCS FOOTER */}
        <footer className="relative bg-fd-card/30 px-6 py-16 sm:px-8">
          <SectionCrosshairs />
          <div className="grid grid-cols-2 gap-10 md:grid-cols-5">
            <div className="col-span-2">
              <BrandMark />
              <p className="mt-4 max-w-xs text-sm leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Open-source Enterprise Linux 9/10 server control panel powered by Go, Vue 3 & LiteHTTPD. AGPL-3.0-or-later.'
                  : '面向 Enterprise Linux 9/10 的开源服务器管理面板，由 Go、Vue 3 与 LiteHTTPD 驱动。'}
              </p>
              <div className="mt-5 flex items-center gap-3 font-mono text-[13px] text-fd-muted-foreground">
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
              <h4 className="text-sm font-semibold text-fd-foreground">
                {isEn ? 'Documentation' : '核心文档'}
              </h4>
              <ul className="mt-4 space-y-3 text-sm text-fd-muted-foreground">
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
              <h4 className="text-sm font-semibold text-fd-foreground">
                {isEn ? 'Security & AI' : '安全与 AI'}
              </h4>
              <ul className="mt-4 space-y-3 text-sm text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/guide/security/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Security Architecture' : '安全架构'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/altcha/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'ALTCHA PoW' : 'ALTCHA 防护'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/mcp/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'MCP & Skills' : '原生 MCP 调度'}
                  </Link>
                </li>
                <li>
                  <Link href={localeHref(locale, '/guide/panel-https/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Panel HTTPS' : '面板 HTTPS'}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="text-sm font-semibold text-fd-foreground">
                {isEn ? 'Resources' : '参考与社区'}
              </h4>
              <ul className="mt-4 space-y-3 text-sm text-fd-muted-foreground">
                <li>
                  <Link href={localeHref(locale, '/reference/compatibility/')} className="transition-colors hover:text-fd-foreground">
                    {isEn ? 'Compatibility' : '兼容性矩阵'}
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
                  <a href={LITEHTTPD_URL} target="_blank" rel="noopener noreferrer" className="transition-colors hover:text-fd-foreground">
                    LiteHTTPD
                  </a>
                </li>
                <li>
                  <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" className="transition-colors hover:text-fd-foreground">
                    GitHub
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-12 flex flex-col items-center justify-between gap-2 border-t border-fd-border pt-7 text-sm text-fd-muted-foreground sm:flex-row">
            <span>© {new Date().getFullYear()} LLStack · AGPL-3.0-or-later</span>
            <span>
              {isEn ? (
                <>
                  Built with Fumadocs · Powered by{' '}
                  <a
                    href={LITEHTTPD_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-medium text-fd-foreground transition-colors hover:text-fd-primary hover:underline"
                  >
                    LiteHTTPD
                  </a>
                </>
              ) : (
                <>
                  使用 Fumadocs 构建 · 由{' '}
                  <a
                    href={LITEHTTPD_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-medium text-fd-foreground transition-colors hover:text-fd-primary hover:underline"
                  >
                    LiteHTTPD
                  </a>{' '}
                  驱动
                </>
              )}
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
