'use client';

import { useState } from 'react';
import Link from 'next/link';
import { ArrowUpRight, Moon, Sun, Monitor } from 'lucide-react';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';

interface ShowcaseTab {
  id: string;
  shot: string;
  hasDark: boolean;
  route: string;
  docPath: string;
  label: { zh: string; en: string };
  summary: { zh: string; en: string };
}

const SHOWCASE_TABS: ShowcaseTab[] = [
  {
    id: 'dashboard',
    shot: '02-dashboard',
    hasDark: true,
    route: 'panel.example.com/',
    docPath: '/guide/console-overview/',
    label: { zh: '控制台总览', en: 'Dashboard' },
    summary: {
      zh: '全局站点态势、实时 CPU/内存/磁盘遥测与安全巡检快捷入口，原生支持亮/暗双色与三语界面。',
      en: 'Unified site telemetry, host resource gauges, and security posture overview with native light/dark modes.',
    },
  },
  {
    id: 'whm',
    shot: '03-whm-directory',
    hasDark: false,
    route: 'panel.example.com/whm',
    docPath: '/guide/for-admins/',
    label: { zh: 'WHM 服务目录', en: 'WHM Directory' },
    summary: {
      zh: '面向服务器管理员的 WHM 风格全局运维目录：套餐配额、多租户用户、审计链、漂移自愈与升级中心。',
      en: 'Admin-centric host operations directory covering plans, multi-tenant users, audit chain, drift repair, and upgrades.',
    },
  },
  {
    id: 'site',
    shot: '05-site-dashboard',
    hasDark: true,
    route: 'panel.example.com/sites/shop/dashboard',
    docPath: '/guide/sites/',
    label: { zh: '站点工作台', en: 'Site Workspace' },
    summary: {
      zh: '面向站长与开发者的单站点工作台：域名、MultiPHP、Git/Node.js、Staging、文件沙箱与 SFTP 一屏触达。',
      en: 'Per-site workspace uniting domains, MultiPHP, Git/Node.js, Staging, os.Root file sandbox, and pure-Go SFTP.',
    },
  },
  {
    id: 'litehttpd',
    shot: '19-litehttpd-audit',
    hasDark: true,
    route: 'panel.example.com/litehttpd',
    docPath: '/guide/litehttpd/',
    label: { zh: 'LiteHTTPD 审计', en: 'LiteHTTPD Audit' },
    summary: {
      zh: '直接调用原生 litehttpd-audit / explain / policy CLI，提供 .htaccess 严格审计、路由解释与 Ed25519 策略签名。',
      en: 'Native integration with litehttpd-audit, explain, and policy CLIs for .htaccess verification and Ed25519 signing.',
    },
  },
  {
    id: 'wordpress',
    shot: '23-wordpress-overview',
    hasDark: true,
    route: 'panel.example.com/wordpress',
    docPath: '/guide/wordpress/',
    label: { zh: 'WordPress 工具箱', en: 'WordPress Toolkit' },
    summary: {
      zh: '一键安装、Wordfence CVE 漏洞扫描、Smart Update、插件主题管理、Valkey 对象缓存与免密 SSO 登录。',
      en: 'One-click provisioning, Wordfence CVE scanning, Smart Updates, plugin/theme control, and per-site Valkey cache.',
    },
  },
  {
    id: 'mcp',
    shot: '35-mcp-hub',
    hasDark: true,
    route: 'panel.example.com/mcp-hub',
    docPath: '/guide/mcp/',
    label: { zh: 'MCP & AI Hub', en: 'MCP & AI Hub' },
    summary: {
      zh: '内置符合 MCP 2025-03-26 标准的 Streamable HTTP 端点，支持 Claude Code / Codex / Cursor 安全两阶段确认调度。',
      en: 'Built-in MCP 2025-03-26 Streamable HTTP server with scoped PATs and two-phase Propose-then-Confirm for AI agents.',
    },
  },
];

export function ConsoleShowcase({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [activeId, setActiveId] = useState(SHOWCASE_TABS[0].id);
  const [previewTheme, setPreviewTheme] = useState<'auto' | 'light' | 'dark'>('auto');

  const current = SHOWCASE_TABS.find((t) => t.id === activeId) ?? SHOWCASE_TABS[0];
  const lightSrc = `/screenshots/${locale}/${current.shot}.webp`;
  const darkSrc = `/screenshots/${locale}/${current.shot}-dark.webp`;

  return (
    <div className="w-full">
      {/* Top interactive tab strip + inline preview-theme selector */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-fd-border bg-fd-muted/25 px-4 py-3 sm:px-8">
        <div
          role="tablist"
          aria-label={isEn ? 'Console Views' : '控制台视图切换'}
          className="flex flex-wrap items-center gap-1"
        >
          {SHOWCASE_TABS.map((tab) => {
            const isActive = tab.id === activeId;
            return (
              <button
                key={tab.id}
                role="tab"
                aria-selected={isActive}
                type="button"
                onClick={() => setActiveId(tab.id)}
                className={`ll-spring rounded-md px-3 py-1.5 text-xs font-medium transition-all sm:text-[13px] ${
                  isActive
                    ? 'bg-fd-background text-fd-foreground ring-1 ring-fd-border'
                    : 'text-fd-muted-foreground hover:bg-fd-accent/60 hover:text-fd-foreground'
                }`}
              >
                {tab.label[locale]}
              </button>
            );
          })}
        </div>

        {/* Independent Light / Dark / Auto toggle for the console frame */}
        {current.hasDark && (
          <div
            role="group"
            aria-label={isEn ? 'Preview color mode' : '预览画布配色'}
            className="inline-flex items-center rounded-md border border-fd-border bg-fd-background p-0.5 text-xs"
          >
            {(
              [
                { k: 'auto', icon: Monitor, label: isEn ? 'Auto' : '跟随' },
                { k: 'light', icon: Sun, label: isEn ? 'Light' : '浅色' },
                { k: 'dark', icon: Moon, label: isEn ? 'Dark' : '深色' },
              ] as const
            ).map(({ k, icon: Icon, label }) => {
              const active = previewTheme === k;
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => setPreviewTheme(k)}
                  className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? 'bg-fd-secondary text-fd-foreground'
                      : 'text-fd-muted-foreground hover:text-fd-foreground'
                  }`}
                >
                  <Icon className="size-3" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Concentric double-bezel machined showcase container */}
      <div className="p-4 sm:p-8">
        <div
          className="ll-bezel-outer"
          data-preview-theme={previewTheme === 'auto' ? undefined : previewTheme}
        >
          <div className="ll-bezel-inner">
            <div className="flex items-center justify-between gap-3 border-b border-fd-border bg-fd-muted/35 px-4 py-2.5">
              <div className="flex min-w-0 items-center gap-2.5">
                <span className="hidden shrink-0 items-center gap-1.5 sm:flex" aria-hidden="true">
                  <span className="size-2.5 rounded-full bg-fd-border" />
                  <span className="size-2.5 rounded-full bg-fd-border" />
                  <span className="size-2.5 rounded-full bg-fd-border" />
                </span>
                <span className="truncate rounded-md border border-fd-border bg-fd-background px-2.5 py-0.5 font-mono text-[11px] text-fd-muted-foreground">
                  https://{current.route}
                </span>
              </div>
              <Link
                href={localeHref(locale, current.docPath)}
                className="group inline-flex shrink-0 items-center gap-1 text-xs font-medium text-fd-primary transition-opacity hover:opacity-80"
              >
                <span>{isEn ? 'Read guide' : '查阅专题'}</span>
                <ArrowUpRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </Link>
            </div>

            <div key={current.id} className="ll-shot-fade relative aspect-[16/10] w-full bg-fd-muted/15">
              {current.hasDark ? (
                <>
                  <img
                    src={lightSrc}
                    alt={current.label[locale]}
                    width={1920}
                    height={1200}
                    className="ll-shot-light h-full w-full object-cover object-top"
                  />
                  <img
                    src={darkSrc}
                    alt={`${current.label[locale]} (Dark)`}
                    width={1920}
                    height={1200}
                    className="ll-shot-dark h-full w-full object-cover object-top"
                  />
                </>
              ) : (
                <img
                  src={lightSrc}
                  alt={current.label[locale]}
                  width={1920}
                  height={1200}
                  className="h-full w-full object-cover object-top"
                />
              )}
            </div>

            <div className="flex flex-col gap-1.5 border-t border-fd-border bg-fd-card px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs leading-relaxed text-fd-muted-foreground sm:text-[13px]">
                {current.summary[locale]}
              </p>
              <span className="shrink-0 font-mono text-[11px] text-fd-muted-foreground">
                AlmaLinux 10 · 1440×900@2x
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
