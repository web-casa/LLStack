'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import {
  ArrowUpRight,
  Image as ImageIcon,
  Maximize2,
  Moon,
  Play,
  Sun,
  X,
} from 'lucide-react';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';
import { demoHref } from '@/lib/site-config';

interface ShowcaseView {
  id: string;
  shot: string;
  hasDark: boolean;
  route: string;
  perspective: 'sites' | 'whm';
  docPath: string;
  label: { zh: string; en: string };
  summary: { zh: string; en: string };
}

const SHOWCASE_VIEWS: ShowcaseView[] = [
  {
    id: 'dashboard',
    shot: '02-dashboard',
    hasDark: true,
    route: '/',
    perspective: 'sites',
    docPath: '/guide/console-overview/',
    label: { zh: '站点总览', en: 'Dashboard' },
    summary: {
      zh: '可直接点击任意站点卡片、切换深浅配色与专业/管理员双视角。',
      en: 'Click any site card, toggle light/dark mode, or switch between Site and WHM perspectives.',
    },
  },
  {
    id: 'whm',
    shot: '03-whm-directory',
    hasDark: false,
    route: '/whm',
    perspective: 'whm',
    docPath: '/guide/for-admins/',
    label: { zh: 'WHM 运维目录', en: 'WHM Directory' },
    summary: {
      zh: '宿主机管理员视角：安全巡检、套餐配额、多租户用户、审计链与系统升级。',
      en: 'Admin host operations directory for advisor, quota plans, users, audit chain, and upgrades.',
    },
  },
  {
    id: 'site',
    shot: '05-site-dashboard',
    hasDark: true,
    route: '/sites/shop/dashboard',
    perspective: 'sites',
    docPath: '/guide/sites/',
    label: { zh: '站点工作台', en: 'Site Workspace' },
    summary: {
      zh: '单站点工作台：域名、MultiPHP、SSL、文件管理器、数据库与 SFTP 一屏管理。',
      en: 'Per-site workspace uniting domains, MultiPHP, SSL, os.Root files, databases, and SFTP.',
    },
  },
  {
    id: 'litehttpd',
    shot: '19-litehttpd-audit',
    hasDark: true,
    route: '/litehttpd',
    perspective: 'sites',
    docPath: '/guide/litehttpd/',
    label: { zh: 'LiteHTTPD 审计', en: 'LiteHTTPD Audit' },
    summary: {
      zh: '原生集成 .htaccess 严格审计、请求路由追踪与 5D BotChallenge 防护。',
      en: 'Built-in .htaccess strict audit, request route explain, and 5D BotChallenge controls.',
    },
  },
  {
    id: 'wordpress',
    shot: '23-wordpress-overview',
    hasDark: true,
    route: '/wordpress',
    perspective: 'sites',
    docPath: '/guide/wordpress/',
    label: { zh: 'WordPress 工具箱', en: 'WordPress Toolkit' },
    summary: {
      zh: '一键安装、Wordfence CVE 扫描、安全加固、插件管理与单站点 Valkey 对象缓存。',
      en: 'One-click provisioning, Wordfence CVE scanning, hardening, and per-site Valkey cache.',
    },
  },
  {
    id: 'mcp',
    shot: '35-mcp-hub',
    hasDark: true,
    route: '/mcp-hub',
    perspective: 'whm',
    docPath: '/guide/mcp/',
    label: { zh: 'MCP 调度中心', en: 'MCP Hub' },
    summary: {
      zh: '内置 MCP 2025-03-26 端点与受限 PAT 签发，直接接入 Claude Code 与 Codex。',
      en: 'Embedded MCP 2025-03-26 endpoint with scoped PAT minting for Claude Code & Codex.',
    },
  },
];

function matchShowcaseRoute(routePath: string): ShowcaseView | undefined {
  const clean = routePath.split('?')[0].split('#')[0];
  return SHOWCASE_VIEWS.find((v) =>
    v.route === '/'
      ? clean === '/'
      : clean === v.route || clean.startsWith(`${v.route}/`),
  );
}

export function ConsoleShowcase({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [mode, setMode] = useState<'interactive' | 'gallery'>('interactive');
  const [activeId, setActiveId] = useState(SHOWCASE_VIEWS[0].id);
  const [canvasTheme, setCanvasTheme] = useState<'light' | 'dark'>('light');
  const [lightboxOpen, setLightboxOpen] = useState(false);

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const initialSrcRef = useRef<string>(
    demoHref(locale, { embed: true, theme: 'light', route: '/' }),
  );

  const current = SHOWCASE_VIEWS.find((v) => v.id === activeId) ?? SHOWCASE_VIEWS[0];
  const latestStateRef = useRef({ canvasTheme, locale, current });
  latestStateRef.current = { canvasTheme, locale, current };

  const shotSrc =
    canvasTheme === 'dark' && current.hasDark
      ? `/screenshots/${locale}/${current.shot}-dark.webp`
      : `/screenshots/${locale}/${current.shot}.webp`;

  const syncIframeAll = useCallback(() => {
    const win = iframeRef.current?.contentWindow;
    if (!win) return;
    const { canvasTheme: th, locale: loc, current: cur } = latestStateRef.current;
    win.postMessage({ type: 'llstack-demo:theme', theme: th }, window.location.origin);
    win.postMessage({ type: 'llstack-demo:lang', lang: loc === 'en' ? 'en' : 'zh' }, window.location.origin);
    win.postMessage(
      {
        type: 'llstack-demo:navigate',
        route: cur.route,
        perspective: cur.perspective,
        siteId: 'shop',
      },
      window.location.origin,
    );
  }, []);

  // Sync page dark mode on initial mount so the embedded console matches the visitor's theme
  useEffect(() => {
    const syncFromDoc = () => {
      const dark = document.documentElement.classList.contains('dark');
      setCanvasTheme(dark ? 'dark' : 'light');
    };
    syncFromDoc();
    const obs = new MutationObserver(syncFromDoc);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => obs.disconnect();
  }, []);

  // Push live theme & language changes into the embedded Vue 3 console
  useEffect(() => {
    const win = iframeRef.current?.contentWindow;
    if (!win) return;
    win.postMessage({ type: 'llstack-demo:theme', theme: canvasTheme }, window.location.origin);
  }, [canvasTheme]);

  useEffect(() => {
    const win = iframeRef.current?.contentWindow;
    if (!win) return;
    win.postMessage({ type: 'llstack-demo:lang', lang: locale === 'en' ? 'en' : 'zh' }, window.location.origin);
  }, [locale]);

  // Listen strictly to verified same-origin messages from our own iframe
  useEffect(() => {
    function onMsg(ev: MessageEvent) {
      if (ev.origin !== window.location.origin) return;
      if (ev.source !== iframeRef.current?.contentWindow) return;
      const msg = ev.data;
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'llstack-demo:ready') {
        syncIframeAll();
        return;
      }

      if (msg.type === 'llstack-demo:route' && typeof msg.route === 'string') {
        const matched = matchShowcaseRoute(msg.route);
        if (matched) setActiveId(matched.id);
      }
    }
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [syncIframeAll]);

  // Accessible Lightbox lifecycle: Escape to close, Tab focus trap, body scroll lock, focus restoration
  useEffect(() => {
    if (!lightboxOpen) return;
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    closeBtnRef.current?.focus();

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        setLightboxOpen(false);
      } else if (e.key === 'Tab') {
        // Only one focusable control exists inside the lightbox: keep focus trapped on the close button
        e.preventDefault();
        closeBtnRef.current?.focus();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
      previousFocusRef.current?.focus();
    };
  }, [lightboxOpen]);

  function selectView(view: ShowcaseView) {
    setActiveId(view.id);
    if (mode === 'interactive') {
      iframeRef.current?.contentWindow?.postMessage(
        {
          type: 'llstack-demo:navigate',
          route: view.route,
          perspective: view.perspective,
          siteId: 'shop',
        },
        window.location.origin,
      );
    }
  }

  return (
    <div className="w-full">
      {/* Clean single-row control bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-fd-border bg-fd-muted/20 px-5 py-3.5 sm:px-8">
        {/* Mode switcher: Interactive Sandbox vs 2880x1800 Lossless Gallery */}
        <div
          role="group"
          aria-label={isEn ? 'Preview mode' : '体验模式切换'}
          className="inline-flex items-center rounded-lg border border-fd-border bg-fd-background p-1"
        >
          <button
            type="button"
            onClick={() => setMode('interactive')}
            className={`ll-spring inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors ${
              mode === 'interactive'
                ? 'bg-fd-primary text-fd-primary-foreground'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            <Play className="size-3.5 fill-current" />
            <span>{isEn ? 'Interactive Console' : '在线操作体验'}</span>
          </button>
          <button
            type="button"
            onClick={() => setMode('gallery')}
            className={`ll-spring inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors ${
              mode === 'gallery'
                ? 'bg-fd-secondary text-fd-foreground'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            <ImageIcon className="size-3.5" />
            <span>{isEn ? 'Retina Screenshots' : '高清实机图集'}</span>
          </button>
        </div>

        {/* Right controls: Canvas Light/Dark + Fullscreen Demo */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center rounded-lg border border-fd-border bg-fd-background p-1">
            <button
              type="button"
              onClick={() => setCanvasTheme('light')}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[13px] font-medium transition-colors ${
                canvasTheme === 'light'
                  ? 'bg-fd-secondary text-fd-foreground'
                  : 'text-fd-muted-foreground hover:text-fd-foreground'
              }`}
            >
              <Sun className="size-3.5" />
              <span>{isEn ? 'Light' : '浅色'}</span>
            </button>
            <button
              type="button"
              onClick={() => setCanvasTheme('dark')}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[13px] font-medium transition-colors ${
                canvasTheme === 'dark'
                  ? 'bg-fd-secondary text-fd-foreground'
                  : 'text-fd-muted-foreground hover:text-fd-foreground'
              }`}
            >
              <Moon className="size-3.5" />
              <span>{isEn ? 'Dark' : '深色'}</span>
            </button>
          </div>

          <a
            href={demoHref(locale, { theme: canvasTheme, route: current.route })}
            target="_blank"
            rel="noopener noreferrer"
            className="ll-spring inline-flex items-center gap-1.5 rounded-lg border border-fd-border bg-fd-background px-3.5 py-1.5 text-[13px] font-medium text-fd-foreground transition-colors hover:bg-fd-accent"
          >
            <Maximize2 className="size-3.5 text-fd-primary" />
            <span>{isEn ? 'Full-Screen Demo' : '全屏独立体验'}</span>
          </a>
        </div>
      </div>

      {/* Quick jump views strip */}
      <div className="flex items-center gap-1.5 overflow-x-auto border-b border-fd-border px-5 py-3 sm:px-8">
        {SHOWCASE_VIEWS.map((view) => {
          const isActive = view.id === activeId;
          return (
            <button
              key={view.id}
              type="button"
              onClick={() => selectView(view)}
              className={`ll-spring shrink-0 whitespace-nowrap rounded-lg px-3.5 py-1.5 text-sm font-medium transition-all ${
                isActive
                  ? 'bg-fd-secondary text-fd-foreground ring-1 ring-fd-border'
                  : 'text-fd-muted-foreground hover:bg-fd-accent/60 hover:text-fd-foreground'
              }`}
            >
              {view.label[locale]}
            </button>
          );
        })}
      </div>

      {/* Concentric double-bezel stage */}
      <div className="p-4 sm:p-8">
        <div className="ll-bezel-outer">
          <div className="ll-bezel-inner">
            {mode === 'interactive' ? (
              <div className="relative h-[580px] w-full bg-fd-background sm:h-[740px]">
                <iframe
                  ref={iframeRef}
                  src={initialSrcRef.current}
                  onLoad={syncIframeAll}
                  title={isEn ? 'LLStack v2 Live Interactive Console Demo' : 'LLStack v2 实时可操作控制台演示'}
                  className="h-full w-full border-0"
                />
              </div>
            ) : (
              <div className="relative aspect-[16/10] w-full bg-fd-muted/15">
                <button
                  type="button"
                  onClick={() => setLightboxOpen(true)}
                  aria-label={isEn ? `Zoom ${current.label[locale]} screenshot` : `放大查看 ${current.label[locale]} 原图`}
                  className="block h-full w-full cursor-zoom-in p-0 text-left"
                >
                  <img
                    key={`${current.id}-${canvasTheme}`}
                    src={shotSrc}
                    alt={current.label[locale]}
                    width={2880}
                    height={1800}
                    className="ll-shot-fade h-full w-full object-cover object-top"
                  />
                </button>
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute right-4 bottom-4 inline-flex items-center gap-1.5 rounded-lg border border-fd-border bg-fd-background/90 px-3 py-1.5 text-[13px] font-medium text-fd-foreground backdrop-blur-xs"
                >
                  <Maximize2 className="size-3.5 text-fd-primary" />
                  <span>{isEn ? 'Zoom 2880×1800' : '查看 2880×1800 原图'}</span>
                </span>
              </div>
            )}

            {/* Calm, legible single-line caption footer */}
            <div className="flex flex-col gap-2 border-t border-fd-border bg-fd-card px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-sm leading-relaxed text-fd-muted-foreground">
                {current.summary[locale]}
              </p>
              <Link
                href={localeHref(locale, current.docPath)}
                className="group inline-flex shrink-0 items-center gap-1 text-sm font-medium text-fd-primary hover:underline"
              >
                <span>{isEn ? 'Read docs' : '阅读文档'}</span>
                <ArrowUpRight className="size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </Link>
            </div>
          </div>
        </div>
      </div>

      {/* Accessible fullscreen lossless 2880x1800 image Lightbox */}
      {lightboxOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={current.label[locale]}
          onClick={() => setLightboxOpen(false)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-xs sm:p-8"
        >
          <button
            ref={closeBtnRef}
            type="button"
            onClick={() => setLightboxOpen(false)}
            aria-label={isEn ? 'Close fullscreen preview (Escape)' : '关闭全屏原图预览（Esc）'}
            className="absolute top-5 right-5 inline-flex size-10 items-center justify-center rounded-full bg-white/15 text-white transition-colors hover:bg-white/25"
          >
            <X className="size-5" />
          </button>
          <img
            src={shotSrc}
            alt={current.label[locale]}
            onClick={(e) => e.stopPropagation()}
            className="max-h-[90vh] max-w-[95vw] rounded-xl border border-white/15 object-contain shadow-2xl"
          />
        </div>
      )}
    </div>
  );
}
