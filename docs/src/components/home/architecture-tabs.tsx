'use client';

import { useState } from 'react';
import Link from 'next/link';
import { ArrowRight, Check, Copy, Cpu, Shield, Terminal, Zap } from 'lucide-react';
import type { Locale } from '@/lib/i18n';
import { localeHref } from '@/lib/i18n';

type TabKey = 'isolation' | 'altcha' | 'mcp' | 'litehttpd';

const MCP_SNIPPET = `# Claude Code (Streamable HTTP MCP 2025-03-26)
claude mcp add --transport http llstack https://panel.example.com/mcp \\
  --header "Authorization: Bearer $LLSTACK_PAT"

# Codex (~/.codex/config.toml)
[mcp_servers.llstack]
url = "https://panel.example.com/mcp"
bearer_token_env_var = "LLSTACK_PAT"`;

const LITEHTTPD_SNIPPET = `# 1. Strict .htaccess static compatibility audit (JSON)
litehttpd-audit --strict --json /srv/llstack/sites/shop/home/public_html/.htaccess

# 2. Trace effective rewrite & access evaluation for a request path
litehttpd-explain --vhost shop --path /wp-admin/ --method GET

# 3. Sign verified policy bundle with Ed25519 (rejects DetectionOnly)
litehttpd-policy sign --site shop --key /var/lib/llstack/keys/policy.ed25519`;

export function ArchitectureTabs({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [tab, setTab] = useState<TabKey>('isolation');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const tabs: { key: TabKey; icon: typeof Shield; label: string; meta: string }[] = [
    {
      key: 'isolation',
      icon: Shield,
      label: isEn ? 'Privilege Separation' : '零 sudo 权限分离',
      meta: 'SO_PEERCRED · os.Root · SELinux',
    },
    {
      key: 'altcha',
      icon: Zap,
      label: isEn ? 'Adaptive ALTCHA PoW' : '内置 ALTCHA 自适应 PoW',
      meta: '4-Tier Escalation · SQLite Replay',
    },
    {
      key: 'mcp',
      icon: Cpu,
      label: isEn ? 'Native MCP & Skills' : '原生 MCP 与 Skills',
      meta: '26 Tools · Propose-then-Confirm',
    },
    {
      key: 'litehttpd',
      icon: Terminal,
      label: isEn ? 'LiteHTTPD Policy CLI' : 'LiteHTTPD 策略闭环',
      meta: 'Audit · Explain · Ed25519 Sign',
    },
  ];

  async function copyCode(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // ignore
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12">
      {/* Left vertical selector column with crisp active accent rail */}
      <div className="flex flex-row overflow-x-auto border-b border-fd-border lg:col-span-4 lg:flex-col lg:border-r lg:border-b-0">
        {tabs.map((item) => {
          const Icon = item.icon;
          const active = tab === item.key;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              className={`ll-spring relative flex shrink-0 items-center gap-3.5 border-r border-fd-border px-5 py-4 text-left transition-colors last:border-r-0 lg:border-r-0 lg:border-b lg:py-5 lg:last:border-b-0 ${
                active
                  ? 'bg-fd-card text-fd-foreground'
                  : 'bg-fd-background text-fd-muted-foreground hover:bg-fd-muted/35 hover:text-fd-foreground'
              }`}
            >
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-0.5 bg-fd-primary lg:inset-x-auto lg:inset-y-0 lg:left-0 lg:h-auto lg:w-0.5"
                />
              )}
              <span
                className={`inline-flex size-8 shrink-0 items-center justify-center rounded-md border transition-colors ${
                  active
                    ? 'border-fd-primary/40 bg-fd-primary/10 text-fd-primary'
                    : 'border-fd-border bg-fd-muted/35 text-fd-muted-foreground'
                }`}
              >
                <Icon className="size-4" />
              </span>
              <span className="min-w-0">
                <span className="block whitespace-nowrap text-sm font-semibold">
                  {item.label}
                </span>
                <span className="hidden font-mono text-[11px] text-fd-muted-foreground lg:mt-0.5 lg:block">
                  {item.meta}
                </span>
              </span>
            </button>
          );
        })}
      </div>

      {/* Right detail canvas */}
      <div className="bg-fd-card/35 p-6 sm:p-8 lg:col-span-8">
        {tab === 'isolation' && (
          <div className="space-y-5">
            <div>
              <h3 className="text-lg font-semibold tracking-tight text-fd-foreground">
                {isEn
                  ? 'Dual-Process Least Privilege & SELinux Enforcing'
                  : '双进程最小特权边界 + SELinux Enforcing 零 AVC'}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'The unprivileged Go panel process (`llstack_t`) never invokes sudo or shell pipelines. All host mutations cross a 0660 Unix socket verified by SO_PEERCRED to `llstack-priv`, which executes allowlisted RPCs inside Go 1.27 os.Root jails and per-site `www-<site>` UIDs.'
                  : '非特权 Go 主进程（llstack_t）彻底摒弃 sudo 与 Shell 拼接；所有宿主机变更经 0660 Unix Socket（SO_PEERCRED 校验）发往白名单特权助手 llstack-priv，在 Go 1.27 os.Root 沙箱、独立 www-<site> UID 与 systemd cgroup v2 切片内执行。'}
              </p>
            </div>

            {/* Responsive 3-stage architecture diagram: vertical on mobile, horizontal on sm+ */}
            <div className="rounded-xl border border-fd-border bg-fd-background p-4 sm:p-5">
              <div className="grid grid-cols-1 items-center text-xs sm:grid-cols-[1fr_28px_1fr_28px_1fr]">
                <div className="rounded-lg border border-fd-border bg-fd-card p-3.5">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-fd-primary">
                    Unprivileged · llstack_t
                  </div>
                  <div className="mt-1 font-semibold text-fd-foreground">llstack (Go 1.27)</div>
                  <ul className="mt-2 space-y-1 font-mono text-[11px] text-fd-muted-foreground">
                    <li>:8080 Vue 3 + /api/v1</li>
                    <li>/mcp Streamable HTTP</li>
                    <li>:2222 Pure-Go SFTP</li>
                    <li>SQLite WAL + ALTCHA</li>
                  </ul>
                </div>

                <div className="flex items-center justify-center py-1 sm:py-0" aria-hidden="true">
                  <svg viewBox="0 0 28 24" className="hidden h-6 w-7 sm:block">
                    <line x1="0" y1="12" x2="28" y2="12" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />
                  </svg>
                  <svg viewBox="0 0 24 22" className="h-5 w-6 sm:hidden">
                    <line x1="12" y1="0" x2="12" y2="22" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />
                  </svg>
                </div>

                <div className="rounded-lg border border-dashed border-fd-primary/50 bg-fd-primary/5 p-3.5">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-fd-primary">
                    SO_PEERCRED IPC
                  </div>
                  <div className="mt-1 font-mono text-[11px] font-semibold text-fd-foreground">
                    /run/llstack/priv.sock
                  </div>
                  <p className="mt-2 text-[11px] leading-relaxed text-fd-muted-foreground">
                    {isEn
                      ? '0660 root:llstack · Strict JSON allowlist · Zero arbitrary exec · Ed25519 audit chain'
                      : '0660 root:llstack · 严格白名单 RPC · 禁止任意命令执行 · Ed25519 审计链'}
                  </p>
                </div>

                <div className="flex items-center justify-center py-1 sm:py-0" aria-hidden="true">
                  <svg viewBox="0 0 28 24" className="hidden h-6 w-7 sm:block">
                    <line x1="0" y1="12" x2="28" y2="12" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />
                  </svg>
                  <svg viewBox="0 0 24 22" className="h-5 w-6 sm:hidden">
                    <line x1="12" y1="0" x2="12" y2="22" stroke="var(--color-fd-primary)" strokeWidth="1.5" className="ll-ipc-dash" />
                  </svg>
                </div>

                <div className="rounded-lg border border-fd-border bg-fd-card p-3.5">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-fd-muted-foreground">
                    Minimal Root · llstack_priv_t
                  </div>
                  <div className="mt-1 font-semibold text-fd-foreground">llstack-priv + OS</div>
                  <ul className="mt-2 space-y-1 font-mono text-[11px] text-fd-muted-foreground">
                    <li>os.Root + setuid www-&lt;site&gt;</li>
                    <li>LiteHTTPD + REMI lsphp</li>
                    <li>systemd cgroup + XFS quota</li>
                    <li>SELinux Enforcing (0 AVC)</li>
                  </ul>
                </div>
              </div>
            </div>

            <Link
              href={localeHref(locale, '/guide/security/')}
              className="group inline-flex items-center gap-1.5 text-xs font-medium text-fd-primary hover:underline"
            >
              <span>{isEn ? 'Explore full security threat model' : '阅读完整安全架构与威胁模型'}</span>
              <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
        )}

        {tab === 'altcha' && (
          <div className="space-y-5">
            <div>
              <h3 className="text-lg font-semibold tracking-tight text-fd-foreground">
                {isEn
                  ? 'Zero-External-Call ALTCHA v1 Adaptive Proof-of-Work'
                  : '零外联内置 ALTCHA v1 自适应算力挑战'}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Ships enabled out-of-the-box with zero CDN dependencies — works in air-gapped intranets and mainland China servers. Same-origin Web Worker solves tier-0 in ~80ms while brute-force attempts automatically escalate difficulty 20× before Argon2id runs.'
                  : '开箱默认开启且 100% 零外网依赖，内网与国内主机无障碍运行。前端同源静态 Web Worker（零 blob: 依赖，兼容严格 CSP）在正常登录 ~80ms 无感通过，遭遇撞库时在 Argon2id 密码哈希前自动爬升 4 档算力难度；同时支持切换 Cloudflare Turnstile 或 Google reCAPTCHA。'}
              </p>
            </div>

            <div className="overflow-x-auto rounded-xl border border-fd-border bg-fd-background">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-fd-border bg-fd-muted/35 font-mono text-[11px] text-fd-muted-foreground">
                  <tr>
                    <th className="px-4 py-2.5">{isEn ? 'Base Profile' : '基础档位'}</th>
                    <th className="px-4 py-2.5">Tier 0 (0 fail)</th>
                    <th className="px-4 py-2.5">Tier 1 (1–2)</th>
                    <th className="px-4 py-2.5">Tier 2 (3–4)</th>
                    <th className="px-4 py-2.5">Tier 3 (5+)</th>
                  </tr>
                </thead>
                <tbody className="ll-nums divide-y divide-fd-border font-mono">
                  <tr>
                    <td className="px-4 py-2.5 font-sans font-medium text-fd-foreground">Low</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">25,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">80,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">220,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">600,000</td>
                  </tr>
                  <tr className="bg-fd-primary/5">
                    <td className="px-4 py-2.5 font-sans font-semibold text-fd-primary">
                      Medium ({isEn ? 'Default' : '默认'})
                    </td>
                    <td className="px-4 py-2.5 font-semibold text-fd-foreground">50,000</td>
                    <td className="px-4 py-2.5 font-semibold text-fd-foreground">150,000</td>
                    <td className="px-4 py-2.5 font-semibold text-fd-foreground">400,000</td>
                    <td className="px-4 py-2.5 font-semibold text-fd-foreground">1,000,000</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-sans font-medium text-fd-foreground">High</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">120,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">300,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">750,000</td>
                    <td className="px-4 py-2.5 text-fd-muted-foreground">1,500,000</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <Link
              href={localeHref(locale, '/guide/altcha/')}
              className="group inline-flex items-center gap-1.5 text-xs font-medium text-fd-primary hover:underline"
            >
              <span>{isEn ? 'Read ALTCHA configuration & cryptography guide' : '查看 ALTCHA 原理、持久化重放保护与配置指南'}</span>
              <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
        )}

        {tab === 'mcp' && (
          <div className="space-y-4">
            <div>
              <h3 className="text-lg font-semibold tracking-tight text-fd-foreground">
                {isEn
                  ? 'Native MCP Streamable HTTP (2025-03-26) for AI Agents'
                  : '原生 MCP Streamable HTTP，直接对接 Claude Code 与 Codex'}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? '26 built-in tools (17 read-only + 9 write tools) embedded in the Go binary. Enforces scoped PAT auth (no cookies), Origin anti-rebinding, and mandatory Two-Phase Propose-then-Confirm (`proposal_token` + `args_sha256`).'
                  : '零外部 Node/Python Sidecar，单 Go 二进制内置 26 项工具（17 只读 + 9 写操作）。强制受限 PAT 鉴权（拒绝 Cookie）、Origin 防 DNS 重绑定，以及所有写操作必须经由两阶段「预案提案 → 原子确认」并记入防篡改审计链。'}
              </p>
            </div>

            <div className="overflow-hidden rounded-xl border border-fd-border bg-fd-background">
              <div className="flex items-center justify-between border-b border-fd-border bg-fd-muted/35 px-4 py-2">
                <span className="font-mono text-[11px] text-fd-muted-foreground">
                  MCP Client Quick Connect
                </span>
                <button
                  type="button"
                  onClick={() => copyCode('mcp', MCP_SNIPPET)}
                  className="inline-flex items-center gap-1 text-xs text-fd-muted-foreground transition-colors hover:text-fd-foreground active:scale-[0.97]"
                >
                  {copiedId === 'mcp' ? <Check className="size-3.5 text-fd-primary" /> : <Copy className="size-3.5" />}
                  <span>{copiedId === 'mcp' ? (isEn ? 'Copied' : '已复制') : isEn ? 'Copy' : '复制'}</span>
                </button>
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-fd-foreground">
                <code>{MCP_SNIPPET}</code>
              </pre>
            </div>

            <Link
              href={localeHref(locale, '/guide/mcp/')}
              className="group inline-flex items-center gap-1.5 text-xs font-medium text-fd-primary hover:underline"
            >
              <span>{isEn ? 'View all 26 MCP tools & downloadable Agent Skill' : '查看全部 26 项 MCP 工具目录与 Agent Skill 接入指南'}</span>
              <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
        )}

        {tab === 'litehttpd' && (
          <div className="space-y-4">
            <div>
              <h3 className="text-lg font-semibold tracking-tight text-fd-foreground">
                {isEn
                  ? 'Apache .htaccess Compatibility at LiteSpeed Velocity'
                  : 'Apache 级 .htaccess 兼容性 + LiteSpeed 级高并发性能'}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Verified against Apache HTTPD 2.4 across 30 differential checks on EL9 & EL10. Audit rules before reload, inspect route evaluation, sign active policies with Ed25519, and mitigate bots with 5D BotChallenge.'
                  : '在 EL9 与 EL10 上与本机 Apache HTTPD 2.4 完成 30 项双边差分实测。发布前严格静态审计、可视化路由解释追踪、Ed25519 策略签名防篡改，原生集成 LSCache 与 5D BotChallenge。'}
              </p>
            </div>

            <div className="overflow-hidden rounded-xl border border-fd-border bg-fd-background">
              <div className="flex items-center justify-between border-b border-fd-border bg-fd-muted/35 px-4 py-2">
                <span className="font-mono text-[11px] text-fd-muted-foreground">
                  LiteHTTPD Native Toolchain
                </span>
                <button
                  type="button"
                  onClick={() => copyCode('litehttpd', LITEHTTPD_SNIPPET)}
                  className="inline-flex items-center gap-1 text-xs text-fd-muted-foreground transition-colors hover:text-fd-foreground active:scale-[0.97]"
                >
                  {copiedId === 'litehttpd' ? <Check className="size-3.5 text-fd-primary" /> : <Copy className="size-3.5" />}
                  <span>{copiedId === 'litehttpd' ? (isEn ? 'Copied' : '已复制') : isEn ? 'Copy' : '复制'}</span>
                </button>
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-fd-foreground">
                <code>{LITEHTTPD_SNIPPET}</code>
              </pre>
            </div>

            <Link
              href={localeHref(locale, '/guide/litehttpd/')}
              className="group inline-flex items-center gap-1.5 text-xs font-medium text-fd-primary hover:underline"
            >
              <span>{isEn ? 'Deep dive into LiteHTTPD engine & .htaccess matrix' : '深入了解 LiteHTTPD 引擎与 .htaccess 差分实测'}</span>
              <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
