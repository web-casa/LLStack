'use client';

import { useState } from 'react';
import { Activity, AppWindow, CheckCircle2, ShieldCheck } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

type LedgerTab = 'os' | 'apps' | 'perf';

interface OsRow {
  distro: string;
  kernel: string;
  spec: string;
  selinux: string;
  suite: string;
  note: { zh: string; en: string };
}

const OS_MATRIX: OsRow[] = [
  {
    distro: 'Rocky Linux 9.9',
    kernel: '5.14 EL9',
    spec: '2 vCPU · 2 GiB · XFS',
    selinux: 'Enforcing · 0 AVC',
    suite: '25 / 25 PASS',
    note: { zh: '基准压测与 30/30 .htaccess 差分', en: 'Baseline k6 & 30/30 .htaccess diff' },
  },
  {
    distro: 'AlmaLinux 10.3',
    kernel: '6.12 EL10',
    spec: '2 vCPU · 2 GiB · XFS',
    selinux: 'Enforcing · 0 AVC',
    suite: '25 / 25 PASS',
    note: { zh: '异机 L3 容灾目标 + 面板 HTTPS 实测', en: 'Cross-OS L3 DR target & Panel HTTPS' },
  },
  {
    distro: 'Rocky Linux 10.3',
    kernel: '6.12 EL10',
    spec: '2 vCPU · 2 GiB · XFS',
    selinux: 'Enforcing · 0 AVC',
    suite: '25 / 25 PASS',
    note: { zh: 'RPM 全生命周期与安全边界回归', en: 'RPM lifecycle & security boundary gate' },
  },
  {
    distro: 'CentOS Stream 10',
    kernel: '6.12 EL10',
    spec: '2 vCPU · 2 GiB · XFS',
    selinux: 'Enforcing · 0 AVC',
    suite: '25 / 25 PASS',
    note: { zh: '上游前沿 EL10 内核与 SELinux 策略验收', en: 'Upstream EL10 kernel & SELinux policy' },
  },
  {
    distro: 'AlmaLinux 10.3 (Low-Spec)',
    kernel: '6.12 EL10',
    spec: '1 vCPU · 1 GiB · XFS',
    selinux: 'Enforcing · 0 AVC',
    suite: '25 / 25 PASS',
    note: { zh: '169 MiB 峰值 RSS · 0 次 OOM', en: '169 MiB peak RSS · 0 OOM kills' },
  },
];

interface AppRow {
  app: string;
  runtime: string;
  database: string;
  el9: string;
  el10: string;
  checks: { zh: string; en: string };
}

const APP_MATRIX: AppRow[] = [
  {
    app: 'WordPress 6.x + WooCommerce',
    runtime: 'REMI lsphp 8.3 / 8.4',
    database: 'MariaDB 12.3 LTS + Valkey',
    el9: 'PASS',
    el10: 'PASS',
    checks: { zh: '伪静态、媒体上传、商品下单、备份与异机恢复', en: 'Permalinks, uploads, checkout, backup & L3 restore' },
  },
  {
    app: 'Laravel 11 / 12',
    runtime: 'REMI lsphp 8.4 / 8.5',
    database: 'MariaDB / PostgreSQL 17',
    el9: 'PASS',
    el10: 'PASS',
    checks: { zh: 'public 根映射、Rewrite、Artisan Migrate、Cron', en: 'public docroot, Rewrite, Artisan migrate & Cron' },
  },
  {
    app: 'Nextcloud 31',
    runtime: 'REMI lsphp 8.3 / 8.4',
    database: 'MariaDB + Valkey Lock',
    el9: 'PASS',
    el10: 'PASS',
    checks: { zh: 'WebDAV、安全响应头、.htaccess 与文件锁', en: 'WebDAV, security headers, .htaccess & file locking' },
  },
  {
    app: 'Drupal 11',
    runtime: 'REMI lsphp 8.4',
    database: 'PostgreSQL 17 / MariaDB',
    el9: 'PASS',
    el10: 'PASS',
    checks: { zh: '复杂 RewriteCond、Clean URLs 与目录权限隔离', en: 'Complex RewriteCond, Clean URLs & UID isolation' },
  },
  {
    app: 'Node.js / Next.js',
    runtime: 'Node.js 22 LTS (systemd)',
    database: 'PostgreSQL 17 / Valkey',
    el9: 'PASS',
    el10: 'PASS',
    checks: { zh: '独立端口池、Git Webhook 构建与反代 WebSocket', en: 'Isolated port pool, Git webhook & WS reverse proxy' },
  },
];

const PERF_HOSTS = [
  {
    host: 'Rocky Linux 9.9 · LiteHTTPD + lsphp',
    rps: '7,966.5',
    rpsPct: 100,
    p50: '2.72 ms',
    p95: '6.77 ms',
    err: '0.00%',
    avc: '0 AVC',
  },
  {
    host: 'AlmaLinux 10.3 · LiteHTTPD + lsphp',
    rps: '6,637.0',
    rpsPct: 83,
    p50: '3.62 ms',
    p95: '10.66 ms',
    err: '0.00%',
    avc: '0 AVC',
  },
];

export function VerificationLedger({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [tab, setTab] = useState<LedgerTab>('os');

  const tabs: { key: LedgerTab; icon: typeof ShieldCheck; label: string; count: string }[] = [
    { key: 'os', icon: ShieldCheck, label: isEn ? 'OS & SELinux Matrix' : 'OS 与 SELinux 实机验收', count: '5 VMs' },
    { key: 'apps', icon: AppWindow, label: isEn ? 'Real-App Payloads' : '真实开源应用载荷', count: '5 Stacks' },
    { key: 'perf', icon: Activity, label: isEn ? 'k6 Throughput & L3 DR' : 'k6 压测与容灾耗时', count: '7,966 RPS' },
  ];

  return (
    <div className="bg-fd-background">
      {/* Ledger navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-fd-border bg-fd-muted/25 px-4 py-2.5 sm:px-8">
        <div role="tablist" aria-label={isEn ? 'Verification evidence views' : '实机验证证据视图'} className="flex flex-wrap items-center gap-1">
          {tabs.map((item) => {
            const Icon = item.icon;
            const active = tab === item.key;
            return (
              <button
                key={item.key}
                role="tab"
                aria-selected={active}
                type="button"
                onClick={() => setTab(item.key)}
                className={`ll-spring inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition-all ${
                  active
                    ? 'bg-fd-background text-fd-foreground ring-1 ring-fd-border'
                    : 'text-fd-muted-foreground hover:bg-fd-accent/60 hover:text-fd-foreground'
                }`}
              >
                <Icon className={`size-3.5 ${active ? 'text-fd-primary' : 'text-fd-muted-foreground'}`} />
                <span>{item.label}</span>
                <span className="ll-nums rounded bg-fd-muted px-1.5 py-0.5 font-mono text-[10px] text-fd-muted-foreground">
                  {item.count}
                </span>
              </button>
            );
          })}
        </div>
        <span className="hidden font-mono text-[11px] text-fd-muted-foreground lg:inline">
          {isEn ? 'Zero Mocks · OVH Proxmox VE Real VMs' : '零 Mock 估算 · OVH Proxmox VE 实机采集'}
        </span>
      </div>

      {/* Tab 1: OS & SELinux Matrix (Mobile cards + Desktop precision table) */}
      {tab === 'os' && (
        <>
          <div className="divide-y divide-fd-border md:hidden">
            {OS_MATRIX.map((row) => (
              <div key={row.distro} className="space-y-2 px-5 py-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold text-fd-foreground">{row.distro}</div>
                    <div className="ll-nums font-mono text-[11px] text-fd-muted-foreground">
                      {row.kernel} · {row.spec}
                    </div>
                  </div>
                  <span className="ll-nums inline-flex shrink-0 items-center gap-1 rounded-full border border-fd-primary/30 bg-fd-primary/10 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-fd-primary">
                    <CheckCircle2 className="size-3" />
                    {row.suite}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-fd-muted-foreground">{row.note[locale]}</span>
                  <span className="font-mono text-[11px] font-medium text-fd-foreground">{row.selinux}</span>
                </div>
              </div>
            ))}
          </div>

          <div className="hidden overflow-x-auto md:block">
            <table className="w-full min-w-[720px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-fd-border bg-fd-card/50 font-mono text-[11px] text-fd-muted-foreground">
                  <th className="px-6 py-3 font-medium sm:px-8">{isEn ? 'Target OS' : '发行版'}</th>
                  <th className="px-4 py-3 font-medium">{isEn ? 'VM Profile' : '实机规格'}</th>
                  <th className="px-4 py-3 font-medium">SELinux</th>
                  <th className="px-4 py-3 font-medium">{isEn ? 'Gate Result' : '验收门禁'}</th>
                  <th className="px-6 py-3 font-medium sm:px-8">{isEn ? 'Verification Notes' : '验证重点'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-fd-border">
                {OS_MATRIX.map((row) => (
                  <tr key={row.distro} className="transition-colors hover:bg-fd-muted/30">
                    <td className="px-6 py-3.5 sm:px-8">
                      <div className="font-medium text-fd-foreground">{row.distro}</div>
                      <div className="font-mono text-[11px] text-fd-muted-foreground">{row.kernel}</div>
                    </td>
                    <td className="ll-nums px-4 py-3.5 font-mono text-[11px] text-fd-muted-foreground">
                      {row.spec}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-fd-foreground">
                      {row.selinux}
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="ll-nums inline-flex items-center gap-1.5 rounded-full border border-fd-primary/30 bg-fd-primary/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-fd-primary">
                        <CheckCircle2 className="size-3" />
                        {row.suite}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-fd-muted-foreground sm:px-8">
                      {row.note[locale]}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Tab 2: Real-App Payloads (Mobile cards + Desktop precision table) */}
      {tab === 'apps' && (
        <>
          <div className="divide-y divide-fd-border md:hidden">
            {APP_MATRIX.map((row) => (
              <div key={row.app} className="space-y-2 px-5 py-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="text-sm font-semibold text-fd-foreground">{row.app}</div>
                  <span className="inline-flex shrink-0 items-center rounded-full border border-fd-primary/30 bg-fd-primary/10 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-fd-primary">
                    EL9 · EL10 {row.el9}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-fd-muted-foreground">
                  {row.runtime} · {row.database}
                </div>
                <p className="text-xs text-fd-muted-foreground">{row.checks[locale]}</p>
              </div>
            ))}
          </div>

          <div className="hidden overflow-x-auto md:block">
            <table className="w-full min-w-[720px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-fd-border bg-fd-card/50 font-mono text-[11px] text-fd-muted-foreground">
                  <th className="px-6 py-3 font-medium sm:px-8">{isEn ? 'Application' : '开源应用载荷'}</th>
                  <th className="px-4 py-3 font-medium">{isEn ? 'Runtime' : '运行时'}</th>
                  <th className="px-4 py-3 font-medium">{isEn ? 'Data Layer' : '数据库与缓存'}</th>
                  <th className="px-4 py-3 font-medium">EL9 / EL10</th>
                  <th className="px-6 py-3 font-medium sm:px-8">{isEn ? 'Verified Workflow' : '实测业务链路'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-fd-border">
                {APP_MATRIX.map((row) => (
                  <tr key={row.app} className="transition-colors hover:bg-fd-muted/30">
                    <td className="px-6 py-3.5 font-medium text-fd-foreground sm:px-8">{row.app}</td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-fd-muted-foreground">{row.runtime}</td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-fd-muted-foreground">{row.database}</td>
                    <td className="px-4 py-3.5">
                      <span className="inline-flex items-center gap-1 rounded-full border border-fd-primary/30 bg-fd-primary/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-fd-primary">
                        {row.el9} · {row.el10}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-fd-muted-foreground sm:px-8">{row.checks[locale]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Tab 3: k6 Throughput & L3 DR */}
      {tab === 'perf' && (
        <div className="grid grid-cols-1 divide-y divide-fd-border lg:grid-cols-12 lg:divide-x lg:divide-y-0">
          <div className="space-y-5 p-6 sm:p-8 lg:col-span-7">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-fd-foreground">
                {isEn ? 'k6 Sustained HTTP Throughput (2 vCPU · 2 GiB)' : 'k6 本机持续吞吐基准（2 vCPU · 2 GiB）'}
              </h3>
              <span className="font-mono text-[11px] text-fd-muted-foreground">0.00% err · 0 AVC</span>
            </div>

            <div className="space-y-4">
              {PERF_HOSTS.map((h) => (
                <div key={h.host} className="rounded-lg border border-fd-border bg-fd-card p-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-xs font-medium text-fd-foreground">{h.host}</span>
                    <span className="ll-nums font-mono text-base font-bold text-fd-primary">
                      {h.rps} <span className="text-xs font-medium text-fd-muted-foreground">RPS</span>
                    </span>
                  </div>
                  <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-fd-muted">
                    <div
                      className="h-full rounded-full bg-fd-primary"
                      style={{ width: `${h.rpsPct}%` }}
                    />
                  </div>
                  <div className="ll-nums mt-2.5 flex flex-wrap gap-x-5 gap-y-1 font-mono text-[11px] text-fd-muted-foreground">
                    <span>p50 <strong className="text-fd-foreground">{h.p50}</strong></span>
                    <span>p95 <strong className="text-fd-foreground">{h.p95}</strong></span>
                    <span>Error <strong className="text-fd-foreground">{h.err}</strong></span>
                    <span>SELinux <strong className="text-fd-primary">{h.avc}</strong></span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-col justify-between space-y-5 bg-fd-card/40 p-6 sm:p-8 lg:col-span-5">
            <div>
              <h3 className="text-sm font-semibold text-fd-foreground">
                {isEn ? 'Cross-OS L3 Disaster Recovery (EL9 → EL10)' : '跨系统 L3 灾难恢复实测（EL9 → EL10）'}
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-fd-muted-foreground">
                {isEn
                  ? 'Full WordPress + MariaDB encrypted archive (4,707 files, 137.5 MB) transferred from Rocky 9.9 to a fresh AlmaLinux 10.3 host, verified offline and restored to HTTP 200 OK.'
                  : '将 Rocky 9.9 上完整 WordPress + MariaDB 签名加密备份（4,707 文件 · 137.5 MB）迁移至全新 AlmaLinux 10.3，完成离线 Ed25519 验签、解压导入并恢复 HTTP 200 OK。'}
              </p>
            </div>

            <div className="space-y-2.5 font-mono text-xs">
              <div className="flex items-center justify-between border-b border-fd-border pb-2">
                <span className="text-fd-muted-foreground">L1 Ed25519 + XChaCha20-Poly1305</span>
                <span className="ll-nums font-semibold text-fd-foreground">416 ms</span>
              </div>
              <div className="flex items-center justify-between border-b border-fd-border pb-2">
                <span className="text-fd-muted-foreground">llstack-ctl dr-restore</span>
                <span className="ll-nums font-semibold text-fd-foreground">1,681 ms</span>
              </div>
              <div className="flex items-center justify-between border-b border-fd-border pb-2">
                <span className="text-fd-muted-foreground">Apache .htaccess Diff Suite</span>
                <span className="ll-nums font-semibold text-fd-foreground">30 / 30 PASS</span>
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="font-semibold text-fd-primary">End-to-End Business RTO</span>
                <span className="ll-nums text-base font-bold text-fd-primary">7.82 s</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
