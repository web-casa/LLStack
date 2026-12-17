import { CheckCircle2 } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const OS_ROWS = [
  {
    distro: 'Rocky Linux 9.9',
    gate: '25 / 25 PASS · 0 AVC',
    highlight: { zh: 'k6 基准 7,966 RPS（p95 6.77ms）· 30/30 .htaccess 差分', en: '7,966 RPS k6 baseline (p95 6.77ms) · 30/30 .htaccess diff' },
  },
  {
    distro: 'AlmaLinux 10.3',
    gate: '25 / 25 PASS · 0 AVC',
    highlight: { zh: '6,637 RPS · EL9 → EL10 跨系统 7.82s L3 容灾实测', en: '6,637 RPS · EL9 → EL10 cross-OS 7.82s L3 DR restore' },
  },
  {
    distro: 'Rocky Linux 10.3 & CentOS Stream 10',
    gate: '25 / 25 PASS · 0 AVC',
    highlight: { zh: 'EL10 全生命周期安装、升级、多租户隔离与策略门禁', en: 'Full EL10 RPM lifecycle, upgrade & multi-tenant isolation gates' },
  },
  {
    distro: 'AlmaLinux 10.3 (1 vCPU · 1 GiB)',
    gate: '25 / 25 PASS · 0 OOM',
    highlight: { zh: '低配实机 169 MiB 峰值 RSS，零 OOM 稳定运行', en: '169 MiB peak RSS on minimal 1C/1GiB VM with zero OOM' },
  },
];

export function VerificationLedger({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';

  const highlights = [
    {
      value: '7,966 RPS',
      label: isEn ? 'Rocky 9.9 k6 Throughput' : 'Rocky 9.9 本机压测吞吐',
      sub: isEn ? '0.00% errors · p95 6.77 ms' : '0.00% 错误率 · p95 延迟 6.77 ms',
    },
    {
      value: '25 / 25',
      label: isEn ? 'SELinux Enforcing Gates' : 'EL9 / EL10 实机安全验收',
      sub: isEn ? 'Zero AVC denials across 5 VMs' : '5 套真实虚拟机全程零 AVC 拒止',
    },
    {
      value: '7.82 s',
      label: isEn ? 'EL9 → EL10 Disaster Recovery' : 'EL9 → EL10 跨系统容灾恢复',
      sub: isEn ? '4,707 files + MariaDB verified 200 OK' : '4,707 文件与数据库离线验签恢复',
    },
  ];

  return (
    <div className="bg-fd-background">
      {/* Calm 3-column headline metrics with generous padding */}
      <div className="grid grid-cols-1 divide-y divide-fd-border border-b border-fd-border md:grid-cols-3 md:divide-x md:divide-y-0">
        {highlights.map((item) => (
          <div key={item.label} className="p-8 sm:p-10">
            <div className="ll-nums font-mono text-3xl font-bold tracking-tight text-fd-foreground sm:text-4xl">
              {item.value}
            </div>
            <div className="mt-2 text-base font-semibold text-fd-foreground">{item.label}</div>
            <div className="mt-1 text-sm text-fd-muted-foreground">{item.sub}</div>
          </div>
        ))}
      </div>

      {/* Clean, readable 3-column verification table (14px–15px, never cramped) */}
      <div className="divide-y divide-fd-border md:hidden">
        {OS_ROWS.map((row) => (
          <div key={row.distro} className="space-y-2 px-6 py-5">
            <div className="text-[15px] font-semibold text-fd-foreground">{row.distro}</div>
            <div className="inline-flex items-center gap-1.5 font-mono text-[13px] font-medium text-fd-primary">
              <CheckCircle2 className="size-4 shrink-0" />
              <span>{row.gate}</span>
            </div>
            <p className="text-sm leading-relaxed text-fd-muted-foreground">{row.highlight[locale]}</p>
          </div>
        ))}
      </div>

      <div className="hidden md:block">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-fd-border bg-fd-card/40 text-[13px] font-medium text-fd-muted-foreground">
              <th className="px-8 py-3.5">{isEn ? 'Verified Distribution' : '实测发行版'}</th>
              <th className="px-6 py-3.5">{isEn ? 'Acceptance Gate' : '安全门禁'}</th>
              <th className="px-8 py-3.5">{isEn ? 'Measured Evidence' : '实测亮点'}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-fd-border">
            {OS_ROWS.map((row) => (
              <tr key={row.distro} className="transition-colors hover:bg-fd-muted/25">
                <td className="px-8 py-4.5 font-medium text-fd-foreground">{row.distro}</td>
                <td className="px-6 py-4.5">
                  <span className="ll-nums inline-flex items-center gap-1.5 font-mono text-[13px] font-semibold text-fd-primary">
                    <CheckCircle2 className="size-4 shrink-0" />
                    <span>{row.gate}</span>
                  </span>
                </td>
                <td className="px-8 py-4.5 text-fd-muted-foreground">{row.highlight[locale]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
