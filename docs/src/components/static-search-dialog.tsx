'use client';

import { useMemo } from 'react';
import { useStaticSearch } from 'fumadocs-core/search/client';
import { useI18n } from 'fumadocs-ui/contexts/i18n';
import {
  SearchDialog,
  SearchDialogClose,
  SearchDialogContent,
  SearchDialogFooter,
  SearchDialogHeader,
  SearchDialogIcon,
  SearchDialogInput,
  SearchDialogList,
  SearchDialogOverlay,
} from 'fumadocs-ui/components/dialog/search';
import type { SharedProps } from 'fumadocs-ui/contexts/search';

export default function StaticSearchDialog(props: SharedProps) {
  const { locale } = useI18n();
  const activeLocale = locale === 'en' ? 'en' : 'zh';
  const search = useStaticSearch({
    from: '/api/search',
    locale: activeLocale,
  });

  const defaultItems = useMemo(() => {
    const isEn = activeLocale === 'en';
    return [
      {
        type: 'page' as const,
        id: 'quick-start',
        content: isEn ? 'Getting Started (EL9/EL10 RPM)' : '快速开始（EL9/EL10 RPM 安装）',
        url: isEn ? '/en/guide/getting-started/' : '/guide/getting-started/',
      },
      {
        type: 'page' as const,
        id: 'altcha',
        content: isEn ? 'Built-in ALTCHA v1 Adaptive PoW' : '内置 ALTCHA v1 自适应 PoW 登录防护',
        url: isEn ? '/en/guide/altcha/' : '/guide/altcha/',
      },
      {
        type: 'page' as const,
        id: 'mcp',
        content: isEn ? 'Native MCP & AI Agent Skills' : '原生 MCP 与 AI Agent Skills 调度',
        url: isEn ? '/en/guide/mcp/' : '/guide/mcp/',
      },
      {
        type: 'page' as const,
        id: 'compatibility',
        content: isEn ? 'Compatibility & Real-OS Verification Matrix' : '兼容性与实测验证矩阵',
        url: isEn ? '/en/reference/compatibility/' : '/reference/compatibility/',
      },
    ];
  }, [activeLocale]);

  return (
    <SearchDialog {...search} {...props}>
      <SearchDialogOverlay />
      <SearchDialogContent>
        <SearchDialogHeader>
          <SearchDialogIcon />
          <SearchDialogInput />
          <SearchDialogClose />
        </SearchDialogHeader>
        <SearchDialogList defaultItems={defaultItems} />
        <SearchDialogFooter>
          <span className="text-xs text-fd-muted-foreground">
            {activeLocale === 'en'
              ? 'Static full-text index · Instant offline search'
              : '静态全文索引 · 本地零延迟检索'}
          </span>
        </SearchDialogFooter>
      </SearchDialogContent>
    </SearchDialog>
  );
}
