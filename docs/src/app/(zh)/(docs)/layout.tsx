import type { ReactNode } from 'react';
import { DocsLayout } from 'fumadocs-ui/layouts/notebook';
import { docsOptions } from '@/lib/layout.shared';
import { source } from '@/lib/source';

export default function ZhDocsLayout({ children }: { children: ReactNode }) {
  const base = docsOptions('zh');
  return (
    <DocsLayout
      {...base}
      nav={{ ...base.nav, mode: 'top' }}
      tabMode="navbar"
      tree={source.getPageTree('zh')}
    >
      {children}
    </DocsLayout>
  );
}
