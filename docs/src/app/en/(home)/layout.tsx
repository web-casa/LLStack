import type { ReactNode } from 'react';
import { HomeLayout } from 'fumadocs-ui/layouts/home';
import { baseOptions } from '@/lib/layout.shared';

export default function EnHomeLayout({ children }: { children: ReactNode }) {
  return <HomeLayout {...baseOptions('en')}>{children}</HomeLayout>;
}
