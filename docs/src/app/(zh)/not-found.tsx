import Link from 'next/link';
import { HomeLayout } from 'fumadocs-ui/layouts/home';
import { baseOptions } from '@/lib/layout.shared';

export default function NotFound() {
  return (
    <HomeLayout {...baseOptions('zh')}>
      <div className="mx-auto flex max-w-xl flex-1 flex-col items-center justify-center px-6 py-24 text-center">
        <span className="rounded-md border border-fd-border bg-fd-secondary px-2.5 py-1 font-mono text-xs text-fd-muted-foreground">
          404 · Not Found
        </span>
        <h1 className="mt-4 text-2xl font-bold tracking-tight text-fd-foreground">
          页面未找到 / Page Not Found
        </h1>
        <p className="mt-2 text-sm text-fd-muted-foreground">
          你访问的文档路径可能已更新，请返回首页或使用顶部搜索框定位内容。
        </p>
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
          <Link
            href="/"
            className="rounded-md bg-fd-primary px-4 py-2 text-sm font-medium text-fd-primary-foreground transition-opacity hover:opacity-90"
          >
            返回中文首页
          </Link>
          <Link
            href="/en/"
            className="rounded-md border border-fd-border bg-fd-card px-4 py-2 text-sm font-medium text-fd-foreground transition-colors hover:bg-fd-accent"
          >
            English Home
          </Link>
        </div>
      </div>
    </HomeLayout>
  );
}
