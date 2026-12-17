import { source } from '@/lib/source';
import { LITEHTTPD_URL, SITE_URL } from '@/lib/site-config';

export const dynamic = 'force-static';
export const revalidate = false;

export async function GET() {
  const enPages = source.getPages('en');
  const zhPages = source.getPages('zh');

  const lines: string[] = [
    '# LLStack v2.0 Documentation',
    '',
    '> Security-first open-source server management panel built with Go 1.27, Vue 3, LiteHTTPD, SELinux Enforcing, built-in adaptive ALTCHA v1 PoW, and native MCP Streamable HTTP (2025-03-26) for Enterprise Linux 9 & 10.',
    '',
    `- Website: ${SITE_URL}`,
    `- Web Server Engine: LiteHTTPD (${LITEHTTPD_URL})`,
    `- Full Documentation (Single File): ${SITE_URL}/llms-full.txt`,
    '- Repository: https://github.com/web-casa/LLStack',
    '- License: AGPL-3.0-or-later',
    '',
    '## English Documentation',
    '',
    ...enPages.map((p) => {
      const url = `${SITE_URL}${p.url.endsWith('/') ? p.url : `${p.url}/`}`;
      return `- [${p.data.title}](${url}): ${p.data.description ?? ''}`;
    }),
    '',
    '## 中文文档（简体中文）',
    '',
    ...zhPages.map((p) => {
      const url = `${SITE_URL}${p.url.endsWith('/') ? p.url : `${p.url}/`}`;
      return `- [${p.data.title}](${url}): ${p.data.description ?? ''}`;
    }),
    '',
  ];

  return new Response(lines.join('\n'), {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}
