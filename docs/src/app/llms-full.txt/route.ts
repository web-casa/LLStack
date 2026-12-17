import { getLLMText, source } from '@/lib/source';

export const dynamic = 'force-static';
export const revalidate = false;

export async function GET() {
  const pages = [...source.getPages('en'), ...source.getPages('zh')];
  const chunks = await Promise.all(pages.map((p) => getLLMText(p)));
  return new Response(chunks.join('\n\n---\n\n') + '\n', {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}
