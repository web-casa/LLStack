import { defineDocs } from 'fumadocs-mdx/macro';
import { loader, type InferPageType } from 'fumadocs-core/source';
import { lucideIconsPlugin } from 'fumadocs-core/source/plugins/lucide-icons';
import { i18n } from './i18n';

export const docs = defineDocs({
  dir: 'content/docs',
  docs: {
    postprocess: {
      includeProcessedMarkdown: true,
    },
  },
});

export const source = loader({
  baseUrl: '/',
  i18n,
  source: docs.toFumadocsSource(),
  plugins: [lucideIconsPlugin()],
});

export type DocPage = InferPageType<typeof source>;

export async function getLLMText(page: DocPage): Promise<string> {
  const markdown = await page.data.getText('processed');
  const url = page.url.endsWith('/') ? page.url : `${page.url}/`;
  return `# ${page.data.title} (${url})\n\n${page.data.description ?? ''}\n\n${markdown}`.trim();
}
