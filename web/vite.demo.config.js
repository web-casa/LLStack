import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

const demoSeoPlugin = {
  name: 'llstack-demo-noindex',
  transformIndexHtml(html) {
    return html
      .replace('<title>LLStack Panel</title>', '<title>LLStack Panel v2.0 — Interactive Demo</title>')
      .replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1.0" />',
        '<meta name="viewport" content="width=device-width, initial-scale=1.0" />\n    <meta name="robots" content="noindex, nofollow" />\n    <meta name="description" content="LLStack Panel v2.0 interactive browser demo sandbox." />',
      )
  },
}

// Standalone static interactive console demo built into docs/public/demo/.
// Does not touch ../internal/webui/dist used by the Go production binary.
export default defineConfig({
  plugins: [vue(), demoSeoPlugin],
  base: '/demo/',
  define: {
    'import.meta.env.VITE_DEMO_MODE': JSON.stringify('true'),
  },
  build: {
    outDir: path.resolve(__dirname, '../docs/public/demo'),
    emptyOutDir: true,
    chunkSizeWarningLimit: 3500,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vue-vendor',
              test: /[\\/]node_modules[\\/](vue|pinia|vue-router|vue-i18n)[\\/]/,
            },
            {
              name: 'chart-vendor',
              test: /[\\/]node_modules[\\/](chart\.js|vue-chartjs)[\\/]/,
            },
            {
              name: 'monaco',
              test: /[\\/]node_modules[\\/]monaco-editor[\\/]/,
            },
          ],
        },
      },
    },
  },
})
