import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

function preserveGitkeep(outDir) {
  return {
    name: 'preserve-gitkeep',
    closeBundle() {
      const target = path.resolve(__dirname, outDir, '.gitkeep')
      fs.mkdirSync(path.dirname(target), { recursive: true })
      fs.writeFileSync(target, '')
    },
  }
}

// Built assets are embedded into the Go binary via internal/webui (go:embed all:dist).
export default defineConfig({
  plugins: [vue(), preserveGitkeep('../internal/webui/dist')],
  base: '/',
  // Explicitly lock demo mode off so leaked VITE_DEMO_MODE env vars can never hijack the Go-embedded build.
  define: {
    'import.meta.env.VITE_DEMO_MODE': JSON.stringify('false'),
  },
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    // Monaco editor is code-split into a lazy async chunk (~3MB raw / ~780KB gzip).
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
