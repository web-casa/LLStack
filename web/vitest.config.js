import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'

// Dedicated Vitest 5 configuration (isolated from production Rolldown codeSplitting & preserveGitkeep).
export default defineConfig({
  plugins: [vue()],
  test: {
    environment: 'happy-dom',
    include: ['tests/unit/**/*.spec.js'],
    restoreMocks: true,
    clearMocks: true,
  },
})
