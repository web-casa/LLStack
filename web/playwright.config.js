import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from '@playwright/test'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const externalBaseURL = (process.env.LLSTACK_E2E_BASE_URL || '').trim()
const isLiveVM = process.env.LLSTACK_E2E_LIVE_VM === '1'
const e2ePort = Number(process.env.LLSTACK_E2E_PORT || '18089')
const baseURL = externalBaseURL || `http://127.0.0.1:${e2ePort}`

const reportDir = process.env.LLSTACK_EVIDENCE_DIR
  ? path.join(process.env.LLSTACK_EVIDENCE_DIR, 'playwright-report')
  : path.join(__dirname, 'playwright-report')
const outputDir = process.env.LLSTACK_EVIDENCE_DIR
  ? path.join(process.env.LLSTACK_EVIDENCE_DIR, 'playwright-artifacts')
  : path.join(__dirname, 'test-results')

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: isLiveVM ? 120_000 : 45_000,
  expect: { timeout: 10_000 },
  grepInvert: isLiveVM ? undefined : /@live-vm/,
  outputDir,
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: reportDir }],
  ],
  use: {
    baseURL,
    browserName: 'chromium',
    headless: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    viewport: { width: 1440, height: 900 },
  },
  webServer: externalBaseURL
    ? undefined
    : {
        command: `node ${path.join(__dirname, 'tests/e2e/server.mjs')}`,
        url: `${baseURL}/api/v1/settings/public`,
        reuseExistingServer: false,
        timeout: 60_000,
        env: {
          ...process.env,
          LLSTACK_E2E_PORT: String(e2ePort),
        },
      },
})
