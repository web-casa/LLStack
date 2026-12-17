import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn, loadAdminCreds, loginViaUI } from './helpers.js'

test('01: initial login, mandatory password change, trilingual switching, and logout guard', async ({ page }) => {
  const trap = attachErrorTrap(page)

  // Unauthenticated access to protected route MUST redirect to /login.
  await page.goto('/settings')
  await page.waitForURL(/\/login$/)

  // Built-in ALTCHA v1 PoW auto-verifies locally on /login without external network calls.
  await expect(page.locator('[data-testid="altcha-verified"]')).toBeVisible({ timeout: 10_000 })

  // Login and complete first-login password rotation when required.
  const creds = await ensureAdminLoggedIn(page)
  await expect(page.locator('.user-pill')).toContainText(creds.username)

  // Switch across all three supported locales (en / zh / zh-TW) and confirm html[lang] + zero console errors.
  const langSelect = page.locator('select.lang-select')
  for (const [val, expectedLang] of [
    ['zh', 'zh-CN'],
    ['zh-TW', 'zh-TW'],
    ['en', 'en'],
  ]) {
    await langSelect.selectOption(val)
    await expect(page.locator('html')).toHaveAttribute('lang', expectedLang)
  }

  // Logout MUST clear session and bounce back to /login when revisiting /settings.
  await page.locator('header.topbar button.btn-sm').click()
  await page.waitForURL(/\/login$/)

  await page.goto('/settings')
  await page.waitForURL(/\/login$/)

  // Re-login with rotated credentials works cleanly.
  const latest = loadAdminCreds()
  await loginViaUI(page, latest.username, latest.password)
  await expect(page.locator('.user-pill')).toContainText(latest.username)

  trap.assertClean()
})
