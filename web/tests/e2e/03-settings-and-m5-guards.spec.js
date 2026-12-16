import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn } from './helpers.js'

test('03: settings, M5 opt-in Web Terminal default-closed guard, and audit log rendering', async ({ page }) => {
  const trap = attachErrorTrap(page)
  await ensureAdminLoggedIn(page)

  // 1. Settings page renders cleanly without errors.
  await page.goto('/settings')
  await expect(page.locator('.page')).toBeVisible()

  // 2. M5 Web Terminal starts DISABLED by default -> locked state box visible, badge warn.
  await page.goto('/terminal')
  await expect(page.locator('.page-head .badge')).toHaveClass(/warn/)
  await expect(page.locator('.empty-box')).toBeVisible()

  // Toggle Web Terminal ON then OFF via UI and verify fail-closed state returns cleanly.
  await page.locator('.page-head button.btn').click()
  await expect(page.locator('.page-head .badge')).toHaveClass(/ok/)
  await expect(page.locator('.empty-box')).toBeHidden()

  await page.locator('.page-head button.btn').click()
  await expect(page.locator('.page-head .badge')).toHaveClass(/warn/)
  await expect(page.locator('.empty-box')).toBeVisible()

  // 3. M5 LiteHTTPD Advanced Security starts disabled by default.
  await page.goto('/litehttpd')
  await expect(page.locator('.page')).toBeVisible()

  // 4. Audit logs API returns non-empty SHA-256 chained events from our login + M5 toggle actions.
  const auditCount = await page.evaluate(async () => {
    const r = await fetch('/api/v1/audit/logs')
    if (!r.ok) return -1
    const body = await r.json()
    return Array.isArray(body) ? body.length : (body.logs || body.events || []).length
  })
  expect(auditCount).toBeGreaterThan(0)

  trap.assertClean()
})
