import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn } from './helpers.js'

const ROUTES = [
  '/',
  '/sites',
  '/files',
  '/databases',
  '/ssl',
  '/sftp',
  '/security',
  '/litehttpd',
  '/wordpress',
  '/backups',
  '/logs',
  '/settings',
  '/users',
]

test('04: primary routes render with zero JS/5xx errors across desktop (1440x900) and laptop (1280x720) viewports', async ({
  page,
}) => {
  const trap = attachErrorTrap(page)
  await ensureAdminLoggedIn(page)

  for (const vp of [
    { width: 1440, height: 900 },
    { width: 1280, height: 720 },
  ]) {
    await page.setViewportSize(vp)
    for (const route of ROUTES) {
      await page.goto(route, { waitUntil: 'domcontentloaded' })
      await expect(page.locator('main.content')).toBeVisible()
      // Ensure sidebar + topbar fit without clipping critical logout/lang controls.
      await expect(page.locator('select.lang-select')).toBeVisible()
    }
  }

  // Verify V2-C Swiss Mono Ink Light/Dark toggle & persistence across reload.
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/', { waitUntil: 'domcontentloaded' })
  const toggleBtn = page.locator('[data-testid="theme-toggle"]')
  await expect(toggleBtn).toBeVisible()
  const initiallyDark = await page.evaluate(() => document.documentElement.classList.contains('dark'))
  await toggleBtn.click()
  await expect.poll(() => page.evaluate(() => document.documentElement.classList.contains('dark'))).toBe(!initiallyDark)
  await page.reload({ waitUntil: 'domcontentloaded' })
  await expect.poll(() => page.evaluate(() => document.documentElement.classList.contains('dark'))).toBe(!initiallyDark)

  // Verify zero horizontal overflow on dashboard after theme toggle.
  const overflowX = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(overflowX).toBeLessThanOrEqual(0)

  // Verify A03 Breadcrumb Site Switcher dropdown opens cleanly & switches perspectives (Sites <-> Host WHM).
  await page.locator('[data-testid="site-switcher-trigger"]').click()
  await expect(page.locator('[data-testid="site-switcher-menu"]')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.locator('[data-testid="site-switcher-menu"]')).toBeHidden()

  await page.locator('[data-testid="persp-whm"]').click()
  await page.waitForURL(/\/whm$/)
  await expect(page.locator('.sec-card').first()).toBeVisible()
  await page.locator('[data-testid="persp-sites"]').click()
  await page.waitForURL((u) => u.pathname === '/')

  // Verify Command Palette (Ctrl+K) opens, filters, and closes cleanly with Escape.
  await page.keyboard.press('Control+k')
  await expect(page.locator('.cmdk-panel')).toBeVisible()
  await page.locator('.cmdk-input').fill('sites')
  await expect(page.locator('.cmdk-item').first()).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.locator('.cmdk-panel')).toBeHidden()

  trap.assertClean()
})
