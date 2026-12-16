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

  trap.assertClean()
})
