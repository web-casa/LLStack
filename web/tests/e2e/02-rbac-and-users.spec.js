import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn, loginViaUI } from './helpers.js'

test('02: RBAC tenant creation, mandatory password change, admin route guard, and immediate session revocation on DELETE', async ({
  browser,
  page,
}) => {
  const trap = attachErrorTrap(page)
  await ensureAdminLoggedIn(page)

  const suffix = Math.random().toString(16).slice(2, 8)
  const tenantUser = `e2etenant_${suffix}`
  const initPass = `TenantInit!${suffix}9`
  const newPass = `TenantRot!${suffix}9`

  // 1. Admin creates a non-admin tenant user via real /users page UI.
  await page.goto('/users')
  await expect(page.locator('h1')).toBeVisible()
  const card = page.locator('.card').first()
  await card.locator('input').nth(0).fill(tenantUser)
  await card.locator('input[type="password"]').fill(initPass)
  await card.locator('select').selectOption('user')
  await card.locator('button.btn.primary').click()
  await expect(page.locator('table tbody')).toContainText(tenantUser)

  // 2. Open an isolated browser context for the tenant user.
  const tenantCtx = await browser.newContext()
  const tenantPage = await tenantCtx.newPage()
  try {
    await loginViaUI(tenantPage, tenantUser, initPass)

    // Newly created users always have MustChangePassword=true; complete rotation before route guard assertions.
    const rotStatus = await tenantPage.evaluate(
      async ({ oldPassword, newPassword }) => {
        const csrf = localStorage.getItem('ap_csrf') || ''
        const r = await fetch('/api/v1/auth/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
        })
        return r.status
      },
      { oldPassword: initPass, newPassword: newPass },
    )
    expect(rotStatus).toBe(200)
    await loginViaUI(tenantPage, tenantUser, newPass)

    // Admin-only routes MUST redirect non-admin tenant back to '/'.
    for (const adminRoute of ['/users', '/terminal', '/optimizer']) {
      await tenantPage.goto(adminRoute)
      await tenantPage.waitForURL((u) => u.pathname === '/', { timeout: 10_000 })
    }

    // Admin-only backend API MUST return HTTP 403 for tenant.
    const apiCode = await tenantPage.evaluate(async () => {
      const r = await fetch('/api/v1/users')
      return r.status
    })
    expect(apiCode).toBe(403)

    // 3. Admin deletes tenant user via real DELETE /api/v1/users/{id} (click Delete button + accept confirm).
    page.once('dialog', (d) => d.accept())
    const row = page.locator('table tbody tr', { hasText: tenantUser })
    await row.locator('button.btn.danger').click()
    await expect(page.locator('table tbody')).not.toContainText(tenantUser)

    // 4. Deleted tenant's active session MUST be invalidated immediately (401 on /api/v1/auth/me).
    const afterDeleteCode = await tenantPage.evaluate(async () => {
      const r = await fetch('/api/v1/auth/me')
      return r.status
    })
    expect(afterDeleteCode).toBe(401)
  } finally {
    await tenantCtx.close()
  }

  trap.assertClean()
})
