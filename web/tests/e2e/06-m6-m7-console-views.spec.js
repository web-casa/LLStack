import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn } from './helpers.js'

test.describe('M6-M7 Governance, Advisor, Plans, Alerts, Panel Domain & MCP/Migrate Views', () => {
  test('all new WHM & Site views render cleanly with zero console/page/5xx errors', async ({ page }) => {
    const trap = attachErrorTrap(page)
    await ensureAdminLoggedIn(page)

    // 1. Audit Chain & Jobs (/audit)
    await page.goto('/audit')
    await expect(page.locator('main.content h1')).toBeVisible()
    await expect(page.locator('main.content')).toContainText(/audit|审计|稽核/i)

    // 2. LLStack Advisor (/advisor)
    await page.goto('/advisor')
    await expect(page.locator('main.content h1')).toBeVisible()
    await expect(page.locator('main.content')).toContainText(/\/100|Advisor|顾问|顧問/i)

    // 3. Service Plans (/plans)
    await page.goto('/plans')
    await expect(page.locator('main.content h1')).toBeVisible()
    await expect(page.locator('main.content table')).toBeVisible()

    // 4. Outbound Alerts & Mail DNS (/alerts)
    await page.goto('/alerts')
    await expect(page.locator('main.content h1')).toBeVisible()

    // 5. MCP & Agent Skills Hub (/mcp-hub)
    await page.goto('/mcp-hub')
    await expect(page.locator('main.content h1')).toBeVisible()
    await expect(page.locator('a[href="/api/v1/mcp/skill.tar.gz"]')).toBeVisible()
    await expect(page.locator('main.content')).toContainText('2025-03-26')

    // 6. v1 -> v2 Migration Wizard (/migrate)
    await page.goto('/migrate')
    await expect(page.locator('main.content h1')).toBeVisible()
    await expect(page.locator('input[type="file"]')).toBeVisible()

    // 7. Settings: Panel Domain card & PAT Scopes selector
    await page.goto('/settings')
    await expect(page.locator('main.content')).toContainText('http://127.0.0.1:')
    await expect(page.locator('select option[value="mcp:read"]')).toHaveCount(1)

    // 8. If a site exists (live VM), verify Site Hosting Governance view (/sites/:id/hosting)
    const sitesResp = await page.evaluate(async () => {
      const r = await fetch('/api/v1/sites')
      return r.ok ? r.json() : []
    })
    if (Array.isArray(sitesResp) && sitesResp.length > 0) {
      const sid = sitesResp[0].id
      await page.goto(`/sites/${encodeURIComponent(sid)}/hosting`)
      await expect(page.locator('main.content h1')).toBeVisible()
      await expect(page.locator('main.content')).toContainText(/503|Maintenance|维护|維護|Redirect|重定向/i)
    }

    // 9. Verify Light/Dark toggle & language selector remain healthy on new views
    await page.locator('[data-testid="theme-toggle"]').click()
    await page.locator('[data-testid="theme-toggle"]').click()
    await page.locator('select.lang-select').selectOption('zh')
    await page.locator('select.lang-select').selectOption('en')

    trap.assertClean()
  })
})
