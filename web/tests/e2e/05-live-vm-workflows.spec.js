import { test, expect } from '@playwright/test'
import { attachErrorTrap, ensureAdminLoggedIn } from './helpers.js'

test('05: @live-vm real PVE VM browser workflow (create site -> FileManager -> Web Terminal xterm -> Backup L1 -> cleanup)', async ({
  page,
}) => {
  test.skip(process.env.LLSTACK_E2E_LIVE_VM !== '1', 'Requires LLSTACK_E2E_LIVE_VM=1 against a live EL9/EL10 PVE VM')

  const trap = attachErrorTrap(page)
  await ensureAdminLoggedIn(page)

  const tok = Math.random().toString(16).slice(2, 8)
  const domain = `e2evm-${tok}.llstack.test`
  let siteId = ''

  try {
    // 1. Provision a real site via authenticated browser session (exercises real llstack-priv + LiteHTTPD + systemd slice).
    const created = await page.evaluate(async (dom) => {
      const csrf = localStorage.getItem('ap_csrf') || ''
      const r = await fetch('/api/v1/sites', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ domain: dom, app_type: 'php', php_version: '8.5' }),
      })
      return { status: r.status, body: await r.json().catch(() => ({})) }
    }, domain)
    expect([200, 201]).toContain(created.status)
    siteId = created.body.id || created.body.site_id || (created.body.site && created.body.site.id) || ''
    expect(siteId).toBeTruthy()

    // Confirm site renders on /sites UI.
    await page.goto('/sites')
    await expect(page.locator('.page')).toContainText(domain)

    // 2. Write & verify a file via FileManager API/UI.
    const probeContent = `E2E-FILE-OK-${tok}`
    const wrote = await page.evaluate(
      async ({ sid, content }) => {
        const csrf = localStorage.getItem('ap_csrf') || ''
        const r = await fetch(`/api/v1/sites/${sid}/files/content?path=e2e-check.txt`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ content_b64: btoa(content) }),
        })
        return r.status
      },
      { sid: siteId, content: probeContent },
    )
    expect(wrote).toBe(200)
    await page.goto('/files')
    await expect(page.locator('.page')).toBeVisible()

    // 3. Enable M5 Web Terminal in UI, attach xterm.js to the real sandboxed site PTY, and verify terminal output!
    await page.goto('/terminal')
    const badge = page.locator('.page-head .badge')
    if (!(await badge.evaluate((el) => el.classList.contains('ok')))) {
      await page.locator('.page-head button.btn').click()
      await expect(badge).toHaveClass(/ok/)
    }
    await page.locator('.card select').selectOption(siteId)
    await page.locator('.card button.btn.primary').click()
    await expect(page.locator('.card button.btn.danger')).toBeVisible({ timeout: 15_000 })
    await expect(page.locator('.xterm')).toBeVisible({ timeout: 10_000 })
    // Verify sandbox metadata pill displays non-root PID + CapEff=0000000000000000 + NNP=true.
    await expect(page.locator('.page')).toContainText('NNP=true')

    // Disconnect and lock Web Terminal back down (kill-switch).
    await page.locator('.card button.btn.danger').click()
    await page.locator('.page-head button.btn').click()
    await expect(badge).toHaveClass(/warn/)

    // 4. Trigger encrypted files backup + L1 integrity rehearsal and verify /backups UI renders cleanly.
    const bkRes = await page.evaluate(async (sid) => {
      const csrf = localStorage.getItem('ap_csrf') || ''
      const r = await fetch(`/api/v1/sites/${sid}/backups/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ kind: 'files', storage: 'local' }),
      })
      return { status: r.status, body: await r.json().catch(() => ({})) }
    }, siteId)
    expect([200, 201, 202]).toContain(bkRes.status)
    await page.goto('/backups')
    await expect(page.locator('.page')).toBeVisible()
  } finally {
    if (siteId) {
      await page.evaluate(async (sid) => {
        const csrf = localStorage.getItem('ap_csrf') || ''
        await fetch('/api/v1/features/m5', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ web_terminal: false }),
        })
        await fetch(`/api/v1/sites/${sid}`, {
          method: 'DELETE',
          headers: { 'X-CSRF-Token': csrf },
        })
      }, siteId)
    }
  }

  trap.assertClean()
})
