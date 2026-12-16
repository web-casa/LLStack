import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { expect } from '@playwright/test'

const e2ePort = process.env.LLSTACK_E2E_PORT || '18089'
const statePath = process.env.LLSTACK_E2E_STATE_FILE || path.join(os.tmpdir(), `llstack-e2e-state-${e2ePort}.json`)

function parseCredText(text) {
  let username = 'admin'
  let password = ''
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line.startsWith('username=') || line.startsWith('Username:')) {
      username = line.split(/[=:]/, 2)[1].trim()
    } else if (line.startsWith('password=') || line.startsWith('Password:')) {
      password = line.split(/[=:]/, 2)[1].trim()
    }
  }
  return { username, password }
}

export function loadAdminCreds() {
  if (process.env.LLSTACK_ADMIN_PASS) {
    return {
      username: process.env.LLSTACK_ADMIN_USER || 'admin',
      password: process.env.LLSTACK_ADMIN_PASS,
    }
  }
  if (process.env.LLSTACK_E2E_LIVE_VM === '1' && process.env.LLSTACK_SSH_CONFIG) {
    const alias = process.env.LLSTACK_SSH_HOST || 'llstack-qa-guest'
    const raw = execFileSync(
      'ssh',
      ['-F', process.env.LLSTACK_SSH_CONFIG, alias, 'cat /var/lib/llstack/.initial-admin-credentials'],
      { encoding: 'utf-8' },
    )
    return parseCredText(raw)
  }
  const st = JSON.parse(fs.readFileSync(statePath, 'utf-8'))
  if (st.rotatedCreds) {
    return st.rotatedCreds
  }
  const raw = fs.readFileSync(st.credsFile, 'utf-8')
  return parseCredText(raw)
}

export function saveRotatedAdminCreds(username, password) {
  if (process.env.LLSTACK_E2E_LIVE_VM === '1') {
    return
  }
  if (!fs.existsSync(statePath)) return
  const st = JSON.parse(fs.readFileSync(statePath, 'utf-8'))
  st.rotatedCreds = { username, password }
  fs.writeFileSync(statePath, JSON.stringify(st), { mode: 0o600 })
}

export async function loginViaUI(page, username, password) {
  await page.goto('/login')
  await page.locator('input[autocomplete="username"]').fill(username)
  await page.locator('input[autocomplete="current-password"]').fill(password)
  await page.locator('form button[type="submit"], form button.btn.primary').click()
  await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 15_000 })
}

export async function ensureAdminLoggedIn(page) {
  const creds = loadAdminCreds()
  await loginViaUI(page, creds.username, creds.password)

  // Inspect /api/v1/auth/me in browser context; if must_change_password is true, rotate cleanly via API/UI.
  const me = await page.evaluate(async () => {
    const r = await fetch('/api/v1/auth/me')
    return { status: r.status, body: await r.json().catch(() => ({})) }
  })
  expect(me.status).toBe(200)

  if (me.body.must_change_password) {
    const newPass = 'LLStackE2E!2026Aa9'
    const rot = await page.evaluate(
      async ({ oldPassword, newPassword }) => {
        const csrf = localStorage.getItem('ap_csrf') || ''
        const r = await fetch('/api/v1/auth/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
        })
        return { status: r.status, text: await r.text() }
      },
      { oldPassword: creds.password, newPassword: newPass },
    )
    expect(rot.status, rot.text).toBe(200)
    saveRotatedAdminCreds(creds.username, newPass)
    await loginViaUI(page, creds.username, newPass)
    return { username: creds.username, password: newPass }
  }
  return creds
}

export function attachErrorTrap(page) {
  const pageErrors = []
  const consoleErrors = []
  const server5xx = []

  page.on('pageerror', (err) => pageErrors.push(err.message))
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text()
      // Ignore expected 401/403/503 fetch resource logs from negative security checks, optional services,
      // or transient Dashboard background fetches fired during initial password rotation.
      if (!/status of (401|403|503)/.test(txt) && !txt.includes('default password must be changed first')) {
        consoleErrors.push(txt)
      }
    }
  })
  page.on('response', (resp) => {
    const st = resp.status()
    const u = resp.url()
    // /api/v1/health legitimately returns 503 in local dev sandbox when optional MariaDB/OLS aren't running.
    if (st >= 500 && !(st === 503 && u.includes('/api/v1/health'))) {
      server5xx.push(`${st} ${u}`)
    }
  })

  return {
    assertClean() {
      expect(pageErrors, `Uncaught pageerrors: ${pageErrors.join(' | ')}`).toEqual([])
      expect(consoleErrors, `Console errors: ${consoleErrors.join(' | ')}`).toEqual([])
      expect(server5xx, `HTTP 5xx responses: ${server5xx.join(' | ')}`).toEqual([])
    },
  }
}
