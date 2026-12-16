import { describe, it, expect, vi, beforeEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useAuth } from '../../src/stores/auth'

describe('auth Pinia store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.restoreAllMocks()
  })

  it('persists CSRF token and user state on login and clears on logout', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          username: 'admin-qa',
          csrf_token: 'tok-abc',
          must_change_password: true,
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ status: 'ok' }),
      })
    vi.stubGlobal('fetch', fetchMock)

    const auth = useAuth()
    await auth.login('admin-qa', 'InitPass!123')
    expect(auth.csrf).toBe('tok-abc')
    expect(localStorage.getItem('ap_csrf')).toBe('tok-abc')
    expect(auth.user).toEqual({ username: 'admin-qa', must_change_password: true })

    await auth.logout()
    expect(auth.user).toBeNull()
    expect(auth.csrf).toBe('')
    expect(localStorage.getItem('ap_csrf')).toBeNull()
  })

  it('loads current user role via me()', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ id: 2, username: 'tenant1', role: 'user' }),
      }),
    )
    const auth = useAuth()
    await auth.me()
    expect(auth.user).toEqual({ id: 2, username: 'tenant1', role: 'user' })
  })
})
