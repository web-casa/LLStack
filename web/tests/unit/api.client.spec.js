import { describe, it, expect, vi, beforeEach } from 'vitest'
import { api, b64encode, b64decode } from '../../src/api'

describe('api client', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.restoreAllMocks()
  })

  it('attaches X-CSRF-Token on state-changing requests but omits it on GET', async () => {
    localStorage.setItem('ap_csrf', 'csrf-tok-123')
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ status: 'ok' }),
    })
    vi.stubGlobal('fetch', fetchMock)

    await api.get('/status')
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/status',
      expect.objectContaining({
        method: 'GET',
        headers: expect.not.objectContaining({ 'X-CSRF-Token': expect.anything() }),
      }),
    )

    await api.post('/sites', { domain: 'demo.test' })
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/sites',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-CSRF-Token': 'csrf-tok-123' }),
        body: JSON.stringify({ domain: 'demo.test' }),
      }),
    )
  })

  it('surfaces backend error message on non-2xx responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
        json: async () => ({ error: 'access denied' }),
      }),
    )
    await expect(api.get('/users')).rejects.toThrow('access denied')
  })

  it('round-trips UTF-8 strings with b64encode / b64decode', () => {
    const sample = 'LLStack 中文 繁體 🚀'
    expect(b64decode(b64encode(sample))).toBe(sample)
  })
})
