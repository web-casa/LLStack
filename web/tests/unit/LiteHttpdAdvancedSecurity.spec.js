import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import i18n from '../../src/i18n'
import LiteHttpdAdvancedSecurity from '../../src/components/LiteHttpdAdvancedSecurity.vue'

describe('LiteHttpdAdvancedSecurity.vue', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.restoreAllMocks()
  })

  it('renders opt-in M5 feature flag disabled by default and locks controls until enabled', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url) => {
        if (url === '/api/v1/features/m5') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ litehttpd_advanced: false, web_terminal: false }),
          })
        }
        if (url === '/api/v1/litehttpd/modsec/native') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ module_installed: false, crs_installed: false, module_configured: false }),
          })
        }
        if (url === '/api/v1/litehttpd/policy/status') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ keys: [], active_key_id: '' }),
          })
        }
        return Promise.resolve({ ok: true, status: 200, json: async () => ({}) })
      }),
    )

    const wrapper = mount(LiteHttpdAdvancedSecurity, {
      props: { siteId: 'site01' },
      global: { plugins: [i18n] },
    })
    await flushPromises()

    // Flag badge must start disabled (warn) and ModSecurity save button must be disabled.
    const flagBadge = wrapper.find('.flag-card .badge')
    expect(flagBadge.classes()).toContain('warn')
    const modsecSelect = wrapper.find('select')
    expect(modsecSelect.attributes('disabled')).toBeDefined()
  })
})
