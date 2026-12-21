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

  it('never leaks plaintext API key into error banner when clipboard copy fails', async () => {
    const secretKey = 'lhtk_super_secret_one_time_key_123456'
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: vi.fn().mockRejectedValue(new Error('Permission denied')),
      },
    })

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url, opts = {}) => {
        if (url === '/api/v1/features/m5') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ litehttpd_advanced: true, web_terminal: false }),
          })
        }
        if (url === '/api/v1/sites/site01/litehttpd/edge-auth/keys' && opts.method === 'POST') {
          return Promise.resolve({
            ok: true,
            status: 201,
            json: async () => ({
              version: 2,
              plaintext_key: secretKey,
              config: { enabled: true, api_key_header: 'X-API-Key', api_keys: [], jwt_rules: [] },
              rendered_block: '',
            }),
          })
        }
        if (url === '/api/v1/sites/site01/litehttpd/edge-auth') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({
              version: 1,
              config: { enabled: true, api_key_header: 'X-API-Key', api_keys: [], jwt_rules: [] },
              rendered_block: '',
            }),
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

    const genBtn = wrapper.findAll('button').find((b) => b.text().includes(i18n.global.t('m5.edge_key_create_btn')))
    await genBtn.trigger('click')
    await flushPromises()

    const copyBtn = wrapper.findAll('button').find((b) => b.text() === i18n.global.t('m5.edge_copy_btn'))
    await copyBtn.trigger('click')
    await flushPromises()

    const errBanner = wrapper.find('.alert.error')
    expect(errBanner.exists()).toBe(true)
    expect(errBanner.text()).not.toContain(secretKey)
    expect(errBanner.text()).toContain(i18n.global.t('m5.edge_copy_failed'))
  })

  it('sends expected_version on edge-auth save, refreshes on 409, and clears inputs on site switch', async () => {
    const putBodies = []
    let edgeGetCount = 0
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url, opts = {}) => {
        if (url === '/api/v1/features/m5') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ litehttpd_advanced: true, web_terminal: false }),
          })
        }
        if (url === '/api/v1/sites/site01/litehttpd/edge-auth' && (!opts.method || opts.method === 'GET')) {
          edgeGetCount++
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({
              version: edgeGetCount === 1 ? 3 : 4,
              config: {
                enabled: true,
                api_key_header: edgeGetCount === 1 ? 'X-Old' : 'X-Fresh',
                api_keys: [],
                jwt_rules: [],
              },
              rendered_block: '',
            }),
          })
        }
        if (url === '/api/v1/sites/site01/litehttpd/edge-auth' && opts.method === 'PUT') {
          putBodies.push(JSON.parse(opts.body))
          return Promise.resolve({
            ok: false,
            status: 409,
            json: async () => ({ error: 'version conflict' }),
          })
        }
        if (url.startsWith('/api/v1/litehttpd/policy/status')) {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ cli_available: true, cli_path: '/usr/bin/litehttpd-policy', active_kids: ['k1'] }),
          })
        }
        if (url.startsWith('/api/v1/litehttpd/firewalld/')) {
          return Promise.resolve({
            ok: false,
            status: 500,
            json: async () => ({ error: 'fw down' }),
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

    // All three firewalld requests failed -> error banner must be displayed
    expect(wrapper.find('.alert.error').text()).toContain('fw down')

    // Populate inputs before triggering save & site switch
    const inputs = wrapper.findAll('input[placeholder="partner-app"]')
    await inputs[0].setValue('temp-label')

    const saveBtn = wrapper.findAll('button').find((b) => b.text() === i18n.global.t('m5.edge_save_btn'))
    await saveBtn.trigger('click')
    await flushPromises()

    expect(putBodies.length).toBe(1)
    expect(putBodies[0].expected_version).toBe(3)
    expect(wrapper.find('.alert.error').text()).toContain(i18n.global.t('m5.edge_conflict_409'))
    expect(edgeGetCount).toBe(2)

    // Switch site -> banners and form inputs must be cleared
    await wrapper.setProps({ siteId: 'site02' })
    await flushPromises()

    expect(wrapper.find('.alert.error').exists()).toBe(false)
    expect(wrapper.find('input[placeholder="partner-app"]').element.value).toBe('')
  })
})
