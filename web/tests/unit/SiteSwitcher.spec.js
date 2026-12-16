import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n from '../../src/i18n'
import SiteSwitcher from '../../src/components/SiteSwitcher.vue'
import FluentIcon from '../../src/components/FluentIcon.vue'
import { useWorkspace } from '../../src/stores/workspace'

describe('FluentIcon.vue', () => {
  it('renders bundled Microsoft Fluent Color webp icon at requested size', () => {
    const wrapper = mount(FluentIcon, { props: { name: 'ssl', size: 36, alt: 'SSL' } })
    const img = wrapper.find('img')
    expect(img.exists()).toBe(true)
    expect(img.attributes('alt')).toBe('SSL')
    expect(img.attributes('width')).toBe('36')
    expect(img.attributes('src')).toBeTruthy()
  })
})

describe('SiteSwitcher.vue', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.restoreAllMocks()
    setActivePinia(createPinia())
  })

  it('opens dropdown, filters sites, and preserves site-scoped route on switch', async () => {
    const sitesFixture = [
      { id: 'shop', name: 'shop.acme.io', linux_user: 'www-shop', app_type: 'php', status: 'active' },
      { id: 'api', name: 'api.acme.io', linux_user: 'www-api', app_type: 'nodejs', status: 'active' },
    ]
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => sitesFixture,
      }),
    )

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/sites', component: { template: '<div>Sites</div>' } },
        { path: '/sites/:id/dashboard', component: { template: '<div>SiteDash</div>' } },
      ],
    })
    await router.push('/sites/shop/dashboard')
    await router.isReady()

    const pinia = createPinia()
    setActivePinia(pinia)
    const ws = useWorkspace()
    ws.selectSite('shop')

    const wrapper = mount(SiteSwitcher, {
      global: { plugins: [pinia, router, i18n] },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="site-switcher-trigger"]').text()).toContain('shop.acme.io')

    await wrapper.find('[data-testid="site-switcher-trigger"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="site-switcher-menu"]').exists()).toBe(true)

    await wrapper.find('.site-dd-search').setValue('api')
    const options = wrapper.findAll('.site-dd-item')
    expect(options.length).toBe(1)
    expect(options[0].text()).toContain('api.acme.io')

    await options[0].trigger('click')
    await flushPromises()

    expect(ws.activeSiteId).toBe('api')
    expect(router.currentRoute.value.path).toBe('/sites/api/dashboard')
  })
})
