import { describe, it, expect, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n from '../../src/i18n'
import BrandMark from '../../src/components/BrandMark.vue'
import CommandPalette from '../../src/components/CommandPalette.vue'

describe('BrandMark.vue', () => {
  it('renders #07 Twin Pillar vector mark with wordmark and optional badge', () => {
    const wrapper = mount(BrandMark, { props: { size: 24, badge: 'v2' } })
    expect(wrapper.find('svg').exists()).toBe(true)
    expect(wrapper.findAll('path').length).toBeGreaterThanOrEqual(2)
    expect(wrapper.text()).toContain('LLSTACK')
    expect(wrapper.text()).toContain('v2')
  })

  it('supports icon-only mode when showWordmark is false', () => {
    const wrapper = mount(BrandMark, { props: { size: 20, showWordmark: false, compact: true, badge: 'v2' } })
    expect(wrapper.find('svg').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('LLSTACK')
  })
})

describe('CommandPalette.vue', () => {
  beforeEach(() => {
    localStorage.clear()
    document.documentElement.classList.remove('dark')
  })

  it('filters commands and navigates on selection', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/sites', component: { template: '<div>Sites</div>' } },
      ],
    })
    await router.push('/')
    await router.isReady()

    const wrapper = mount(CommandPalette, {
      props: {
        open: true,
        navItems: [
          { to: '/', label: 'home', icon: '<svg></svg>' },
          { to: '/sites', label: 'sites', icon: '<svg></svg>' },
        ],
      },
      global: {
        plugins: [createPinia(), router, i18n],
        stubs: { Teleport: true },
      },
    })

    const input = wrapper.find('input.cmdk-input')
    expect(input.exists()).toBe(true)
    await input.setValue('sites')
    const items = wrapper.findAll('button.cmdk-item')
    expect(items.length).toBe(1)

    await items[0].trigger('click')
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/sites')
    expect(wrapper.emitted('update:open')?.[0]).toEqual([false])
  })
})
