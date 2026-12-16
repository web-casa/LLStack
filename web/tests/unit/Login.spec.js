import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n from '../../src/i18n'
import Login from '../../src/views/Login.vue'

describe('Login.vue', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.restoreAllMocks()
  })

  async function mountLogin(fetchImpl) {
    vi.stubGlobal('fetch', fetchImpl)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', component: Login },
        { path: '/', component: { template: '<div>Home</div>' } },
      ],
    })
    await router.push('/login')
    await router.isReady()

    const wrapper = mount(Login, {
      global: { plugins: [createPinia(), router, i18n] },
    })
    await flushPromises()
    return { wrapper, router }
  }

  it('renders public version info and displays backend error on bad credentials', async () => {
    const fetchMock = vi.fn().mockImplementation((url) => {
      if (url === '/api/v1/settings/public') {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ version: '2.0.0-alpha.0', commit: '330261f' }),
        })
      }
      return Promise.resolve({
        ok: false,
        status: 401,
        json: async () => ({ error: 'invalid credentials' }),
      })
    })

    const { wrapper } = await mountLogin(fetchMock)
    expect(wrapper.text()).toContain('2.0.0-alpha.0')

    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('admin')
    await inputs[1].setValue('wrong-pass')
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()

    expect(wrapper.find('.alert.error').text()).toContain('invalid credentials')
  })

  it('navigates to / on successful login', async () => {
    const fetchMock = vi.fn().mockImplementation((url) => {
      if (url === '/api/v1/settings/public') {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ version: '2.0.0' }) })
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ username: 'admin', csrf_token: 'csrf-ok', must_change_password: false }),
      })
    })

    const { wrapper, router } = await mountLogin(fetchMock)
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('admin')
    await inputs[1].setValue('StrongPass!123')
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()

    expect(router.currentRoute.value.path).toBe('/')
  })
})
