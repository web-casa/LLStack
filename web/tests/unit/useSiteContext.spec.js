import { describe, it, expect, beforeEach, vi } from 'vitest'
import { defineComponent, nextTick } from 'vue'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useSiteContext } from '../../src/composables/useSiteContext'
import { useWorkspace } from '../../src/stores/workspace'

const mockRoute = { params: {}, query: {} }

vi.mock('vue-router', () => ({
  useRoute: () => mockRoute,
}))

vi.mock('../../src/api', () => ({
  api: vi.fn(async (path) => {
    if (path === '/sites') {
      return [
        { id: 'site-a', name: 'alpha.test', status: 'active' },
        { id: 'site-b', name: 'beta.test', status: 'active' },
      ]
    }
    return {}
  }),
}))

describe('useSiteContext', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    mockRoute.params = {}
    mockRoute.query = {}
  })

  it('reactively syncs topbar workspace activeSiteId changes into site-scoped views', async () => {
    const calls = []
    let ctx
    const Comp = defineComponent({
      setup() {
        ctx = useSiteContext((id) => calls.push(id))
        return () => null
      },
    })
    mount(Comp)
    await ctx.init()
    expect(ctx.siteId.value).toBe('site-a')
    expect(calls).toEqual(['site-a'])

    // Switching site in A03 topbar SiteSwitcher updates workspace.activeSiteId
    const ws = useWorkspace()
    ws.selectSite('site-b')
    await nextTick()
    expect(ctx.siteId.value).toBe('site-b')
    expect(calls).toEqual(['site-a', 'site-b'])

    // Switching back locally updates workspace.activeSiteId
    ctx.siteId.value = 'site-a'
    await nextTick()
    expect(ws.activeSiteId).toBe('site-a')
    expect(calls).toEqual(['site-a', 'site-b', 'site-a'])
  })

  it('honors route.query.site on initial load', async () => {
    mockRoute.query = { site: 'site-b' }
    const calls = []
    let ctx
    const Comp = defineComponent({
      setup() {
        ctx = useSiteContext((id) => calls.push(id))
        return () => null
      },
    })
    mount(Comp)
    await ctx.init()
    expect(ctx.siteId.value).toBe('site-b')
    expect(calls).toEqual(['site-b'])
  })

  it('deduplicates concurrent cold-load loadSites() calls without returning empty [] (BUG-15)', async () => {
    const ws = useWorkspace()
    const calls = []
    let ctx
    const Comp = defineComponent({
      setup() {
        ctx = useSiteContext((id) => calls.push(id))
        return () => null
      },
    })
    mount(Comp)

    // Simulate Topbar SiteSwitcher and a site-scoped view mounting simultaneously on cold load
    const { api } = await import('../../src/api')
    api.mockClear()
    const [r1, r2] = await Promise.all([ws.loadSites(), ctx.init()])
    expect(r1).toHaveLength(2)
    expect(r2).toBe('site-a')
    expect(ctx.siteId.value).toBe('site-a')
    expect(calls).toEqual(['site-a'])
    expect(api).toHaveBeenCalledTimes(1)
  })
})
