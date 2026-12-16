import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import i18n from '../../src/i18n'
import BackupModal from '../../src/components/BackupModal.vue'

describe('BackupModal.vue', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.restoreAllMocks()
  })

  it('loads backup history and renders encrypted backup records across tabs', async () => {
    const fetchMock = vi.fn().mockImplementation((url) => {
      if (url.includes('/backup-schedule')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ enabled: false, frequency: 'daily', time: '03:00', kind: 'full' }),
        })
      }
      if (url.includes('/backups')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => [
            {
              id: 7,
              location: 'site01-full-20261216.apbk',
              kind: 'full',
              status: 'success',
              size_bytes: 2097152,
              created_at: '2026-12-16T08:00:00Z',
            },
          ],
        })
      }
      return Promise.resolve({ ok: true, status: 200, json: async () => ({}) })
    })
    vi.stubGlobal('fetch', fetchMock)

    const wrapper = mount(BackupModal, {
      props: { site: { id: 'site01', name: 'blog.example.test' } },
      global: { plugins: [i18n] },
    })
    await flushPromises()

    expect(wrapper.text()).toContain('blog.example.test')

    // Switch to history tab and confirm rendered record
    const tabs = wrapper.findAll('.bm-tab')
    await tabs[2].trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('site01-full-20261216.apbk')
    expect(wrapper.find('.badge.ok').exists()).toBe(true)
  })
})
