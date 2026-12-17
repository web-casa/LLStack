import { defineStore } from 'pinia'
import { api } from '../api'

const SITE_STORAGE_KEY = 'llstack_active_site_id'
const PERSP_STORAGE_KEY = 'llstack_perspective'

let inflightLoadSites = null

export const useWorkspace = defineStore('workspace', {
  state: () => ({
    sites: [],
    loaded: false,
    loading: false,
    activeSiteId: (typeof localStorage !== 'undefined' && localStorage.getItem(SITE_STORAGE_KEY)) || '',
    perspective:
      (typeof localStorage !== 'undefined' && localStorage.getItem(PERSP_STORAGE_KEY)) === 'whm'
        ? 'whm'
        : 'sites',
  }),
  getters: {
    activeSite(state) {
      if (!state.sites.length) return null
      return state.sites.find((s) => String(s.id) === String(state.activeSiteId)) || state.sites[0]
    },
  },
  actions: {
    async loadSites(force = false) {
      if (inflightLoadSites && !force) return inflightLoadSites
      if (this.loaded && !force) return this.sites
      this.loading = true
      const run = (async () => {
        try {
          const res = await api('/sites')
          const list = Array.isArray(res) ? res : (res?.sites || [])
          this.sites = list
          this.loaded = true
          if (list.length) {
            const hit = list.find((s) => String(s.id) === String(this.activeSiteId))
            if (!hit) {
              this.selectSite(list[0].id)
            }
          } else {
            this.activeSiteId = ''
          }
        } catch {
          // leave current list intact if transient error occurs
        } finally {
          this.loading = false
          inflightLoadSites = null
        }
        return this.sites
      })()
      inflightLoadSites = run
      return run
    },
    selectSite(id) {
      this.activeSiteId = id ? String(id) : ''
      if (typeof localStorage !== 'undefined') {
        if (this.activeSiteId) localStorage.setItem(SITE_STORAGE_KEY, this.activeSiteId)
        else localStorage.removeItem(SITE_STORAGE_KEY)
      }
    },
    setPerspective(p) {
      this.perspective = p === 'whm' ? 'whm' : 'sites'
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(PERSP_STORAGE_KEY, this.perspective)
      }
    },
    reset() {
      inflightLoadSites = null
      this.sites = []
      this.loaded = false
      this.loading = false
    },
  },
})
