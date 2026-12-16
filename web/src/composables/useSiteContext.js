import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useWorkspace } from '../stores/workspace'

/**
 * Bidirectionally syncs a site-scoped view with the A03 topbar SiteSwitcher
 * (`useWorkspace().activeSiteId`) and route params/query (`route.params.id` / `route.query.site`).
 *
 * When the user switches sites in the topbar dropdown, `siteId` updates automatically
 * and `onSiteChange(newSiteId)` runs once (deduped against duplicate triggers).
 * When the user switches sites via a local `<select v-model="siteId">`, the topbar
 * `SiteSwitcher` updates immediately as well.
 */
export function useSiteContext(onSiteChange) {
  const workspace = useWorkspace()
  const route = useRoute()

  const siteId = ref('')
  const sites = computed(() => workspace.sites)
  let lastNotified = ''
  let initialized = false

  function resolveInitialId() {
    const list = workspace.sites
    if (!list.length) return ''
    const has = (id) => id && list.some((s) => String(s.id) === String(id))
    const pId = typeof route.params.id === 'string' ? route.params.id : ''
    if (has(pId)) return pId
    const qId = typeof route.query.site === 'string' ? route.query.site : ''
    if (has(qId)) return qId
    if (has(workspace.activeSiteId)) return String(workspace.activeSiteId)
    return String(list[0].id)
  }

  async function notify(id) {
    const next = id ? String(id) : ''
    if (!next || next === lastNotified) return
    lastNotified = next
    if (typeof onSiteChange === 'function') {
      await onSiteChange(next)
    }
  }

  async function init(forceReloadSites = false) {
    await workspace.loadSites(forceReloadSites)
    const id = resolveInitialId()
    initialized = true
    if (id) {
      siteId.value = id
      if (String(workspace.activeSiteId) !== id) {
        workspace.selectSite(id)
      }
      await notify(id)
    } else {
      siteId.value = ''
      lastNotified = ''
    }
    return id
  }

  // Local select -> sync back to topbar workspace + trigger change
  watch(siteId, (val) => {
    if (!initialized) return
    const next = val ? String(val) : ''
    if (next && String(workspace.activeSiteId) !== next) {
      workspace.selectSite(next)
    }
    if (next && next !== lastNotified) {
      notify(next)
    }
  })

  // Topbar SiteSwitcher -> sync into local view
  watch(
    () => workspace.activeSiteId,
    (val) => {
      if (!initialized) return
      const next = val ? String(val) : ''
      if (next && next !== siteId.value && workspace.sites.some((s) => String(s.id) === next)) {
        siteId.value = next
        notify(next)
      }
    },
  )

  // Route query/param change -> sync into local view & topbar
  watch(
    () => [route.params.id, route.query.site],
    ([pId, qId]) => {
      if (!initialized) return
      const cand =
        (typeof pId === 'string' && pId) ||
        (typeof qId === 'string' && qId) ||
        ''
      if (cand && cand !== siteId.value && workspace.sites.some((s) => String(s.id) === cand)) {
        siteId.value = cand
        if (String(workspace.activeSiteId) !== cand) {
          workspace.selectSite(cand)
        }
        notify(cand)
      }
    },
  )

  return {
    sites,
    siteId,
    workspace,
    init,
  }
}
