<template>
  <div class="site-dd-wrap" ref="wrapRef">
    <button
      type="button"
      class="site-dd-trigger"
      data-testid="site-switcher-trigger"
      :aria-expanded="open ? 'true' : 'false'"
      :aria-label="$t('a03.switch_site')"
      @click.stop="toggle"
    >
      <span
        class="site-dd-dot"
        :class="activeSite ? (activeSite.status === 'active' ? 'ok' : 'warn') : 'idle'"
        aria-hidden="true"
      ></span>
      <span class="site-dd-name">
        {{ activeSite ? activeSite.name : $t('a03.all_sites_empty') }}
      </span>
      <span v-if="activeSite" class="site-dd-badge mono">
        {{ formatRuntimeBadge(activeSite) }}
      </span>
      <svg
        class="site-dd-chev"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="m7 15 5 5 5-5" />
        <path d="m7 9 5-5 5 5" />
      </svg>
    </button>

    <div v-if="open" class="site-dd-menu" data-testid="site-switcher-menu" role="listbox">
      <div class="site-dd-search-wrap">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-3.5-3.5" />
        </svg>
        <input
          ref="searchRef"
          v-model="query"
          type="text"
          class="site-dd-search"
          :placeholder="$t('a03.search_sites_placeholder')"
          @keydown.esc.prevent="close"
          @keydown.enter.prevent="selectFirst"
        />
      </div>

      <div class="site-dd-section mono">
        {{ $t('a03.sites_count', { n: filteredSites.length }) }}
      </div>

      <div class="site-dd-list">
        <button
          v-for="s in filteredSites"
          :key="s.id"
          type="button"
          class="site-dd-item"
          :class="{ active: activeSite && String(activeSite.id) === String(s.id) }"
          role="option"
          :aria-selected="activeSite && String(activeSite.id) === String(s.id)"
          @click="pickSite(s)"
        >
          <div class="site-dd-item-l">
            <span
              class="site-dd-dot"
              :class="s.status === 'active' ? 'ok' : 'warn'"
              aria-hidden="true"
            ></span>
            <div class="site-dd-item-meta">
              <div class="site-dd-item-domain">{{ s.name }}</div>
              <div class="site-dd-item-sub mono">
                {{ formatRuntimeBadge(s) }} · {{ s.linux_user || s.id }}
              </div>
            </div>
          </div>
          <span
            v-if="activeSite && String(activeSite.id) === String(s.id)"
            class="site-dd-check mono"
            aria-hidden="true"
          >✓</span>
          <span v-else class="site-dd-status mono">{{ s.status }}</span>
        </button>

        <div v-if="!filteredSites.length" class="site-dd-empty">
          {{ workspace.sites.length ? $t('a03.no_matching_sites') : $t('dashboard.no_sites_found') }}
        </div>
      </div>

      <div class="site-dd-foot">
        <button type="button" class="site-dd-foot-btn" @click="goAllSites">
          {{ $t('a03.all_sites_btn') }}
        </button>
        <button type="button" class="site-dd-foot-btn primary" @click="goNewSite">
          + {{ $t('dashboard.new_site') }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useWorkspace } from '../stores/workspace'

const workspace = useWorkspace()
const router = useRouter()
const route = useRoute()

const open = ref(false)
const query = ref('')
const wrapRef = ref(null)
const searchRef = ref(null)

const activeSite = computed(() => workspace.activeSite)

const filteredSites = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return workspace.sites
  return workspace.sites.filter((s) =>
    [s.name, s.id, s.linux_user, s.app_type, s.status]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(q),
  )
})

function formatRuntimeBadge(site) {
  if (!site) return ''
  const app = (site.app_type || 'php').toLowerCase()
  if (app === 'nodejs') return 'Node.js'
  if (app === 'static') return 'Static'
  return 'PHP'
}

async function toggle() {
  open.value = !open.value
  if (open.value) {
    query.value = ''
    workspace.loadSites()
    await nextTick()
    searchRef.value?.focus()
  }
}

function close() {
  open.value = false
}

function pickSite(site) {
  workspace.selectSite(site.id)
  workspace.setPerspective('sites')
  close()

  // Preserve current site-scoped sub-route (e.g. /sites/:id/dashboard -> /sites/:newId/dashboard)
  const siteRouteMatch = route.path.match(/^\/sites\/[^/]+(\/.*)$/)
  if (siteRouteMatch) {
    router.push(`/sites/${site.id}${siteRouteMatch[1]}`)
    return
  }

  // If currently in WHM or admin-only view, switch cleanly to the selected site's workbench
  if (route.path === '/whm' || route.meta?.admin) {
    router.push(`/sites/${site.id}/dashboard`)
    return
  }

  // For global site-tool pages (/files, /databases, /ssl, /backups, /logs, /wordpress, /litehttpd, /security, /sftp, /cron),
  // stay on the current tool page and update query context for reactive views.
  if (route.path !== '/' && route.path !== '/sites') {
    router.replace({ path: route.path, query: { ...route.query, site: site.id } })
  }
}

function selectFirst() {
  if (filteredSites.value.length) {
    pickSite(filteredSites.value[0])
  }
}

function goAllSites() {
  workspace.setPerspective('sites')
  close()
  router.push('/sites')
}

function goNewSite() {
  workspace.setPerspective('sites')
  close()
  router.push('/sites')
}

function onDocClick(e) {
  if (open.value && wrapRef.value && !wrapRef.value.contains(e.target)) {
    close()
  }
}

onMounted(() => {
  document.addEventListener('click', onDocClick)
  workspace.loadSites()
})

onBeforeUnmount(() => {
  document.removeEventListener('click', onDocClick)
})
</script>

<style scoped>
.site-dd-wrap {
  position: relative;
  min-width: 0;
}

.site-dd-trigger {
  height: 32px;
  max-width: 260px;
  padding: 0 9px 0 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: 13px;
  font-weight: 620;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  cursor: pointer;
  transition: background var(--t-fast) ease, border-color var(--t-fast) ease;
}

.site-dd-trigger:hover,
.site-dd-trigger[aria-expanded='true'] {
  background: var(--surface-subtle);
  border-color: var(--border-strong);
}

.site-dd-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.site-dd-dot.ok {
  background: var(--ok);
}
.site-dd-dot.warn {
  background: var(--warn);
}
.site-dd-dot.idle {
  background: var(--muted-weak);
}

.site-dd-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.site-dd-badge {
  font-size: 10px;
  font-weight: 600;
  color: var(--muted);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  padding: 1px 6px;
  border-radius: 5px;
  flex-shrink: 0;
}

.site-dd-chev {
  width: 14px;
  height: 14px;
  color: var(--muted);
  flex-shrink: 0;
}

.site-dd-menu {
  position: absolute;
  top: calc(100% + 6px);
  left: 0;
  width: 304px;
  z-index: 90;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  box-shadow: var(--shadow-overlay);
  padding: 7px;
}

.site-dd-search-wrap {
  position: relative;
  margin-bottom: 6px;
}

.site-dd-search-wrap svg {
  position: absolute;
  left: 9px;
  top: 50%;
  transform: translateY(-50%);
  width: 13px;
  height: 13px;
  color: var(--muted);
  pointer-events: none;
}

.site-dd-search {
  width: 100%;
  height: 32px;
  padding: 0 10px 0 28px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--ink);
  font-size: 12.2px;
  outline: none;
}

.site-dd-search:focus {
  border-color: var(--ink);
  background: var(--surface);
}

.site-dd-section {
  font-size: 10px;
  font-weight: 700;
  color: var(--muted);
  padding: 4px 8px;
  letter-spacing: 0.05em;
  text-transform: uppercase;
}

.site-dd-list {
  max-height: 248px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.site-dd-item {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--ink);
  text-align: left;
  padding: 8px 9px;
  border-radius: 7px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  transition: background var(--t-fast) ease;
}

.site-dd-item:hover,
.site-dd-item.active {
  background: var(--surface-subtle);
}

.site-dd-item-l {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.site-dd-item-meta {
  min-width: 0;
}

.site-dd-item-domain {
  font-size: 12.8px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.site-dd-item-sub {
  font-size: 10.5px;
  color: var(--muted);
}

.site-dd-check {
  color: var(--ok);
  font-size: 12px;
  font-weight: 700;
  flex-shrink: 0;
}

.site-dd-status {
  font-size: 10.5px;
  color: var(--muted);
  flex-shrink: 0;
}

.site-dd-empty {
  padding: 14px 8px;
  text-align: center;
  color: var(--muted);
  font-size: 12px;
}

.site-dd-foot {
  margin-top: 7px;
  padding-top: 7px;
  border-top: 1px solid var(--border);
  display: flex;
  gap: 6px;
}

.site-dd-foot-btn {
  flex: 1;
  height: 30px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: 11.8px;
  font-weight: 600;
  cursor: pointer;
}

.site-dd-foot-btn:hover {
  background: var(--surface-subtle);
}

.site-dd-foot-btn.primary {
  background: var(--primary);
  color: var(--primary-fg);
  border-color: var(--primary);
}

.site-dd-foot-btn.primary:hover {
  background: var(--primary-hover);
}

@media (max-width: 640px) {
  .site-dd-trigger {
    max-width: 170px;
  }
  .site-dd-badge {
    display: none;
  }
}
</style>
