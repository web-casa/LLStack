<template>
  <div class="a03-shell">
    <!-- L1: Vercel Cloud Primary Header (Zero Sidebar, Breadcrumb Site Switcher, Dual Perspective) -->
    <header class="topbar a03-l1">
      <div class="a03-l1-left">
        <router-link to="/" class="brand-link" aria-label="LLStack Panel" @click="workspace.setPerspective('sites')">
          <BrandMark :size="20" :show-wordmark="true" />
        </router-link>

        <span class="crumb-slash" aria-hidden="true">/</span>

        <!-- Site Switcher occupies the primary breadcrumb slot (replacing host slug) -->
        <SiteSwitcher />

        <template v-if="isAdmin">
          <span class="crumb-slash hide-sm" aria-hidden="true">/</span>
          <div class="scope-pill" role="tablist" :aria-label="$t('a03.perspective_switch')">
            <button
              type="button"
              role="tab"
              data-testid="persp-sites"
              :aria-selected="activePerspective === 'sites'"
              :class="{ active: activePerspective === 'sites' }"
              @click="switchPerspective('sites')"
            >
              {{ $t('a03.persp_sites') }}
            </button>
            <button
              type="button"
              role="tab"
              data-testid="persp-whm"
              :aria-selected="activePerspective === 'whm'"
              :class="{ active: activePerspective === 'whm' }"
              @click="switchPerspective('whm')"
            >
              {{ $t('a03.persp_whm') }}
            </button>
          </div>
        </template>
      </div>

      <div class="a03-l1-right">
        <button
          type="button"
          class="top-ctrl cmd-ctrl"
          @click="cmdOpen = true"
          :title="$t('common.command_shortcut') + ' (⌘K)'"
          :aria-label="$t('common.command_shortcut')"
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="m20 20-3.5-3.5" />
          </svg>
          <span class="kbd hide-md">⌘K</span>
        </button>

        <a
          :href="safeOlsUrl"
          target="_blank"
          rel="noopener noreferrer"
          class="top-ext-link hide-xl"
          :title="$t('menu.ols_webadmin_title')"
        >
          <span>WebAdmin</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M14 4h6v6M10 14 20 4M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />
          </svg>
        </a>

        <button
          type="button"
          class="top-ctrl theme-ctrl"
          data-testid="theme-toggle"
          @click="theme.toggle()"
          :title="$t('common.theme_toggle')"
          :aria-label="$t('common.theme_toggle')"
        >
          <svg v-if="theme.isDark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
          </svg>
          <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M20.2 14.5A8.2 8.2 0 0 1 9.5 3.8a8.5 8.5 0 1 0 10.7 10.7Z" />
          </svg>
          <span class="hide-lg">{{ theme.isDark ? $t('common.theme_light') : $t('common.theme_dark') }}</span>
        </button>

        <select v-model="locale" @change="changeLang" class="lang-select" :aria-label="$t('a03.language')">
          <option value="en">EN</option>
          <option value="zh">简体中文</option>
          <option value="zh-TW">繁體中文</option>
        </select>

        <span v-if="auth.user" class="user-pill mono">
          <span class="status-dot" aria-hidden="true"></span>
          <span class="user-name">{{ auth.user.username }}</span>
        </span>

        <!-- Preserve exact single `header.topbar button.btn-sm` for E2E logout selector parity -->
        <button type="button" class="btn btn-sm" @click="logout">{{ $t('common.logout') }}</button>
      </div>
    </header>

    <!-- L2: Horizontal Context Navigation Tabs (Zero Sidebar) -->
    <nav class="a03-l2" :aria-label="$t('a03.secondary_nav')">
      <div class="a03-l2-inner">
        <router-link
          v-for="tab in activeTabs"
          :key="tab.to"
          :to="tab.to"
          class="l2-tab"
          :class="{ active: isTabActive(tab) }"
        >
          <span>{{ $t(tab.labelKey) }}</span>
          <span v-if="tab.count !== undefined && tab.count !== null" class="l2-count mono">{{ tab.count }}</span>
        </router-link>
      </div>
    </nav>

    <!-- Main Centered A03 Cloud Workspace -->
    <main class="content a03-main">
      <div class="a03-stage swiss-enter">
        <slot />
      </div>
    </main>

    <!-- Compact AGPLv3 Source Footer -->
    <footer class="a03-footer">
      <div class="a03-footer-inner mono">
        <span class="a03-foot-l">
          <span class="status-dot" aria-hidden="true"></span>
          <span>LLStack {{ sourceInfo.version }}</span>
          <span class="muted">·</span>
          <span class="muted">{{ sourceInfo.license }}</span>
        </span>
        <a
          :href="sourceInfo.source_url"
          target="_blank"
          rel="noopener noreferrer"
          class="a03-foot-link"
          :title="sourceTitle"
        >
          {{ $t('common.source_code') }} ↗
        </a>
      </div>
    </footer>

    <CommandPalette v-model:open="cmdOpen" :nav-items="flatMenuItems" />
  </div>
</template>

<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuth } from '../stores/auth'
import { useTheme } from '../stores/theme'
import { useWorkspace } from '../stores/workspace'
import { api } from '../api'
import { syncDocumentLang } from '../i18n'
import BrandMark from './BrandMark.vue'
import SiteSwitcher from './SiteSwitcher.vue'
import CommandPalette from './CommandPalette.vue'

const auth = useAuth()
const theme = useTheme()
const workspace = useWorkspace()
const router = useRouter()
const route = useRoute()
const { locale, t } = useI18n()

const hostname = window.location.hostname
const cmdOpen = ref(false)

const sourceInfo = ref({
  version: 'v2',
  commit: '',
  license: 'AGPL-3.0-or-later',
  source_url: 'https://github.com/web-casa/LLStack/tree/v2',
})

const sourceTitle = computed(() => {
  const c = sourceInfo.value.commit && sourceInfo.value.commit !== 'none' ? ` (${sourceInfo.value.commit})` : ''
  return `${t('common.agpl_source_notice')} — ${sourceInfo.value.version}${c}`
})

const isAdmin = computed(() => auth.user?.role === 'admin' || auth.user?.role_id === 1)

const WHM_ROUTE_PREFIXES = ['/whm', '/server/', '/advisor', '/plans', '/alerts', '/mcp-hub', '/migrate', '/optimizer', '/terminal', '/drift', '/audit', '/cloudflare', '/users', '/settings']

function isWhmPath(path) {
  return WHM_ROUTE_PREFIXES.some((p) => path === p || path.startsWith(p))
}

const activePerspective = computed(() => {
  if (!isAdmin.value) return 'sites'
  if (isWhmPath(route.path)) return 'whm'
  if (route.path === '/' || route.path.startsWith('/sites')) return 'sites'
  return workspace.perspective
})

watch(
  () => route.path,
  (path) => {
    if (!isAdmin.value) {
      workspace.setPerspective('sites')
      return
    }
    if (isWhmPath(path)) {
      workspace.setPerspective('whm')
    } else if (path === '/' || path.startsWith('/sites/')) {
      workspace.setPerspective('sites')
    }
    const m = path.match(/^\/sites\/([^/]+)\//)
    if (m && m[1]) {
      workspace.selectSite(m[1])
    }
  },
  { immediate: true },
)

function switchPerspective(p) {
  if (p === 'whm' && !isAdmin.value) return
  workspace.setPerspective(p)
  if (p === 'whm') {
    if (!isWhmPath(route.path)) router.push('/whm')
  } else {
    if (isWhmPath(route.path)) router.push('/')
  }
}

const sitesTabs = computed(() => [
  { to: '/', labelKey: 'a03.tab_overview', exact: true, count: workspace.sites.length || null },
  { to: '/sites', labelKey: 'menu.sites', matchPrefix: '/sites' },
  { to: '/files', labelKey: 'menu.files' },
  { to: '/databases', labelKey: 'menu.databases' },
  { to: '/ssl', labelKey: 'menu.ssl' },
  { to: '/wordpress', labelKey: 'menu.wordpress' },
  { to: '/litehttpd', labelKey: 'menu.litehttpd' },
  { to: '/sftp', labelKey: 'menu.sftp' },
  { to: '/security', labelKey: 'menu.security' },
  { to: '/cron', labelKey: 'menu.cron' },
  { to: '/backups', labelKey: 'menu.backups' },
  { to: '/logs', labelKey: 'menu.logs' },
  ...(!isAdmin.value ? [{ to: '/settings', labelKey: 'menu.settings' }] : []),
])

const whmTabs = computed(() => [
  { to: '/whm', labelKey: 'a03.tab_whm_directory', exact: true, count: 24 },
  { to: '/advisor', labelKey: 'a03.tab_advisor' },
  { to: '/server/dashboard', labelKey: 'menu.server' },
  { to: '/plans', labelKey: 'a03.tab_plans' },
  { to: '/alerts', labelKey: 'a03.tab_alerts' },
  { to: '/mcp-hub', labelKey: 'a03.tab_mcp' },
  { to: '/migrate', labelKey: 'a03.tab_migrate' },
  { to: '/optimizer', labelKey: 'menu.optimizer' },
  { to: '/terminal', labelKey: 'menu.terminal' },
  { to: '/drift', labelKey: 'a03.tab_drift' },
  { to: '/audit', labelKey: 'a03.tab_audit' },
  { to: '/cloudflare', labelKey: 'menu.cloudflare' },
  { to: '/users', labelKey: 'menu.users' },
  { to: '/settings', labelKey: 'menu.settings' },
])

const activeTabs = computed(() => (activePerspective.value === 'whm' ? whmTabs.value : sitesTabs.value))

function isTabActive(tab) {
  if (tab.exact) return route.path === tab.to
  if (tab.matchPrefix) return route.path === tab.matchPrefix || route.path.startsWith(`${tab.matchPrefix}/`)
  return route.path === tab.to || route.path.startsWith(`${tab.to}/`)
}

const flatMenuItems = computed(() => {
  const base = [
    { to: '/', label: 'home' },
    { to: '/sites', label: 'sites' },
    { to: '/files', label: 'files' },
    { to: '/databases', label: 'databases' },
    { to: '/sftp', label: 'sftp' },
    { to: '/ssl', label: 'ssl' },
    { to: '/cron', label: 'cron' },
    { to: '/security', label: 'security' },
    { to: '/litehttpd', label: 'litehttpd' },
    { to: '/wordpress', label: 'wordpress' },
    { to: '/logs', label: 'logs' },
    { to: '/backups', label: 'backups' },
    { to: '/settings', label: 'settings' },
  ]
  if (isAdmin.value) {
    base.push(
      { to: '/whm', label: 'whm' },
      { to: '/advisor', label: 'advisor' },
      { to: '/plans', label: 'plans' },
      { to: '/alerts', label: 'alerts' },
      { to: '/mcp-hub', label: 'mcp' },
      { to: '/migrate', label: 'migrate' },
      { to: '/server/dashboard', label: 'server' },
      { to: '/optimizer', label: 'optimizer' },
      { to: '/terminal', label: 'terminal' },
      { to: '/audit', label: 'audit' },
      { to: '/cloudflare', label: 'cloudflare' },
      { to: '/users', label: 'users' },
    )
  }
  return base
})

const safeOlsUrl = computed(() => {
  const raw = (auth.user?.ols_url || '').trim()
  if (/^https?:\/\//i.test(raw)) return raw
  return `https://${hostname}:7080`
})

function changeLang(e) {
  localStorage.setItem('llstack_lang', e.target.value)
  syncDocumentLang(e.target.value)
}

async function logout() {
  workspace.reset()
  await auth.logout()
  router.push('/login')
}

onMounted(async () => {
  workspace.loadSites()
  try {
    const pub = await api('/settings/public')
    if (pub?.source_url) sourceInfo.value.source_url = pub.source_url
    if (pub?.version) sourceInfo.value.version = pub.version
    if (pub?.commit) sourceInfo.value.commit = pub.commit
    if (pub?.license) sourceInfo.value.license = pub.license
  } catch {
    // keep defaults
  }
})
</script>

<style scoped>
.a03-shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--bg);
}

/* L1 Topbar (56px) */
.a03-l1 {
  position: sticky;
  top: 0;
  z-index: 40;
  height: 56px;
  padding: 0 28px;
  background: var(--surface);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}

.a03-l1-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.brand-link {
  display: inline-flex;
  align-items: center;
  text-decoration: none !important;
  flex-shrink: 0;
}

.crumb-slash {
  color: var(--border-strong);
  font-size: 18px;
  font-weight: 300;
  user-select: none;
  flex-shrink: 0;
}

.scope-pill {
  display: inline-flex;
  padding: 3px;
  border-radius: 8px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  gap: 2px;
  flex-shrink: 0;
}

.scope-pill button {
  border: 0;
  background: transparent;
  color: var(--muted);
  padding: 4px 11px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background var(--t-fast) ease, color var(--t-fast) ease;
}

.scope-pill button:hover {
  color: var(--ink);
}

.scope-pill button.active {
  background: var(--surface);
  color: var(--ink);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08);
}

.a03-l1-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.top-ctrl {
  height: 30px;
  padding: 0 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink-secondary);
  font-size: 12px;
  font-weight: 560;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  transition: background var(--t-fast) ease, border-color var(--t-fast) ease, color var(--t-fast) ease;
}

.top-ctrl:hover {
  background: var(--surface-subtle);
  border-color: var(--border-strong);
  color: var(--ink);
}

.top-ctrl svg {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

.top-ext-link {
  height: 30px;
  padding: 0 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  color: var(--muted);
  font-size: 12px;
  font-weight: 560;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  text-decoration: none;
}

.top-ext-link:hover {
  color: var(--ink);
  border-color: var(--border-strong);
  background: var(--surface-subtle);
  text-decoration: none;
}

.top-ext-link svg {
  width: 13px;
  height: 13px;
}

.lang-select {
  height: 30px;
  width: auto !important;
  min-width: 82px;
  padding: 0 26px 0 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background-color: var(--surface);
  color: var(--ink);
  font-size: 12px;
  font-weight: 560;
  cursor: pointer;
}

.user-pill {
  height: 30px;
  padding: 0 10px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--ink);
  font-size: 11.8px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.user-name {
  max-width: 110px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* L2 Secondary Horizontal Tab Bar (44px) */
.a03-l2 {
  position: sticky;
  top: 56px;
  z-index: 35;
  height: 44px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  padding: 0 28px;
}

.a03-l2-inner {
  height: 100%;
  display: flex;
  align-items: center;
  gap: 20px;
  overflow-x: auto;
  scrollbar-width: none;
}
.a03-l2-inner::-webkit-scrollbar {
  display: none;
}

.l2-tab {
  position: relative;
  height: 44px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
  text-decoration: none !important;
  white-space: nowrap;
  flex-shrink: 0;
  transition: color var(--t-fast) ease;
}

.l2-tab:hover {
  color: var(--ink);
}

.l2-tab.active {
  color: var(--ink);
  font-weight: 630;
}

.l2-tab.active::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  height: 2px;
  background: var(--ink);
}

.l2-count {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  color: var(--muted);
}

.l2-tab.active .l2-count {
  color: var(--ink);
}

/* Main Content Stage */
.a03-main {
  flex: 1;
  min-width: 0;
  background: var(--bg);
}

.a03-stage {
  max-width: 1280px;
  margin: 0 auto;
  padding: 24px 28px 40px;
  min-width: 0;
}

/* Compact Footer */
.a03-footer {
  border-top: 1px solid var(--border);
  background: var(--surface);
  padding: 12px 28px;
}

.a03-footer-inner {
  max-width: 1280px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  color: var(--muted);
}

.a03-foot-l {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.a03-foot-link {
  color: var(--muted);
  text-decoration: none;
}
.a03-foot-link:hover {
  color: var(--ink);
}

@media (max-width: 1200px) {
  .hide-xl {
    display: none;
  }
}

@media (max-width: 1060px) {
  .hide-lg {
    display: none;
  }
}

@media (max-width: 900px) {
  .a03-l1,
  .a03-l2 {
    padding: 0 16px;
  }
  .a03-stage {
    padding: 18px 16px 32px;
  }
  .hide-md {
    display: none;
  }
  .user-pill {
    display: none;
  }
}

@media (max-width: 680px) {
  .hide-sm {
    display: none;
  }
  .scope-pill button {
    padding: 4px 8px;
    font-size: 11.5px;
  }
}
</style>
