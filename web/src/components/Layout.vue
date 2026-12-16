<template>
  <div class="layout">
    <!-- Mobile Drawer Backdrop -->
    <div v-if="mobileOpen" class="mobile-backdrop" @click="mobileOpen = false" aria-hidden="true"></div>

    <!-- V2-C Swiss Mono Ink Architectural Left Rail -->
    <aside class="sidebar" :class="{ 'is-collapsed': collapsed, 'is-mobile-open': mobileOpen }">
      <div class="sidebar-top">
        <router-link to="/" class="brand-link" @click="mobileOpen = false" aria-label="LLStack Panel">
          <BrandMark :size="20" :show-wordmark="!collapsed" :badge="collapsed ? '' : 'v2'" />
        </router-link>
        <button
          v-if="mobileOpen"
          type="button"
          class="topbar-icon-btn mobile-close"
          @click="mobileOpen = false"
          :aria-label="$t('common.close')"
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18" /></svg>
        </button>
      </div>

      <div class="sidebar-search-wrap" v-if="!collapsed">
        <button type="button" class="sidebar-cmd-btn" @click="cmdOpen = true">
          <span class="sidebar-cmd-l">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
            <span>{{ $t('common.command_shortcut') }}</span>
          </span>
          <span class="kbd">⌘K</span>
        </button>
      </div>

      <nav class="sidebar-nav" aria-label="Primary Navigation">
        <div class="nav-group" v-for="group in menu" :key="group.title">
          <div class="nav-title" v-if="!collapsed">{{ $t('menu.' + group.title) }}</div>
          <div class="nav-divider" v-else aria-hidden="true"></div>
          <router-link
            v-for="item in group.items"
            :key="item.to"
            :to="item.to"
            class="nav-item"
            exact-active-class="active"
            :class="{ active: isRouteActive(item.to) }"
            :title="collapsed ? $t('menu.' + item.label) : ''"
            @click="mobileOpen = false"
          >
            <span class="nav-icon" v-html="item.icon"></span>
            <span class="nav-label" v-if="!collapsed">{{ $t('menu.' + item.label) }}</span>
            <span class="nav-idx mono" v-if="!collapsed && item.idx">{{ item.idx }}</span>
          </router-link>
        </div>
      </nav>

      <div class="sidebar-footer">
        <div v-if="!collapsed" class="host-meta">
          <span class="status-dot" aria-hidden="true"></span>
          <span class="mono host-addr" :title="hostAddress">{{ hostAddress }}</span>
        </div>
        <a
          :href="sourceInfo.source_url"
          target="_blank"
          rel="noopener noreferrer"
          class="source-link mono"
          :title="sourceTitle"
        >
          <span v-if="!collapsed">{{ $t('common.source_code') }} · {{ sourceInfo.version }}</span>
          <span v-else aria-label="AGPLv3 Source">AGPL</span>
        </a>
      </div>
    </aside>

    <!-- Main Swiss Workspace -->
    <main class="content">
      <header class="topbar">
        <div class="topbar-left">
          <button
            type="button"
            class="topbar-icon-btn"
            data-testid="sidebar-toggle"
            @click="handleSidebarToggle"
            :title="$t('menu.toggle')"
            :aria-label="$t('menu.toggle')"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="16" rx="2" />
              <path d="M9 4v16" />
            </svg>
          </button>

          <div class="crumb mono" aria-label="Current Location">
            <span class="crumb-host">{{ hostname }}</span>
            <span class="crumb-sep">/</span>
            <strong class="crumb-cur">{{ currentRouteLabel }}</strong>
          </div>
        </div>

        <div class="topbar-right">
          <button
            type="button"
            class="topbar-icon-btn cmd-pill-btn"
            @click="cmdOpen = true"
            :title="$t('common.command_shortcut') + ' (⌘K)'"
            :aria-label="$t('common.command_shortcut')"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
            <span class="kbd hide-sm">⌘K</span>
          </button>

          <a
            :href="safeOlsUrl"
            target="_blank"
            rel="noopener noreferrer"
            class="topbar-ext-link hide-md"
            :title="$t('menu.ols_webadmin_title')"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6M10 14 20 4M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" /></svg>
            <span>WebAdmin</span>
          </a>

          <button
            type="button"
            class="topbar-icon-btn theme-toggle-btn"
            data-testid="theme-toggle"
            @click="theme.toggle()"
            :title="$t('common.theme_toggle')"
            :aria-label="$t('common.theme_toggle')"
          >
            <svg v-if="theme.isDark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></svg>
            <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 14.5A8.2 8.2 0 0 1 9.5 3.8a8.5 8.5 0 1 0 10.7 10.7Z" /></svg>
            <span class="theme-label mono hide-sm">{{ theme.isDark ? $t('common.theme_light') : $t('common.theme_dark') }}</span>
          </button>

          <select v-model="locale" @change="changeLang" class="lang-select" aria-label="Language">
            <option value="en">EN</option>
            <option value="zh">简体中文</option>
            <option value="zh-TW">繁體中文</option>
          </select>

          <span v-if="auth.user" class="user-pill mono">
            <span class="status-dot" aria-hidden="true"></span>
            <span class="user-name">{{ auth.user.username }}</span>
          </span>

          <!-- Keep exact single `header.topbar button.btn-sm` for E2E logout selector parity -->
          <button type="button" class="btn btn-sm" @click="logout">{{ $t('common.logout') }}</button>
        </div>
      </header>

      <div class="workspace-slot swiss-enter">
        <slot />
      </div>
    </main>

    <CommandPalette v-model:open="cmdOpen" :nav-items="flatMenuItems" />
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { useAuth } from '../stores/auth'
import { useTheme } from '../stores/theme'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { syncDocumentLang } from '../i18n'
import BrandMark from './BrandMark.vue'
import CommandPalette from './CommandPalette.vue'

const auth = useAuth()
const theme = useTheme()
const router = useRouter()
const route = useRoute()
const { locale, t } = useI18n()

const hostAddress = window.location.host
const hostname = window.location.hostname
const cmdOpen = ref(false)
const mobileOpen = ref(false)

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

onMounted(async () => {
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

function changeLang(e) {
  localStorage.setItem('llstack_lang', e.target.value)
  syncDocumentLang(e.target.value)
}

const collapsed = ref(localStorage.getItem('sidebar_collapsed') === '1')

function handleSidebarToggle() {
  if (typeof window !== 'undefined' && window.innerWidth <= 960) {
    mobileOpen.value = !mobileOpen.value
    return
  }
  collapsed.value = !collapsed.value
  localStorage.setItem('sidebar_collapsed', collapsed.value ? '1' : '0')
}

const isAdmin = computed(() => auth.user?.role === 'admin' || auth.user?.role_id === 1)

const safeOlsUrl = computed(() => {
  const raw = (auth.user?.ols_url || '').trim()
  if (/^https?:\/\//i.test(raw)) return raw
  return `https://${hostname}:7080`
})

const menu = computed(() => [
  {
    title: 'general',
    items: [
      { to: '/', label: 'home', idx: '01', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5 12 3l9 7.5"/><path d="M5.5 9.5V20a1 1 0 0 0 1 1h4v-6h3v6h4a1 1 0 0 0 1-1V9.5"/></svg>' },
    ],
  },
  {
    title: 'management',
    items: [
      { to: '/sites', label: 'sites', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 0 0 18M12 3a13.5 13.5 0 0 1 0 18"/></svg>' },
      { to: '/files', label: 'files', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4.6a2 2 0 0 1 1.4.6L12.6 7H19a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>' },
      { to: '/databases', label: 'databases', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.66 3.58 3 8 3s8-1.34 8-3V6"/><path d="M4 12v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/></svg>' },
      { to: '/sftp', label: 'sftp', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="8.5" cy="15.5" r="4.5"/><path d="m11.7 12.3 8.3-8.3M17 7l2.5 2.5M14.5 9.5 17 12"/></svg>' },
      { to: '/ssl', label: 'ssl', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 1 1 8 0v3"/></svg>' },
      { to: '/cron', label: 'cron', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>' },
      { to: '/security', label: 'security', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 5 3.3 8.8 7.5 10 4.2-1.2 7.5-5 7.5-10V6L12 3Z"/><path d="m9 12.2 2 2 4.2-4.4"/></svg>' },
      { to: '/litehttpd', label: 'litehttpd', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 4.5 13.5h6.5L10 22l9.5-12H13V2Z"/></svg>' },
      { to: '/wordpress', label: 'wordpress', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="m7.5 9 2.3 6.5L12 9.8l2.2 5.7L16.5 9"/></svg>' },
      ...(isAdmin.value
        ? [
            { to: '/users', label: 'users', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8.5" r="3.2"/><path d="M3.5 19a5.5 5.5 0 0 1 11 0"/><circle cx="17" cy="9.5" r="2.4"/><path d="M17.2 14.2a4.3 4.3 0 0 1 3.3 4.3"/></svg>' },
          ]
        : []),
    ],
  },
  {
    title: 'maintenance',
    items: [
      { to: '/logs', label: 'logs', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h11M4 18h14"/></svg>' },
      { to: '/backups', label: 'backups', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4.5" rx="1.2"/><path d="M5 8.5V19a1.5 1.5 0 0 0 1.5 1.5h11A1.5 1.5 0 0 0 19 19V8.5M10 13h4"/></svg>' },
      ...(isAdmin.value
        ? [
            { to: '/cloudflare', label: 'cloudflare', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 19h11.3a3.7 3.7 0 0 0 .5-7.3A5.5 5.5 0 0 0 7.6 9.8 4.4 4.4 0 0 0 6.5 19Z"/></svg>' },
          ]
        : []),
    ],
  },
  {
    title: 'system',
    items: [
      { to: '/settings', label: 'settings', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg>' },
      ...(isAdmin.value
        ? [
            { to: '/optimizer', label: 'optimizer', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2" fill="var(--sidebar-bg)"/><circle cx="15" cy="12" r="2" fill="var(--sidebar-bg)"/><circle cx="11" cy="18" r="2" fill="var(--sidebar-bg)"/></svg>' },
            { to: '/terminal', label: 'terminal', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="m7.5 9.5 3 2.5-3 2.5M12.5 14.5h4"/></svg>' },
            { to: '/server/dashboard', label: 'server', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4" width="17" height="6.5" rx="1.8"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.8"/><circle cx="7.5" cy="7.25" r="1" fill="currentColor"/><circle cx="7.5" cy="16.75" r="1" fill="currentColor"/></svg>' },
          ]
        : []),
    ],
  },
])

const flatMenuItems = computed(() => menu.value.flatMap((g) => g.items))

function isRouteActive(to) {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(`${to}/`)
}

const currentRouteLabel = computed(() => {
  const hit = flatMenuItems.value.find((it) => isRouteActive(it.to))
  if (hit) return t(`menu.${hit.label}`)
  const seg = route.path.split('/').filter(Boolean)[0]
  return seg ? seg.toUpperCase() : t('menu.home')
})

async function logout() {
  await auth.logout()
  router.push('/login')
}
</script>

<style scoped>
.layout {
  display: flex;
  min-height: 100vh;
  background: var(--bg);
}

/* V2-C Swiss Left Rail */
.sidebar {
  width: 232px;
  flex-shrink: 0;
  background: var(--sidebar-bg);
  border-right: 1px solid var(--border);
  position: sticky;
  top: 0;
  height: 100vh;
  display: flex;
  flex-direction: column;
  transition: width 180ms var(--ease-swiss);
  z-index: 30;
}

.sidebar.is-collapsed {
  width: 60px;
}

.sidebar-top {
  height: 48px;
  padding: 0 14px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
}

.sidebar.is-collapsed .sidebar-top {
  justify-content: center;
  padding: 0;
}

.brand-link {
  display: inline-flex;
  align-items: center;
  text-decoration: none !important;
}

.sidebar-search-wrap {
  padding: 10px 10px 2px;
  flex-shrink: 0;
}

.sidebar-cmd-btn {
  width: 100%;
  height: 31px;
  padding: 0 9px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--muted);
  font-family: var(--font-sans);
  font-size: 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  cursor: pointer;
  transition: border-color var(--t-fast) var(--ease-swiss), color var(--t-fast) var(--ease-swiss);
}

.sidebar-cmd-btn:hover {
  border-color: var(--border-strong);
  color: var(--ink);
}

.sidebar-cmd-l {
  display: inline-flex;
  align-items: center;
  gap: 7px;
}

.sidebar-cmd-l svg {
  width: 13.5px;
  height: 13.5px;
}

.sidebar-nav {
  flex: 1;
  overflow-y: auto;
  padding: 8px 10px 16px;
}

.sidebar.is-collapsed .sidebar-nav {
  padding: 8px 8px 16px;
}

.nav-group {
  margin-bottom: 8px;
}

.nav-title {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
  padding: 4px 8px 3px;
}

.nav-divider {
  height: 1px;
  background: var(--border);
  margin: 6px 6px;
}

.nav-item {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 5.5px 9px;
  border-radius: var(--radius-sm);
  color: var(--ink-secondary);
  font-size: 12.5px;
  font-weight: 500;
  margin-bottom: 1px;
  text-decoration: none !important;
  transition: background-color 110ms ease, color 110ms ease;
}

.sidebar.is-collapsed .nav-item {
  justify-content: center;
  padding: 8px 0;
}

.nav-item:hover {
  background: var(--surface-hover);
  color: var(--ink);
}

/* Signature V2-C High-Contrast Monochrome Active State */
.nav-item.active {
  background: var(--primary);
  color: var(--primary-fg);
  font-weight: 600;
}

.nav-icon {
  width: 15px;
  height: 15px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  opacity: 0.78;
}

.nav-item:hover .nav-icon,
.nav-item.active .nav-icon {
  opacity: 1;
}

.nav-icon :deep(svg) {
  width: 15px;
  height: 15px;
}

.nav-label {
  flex: 1;
  min-width: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.nav-idx {
  font-size: 10px;
  opacity: 0.6;
}

.sidebar-footer {
  padding: 10px 14px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 5px;
  flex-shrink: 0;
}

.sidebar.is-collapsed .sidebar-footer {
  padding: 10px 4px;
  align-items: center;
}

.host-meta {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}

.host-addr {
  font-size: 11px;
  color: var(--ink);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.source-link {
  font-size: 10.5px;
  color: var(--muted);
  text-decoration: none;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.source-link:hover {
  color: var(--ink);
  text-decoration: underline;
}

/* Main Content Area & Flush 48px Topbar */
.content {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.topbar {
  height: 48px;
  padding: 0 20px;
  border-bottom: 1px solid var(--border);
  background: color-mix(in srgb, var(--bg) 90%, transparent);
  backdrop-filter: blur(10px);
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.topbar-left,
.topbar-right {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}

.crumb {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 11.5px;
  min-width: 0;
}

.crumb-host {
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  max-width: 180px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.crumb-sep {
  color: var(--border-strong);
}

.crumb-cur {
  color: var(--ink);
  font-weight: 700;
  letter-spacing: 0.02em;
  white-space: nowrap;
}

.topbar-icon-btn {
  height: 29px;
  padding: 0 8px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: transparent;
  color: var(--ink-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  cursor: pointer;
  font-size: 11.5px;
  transition: background-color var(--t-fast) ease, border-color var(--t-fast) ease, color var(--t-fast) ease;
}

.topbar-icon-btn:hover {
  background: var(--surface-hover);
  border-color: var(--border-strong);
  color: var(--ink);
}

.topbar-icon-btn svg {
  width: 14.5px;
  height: 14.5px;
  flex-shrink: 0;
}

.theme-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.topbar-ext-link {
  height: 29px;
  padding: 0 9px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  color: var(--ink-secondary);
  font-size: 12px;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  text-decoration: none !important;
  transition: background-color var(--t-fast) ease, color var(--t-fast) ease;
}

.topbar-ext-link:hover {
  background: var(--surface-hover);
  border-color: var(--border-strong);
  color: var(--ink);
}

.topbar-ext-link svg {
  width: 13px;
  height: 13px;
}

.lang-select {
  width: auto;
  height: 29px;
  padding: 0 26px 0 9px;
  font-size: 12px;
  line-height: 27px;
  border-radius: var(--radius-sm);
  background-color: var(--surface);
  color: var(--ink);
  cursor: pointer;
}

.user-pill {
  height: 29px;
  padding: 0 9px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--ink-secondary);
  font-size: 11.5px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 160px;
}

.user-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.workspace-slot {
  flex: 1;
  min-width: 0;
}

.mobile-backdrop {
  display: none;
}

.mobile-close {
  display: none;
}

@media (max-width: 1080px) {
  .hide-md {
    display: none !important;
  }
}

@media (max-width: 960px) {
  .sidebar {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    width: 248px !important;
    transform: translateX(-100%);
    transition: transform 200ms var(--ease-swiss);
    z-index: 60;
  }
  .sidebar.is-mobile-open {
    transform: translateX(0);
    box-shadow: var(--shadow-overlay);
  }
  .mobile-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(9, 9, 11, 0.52);
    backdrop-filter: blur(2px);
    z-index: 50;
  }
  .mobile-close {
    display: inline-flex;
  }
  .topbar {
    padding: 0 12px;
  }
  .crumb-host,
  .crumb-sep {
    display: none;
  }
}

@media (max-width: 640px) {
  .hide-sm {
    display: none !important;
  }
  .user-pill {
    display: none;
  }
}
</style>
