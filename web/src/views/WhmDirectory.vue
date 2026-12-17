<template>
  <Layout>
    <div class="a03-whm">
      <!-- Page Header + Instant Tool Filter -->
      <div class="whm-head">
        <div>
          <h1>{{ $t('a03.whm_title') }}</h1>
          <p class="muted">{{ $t('a03.whm_subtitle') }}</p>
        </div>
        <div class="whm-head-r">
          <input
            v-model="query"
            type="text"
            class="whm-search"
            :placeholder="$t('a03.whm_search_placeholder')"
          />
          <button type="button" class="btn" @click="loadStats">{{ $t('common.refresh') }}</button>
        </div>
      </div>

      <!-- 4-Column Flush Telemetry Strip -->
      <section class="telemetry-strip" :aria-label="$t('a03.host_telemetry')">
        <div class="t-cell">
          <div class="t-lbl mono">
            {{ $t('dashboard.cpu_usage') }}
            <span v-if="sysStats">· {{ $t('dashboard.n_cores', { n: sysStats.cpu.cores }) }}</span>
          </div>
          <div class="t-val mono tabular">
            {{ sysStats ? `${sysStats.cpu.usage.toFixed(1)}%` : '—' }}
          </div>
        </div>

        <div class="t-cell">
          <div class="t-lbl mono">{{ $t('dashboard.ram_usage') }}</div>
          <div class="t-val mono tabular">
            <template v-if="sysStats">
              {{ (sysStats.ram.used / 1024 / 1024 / 1024).toFixed(1) }} / {{ (sysStats.ram.total / 1024 / 1024 / 1024).toFixed(1) }} GB
            </template>
            <template v-else>—</template>
          </div>
        </div>

        <div class="t-cell">
          <div class="t-lbl mono">{{ $t('dashboard.disk_usage') }}</div>
          <div class="t-val mono tabular">
            <template v-if="sysStats">
              {{ (sysStats.disk.used / 1024 / 1024 / 1024).toFixed(0) }} / {{ (sysStats.disk.total / 1024 / 1024 / 1024).toFixed(0) }} GB
            </template>
            <template v-else>—</template>
          </div>
        </div>

        <div class="t-cell">
          <div class="t-lbl mono">{{ $t('a03.system_health_label') }}</div>
          <div class="t-val mono tabular" :class="health?.overall ? 'is-ok' : 'is-warn'">
            <template v-if="health">
              {{ health.checks?.filter((c) => c.ok).length ?? 0 }} / {{ health.checks?.length ?? 0 }}
            </template>
            <template v-else>—</template>
          </div>
        </div>
      </section>

      <!-- Sticky TOC + 4-Category Fluent Directory -->
      <div class="settings-layout">
        <aside class="toc" :aria-label="$t('a03.whm_categories')">
          <a
            v-for="(cat, idx) in visibleCategories"
            :key="cat.id"
            :href="`#whm-${cat.id}`"
            class="toc-link"
            :class="{ active: activeCat === cat.id }"
            @click="activeCat = cat.id"
          >
            <span class="mono toc-idx">0{{ idx + 1 }}</span>
            <span>{{ $t(cat.labelKey) }}</span>
          </a>
        </aside>

        <div class="sec-flow">
          <section
            v-for="cat in visibleCategories"
            :key="cat.id"
            :id="`whm-${cat.id}`"
            class="sec-card"
          >
            <div class="sec-hd">
              <strong>{{ $t(cat.labelKey) }}</strong>
              <span class="mono muted sec-count">{{ cat.items.length }}</span>
            </div>
            <div class="sec-grid">
              <router-link
                v-for="item in cat.items"
                :key="item.to + item.icon"
                :to="item.to"
                class="sec-item"
              >
                <FluentIcon :name="item.icon" :size="34" :alt="$t(item.titleKey)" />
                <div class="sec-item-text">
                  <div class="sec-item-title">{{ $t(item.titleKey) }}</div>
                  <div class="sec-item-desc">{{ $t(item.descKey) }}</div>
                </div>
              </router-link>
            </div>
          </section>

          <div v-if="!visibleCategories.length" class="card muted" style="text-align: center; padding: 36px;">
            {{ $t('a03.no_matching_tools') }}
          </div>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import FluentIcon from '../components/FluentIcon.vue'
import { api } from '../api'

const { t } = useI18n()

const query = ref('')
const activeCat = ref('hosting')
const sysStats = ref(null)
const health = ref(null)

const CATEGORIES = [
  {
    id: 'hosting',
    labelKey: 'a03.cat_hosting',
    items: [
      { to: '/sites', icon: 'domains', titleKey: 'menu.sites', descKey: 'a03.tool_sites_desc' },
      { to: '/files', icon: 'files', titleKey: 'menu.files', descKey: 'a03.tool_files_desc' },
      { to: '/sftp', icon: 'php', titleKey: 'menu.sftp', descKey: 'a03.tool_sftp_desc' },
      { to: '/wordpress', icon: 'wordpress', titleKey: 'menu.wordpress', descKey: 'a03.tool_wp_desc' },
    ],
  },
  {
    id: 'data',
    labelKey: 'a03.cat_data',
    items: [
      { to: '/databases', icon: 'database', titleKey: 'menu.databases', descKey: 'a03.tool_db_desc' },
      { to: '/optimizer', icon: 'valkey', titleKey: 'menu.optimizer', descKey: 'a03.tool_optimizer_desc' },
      { to: '/backups', icon: 'backup', titleKey: 'menu.backups', descKey: 'a03.tool_backup_desc' },
      { to: '/cron', icon: 'quota', titleKey: 'menu.cron', descKey: 'a03.tool_cron_desc' },
    ],
  },
  {
    id: 'security',
    labelKey: 'a03.cat_security',
    items: [
      { to: '/ssl', icon: 'ssl', titleKey: 'menu.ssl', descKey: 'a03.tool_ssl_desc' },
      { to: '/litehttpd', icon: 'litehttpd', titleKey: 'menu.litehttpd', descKey: 'a03.tool_litehttpd_desc' },
      { to: '/security', icon: 'alerts', titleKey: 'menu.security', descKey: 'a03.tool_security_desc' },
      { to: '/cloudflare', icon: 'domains', titleKey: 'menu.cloudflare', descKey: 'a03.tool_cf_desc' },
    ],
  },
  {
    id: 'system',
    labelKey: 'a03.cat_system',
    items: [
      { to: '/advisor', icon: 'ssl', titleKey: 'a03.tab_advisor', descKey: 'a03.tool_advisor_desc' },
      { to: '/server/dashboard', icon: 'quota', titleKey: 'menu.server', descKey: 'a03.tool_server_desc' },
      { to: '/plans', icon: 'quota', titleKey: 'a03.tab_plans', descKey: 'a03.tool_plans_desc' },
      { to: '/alerts', icon: 'alerts', titleKey: 'a03.tab_alerts', descKey: 'a03.tool_alerts_desc' },
      { to: '/mcp-hub', icon: 'terminal', titleKey: 'a03.tab_mcp', descKey: 'a03.tool_mcp_desc' },
      { to: '/migrate', icon: 'backup', titleKey: 'a03.tab_migrate', descKey: 'a03.tool_migrate_desc' },
      { to: '/terminal', icon: 'terminal', titleKey: 'menu.terminal', descKey: 'a03.tool_terminal_desc' },
      { to: '/users', icon: 'alerts', titleKey: 'menu.users', descKey: 'a03.tool_users_desc' },
      { to: '/drift', icon: 'ssl', titleKey: 'a03.tab_drift', descKey: 'a03.tool_drift_desc' },
      { to: '/audit', icon: 'alerts', titleKey: 'a03.tab_audit', descKey: 'a03.tool_audit_desc' },
      { to: '/logs', icon: 'terminal', titleKey: 'menu.logs', descKey: 'a03.tool_logs_desc' },
      { to: '/settings', icon: 'php', titleKey: 'menu.settings', descKey: 'a03.tool_settings_desc' },
    ],
  },
]

const visibleCategories = computed(() => {
  const q = query.value.trim().toLowerCase()
  return CATEGORIES.map((cat) => {
    const items = !q
      ? cat.items
      : cat.items.filter((it) =>
          [t(it.titleKey), t(it.descKey), it.to, it.icon].join(' ').toLowerCase().includes(q),
        )
    return { ...cat, items }
  }).filter((cat) => cat.items.length > 0)
})

async function fetchHealthSafe() {
  try {
    const r = await fetch('/api/v1/health', { credentials: 'same-origin' })
    const data = await r.json().catch(() => null)
    if (data && typeof data === 'object' && Array.isArray(data.checks)) return data
  } catch {
    // ignore
  }
  return null
}

async function loadStats() {
  try {
    const [st, h] = await Promise.all([
      api('/system/stats').catch(() => null),
      fetchHealthSafe(),
    ])
    if (st) sysStats.value = st
    if (h) health.value = h
  } catch {
    // ignore transient load failures
  }
}

onMounted(loadStats)
</script>

<style scoped>
.a03-whm {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.whm-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}

.whm-head h1 {
  margin: 0 0 4px;
}

.whm-head p {
  margin: 0;
  font-size: 13px;
}

.whm-head-r {
  display: flex;
  align-items: center;
  gap: 8px;
}

.whm-search {
  width: 260px;
  height: 36px;
  padding: 0 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: 12.8px;
}

.telemetry-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--surface);
  overflow: hidden;
}

.t-cell {
  padding: 16px 20px;
  border-right: 1px solid var(--border);
}

.t-cell:last-child {
  border-right: 0;
}

.t-lbl {
  font-size: 11px;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.t-val {
  font-size: 22px;
  font-weight: 750;
  letter-spacing: -0.02em;
  margin-top: 5px;
  color: var(--ink);
}

.t-val.is-ok {
  color: var(--ok);
}

.t-val.is-warn {
  color: var(--warn);
}

.settings-layout {
  display: grid;
  grid-template-columns: 210px minmax(0, 1fr);
  gap: 24px;
  align-items: start;
}

.toc {
  position: sticky;
  top: 116px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.toc-link {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 8px 10px;
  border-radius: 7px;
  color: var(--muted);
  font-size: 13px;
  font-weight: 520;
  text-decoration: none !important;
  transition: background var(--t-fast) ease, color var(--t-fast) ease;
}

.toc-link:hover,
.toc-link.active {
  background: var(--surface-subtle);
  color: var(--ink);
  font-weight: 620;
}

.toc-idx {
  font-size: 11px;
  color: var(--muted-weak);
}

.sec-flow {
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
}

.sec-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  overflow: hidden;
}

.sec-hd {
  padding: 13px 18px;
  border-bottom: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 13.5px;
}

.sec-count {
  font-size: 11px;
}

.sec-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.sec-item {
  display: flex;
  align-items: flex-start;
  gap: 13px;
  padding: 15px 18px;
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
  text-decoration: none !important;
  color: var(--ink);
  transition: background var(--t-fast) ease;
}

.sec-item:nth-child(2n) {
  border-right: 0;
}

.sec-item:hover {
  background: var(--surface-subtle);
}

.sec-item-text {
  min-width: 0;
}

.sec-item-title {
  font-weight: 630;
  font-size: 13.2px;
}

.sec-item-desc {
  font-size: 11.8px;
  line-height: 1.45;
  color: var(--muted);
  margin-top: 3px;
  text-wrap: pretty;
}

@media (max-width: 960px) {
  .telemetry-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .t-cell:nth-child(2n) {
    border-right: 0;
  }
  .t-cell:nth-child(-n + 2) {
    border-bottom: 1px solid var(--border);
  }
  .settings-layout {
    grid-template-columns: 1fr;
  }
  .toc {
    position: static;
    flex-direction: row;
    overflow-x: auto;
    padding-bottom: 4px;
  }
}

@media (max-width: 640px) {
  .sec-grid {
    grid-template-columns: 1fr;
  }
  .sec-item {
    border-right: 0;
  }
  .whm-search {
    width: 100%;
  }
}
</style>
