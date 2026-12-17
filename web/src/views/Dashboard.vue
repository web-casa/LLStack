<template>
  <Layout>
    <div class="a03-dash">
      <!-- Top Search & Primary Actions Bar (A03 Vercel Cloud Signature) -->
      <div class="dash-toolbar">
        <div class="search-wrap">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="m20 20-3.5-3.5" />
          </svg>
          <input
            v-model="siteFilter"
            type="text"
            class="dash-search"
            :placeholder="$t('a03.dashboard_search_placeholder')"
          />
        </div>

        <div class="toolbar-actions">
          <span v-if="health" class="badge health-pill" :class="health.overall ? 'ok' : 'warn'">
            <span class="status-dot" :class="health.overall ? '' : 'warn'"></span>
            {{ health.overall ? $t('dashboard.all_systems_healthy') : $t('dashboard.system_attention_needed') }}
          </span>
          <button type="button" class="btn" @click="loadData">
            {{ $t('common.refresh') }}
          </button>
          <router-link to="/sites" class="btn primary">
            + {{ $t('dashboard.new_site') }}
          </router-link>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>

      <!-- 3-Column Cloud Project Cards (Sites Overview) -->
      <section v-if="filteredSites.length" class="proj-grid" :aria-label="$t('menu.sites')">
        <article
          v-for="s in filteredSites"
          :key="s.id"
          class="proj-card"
          :class="{ selected: activeSite && String(activeSite.id) === String(s.id) }"
          @click="selectSite(s.id)"
        >
          <div class="proj-top">
            <div class="proj-id">
              <div class="proj-domain-row">
                <span class="status-dot" :class="s.status === 'active' ? '' : 'warn'"></span>
                <strong class="proj-domain">{{ s.name }}</strong>
              </div>
              <div class="mono muted proj-runtime">
                {{ formatRuntime(s) }} · {{ s.linux_user || s.id }}
              </div>
            </div>
            <span class="badge" :class="s.status === 'active' ? 'ok' : 'warn'">
              {{ s.status }}
            </span>
          </div>

          <div class="proj-meta mono">
            <span class="proj-path" :title="s.home_dir">{{ s.home_dir || `/srv/llstack/sites/${s.id}` }}</span>
          </div>

          <div class="proj-foot">
            <span class="mono muted">#{{ s.id }}</span>
            <router-link
              :to="`/sites/${s.id}/dashboard`"
              class="proj-manage-link"
              @click.stop="selectSite(s.id)"
            >
              {{ $t('sites.manage') }} →
            </router-link>
          </div>
        </article>
      </section>

      <!-- Empty State / Onboarding Card when zero sites exist -->
      <section v-else class="empty-sites-card">
        <FluentIcon name="domains" :size="44" :alt="$t('menu.sites')" />
        <div class="empty-sites-body">
          <h2>{{ workspace.sites.length ? $t('a03.no_matching_sites') : $t('a03.onboarding_title') }}</h2>
          <p class="muted">
            {{ workspace.sites.length ? $t('a03.try_another_keyword') : $t('a03.onboarding_desc') }}
          </p>
        </div>
        <router-link to="/sites" class="btn primary">+ {{ $t('dashboard.new_site') }}</router-link>
      </section>

      <!-- Active Site 3x3 Seamless Microsoft Fluent Color Workbench -->
      <section class="detail-panel" :aria-label="$t('a03.site_workbench')">
        <div class="dp-head">
          <div class="dp-head-l">
            <strong class="dp-title">
              {{ activeSite ? `${activeSite.name} — ${$t('a03.site_workbench')}` : $t('a03.quick_workbench') }}
            </strong>
            <span v-if="activeSite" class="mono muted dp-sub">
              {{ activeSite.home_dir }} · {{ activeSite.linux_user }}
            </span>
          </div>
          <div class="dp-head-r">
            <router-link to="/logs" class="btn btn-sm">{{ $t('menu.logs') }}</router-link>
            <router-link
              v-if="activeSite"
              :to="`/sites/${activeSite.id}/dashboard`"
              class="btn btn-sm primary"
            >
              {{ $t('a03.open_site_console') }} →
            </router-link>
          </div>
        </div>

        <div class="dp-grid">
          <router-link
            v-for="tool in workbenchTools"
            :key="tool.key"
            :to="tool.to"
            class="dp-cell"
          >
            <FluentIcon :name="tool.icon" :size="34" :alt="$t(tool.titleKey)" />
            <div class="dp-cell-text">
              <div class="dp-cell-title">{{ $t(tool.titleKey) }}</div>
              <div class="dp-cell-desc">{{ $t(tool.descKey) }}</div>
            </div>
          </router-link>
        </div>
      </section>

      <!-- Compact Host Telemetry Strip + Chart & Health Checks -->
      <section class="telemetry-strip" :aria-label="$t('a03.host_telemetry')">
        <div class="t-cell">
          <div class="t-k mono">
            <span>{{ $t('dashboard.cpu_usage') }}</span>
            <span v-if="sysStats">{{ $t('dashboard.n_cores', { n: sysStats.cpu.cores }) }}</span>
          </div>
          <div class="t-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.cpu.usage > 80 }">
            {{ sysStats ? `${sysStats.cpu.usage.toFixed(1)}%` : '—' }}
          </div>
        </div>

        <div class="t-cell">
          <div class="t-k mono">
            <span>{{ $t('dashboard.ram_usage') }}</span>
            <span v-if="sysStats">
              {{ (sysStats.ram.used / 1024 / 1024 / 1024).toFixed(1) }}/{{ (sysStats.ram.total / 1024 / 1024 / 1024).toFixed(1) }}G
            </span>
          </div>
          <div class="t-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.ram.usage > 80 }">
            {{ sysStats ? `${sysStats.ram.usage.toFixed(1)}%` : '—' }}
          </div>
        </div>

        <div class="t-cell">
          <div class="t-k mono">
            <span>{{ $t('dashboard.disk_usage') }}</span>
            <span v-if="sysStats">
              {{ (sysStats.disk.used / 1024 / 1024 / 1024).toFixed(0) }}/{{ (sysStats.disk.total / 1024 / 1024 / 1024).toFixed(0) }}G
            </span>
          </div>
          <div class="t-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.disk.usage > 85 }">
            {{ sysStats ? `${sysStats.disk.usage.toFixed(1)}%` : '—' }}
          </div>
        </div>

        <div class="t-cell">
          <div class="t-k mono">
            <span>{{ $t('dashboard.site') }}</span>
            <span>{{ $t('dashboard.open_drifts') }}: {{ status.open_drifts ?? 0 }}</span>
          </div>
          <div class="t-v mono tabular">{{ status.site_count ?? workspace.sites.length }}</div>
        </div>
      </section>

      <section class="obs-split">
        <div class="obs-card">
          <div class="obs-hd">
            <h2 class="mono">{{ $t('dashboard.resource_usage_title') }}</h2>
            <span v-if="activeSite" class="mono muted text-sm">{{ activeSite.name }}</span>
          </div>
          <div v-if="loadingMetrics" class="chart-empty mono muted">{{ $t('dashboard.loading') }}</div>
          <div v-else-if="chartData.labels && chartData.labels.length" class="chart-stage">
            <Line :key="theme.mode" :data="chartData" :options="chartOptions" />
          </div>
          <div v-else class="chart-empty muted text-sm">
            {{ $t('dashboard.no_metrics_data') }}
          </div>
        </div>

        <div class="obs-card">
          <div class="obs-hd">
            <h2 class="mono">{{ $t('a03.daemon_health_title') }}</h2>
            <span v-if="health" class="badge" :class="health.overall ? 'ok' : 'warn'">
              {{ health.checks?.filter((c) => c.ok).length ?? 0 }} / {{ health.checks?.length ?? 0 }}
            </span>
          </div>
          <div v-if="health?.checks?.length" class="checks-list">
            <div v-for="c in health.checks" :key="c.name" class="check-row">
              <div class="check-top">
                <div class="check-l">
                  <span class="status-dot" :class="c.ok ? '' : 'warn'"></span>
                  <span class="check-label">{{ formatCheckName(c.name) }}</span>
                </div>
                <span class="badge" :class="c.ok ? 'ok' : 'warn'">
                  {{ c.ok ? $t('dashboard.status_active') : 'WARN' }}
                </span>
              </div>
              <div v-if="!c.ok && c.message" class="check-detail mono" :title="c.message">
                {{ c.message }}
              </div>
            </div>
          </div>
          <div v-else class="chart-empty muted text-sm">{{ $t('dashboard.loading') }}</div>
        </div>
      </section>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import FluentIcon from '../components/FluentIcon.vue'
import { useTheme } from '../stores/theme'
import { useWorkspace } from '../stores/workspace'
import { api } from '../api'

import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Filler,
} from 'chart.js'
import { Line } from 'vue-chartjs'

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Title, Tooltip, Filler)

const { t } = useI18n()
const theme = useTheme()
const workspace = useWorkspace()

const siteFilter = ref('')
const status = ref({})
const health = ref(null)
const sysStats = ref(null)
const error = ref('')
const loadingMetrics = ref(false)
const rawMetrics = shallowRef([])
let statsTimer = null

const activeSite = computed(() => workspace.activeSite)

const filteredSites = computed(() => {
  const q = siteFilter.value.trim().toLowerCase()
  if (!q) return workspace.sites
  return workspace.sites.filter((s) =>
    [s.name, s.id, s.linux_user, s.app_type, s.home_dir, s.status]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(q),
  )
})

const workbenchTools = computed(() => {
  const sid = activeSite.value?.id
  const q = sid ? `?site=${encodeURIComponent(sid)}` : ''
  return [
    {
      key: 'domains',
      icon: 'domains',
      to: sid ? `/sites/${sid}/dashboard` : '/sites',
      titleKey: 'menu.sites',
      descKey: 'a03.tool_sites_desc',
    },
    {
      key: 'files',
      icon: 'files',
      to: `/files${q}`,
      titleKey: 'menu.files',
      descKey: 'a03.tool_files_desc',
    },
    {
      key: 'database',
      icon: 'database',
      to: `/databases${q}`,
      titleKey: 'menu.databases',
      descKey: 'a03.tool_db_desc',
    },
    {
      key: 'wordpress',
      icon: 'wordpress',
      to: `/wordpress${q}`,
      titleKey: 'menu.wordpress',
      descKey: 'a03.tool_wp_desc',
    },
    {
      key: 'ssl',
      icon: 'ssl',
      to: `/ssl${q}`,
      titleKey: 'menu.ssl',
      descKey: 'a03.tool_ssl_desc',
    },
    {
      key: 'litehttpd',
      icon: 'litehttpd',
      to: `/litehttpd${q}`,
      titleKey: 'menu.litehttpd',
      descKey: 'a03.tool_litehttpd_desc',
    },
    {
      key: 'backup',
      icon: 'backup',
      to: `/backups${q}`,
      titleKey: 'menu.backups',
      descKey: 'a03.tool_backup_desc',
    },
    {
      key: 'sftp',
      icon: 'php',
      to: `/sftp${q}`,
      titleKey: 'menu.sftp',
      descKey: 'a03.tool_sftp_desc',
    },
    {
      key: 'security',
      icon: 'alerts',
      to: `/security${q}`,
      titleKey: 'menu.security',
      descKey: 'a03.tool_security_desc',
    },
  ]
})

function formatRuntime(site) {
  const app = (site?.app_type || 'php').toLowerCase()
  if (app === 'nodejs') return 'Node.js'
  if (app === 'static') return 'Static'
  return 'PHP LSAPI'
}

function selectSite(id) {
  workspace.selectSite(id)
}

function formatCheckName(name) {
  const key = `dashboard.check_${name}`
  const translated = t(key)
  return translated === key ? name : translated
}

const chartData = computed(() => {
  const list = rawMetrics.value || []
  if (!list.length) return { labels: [], datasets: [] }
  const isDark = theme.isDark
  const stroke = isDark ? '#34d399' : '#059669'
  const fill = isDark ? 'rgba(52, 211, 153, 0.12)' : 'rgba(5, 150, 105, 0.09)'
  return {
    labels: list.map((m) => (m.collected_at || m.ts || '').slice(11, 16) || '—'),
    datasets: [
      {
        label: t('dashboard.ram_usage'),
        data: list.map((m) => Number(((m.mem_bytes || m.memory_bytes || 0) / 1024 / 1024).toFixed(1))),
        borderColor: stroke,
        backgroundColor: fill,
        borderWidth: 1.8,
        pointRadius: 0,
        tension: 0.3,
        fill: true,
      },
    ],
  }
})

const chartOptions = computed(() => {
  const isDark = theme.isDark
  const grid = isDark ? '#222226' : '#e4e4e7'
  const tick = isDark ? '#8a8a93' : '#71717a'
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { display: false }, ticks: { color: tick, maxTicksLimit: 8 } },
      y: { grid: { color: grid }, ticks: { color: tick } },
    },
  }
})

async function loadMetrics(siteId) {
  if (!siteId) {
    rawMetrics.value = []
    return
  }
  loadingMetrics.value = true
  try {
    const res = await api(`/sites/${siteId}/metrics`)
    rawMetrics.value = Array.isArray(res) ? res : (res?.metrics || [])
  } catch {
    rawMetrics.value = []
  } finally {
    loadingMetrics.value = false
  }
}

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

async function loadData() {
  error.value = ''
  try {
    const [st, h, sys] = await Promise.all([
      api('/status').catch(() => ({})),
      fetchHealthSafe(),
      api('/system/stats').catch(() => null),
      workspace.loadSites(true),
    ])
    status.value = st || {}
    health.value = h
    sysStats.value = sys
    if (workspace.activeSite?.id) {
      await loadMetrics(workspace.activeSite.id)
    }
  } catch (e) {
    error.value = e?.message || 'Failed to load dashboard data'
  }
}

watch(
  () => workspace.activeSiteId,
  (newId) => {
    if (newId) loadMetrics(newId)
  },
)

onMounted(() => {
  loadData()
  statsTimer = setInterval(async () => {
    try {
      const sys = await api('/system/stats')
      if (sys) sysStats.value = sys
    } catch {
      // ignore polling hiccup
    }
  }, 15000)
})

onUnmounted(() => {
  if (statsTimer) clearInterval(statsTimer)
})
</script>

<style scoped>
.a03-dash {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.dash-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.search-wrap {
  position: relative;
  flex: 1;
  min-width: 220px;
}

.search-wrap svg {
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
  width: 15px;
  height: 15px;
  color: var(--muted);
  pointer-events: none;
}

.dash-search {
  width: 100%;
  height: 38px;
  padding: 0 14px 0 36px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: 13px;
}

.dash-search:focus {
  border-color: var(--ink);
}

.toolbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.health-pill {
  height: 36px;
  padding: 0 11px;
  border-radius: 8px;
}

/* 3-Column Cloud Project Cards */
.proj-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.proj-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 16px 18px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 12px;
  transition: border-color var(--t-fast) ease, transform var(--t-fast) ease;
}

.proj-card:hover {
  border-color: var(--border-strong);
  transform: translateY(-1px);
}

.proj-card.selected {
  border-color: var(--ink);
  box-shadow: 0 0 0 1px var(--ink);
}

.proj-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
}

.proj-id {
  min-width: 0;
}

.proj-domain-row {
  display: flex;
  align-items: center;
  gap: 7px;
}

.proj-domain {
  font-size: 14.5px;
  font-weight: 680;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.proj-runtime {
  font-size: 11.2px;
  margin-top: 3px;
}

.proj-meta {
  font-size: 11.2px;
  color: var(--ink-secondary);
}

.proj-path {
  display: block;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.proj-foot {
  padding-top: 10px;
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 11.8px;
}

.proj-manage-link {
  font-weight: 620;
  color: var(--ink);
}

/* Empty Onboarding Card */
.empty-sites-card {
  background: var(--surface);
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius-lg);
  padding: 24px 26px;
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
}

.empty-sites-body {
  flex: 1;
  min-width: 220px;
}

.empty-sites-body h2 {
  margin: 0 0 4px;
  font-size: 15px;
}

.empty-sites-body p {
  margin: 0;
  font-size: 12.8px;
}

/* Active Site 3x3 Fluent Workbench */
.detail-panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  overflow: hidden;
}

.dp-head {
  padding: 15px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.dp-head-l {
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
  min-width: 0;
}

.dp-title {
  font-size: 14.5px;
  font-weight: 680;
}

.dp-sub {
  font-size: 11.5px;
}

.dp-head-r {
  display: flex;
  align-items: center;
  gap: 8px;
}

.dp-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.dp-cell {
  padding: 16px 18px;
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: flex-start;
  gap: 13px;
  color: var(--ink);
  text-decoration: none !important;
  transition: background var(--t-fast) ease;
}

.dp-cell:nth-child(3n) {
  border-right: 0;
}

.dp-cell:nth-last-child(-n + 3) {
  border-bottom: 0;
}

.dp-cell:hover {
  background: var(--surface-subtle);
}

.dp-cell-text {
  min-width: 0;
}

.dp-cell-title {
  font-weight: 640;
  font-size: 13.2px;
}

.dp-cell-desc {
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--muted);
  margin-top: 3px;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  text-wrap: pretty;
}

/* Host Telemetry Strip */
.telemetry-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--surface);
  overflow: hidden;
}

.t-cell {
  padding: 14px 18px;
  border-right: 1px solid var(--border);
}

.t-cell:last-child {
  border-right: 0;
}

.t-k {
  display: flex;
  justify-content: space-between;
  font-size: 11px;
  color: var(--muted);
  text-transform: uppercase;
}

.t-v {
  font-size: 22px;
  font-weight: 740;
  letter-spacing: -0.02em;
  margin-top: 5px;
}

.t-v.is-danger {
  color: var(--danger);
}

/* Observability Split */
.obs-split {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 16px;
}

.obs-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 16px 18px;
  min-width: 0;
}

.obs-hd {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
}

.obs-hd h2 {
  margin: 0;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}

.chart-stage {
  height: 190px;
}

.chart-empty {
  height: 160px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.checks-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.check-row {
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}

.check-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.check-l {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.check-label {
  font-size: 12.5px;
  font-weight: 560;
}

.check-detail {
  margin-top: 5px;
  font-size: 11px;
  color: var(--warn);
  overflow-wrap: anywhere;
  word-break: break-word;
}

@media (max-width: 1180px) {
  .dp-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .dp-cell:nth-child(3n) {
    border-right: 1px solid var(--border);
  }
  .dp-cell:nth-child(2n) {
    border-right: 0;
  }
  .dp-cell:nth-last-child(-n + 3) {
    border-bottom: 1px solid var(--border);
  }
  .dp-cell:last-child {
    border-bottom: 0;
  }
}

@media (max-width: 1024px) {
  .proj-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .telemetry-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .t-cell:nth-child(2n) {
    border-right: 0;
  }
  .t-cell:nth-child(-n + 2) {
    border-bottom: 1px solid var(--border);
  }
  .obs-split {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .proj-grid,
  .dp-grid {
    grid-template-columns: 1fr;
  }
  .dp-cell {
    border-right: 0 !important;
  }
}
</style>
