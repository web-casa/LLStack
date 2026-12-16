<template>
  <Layout>
    <div class="swiss-dash">
      <!-- Top Header Strip -->
      <div class="dash-bar">
        <div class="dash-bar-l">
          <h1>{{ $t('menu.home') }}</h1>
          <span
            v-if="health"
            class="badge"
            :class="health.overall ? 'ok' : 'warn'"
          >
            <span class="status-dot" :class="health.overall ? '' : 'warn'"></span>
            {{ health.overall ? $t('dashboard.all_systems_healthy') : $t('dashboard.system_attention_needed') }}
          </span>
        </div>
        <div class="dash-bar-r">
          <span v-if="health?.checked_at" class="mono muted checked-ts">
            {{ $t('dashboard.last_check') }}: {{ health.checked_at }}
          </span>
          <button type="button" class="btn btn-sm" @click="loadData">
            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 0 0-14.5-4.5L3 9m0-5v5h5M4 13a8 8 0 0 0 14.5 4.5L21 15m0 5v-5h-5" /></svg>
            {{ $t('common.refresh') }}
          </button>
        </div>
      </div>

      <div v-if="error" class="dash-alert-wrap">
        <div class="alert error">{{ error }}</div>
      </div>

      <!-- Full-Bleed 5-Column Swiss Architectural Metric Ribbon -->
      <section class="metrics-ribbon" aria-label="System Telemetry">
        <div class="metric-cell">
          <div class="metric-k mono">
            <span>{{ $t('dashboard.cpu_usage') }}</span>
            <span v-if="sysStats">{{ $t('dashboard.n_cores', { n: sysStats.cpu.cores }) }}</span>
          </div>
          <div class="metric-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.cpu.usage > 80 }">
            {{ sysStats ? `${sysStats.cpu.usage.toFixed(1)}%` : '—' }}
          </div>
          <div class="metric-bar">
            <div
              class="metric-fill"
              :class="{ 'is-danger': sysStats && sysStats.cpu.usage > 80 }"
              :style="{ width: sysStats ? `${Math.min(100, sysStats.cpu.usage)}%` : '0%' }"
            ></div>
          </div>
        </div>

        <div class="metric-cell">
          <div class="metric-k mono">
            <span>{{ $t('dashboard.ram_usage') }}</span>
            <span v-if="sysStats" class="tabular">
              {{ (sysStats.ram.used / 1024 / 1024 / 1024).toFixed(1) }} / {{ (sysStats.ram.total / 1024 / 1024 / 1024).toFixed(1) }} GB
            </span>
          </div>
          <div class="metric-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.ram.usage > 80 }">
            {{ sysStats ? `${sysStats.ram.usage.toFixed(1)}%` : '—' }}
          </div>
          <div class="metric-bar">
            <div
              class="metric-fill is-ok"
              :class="{ 'is-danger': sysStats && sysStats.ram.usage > 80 }"
              :style="{ width: sysStats ? `${Math.min(100, sysStats.ram.usage)}%` : '0%' }"
            ></div>
          </div>
        </div>

        <div class="metric-cell">
          <div class="metric-k mono">
            <span>{{ $t('dashboard.disk_usage') }}</span>
            <span v-if="sysStats" class="tabular">
              {{ (sysStats.disk.used / 1024 / 1024 / 1024).toFixed(1) }} / {{ (sysStats.disk.total / 1024 / 1024 / 1024).toFixed(1) }} GB
            </span>
          </div>
          <div class="metric-v mono tabular" :class="{ 'is-danger': sysStats && sysStats.disk.usage > 85 }">
            {{ sysStats ? `${sysStats.disk.usage.toFixed(1)}%` : '—' }}
          </div>
          <div class="metric-bar">
            <div
              class="metric-fill"
              :class="{ 'is-danger': sysStats && sysStats.disk.usage > 85 }"
              :style="{ width: sysStats ? `${Math.min(100, sysStats.disk.usage)}%` : '0%' }"
            ></div>
          </div>
        </div>

        <div class="metric-cell">
          <div class="metric-k mono">
            <span>{{ $t('dashboard.site') }}</span>
            <span>{{ $t('dashboard.open_drifts') }}: {{ status.open_drifts ?? 0 }}</span>
          </div>
          <div class="metric-v mono tabular">
            {{ status.site_count ?? '—' }}
          </div>
          <div class="metric-sub mono">
            <span class="status-dot" :class="(status.open_drifts ?? 0) > 0 ? 'err' : ''"></span>
            <span>{{ (status.open_drifts ?? 0) > 0 ? `${status.open_drifts} drift` : '0 drift' }}</span>
          </div>
        </div>

        <div class="metric-cell metric-cell-stack">
          <div class="metric-k mono">
            <span>CORE STACK</span>
            <span>EL9 / EL10</span>
          </div>
          <div class="stack-rows mono">
            <div class="stack-row">
              <span>LiteHTTPD</span>
              <span :class="coreStackState.olsOk ? 'stack-ok' : 'stack-warn'">
                <span class="status-dot" :class="coreStackState.olsOk ? '' : 'warn'"></span>
                {{ coreStackState.olsOk ? $t('dashboard.status_active') : 'WARN' }}
              </span>
            </div>
            <div class="stack-row">
              <span>MariaDB</span>
              <span :class="coreStackState.dbOk ? 'stack-ok' : 'stack-warn'">
                <span class="status-dot" :class="coreStackState.dbOk ? '' : 'warn'"></span>
                {{ coreStackState.dbOk ? $t('dashboard.status_ready') : 'WARN' }}
              </span>
            </div>
          </div>
        </div>
      </section>

      <!-- Mid Split: Telemetry Chart + Daemon Health Matrix -->
      <section class="mid-split">
        <div class="pane pane-chart">
          <div class="pane-head">
            <div class="pane-title-wrap">
              <h2 class="pane-title mono">{{ $t('dashboard.resource_usage_title') }}</h2>
            </div>
            <select v-model="selectedSiteId" @change="loadMetrics" class="site-select" aria-label="Select site">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
              <option v-if="!sites.length" value="" disabled>{{ $t('dashboard.no_sites_found') }}</option>
            </select>
          </div>

          <div v-if="loadingMetrics" class="chart-empty mono muted">{{ $t('dashboard.loading') }}</div>
          <div v-else-if="chartData.labels && chartData.labels.length" class="chart-stage">
            <Line :key="theme.mode" :data="chartData" :options="chartOptions" />
          </div>
          <div v-else class="chart-empty">
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h4l3-7 4 14 3-7h4" /></svg>
            <span class="muted text-sm">{{ $t('dashboard.no_metrics_data') }}</span>
          </div>
        </div>

        <div class="pane pane-health">
          <div class="pane-head">
            <h2 class="pane-title mono">
              {{ health?.overall ? $t('dashboard.all_systems_healthy') : $t('dashboard.system_attention_needed') }}
            </h2>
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
                <span class="badge check-badge" :class="c.ok ? 'ok' : 'warn'">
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

      <!-- Bottom Quick Actions Architectural Grid (6-cell 1px hairline matrix) -->
      <section class="actions-section">
        <div class="pane-head actions-head">
          <h2 class="pane-title mono">{{ $t('dashboard.quick_actions') }}</h2>
        </div>
        <div class="actions-matrix">
          <router-link v-for="act in quickActions" :key="act.to" class="action-cell" :to="act.to">
            <div class="action-top">
              <span class="action-ico" v-html="act.icon" aria-hidden="true"></span>
              <svg class="action-arrow" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17 17 7M9 7h8v8" /></svg>
            </div>
            <strong class="action-title">{{ $t(act.titleKey) }}</strong>
            <p class="action-desc">{{ $t(act.descKey) }}</p>
          </router-link>
        </div>
      </section>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { useTheme } from '../stores/theme'
import { api } from '../api'

import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js'
import { Line } from 'vue-chartjs'

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler,
)

const { t } = useI18n()
const theme = useTheme()

const status = ref({})
const health = ref(null)
const sysStats = ref(null)

const coreStackState = computed(() => {
  const checks = health.value?.checks || []
  if (!checks.length) return { olsOk: true, dbOk: true }
  const ols = checks.find((c) => c.name === 'ols' || c.name === 'litehttpd')
  const db = checks.find((c) => c.name === 'mariadb' || c.name === 'mysql')
  return {
    olsOk: ols ? !!ols.ok : true,
    dbOk: db ? !!db.ok : true,
  }
})
const error = ref('')
let statsTimer = null

const sites = ref([])
const selectedSiteId = ref('')
const loadingMetrics = ref(false)
const rawMetrics = shallowRef([])

const quickActions = [
  {
    to: '/sites',
    titleKey: 'dashboard.new_site',
    descKey: 'dashboard.site_domain_management',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  },
  {
    to: '/files',
    titleKey: 'dashboard.file_manager',
    descKey: 'dashboard.file_manager_desc',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4.6a2 2 0 0 1 1.4.6L12.6 7H19a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>',
  },
  {
    to: '/logs',
    titleKey: 'dashboard.live_logs',
    descKey: 'dashboard.live_logs_desc',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h11M4 18h14"/></svg>',
  },
  {
    to: '/cron',
    titleKey: 'dashboard.cron_jobs',
    descKey: 'dashboard.cron_jobs_desc',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>',
  },
  {
    to: '/security',
    titleKey: 'dashboard.security_profile',
    descKey: 'dashboard.security_profile_desc',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 5 3.3 8.8 7.5 10 4.2-1.2 7.5-5 7.5-10V6L12 3Z"/><path d="m9 12.2 2 2 4.2-4.4"/></svg>',
  },
  {
    to: '/drift',
    titleKey: 'dashboard.drift_scan',
    descKey: 'dashboard.drift_scan_desc',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  },
]

const chartData = computed(() => {
  const list = rawMetrics.value
  if (!list || !list.length) return {}
  const dark = theme.isDark
  const inkLine = dark ? '#fafafa' : '#09090b'
  const inkFill = dark ? 'rgba(250, 250, 250, 0.08)' : 'rgba(9, 9, 11, 0.06)'
  const emeraldLine = dark ? '#34d399' : '#059669'

  const labels = []
  const cpuData = []
  const memData = []
  for (const m of list) {
    const date = new Date(m.ts)
    labels.push(date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }))
    cpuData.push(m.cpu_pct)
    memData.push(m.mem_mb)
  }

  return {
    labels,
    datasets: [
      {
        label: t('dashboard.cpu_usage'),
        data: cpuData,
        borderColor: inkLine,
        backgroundColor: inkFill,
        borderWidth: 2,
        yAxisID: 'y',
        tension: 0.35,
        fill: true,
        pointRadius: 2,
        pointHoverRadius: 5,
      },
      {
        label: t('dashboard.ram_usage'),
        data: memData,
        borderColor: emeraldLine,
        backgroundColor: 'transparent',
        borderWidth: 2,
        yAxisID: 'y1',
        tension: 0.35,
        pointRadius: 2,
        pointHoverRadius: 5,
      },
    ],
  }
})

const chartOptions = computed(() => {
  const dark = theme.isDark
  const gridColor = dark ? '#222227' : '#e4e4e7'
  const tickColor = dark ? '#8b8b95' : '#71717a'
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    scales: {
      x: {
        grid: { color: gridColor, drawTicks: false },
        ticks: { color: tickColor, font: { family: "'JetBrains Mono Variable', monospace", size: 10.5 } },
      },
      y: {
        type: 'linear',
        display: true,
        position: 'left',
        title: { display: true, text: t('dashboard.cpu_axis_label'), color: tickColor },
        min: 0,
        max: 100,
        grid: { color: gridColor },
        ticks: { color: tickColor, font: { family: "'JetBrains Mono Variable', monospace", size: 10.5 } },
      },
      y1: {
        type: 'linear',
        display: true,
        position: 'right',
        title: { display: true, text: t('dashboard.ram_axis_label'), color: tickColor },
        min: 0,
        grid: { drawOnChartArea: false },
        ticks: { color: tickColor, font: { family: "'JetBrains Mono Variable', monospace", size: 10.5 } },
      },
    },
    plugins: {
      legend: {
        position: 'top',
        labels: { color: tickColor, boxWidth: 10, usePointStyle: true },
      },
      tooltip: {
        backgroundColor: dark ? '#18181b' : '#09090b',
        titleColor: '#fafafa',
        bodyColor: '#e4e4e7',
        borderColor: dark ? '#3f3f46' : '#27272a',
        borderWidth: 1,
        callbacks: {
          label(context) {
            let label = context.dataset.label || ''
            if (label) label += ': '
            if (context.parsed.y !== null) {
              label += context.parsed.y.toFixed(2)
              label += context.dataset.yAxisID === 'y' ? '%' : ' MB'
            }
            return label
          },
        },
      },
    },
  }
})

function formatCheckName(name) {
  if (name === 'sqlite') return t('dashboard.check_sqlite')
  if (name === 'mariadb') return t('dashboard.check_mariadb')
  if (name === 'ols') return t('dashboard.check_ols')
  if (name === 'ssl_certs') return t('dashboard.check_ssl_certs')
  return name
}

async function loadMetrics() {
  if (!selectedSiteId.value) return
  loadingMetrics.value = true
  try {
    const metrics = await api(`/sites/${selectedSiteId.value}/metrics?hours=24`)
    rawMetrics.value = Array.isArray(metrics) ? metrics : []
  } catch (e) {
    console.error('Metrics fetch error:', e)
  } finally {
    loadingMetrics.value = false
  }
}

async function loadSysStats() {
  try {
    sysStats.value = await api('/system/stats')
  } catch (e) {
    console.error('System stats error:', e)
  }
}

async function loadData() {
  error.value = ''
  try {
    status.value = await api('/status')
  } catch (e) {
    error.value = e.message
  }

  try {
    const res = await fetch('/api/v1/health')
    if (res.ok || res.status === 503) {
      health.value = await res.json()
    }
  } catch (e) {
    console.error('Health check error:', e)
  }

  try {
    sites.value = await api('/sites')
    if (sites.value.length > 0 && !selectedSiteId.value) {
      selectedSiteId.value = sites.value[0].id
      await loadMetrics()
    } else if (selectedSiteId.value) {
      await loadMetrics()
    }
  } catch (e) {
    console.error('Sites fetch error:', e)
  }
}

onMounted(() => {
  loadData()
  loadSysStats()
  statsTimer = setInterval(loadSysStats, 3000)
})

onUnmounted(() => {
  if (statsTimer) clearInterval(statsTimer)
})
</script>

<style scoped>
.swiss-dash {
  width: 100%;
  min-height: calc(100vh - 48px);
  display: flex;
  flex-direction: column;
}

.dash-bar {
  padding: 16px 24px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.dash-bar-l,
.dash-bar-r {
  display: flex;
  align-items: center;
  gap: 12px;
}

.dash-bar h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.025em;
}

.checked-ts {
  font-size: 11px;
}

.dash-alert-wrap {
  padding: 14px 24px 0;
}

/* Full-Bleed 5-Column Swiss Architectural Metric Ribbon */
.metrics-ribbon {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  border-bottom: 1px solid var(--border);
}

.metric-cell {
  padding: 18px 22px;
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
}

.metric-cell:last-child {
  border-right: 0;
}

.metric-k {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 10.5px;
  text-transform: uppercase;
  letter-spacing: 0.055em;
  color: var(--muted);
}

.metric-v {
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.035em;
  line-height: 1.1;
  color: var(--ink);
}

.metric-v.is-danger {
  color: var(--danger);
}

.metric-bar {
  height: 3px;
  background: var(--surface-subtle);
  overflow: hidden;
  border-radius: 2px;
}

.metric-fill {
  height: 100%;
  background: var(--ink);
  transition: width 320ms var(--ease-swiss);
}

.metric-fill.is-ok {
  background: var(--ok);
}

.metric-fill.is-danger {
  background: var(--danger);
}

.metric-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: var(--muted);
}

.stack-rows {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.stack-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--ink-secondary);
}

.stack-ok {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--ok);
  font-weight: 600;
}

.stack-warn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--warn);
  font-weight: 600;
}

/* Mid 2-Column Split */
.mid-split {
  display: grid;
  grid-template-columns: minmax(0, 1.55fr) minmax(0, 1fr);
  border-bottom: 1px solid var(--border);
}

.pane {
  padding: 20px 24px;
  min-width: 0;
  overflow: hidden;
}

.pane-chart {
  border-right: 1px solid var(--border);
}

.pane-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}

.pane-title {
  margin: 0;
  font-size: 11.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--ink);
}

.site-select {
  width: auto;
  min-width: 170px;
  max-width: 240px;
  height: 30px;
  padding: 0 10px;
  font-size: 12px;
}

.chart-stage {
  position: relative;
  height: 256px;
  width: 100%;
}

.chart-empty {
  height: 220px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  border: 1px dashed var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  color: var(--muted);
}

.checks-list {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.check-row {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 11px 0;
  border-bottom: 1px solid var(--border);
  min-width: 0;
}

.check-row:last-child {
  border-bottom: 0;
}

.check-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
}

.check-l {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
  flex: 1;
}

.check-label {
  font-size: 13px;
  font-weight: 500;
  color: var(--ink);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.check-badge {
  flex-shrink: 0;
}

.check-detail {
  font-size: 11px;
  line-height: 1.45;
  color: var(--warn);
  background: var(--warn-soft);
  border: 1px solid var(--warn-border);
  border-radius: var(--radius-xs);
  padding: 6px 9px;
  overflow-wrap: anywhere;
  word-break: break-word;
}

/* Bottom Quick Actions Seamless 6-Cell Grid */
.actions-head {
  padding: 16px 24px 12px;
  margin-bottom: 0;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
}

.actions-matrix {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.action-cell {
  padding: 18px 24px;
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 6px;
  color: var(--ink);
  text-decoration: none !important;
  transition: background-color var(--t-fast) var(--ease-swiss);
}

.action-cell:nth-child(3n) {
  border-right: 0;
}

.action-cell:hover {
  background: var(--surface-subtle);
}

.action-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 4px;
}

.action-ico {
  width: 28px;
  height: 28px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--ink);
  transition: background-color var(--t-fast) var(--ease-swiss), color var(--t-fast) var(--ease-swiss), border-color var(--t-fast) var(--ease-swiss);
}

.action-cell:hover .action-ico {
  background: var(--primary);
  border-color: var(--primary);
  color: var(--primary-fg);
}

.action-ico :deep(svg) {
  width: 15px;
  height: 15px;
}

.action-arrow {
  color: var(--muted);
  transition: transform var(--t-fast) var(--ease-swiss), color var(--t-fast) ease;
}

.action-cell:hover .action-arrow {
  color: var(--ink);
  transform: translate(2px, -2px);
}

.action-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--ink);
}

.action-desc {
  margin: 0;
  font-size: 12px;
  color: var(--muted);
  line-height: 1.45;
}

@media (max-width: 1180px) {
  .metrics-ribbon {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .metric-cell {
    border-bottom: 1px solid var(--border);
  }
  .metric-cell:nth-child(3) {
    border-right: 0;
  }
  .metric-cell-stack {
    grid-column: span 2;
    border-right: 0;
  }
  .metric-cell-stack .stack-rows {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 24px;
  }
}

@media (max-width: 960px) {
  .mid-split {
    grid-template-columns: minmax(0, 1fr);
  }
  .pane-chart {
    border-right: 0;
    border-bottom: 1px solid var(--border);
  }
  .actions-matrix {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .action-cell:nth-child(3n) {
    border-right: 1px solid var(--border);
  }
  .action-cell:nth-child(2n) {
    border-right: 0;
  }
}

@media (max-width: 640px) {
  .dash-bar,
  .pane,
  .actions-head {
    padding-left: 16px;
    padding-right: 16px;
  }
  .metrics-ribbon {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .metric-cell {
    padding: 14px 14px;
  }
  .metric-cell:nth-child(3) {
    border-right: 1px solid var(--border);
  }
  .metric-cell:nth-child(2n) {
    border-right: 0;
  }
  .metric-cell-stack {
    grid-column: 1 / -1;
    border-right: 0;
  }
  .metric-cell-stack .stack-rows {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px 18px;
  }
  .metric-k {
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
  }
  .actions-matrix {
    grid-template-columns: 1fr;
  }
  .action-cell {
    border-right: 0 !important;
    padding: 14px 16px;
  }
  .checked-ts {
    display: none;
  }
}
</style>
