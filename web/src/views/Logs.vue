
<template>
  <Layout>
    <div class="page">
      <!-- Başlık ve Kontrol Paneli -->
      <div class="logs-header-card card">
        <div class="logs-title-row">
          <div>
            <h1 style="margin: 0; font-size: 20px;">{{ $t('logs.title') }}</h1>
            <p class="muted text-sm" style="margin: 4px 0 0 0">{{ $t('logs.subtitle') }}</p>
          </div>

          <div class="stream-badge-container">
            <div class="stream-badge" :class="connected && !paused ? 'live' : 'paused'">
              <span class="pulse-dot"></span>
              <span>{{ connected && !paused ? $t('logs.stream_live') : (paused ? $t('logs.stream_paused') : $t('logs.stream_connecting')) }}</span>
            </div>
          </div>
        </div>

        <!-- Kontrol Çubuğu -->
        <div class="logs-toolbar">
          <!-- Site Seçimi -->
          <div class="tool-item site-select-wrapper">
            <label class="tool-label">{{ $t('logs.site_label') }}:</label>
            <select v-model="selectedSite" @change="restartTail" class="custom-select">
              <option value="" disabled>{{ $t('logs.select_site') }}</option>
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>

          <!-- Log Türü Tabları -->
          <div class="tool-item">
            <div class="pill-tabs">
              <button
                class="pill-tab"
                :class="{ active: logType === 'access' }"
                @click="switchType('access')"
              >
                {{ $t('logs.access_log') }}
              </button>
              <button
                class="pill-tab"
                :class="{ active: logType === 'error' }"
                @click="switchType('error')"
              >
                {{ $t('logs.error_log') }}
              </button>
            </div>
          </div>

          <!-- Anlık Filtreleme / Arama -->
          <div class="tool-item filter-wrapper">
            <div class="search-input-box">
              <svg class="search-icon" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
                <circle cx="7" cy="7" r="4.5" />
                <path d="M10.5 10.5L14 14" stroke-linecap="round" />
              </svg>
              <input
                v-model="searchQuery"
                type="text"
                :placeholder="$t('logs.search_placeholder')"
                class="search-input"
              />
              <button v-if="searchQuery" @click="searchQuery = ''" class="clear-search-btn" aria-label="Clear">×</button>
            </div>
          </div>

          <!-- Aksiyon Butonları -->
          <div class="tool-actions">
            <!-- Auto Scroll -->
            <button
              class="btn btn-sm"
              :class="autoScroll ? 'primary' : ''"
              @click="autoScroll = !autoScroll"
              :title="autoScroll ? $t('logs.auto_scroll_on_title') : $t('logs.auto_scroll_off_title')"
            >
              {{ autoScroll ? $t('logs.auto_scroll_on') : $t('logs.auto_scroll_off') }}
            </button>

            <!-- Pause / Resume -->
            <button
              class="btn btn-sm"
              :class="paused ? 'btn-success' : 'btn-warning'"
              @click="togglePause"
            >
              {{ paused ? $t('logs.resume') : $t('logs.pause') }}
            </button>

            <!-- Clear -->
            <button class="btn btn-sm danger" @click="clearLogs">
              {{ $t('logs.clear') }}
            </button>

            <!-- Download -->
            <button class="btn btn-sm" @click="downloadLogs" :title="$t('logs.download_title')">
              {{ $t('logs.download') }}
            </button>
          </div>
        </div>
      </div>

      <!-- Empty Site State -->
      <div v-if="!selectedSite" class="empty-state card">
        <svg class="empty-glyph" viewBox="0 0 24 24" width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <rect x="3" y="4" width="18" height="16" rx="2" />
          <path d="M7 9l3 3-3 3M12 15h5" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <p class="muted">{{ $t('logs.select_site_prompt') }}</p>
      </div>

      <!-- Log Stream Console -->
      <div v-else class="terminal-card" :class="{ fullscreen: isFullscreen }">
        <div class="terminal-topbar">
          <div class="terminal-status-pill mono">
            <span class="status-dot" :class="connected && !paused ? '' : 'warn'"></span>
            <span>STREAM</span>
          </div>

          <div class="terminal-title mono">
            <span>{{ selectedSite }}</span>
            <span class="sep">/</span>
            <span>{{ logType }}.log</span>
            <span class="lines-count">({{ $t('logs.lines_count', { count: filteredLines.length }) }})</span>
          </div>

          <div class="terminal-tools">
            <button class="icon-btn mono" @click="toggleFullscreen" :title="isFullscreen ? $t('logs.normal_size') : $t('logs.fullscreen')">
              {{ isFullscreen ? 'EXIT' : 'FULL' }}
            </button>
          </div>
        </div>

        <!-- Terminal Gövdesi -->
        <div ref="logBox" class="terminal-body" @scroll="handleScroll">
          <div v-if="filteredLines.length === 0" class="log-empty">
            <div class="spinner-pulse" v-if="connected && !paused && !searchQuery"></div>
            <p class="mono text-sm" style="color: #94a3b8">
              {{ searchQuery ? $t('logs.no_matching_logs') : $t('logs.waiting_logs') }}
            </p>
          </div>

          <div
            v-for="(l, idx) in filteredLines"
            :key="idx"
            class="terminal-row"
            :class="getRowClass(l.line)"
          >
            <span class="row-num mono">{{ idx + 1 }}</span>
            <span v-if="l.ts" class="row-ts mono">{{ formatTs(l.ts) }}</span>
            <span class="row-content mono"><template v-for="(seg, sIdx) in tokenizeLine(l.line)" :key="sIdx"><mark v-if="seg.mark" class="hl-search">{{ seg.text }}</mark><span v-else-if="seg.cls" :class="seg.cls">{{ seg.text }}</span><template v-else>{{ seg.text }}</template></template></span>
          </div>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
const route = useRoute()
const sites = ref([])
const selectedSite = ref('')
const logType = ref('access')
const lines = ref([])
const connected = ref(false)
const paused = ref(false)
const autoScroll = ref(true)
const searchQuery = ref('')
const isFullscreen = ref(false)
const logBox = ref(null)
let eventSource = null
let reconnectTimer = null
let reconnectDelay = 1000
let stopped = false

const filteredLines = computed(() => {
  if (!searchQuery.value) return lines.value
  const q = searchQuery.value.toLowerCase()
  return lines.value.filter(item => (item.line || '').toLowerCase().includes(q))
})

async function fetchSites() {
  try {
    sites.value = await api('/sites') || []
    if (sites.value.length > 0) {
      const qSite = typeof route.query.site === 'string' ? route.query.site : ''
      const matched = qSite && sites.value.find(s => s.id === qSite)
      selectedSite.value = matched ? matched.id : sites.value[0].id
      startTail()
    }
  } catch (err) {
    console.error(t('logs.sites_fetch_error'), err)
  }
}

function switchType(type) {
  if (logType.value === type) return
  logType.value = type
  lines.value = []
  restartTail()
}

function togglePause() {
  paused.value = !paused.value
}

function clearLogs() {
  lines.value = []
}

function toggleFullscreen() {
  isFullscreen.value = !isFullscreen.value
}

function downloadLogs() {
  const content = filteredLines.value.map(l => (l.ts ? `[${l.ts}] ` : '') + l.line).join('\n')
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${selectedSite.value}-${logType.value}-${new Date().toISOString().slice(0, 19)}.log`
  a.click()
  URL.revokeObjectURL(url)
}

function formatTs(ts) {
  if (!ts) return ''
  try {
    const d = new Date(ts)
    if (isNaN(d.getTime())) return ts
    return d.toTimeString().split(' ')[0]
  } catch {
    return ts
  }
}

function startTail() {
  stopTail()
  stopped = false
  if (!selectedSite.value) return

  const url = `/api/v1/sites/${selectedSite.value}/logs/tail?file=${logType.value}`
  eventSource = new EventSource(url)

  eventSource.onopen = () => {
    connected.value = true
    reconnectDelay = 1000
  }

  eventSource.onmessage = (event) => {
    if (paused.value) return
    try {
      const parsed = JSON.parse(event.data)
      lines.value.push(parsed)
      if (lines.value.length > 2000) {
        lines.value.shift()
      }
      if (autoScroll.value) {
        nextTick(() => {
          if (logBox.value) {
            logBox.value.scrollTop = logBox.value.scrollHeight
          }
        })
      }
    } catch {
      lines.value.push({ line: event.data, ts: '' })
    }
  }

  eventSource.onerror = () => {
    connected.value = false
    if (eventSource) {
      eventSource.close()
      eventSource = null
    }
    if (!stopped && selectedSite.value) {
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null
        if (!stopped) startTail()
      }, reconnectDelay)
      reconnectDelay = Math.min(reconnectDelay * 2, 30000)
    }
  }
}

function stopTail() {
  stopped = true
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
  if (eventSource) {
    eventSource.close()
    eventSource = null
    connected.value = false
  }
}

function restartTail() {
  stopTail()
  lines.value = []
  startTail()
}

function handleScroll(e) {
  const el = e.target
  const isNearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40
  if (!isNearBottom && autoScroll.value) {
    autoScroll.value = false
  }
}

function getRowClass(line) {
  if (!line) return ''
  const l = line.toLowerCase()
  if (l.includes('error') || l.includes('fatal') || l.includes(' 500 ') || l.includes(' 502 ') || l.includes(' 503 ')) {
    return 'row-error'
  }
  if (l.includes('warn') || l.includes(' 404 ') || l.includes(' 403 ')) {
    return 'row-warn'
  }
  if (l.includes(' 200 ') || l.includes(' 201 ') || l.includes(' 204 ')) {
    return 'row-success'
  }
  return ''
}

const LOG_TOKEN_RE = /(\[(?:ERROR|WARN|INFO)\]|\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b|\b(?:200|201|204|301|302|304|307|308|400|401|403|404|405|429|500|502|503|504)\b|\b\d{1,3}(?:\.\d{1,3}){3}\b)/g

function classifyToken(tok) {
  if (tok === '[ERROR]') return 'hl-tag-error'
  if (tok === '[WARN]') return 'hl-tag-warn'
  if (tok === '[INFO]') return 'hl-tag-info'
  if (/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$/.test(tok)) return 'hl-method'
  if (/^(200|201|204)$/.test(tok)) return 'hl-status-200'
  if (/^(301|302|304|307|308)$/.test(tok)) return 'hl-status-300'
  if (/^(400|401|403|404|405|429)$/.test(tok)) return 'hl-status-400'
  if (/^(500|502|503|504)$/.test(tok)) return 'hl-status-500'
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(tok)) return 'hl-ip'
  return ''
}

function splitSearch(text, cls, query) {
  if (!query) return [{ text, cls, mark: false }]
  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const re = new RegExp(`(${escaped})`, 'gi')
  const parts = text.split(re)
  return parts.filter(Boolean).map(p => ({
    text: p,
    cls,
    mark: p.toLowerCase() === query.toLowerCase(),
  }))
}

function tokenizeLine(line) {
  if (!line) return []
  const q = searchQuery.value.trim()
  const out = []
  let last = 0
  LOG_TOKEN_RE.lastIndex = 0
  let m
  while ((m = LOG_TOKEN_RE.exec(line)) !== null) {
    if (m.index > last) {
      out.push(...splitSearch(line.slice(last, m.index), '', q))
    }
    const tok = m[0]
    out.push(...splitSearch(tok, classifyToken(tok), q))
    last = m.index + tok.length
  }
  if (last < line.length) {
    out.push(...splitSearch(line.slice(last), '', q))
  }
  return out
}

onMounted(fetchSites)
onUnmounted(stopTail)
</script>

<style scoped>
.logs-header-card {
  margin-bottom: 16px;
  padding: 16px 20px;
}

.logs-title-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--border-color, #e2e8f0);
  padding-bottom: 12px;
}

.stream-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.5px;
  padding: 4px 10px;
  border-radius: 9999px;
  text-transform: uppercase;
}

.stream-badge.live {
  background: var(--ok-soft);
  color: var(--ok);
  border: 1px solid var(--ok-border);
}

.stream-badge.paused {
  background: var(--warn-soft);
  color: var(--warn);
  border: 1px solid var(--warn-border);
}

.pulse-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 6px currentColor;
  animation: pulse 1.8s infinite;
}

@keyframes pulse {
  0% { transform: scale(0.9); opacity: 1; }
  50% { transform: scale(1.3); opacity: 0.5; }
  100% { transform: scale(0.9); opacity: 1; }
}

.logs-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.tool-item {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tool-label {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--muted);
  white-space: nowrap;
  flex-shrink: 0;
  margin: 0;
}

.custom-select {
  height: 30px;
  padding: 0 26px 0 10px;
  font-size: 12.5px;
  font-weight: 500;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background-color: var(--surface);
  color: var(--ink);
  outline: none;
  min-width: 170px;
  width: auto;
}

.pill-tabs {
  display: flex;
  background: var(--surface-subtle);
  padding: 2px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
}

.pill-tab {
  padding: 5px 12px;
  font-size: 12px;
  font-weight: 600;
  border-radius: 6px;
  border: none;
  background: transparent;
  color: var(--text-muted, #64748b);
  cursor: pointer;
  transition: all 0.15s ease;
}

.pill-tab.active {
  background: var(--primary);
  color: var(--primary-fg);
}

.filter-wrapper {
  flex: 1;
  min-width: 220px;
}

.search-input-box {
  position: relative;
  width: 100%;
}

.search-icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  font-size: 12px;
  opacity: 0.6;
}

.search-input {
  width: 100%;
  height: 30px;
  padding: 0 28px 0 30px;
  font-size: 12.5px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  outline: none;
}

.clear-search-btn {
  position: absolute;
  right: 8px;
  top: 50%;
  transform: translateY(-50%);
  border: none;
  background: transparent;
  font-size: 12px;
  color: #94a3b8;
  cursor: pointer;
}

.tool-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}

/* Swiss Obsidian Log Stream Console */
.empty-state {
  text-align: center;
  padding: 48px 20px;
}
.empty-glyph {
  color: var(--muted);
  margin-bottom: 10px;
}
.terminal-card {
  background: #09090b;
  border-radius: var(--radius);
  border: 1px solid var(--border);
  overflow: hidden;
  display: flex;
  flex-direction: column;
  height: calc(100vh - 280px);
  min-height: 520px;
  transition: border-color var(--t-fast) var(--ease-swiss);
}

.terminal-card.fullscreen {
  position: fixed;
  inset: 12px;
  z-index: 2000;
  height: calc(100vh - 24px);
  border-radius: var(--radius);
}

.terminal-topbar {
  background: #111114;
  padding: 9px 14px;
  border-bottom: 1px solid #222227;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.terminal-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 10.5px;
  letter-spacing: 0.08em;
  color: #a1a1aa;
}

.terminal-title {
  font-size: 12px;
  font-weight: 600;
  color: #a1a1aa;
  display: flex;
  align-items: center;
  gap: 6px;
}

.terminal-title .sep { color: #52525b; }
.terminal-title .lines-count { color: #71717a; font-size: 11px; font-weight: normal; }

.icon-btn {
  background: transparent;
  border: 1px solid #27272a;
  color: #a1a1aa;
  border-radius: var(--radius-xs);
  padding: 3px 8px;
  cursor: pointer;
  font-size: 10.5px;
  letter-spacing: 0.06em;
}
.icon-btn:hover { background: #1b1b20; color: #fafafa; border-color: #3f3f46; }

.terminal-body {
  flex: 1;
  padding: 14px 18px;
  overflow-y: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.65;
  background: #09090b;
}

.terminal-row {
  display: flex;
  gap: 12px;
  align-items: baseline;
  padding: 2px 6px;
  border-radius: 4px;
  transition: background 0.1s;
}

.terminal-row:hover {
  background: rgba(255, 255, 255, 0.04);
}

.terminal-row.row-error {
  background: rgba(239, 68, 68, 0.12);
  border-left: 2px solid #ef4444;
}

.terminal-row.row-warn {
  background: rgba(245, 158, 11, 0.08);
  border-left: 2px solid #f59e0b;
}

.row-num {
  color: #334155;
  font-size: 11px;
  min-width: 32px;
  text-align: right;
  user-select: none;
  flex-shrink: 0;
}

.row-ts {
  color: #0ea5e9;
  font-size: 11px;
  opacity: 0.8;
  flex-shrink: 0;
  user-select: none;
}

.row-content {
  color: #e2e8f0;
  white-space: pre-wrap;
  word-break: break-all;
  flex: 1;
}

/* Syntax Highlighting */
:deep(.hl-method) { color: #38bdf8; font-weight: 700; }
:deep(.hl-status-200) { color: #4ade80; font-weight: 700; }
:deep(.hl-status-300) { color: #60a5fa; }
:deep(.hl-status-400) { color: #fb923c; font-weight: 700; }
:deep(.hl-status-500) { color: #f87171; font-weight: 700; }
:deep(.hl-ip) { color: #a78bfa; }
:deep(.hl-tag-error) { background: #ef4444; color: #fff; padding: 1px 4px; border-radius: 4px; font-weight: 700; font-size: 11px; }
:deep(.hl-tag-warn) { background: #f59e0b; color: #fff; padding: 1px 4px; border-radius: 4px; font-weight: 700; font-size: 11px; }
:deep(.hl-tag-info) { background: #0284c7; color: #fff; padding: 1px 4px; border-radius: 4px; font-size: 11px; }
:deep(.hl-search) { background: #facc15; color: #0f172a; padding: 0 2px; border-radius: 2px; font-weight: 700; }

.log-empty {
  text-align: center;
  padding: 120px 20px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.spinner-pulse {
  width: 24px;
  height: 24px;
  border-radius: 50%;
  border: 2px solid #38bdf8;
  border-top-color: transparent;
  animation: spin 1s linear infinite;
}

@keyframes spin {
  to { transform: rotate(360deg); }
}
</style>
