<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1 style="margin: 0">{{ $t('terminal.title') }}</h1>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('terminal.subtitle') }}</p>
        </div>
        <div class="row" style="gap: 10px; align-items: center">
          <span class="badge" :class="enabled ? 'ok' : 'warn'">
            {{ enabled ? $t('m5.flag_enabled') : $t('m5.flag_disabled') }}
          </span>
          <button class="btn" :class="enabled ? 'danger' : 'primary'" :disabled="toggling" @click="toggleTerminal">
            {{ enabled ? $t('m5.disable_feature') : $t('m5.enable_feature') }}
          </button>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="card security-banner">
        <div class="row" style="align-items: center; gap: 16px; flex-wrap: wrap">
          <div style="flex: 1; min-width: 280px">
            <strong>{{ $t('terminal.sandbox_notice_title') }}</strong>
            <p class="muted" style="margin: 4px 0 0; font-size: 13px; text-wrap: pretty; line-height: 1.55">{{ $t('terminal.sandbox_notice_desc') }}</p>
          </div>
          <label class="inline-check" style="white-space: nowrap; flex-shrink: 0">
            <input type="checkbox" :checked="privateNetwork" :disabled="toggling" @change="togglePrivateNet" style="width: auto" />
            <span>PrivateNetwork=yes</span>
          </label>
        </div>
      </div>

      <div v-if="!enabled" class="card empty-box">
        <h2 style="margin-top: 0">{{ $t('terminal.locked_title') }}</h2>
        <p class="muted">{{ $t('terminal.locked_desc') }}</p>
      </div>

      <template v-else>
        <div class="card">
          <div class="row" style="gap: 12px; align-items: center; flex-wrap: wrap; margin-bottom: 12px">
            <select v-model="selectedSite" :disabled="connected || connecting" style="min-width: 240px">
              <option value="" disabled>{{ $t('litehttpd.select_site_placeholder') }}</option>
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }} ({{ s.id }})</option>
            </select>
            <button v-if="!connected" class="btn primary" :disabled="!selectedSite || connecting" @click="connect">
              {{ connecting ? $t('terminal.connecting') : $t('terminal.connect') }}
            </button>
            <button v-else class="btn danger" @click="disconnect">{{ $t('terminal.disconnect') }}</button>
            <div class="spacer"></div>
            <div v-if="sandboxMeta" class="mono muted" style="font-size: 12px">
              PID={{ sandboxMeta.pid }} · {{ sandboxMeta.cgroup_path }} · CapEff={{ sandboxMeta.cap_eff || '0' }} · NNP={{ sandboxMeta.no_new_privs }}
            </div>
          </div>

          <div ref="termEl" class="xterm-host"></div>
        </div>
      </template>

      <div class="card">
        <div class="row" style="align-items: center; margin-bottom: 10px">
          <h2 style="margin: 0">{{ $t('terminal.sessions_title') }}</h2>
          <span class="muted" style="font-size: 12px; margin-left: 10px">{{ $t('terminal.redacted_note') }}</span>
          <div class="spacer"></div>
          <button class="btn btn-sm" @click="loadSessions">{{ $t('common.refresh') }}</button>
        </div>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>{{ $t('terminal.col_site') }}</th>
              <th>{{ $t('terminal.col_user') }}</th>
              <th>{{ $t('terminal.col_cgroup') }}</th>
              <th>{{ $t('terminal.col_bytes') }}</th>
              <th>{{ $t('terminal.col_status') }}</th>
              <th>{{ $t('terminal.col_started') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in sessions" :key="s.id">
              <td class="mono">{{ s.id.slice(0, 12) }}</td>
              <td class="mono">{{ s.site_id }}</td>
              <td>{{ s.username }}</td>
              <td class="mono muted" style="font-size: 12px">{{ s.cgroup_path || s.unit_name || '-' }}</td>
              <td class="mono">{{ s.bytes_in }} / {{ s.bytes_out }}</td>
              <td><span class="badge" :class="s.status === 'active' ? 'ok' : 'warn'">{{ s.status }}</span></td>
              <td class="mono muted">{{ s.started_at }}</td>
            </tr>
            <tr v-if="!sessions.length">
              <td colspan="7" class="muted">{{ $t('terminal.no_sessions') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useTheme } from '../stores/theme'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const theme = useTheme()

function xtermTheme() {
  return theme.isDark
    ? { background: '#09090b', foreground: '#fafafa', cursor: '#34d399', selectionBackground: 'rgba(52, 211, 153, 0.25)' }
    : { background: '#0c0c0f', foreground: '#f4f4f5', cursor: '#10b981', selectionBackground: 'rgba(16, 185, 129, 0.25)' }
}

watch(() => theme.isDark, () => {
  if (term) {
    term.options.theme = xtermTheme()
  }
})
const error = ref('')
const notice = ref('')
const enabled = ref(false)
const privateNetwork = ref(true)
const toggling = ref(false)

const { sites, siteId: selectedSite, init: initSiteContext } = useSiteContext(() => {
  if (connected.value) disconnect()
})
const sessions = ref([])
const connecting = ref(false)
const connected = ref(false)
const sandboxMeta = ref(null)
const termEl = ref(null)

let term = null
let fitAddon = null
let ws = null
let resizeHandler = null
let onDataDisposable = null
let connectSeq = 0
let unmounted = false

async function loadState() {
  try {
    const [flags] = await Promise.all([
      api.get('/features/m5'),
      initSiteContext(),
    ])
    enabled.value = Boolean(flags?.web_terminal)
    privateNetwork.value = flags?.web_terminal_private_network !== false
    await loadSessions()
  } catch (e) {
    error.value = e.message
  }
}

async function loadSessions() {
  try {
    const res = await api.get('/terminal/sessions?limit=30')
    sessions.value = res?.sessions || []
  } catch (e) {
    error.value = e.message
  }
}

async function toggleTerminal() {
  error.value = ''
  notice.value = ''
  toggling.value = true
  try {
    const target = !enabled.value
    if (!target) disconnect()
    const res = await api.put('/features/m5', { web_terminal: target })
    enabled.value = Boolean(res?.web_terminal)
    notice.value = enabled.value ? t('m5.flag_enabled') : t('m5.flag_disabled')
    await loadSessions()
  } catch (e) {
    error.value = e.message
  } finally {
    toggling.value = false
  }
}

async function togglePrivateNet(e) {
  error.value = ''
  toggling.value = true
  try {
    const res = await api.put('/features/m5', { web_terminal_private_network: Boolean(e.target.checked) })
    privateNetwork.value = res?.web_terminal_private_network !== false
  } catch (err) {
    error.value = err.message
  } finally {
    toggling.value = false
  }
}

function teardownTerminal() {
  if (resizeHandler) {
    window.removeEventListener('resize', resizeHandler)
    resizeHandler = null
  }
  if (onDataDisposable) {
    try { onDataDisposable.dispose() } catch { /* ignore */ }
    onDataDisposable = null
  }
  if (ws) {
    const old = ws
    ws = null
    try { old.close() } catch { /* ignore */ }
  }
  if (term) {
    term.dispose()
    term = null
  }
  fitAddon = null
  connected.value = false
}

function disconnect() {
  connectSeq++
  connecting.value = false
  teardownTerminal()
  sandboxMeta.value = null
  loadSessions()
}

async function connect() {
  if (!selectedSite.value || !enabled.value || connecting.value || connected.value) return
  const targetSite = selectedSite.value
  const seq = ++connectSeq
  error.value = ''
  notice.value = ''
  teardownTerminal()
  connecting.value = true

  await nextTick()
  if (unmounted || seq !== connectSeq) return

  term = new Terminal({
    cursorBlink: true,
    fontSize: 13,
    fontFamily: "'JetBrains Mono Variable', 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
    theme: xtermTheme(),
  })
  fitAddon = new FitAddon()
  term.loadAddon(fitAddon)
  if (termEl.value) {
    term.open(termEl.value)
    fitAddon.fit()
  }

  const cols = Math.max(20, Math.min(400, term.cols || 120))
  const rows = Math.max(5, Math.min(120, term.rows || 32))

  try {
    const tk = await api.post(`/sites/${targetSite}/terminal/ticket`, { cols, rows })
    if (unmounted || seq !== connectSeq || selectedSite.value !== targetSite) {
      teardownTerminal()
      return
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsURL = `${proto}//${window.location.host}/api/v1/sites/${encodeURIComponent(targetSite)}/terminal/ws?ticket=${encodeURIComponent(tk.ticket)}`
    const curWs = new WebSocket(wsURL)
    curWs.binaryType = 'arraybuffer'
    ws = curWs

    curWs.onopen = () => {
      if (ws !== curWs || seq !== connectSeq) {
        try { curWs.close() } catch { /* ignore */ }
        return
      }
      connecting.value = false
      connected.value = true
      term?.focus()
      loadSessions()
    }
    curWs.onmessage = (ev) => {
      if (ws !== curWs) return
      if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data)
          if (msg.type === 'meta') {
            sandboxMeta.value = msg
            loadSessions()
          } else if (msg.type === 'exit') {
            term?.writeln(`\r\n[session exited: ${JSON.stringify(msg.payload)}]`)
          }
        } catch {
          // ignore control parse failure
        }
        return
      }
      if (ev.data instanceof ArrayBuffer) {
        term?.write(new Uint8Array(ev.data))
      }
    }
    curWs.onerror = () => {
      if (ws !== curWs) return
      error.value = t('terminal.ws_error')
    }
    curWs.onclose = () => {
      if (ws !== curWs) return
      ws = null
      if (resizeHandler) {
        window.removeEventListener('resize', resizeHandler)
        resizeHandler = null
      }
      if (onDataDisposable) {
        try { onDataDisposable.dispose() } catch { /* ignore */ }
        onDataDisposable = null
      }
      connected.value = false
      connecting.value = false
      loadSessions()
    }

    onDataDisposable = term.onData((data) => {
      if (ws === curWs && curWs.readyState === WebSocket.OPEN) {
        curWs.send(JSON.stringify({ type: 'input', data }))
      }
    })
    resizeHandler = () => {
      if (!fitAddon || !term) return
      fitAddon.fit()
      if (ws === curWs && curWs.readyState === WebSocket.OPEN) {
        curWs.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    }
    window.addEventListener('resize', resizeHandler)
  } catch (e) {
    if (seq === connectSeq) {
      error.value = e.message
      connecting.value = false
      teardownTerminal()
    }
  }
}

onMounted(loadState)
onBeforeUnmount(() => {
  unmounted = true
  connectSeq++
  connecting.value = false
  teardownTerminal()
})
</script>

<style scoped>
.page { display: flex; flex-direction: column; gap: 16px; }
.page-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.security-banner { border-color: var(--warn-border); background: var(--warn-soft); }
.xterm-host { width: 100%; height: 460px; background: #0b1120; border-radius: 8px; padding: 8px; overflow: hidden; }
.empty-box { text-align: center; padding: 36px 20px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
.row { display: flex; align-items: center; }
.spacer { flex: 1; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
