<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('mcp_hub.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('mcp_hub.subtitle') }}</p>
        </div>
        <div class="row" style="gap: 8px">
          <a href="/api/v1/mcp/skill.tar.gz" class="btn primary" download="llstack-skill.tar.gz">
            ↓ {{ $t('mcp_hub.download_skill_btn') }}
          </a>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Server Controls -->
      <div class="card" v-if="status">
        <div class="row" style="justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap">
          <div>
            <h2 style="margin: 0">{{ $t('mcp_hub.server_state_title') }}</h2>
            <p class="muted text-sm mono" style="margin: 4px 0 0">
              {{ status.endpoint }} · MCP {{ status.protocol_version }}
            </p>
          </div>
          <div class="row" style="gap: 16px; align-items: center; flex-wrap: wrap">
            <label class="inline-check">
              <input type="checkbox" v-model="enabled" @change="saveConfig" :disabled="busy" />
              <strong>{{ $t('mcp_hub.enable_mcp') }}</strong>
            </label>
            <label class="inline-check">
              <input type="checkbox" v-model="allowWrite" @change="saveConfig" :disabled="busy || !enabled" />
              <span>{{ $t('mcp_hub.allow_write') }}</span>
            </label>
          </div>
        </div>
      </div>

      <!-- Quick Scoped MCP Token Minting -->
      <div class="card">
        <h2>{{ $t('mcp_hub.pat_title') }}</h2>
        <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('mcp_hub.pat_desc') }}</p>
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <input v-model="patName" type="text" placeholder="claude-code-ops" style="flex: 1; min-width: 160px" />
          <select v-model="patScope" style="width: 220px">
            <option value="mcp:read">mcp:read (Read-only)</option>
            <option value="mcp:read,mcp:write">mcp:read,mcp:write (Propose-Confirm)</option>
          </select>
          <button type="button" class="btn primary" :disabled="busy" @click="mintToken">+ {{ $t('mcp_hub.mint_btn') }}</button>
        </div>
        <div v-if="mintedToken" class="alert warn mono" style="margin-top: 12px; word-break: break-all">
          {{ $t('settings.new_token_warning') }} {{ mintedToken }}
        </div>
      </div>

      <!-- Client Integration Snippets (Claude Code / Codex / Cursor) -->
      <div class="card" v-if="status?.snippets">
        <h2>{{ $t('mcp_hub.snippets_title') }}</h2>
        <div class="snippet-grid">
          <div class="snippet-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 6px">
              <strong>Claude Code CLI</strong>
              <button type="button" class="btn btn-sm" @click="copyText(status.snippets.claude_code)">{{ $t('mcp_hub.copy_btn') }}</button>
            </div>
            <pre class="mono code-block">{{ status.snippets.claude_code }}</pre>
          </div>

          <div class="snippet-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 6px">
              <strong>Codex (~/.codex/config.toml)</strong>
              <button type="button" class="btn btn-sm" @click="copyText(status.snippets.codex_toml)">{{ $t('mcp_hub.copy_btn') }}</button>
            </div>
            <pre class="mono code-block">{{ status.snippets.codex_toml }}</pre>
          </div>

          <div class="snippet-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 6px">
              <strong>Cursor / MCP JSON</strong>
              <button type="button" class="btn btn-sm" @click="copyText(status.snippets.cursor_json)">{{ $t('mcp_hub.copy_btn') }}</button>
            </div>
            <pre class="mono code-block">{{ status.snippets.cursor_json }}</pre>
          </div>
        </div>
      </div>

      <!-- Recent Two-Phase Propose-then-Confirm Ledger -->
      <div class="card">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 10px">
          <h2 style="margin: 0">{{ $t('mcp_hub.proposals_title') }}</h2>
          <button type="button" class="btn btn-sm" @click="loadAll">{{ $t('common.refresh') }}</button>
        </div>
        <table>
          <thead><tr><th>Token</th><th>Tool</th><th>Summary</th><th>State</th><th>Created</th></tr></thead>
          <tbody>
            <tr v-for="p in proposals" :key="p.token">
              <td class="mono text-sm">{{ String(p.token).slice(0, 14) }}…</td>
              <td class="mono text-sm"><strong>{{ p.tool }}</strong></td>
              <td class="text-sm">{{ p.summary }}</td>
              <td><span class="badge" :class="p.state === 'executed' ? 'ok' : (p.state === 'pending' ? 'warn' : 'err')">{{ p.state }}</span></td>
              <td class="mono text-sm muted">{{ (p.created_at || '').slice(0, 19).replace('T', ' ') }}</td>
            </tr>
            <tr v-if="!proposals.length"><td colspan="5" class="muted">{{ $t('mcp_hub.no_proposals') }}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const status = ref(null)
const enabled = ref(false)
const allowWrite = ref(false)
const proposals = ref([])
const patName = ref('claude-code-mcp')
const patScope = ref('mcp:read')
const mintedToken = ref('')
const busy = ref(false)
const error = ref('')
const notice = ref('')

async function loadAll() {
  try {
    const [st, props] = await Promise.all([
      api('/mcp/status'),
      api('/mcp/proposals').catch(() => []),
    ])
    status.value = st
    enabled.value = Boolean(st?.enabled)
    allowWrite.value = Boolean(st?.allow_write)
    proposals.value = Array.isArray(props) ? props : []
  } catch (e) {
    error.value = e.message
  }
}

async function saveConfig() {
  const prevEnabled = status.value ? Boolean(status.value.enabled) : !enabled.value
  const prevAllowWrite = status.value ? Boolean(status.value.allow_write) : !allowWrite.value
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const res = await api('/mcp/config', { method: 'PUT', body: { enabled: enabled.value, allow_write: allowWrite.value } })
    enabled.value = Boolean(res?.enabled)
    allowWrite.value = Boolean(res?.allow_write)
    notice.value = t('mcp_hub.config_saved')
    await loadAll()
  } catch (e) {
    enabled.value = prevEnabled
    allowWrite.value = prevAllowWrite
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function mintToken() {
  busy.value = true
  error.value = ''
  notice.value = ''
  mintedToken.value = ''
  try {
    const res = await api('/auth/pat', { method: 'POST', body: { name: patName.value.trim() || 'mcp-token', scopes: patScope.value } })
    mintedToken.value = res?.token || ''
    notice.value = t('mcp_hub.pat_minted')
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function copyText(txt) {
  try {
    await navigator.clipboard.writeText(txt)
    notice.value = t('mcp_hub.copied')
  } catch {
    // ignore
  }
}

onMounted(loadAll)
</script>

<style scoped>
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
.snippet-grid { display: grid; grid-template-columns: 1fr; gap: 12px; }
.snippet-box { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 12px; background: var(--surface-2); }
.code-block { margin: 0; font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
</style>
