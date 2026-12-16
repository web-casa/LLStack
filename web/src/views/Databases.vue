<template>
  <Layout>
    <div class="page">
      <h1>{{ $t('menu.databases') }}</h1>
      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Multi-Engine Status Strip -->
      <div class="card" v-if="engines.length">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
          <h2 style="margin: 0">{{ $t('databases.engine_matrix') }}</h2>
          <small class="muted">{{ $t('databases.engine_matrix_hint') }}</small>
        </div>
        <div class="engine-grid">
          <div v-for="e in engines" :key="e.id" class="engine-pill">
            <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px">
              <strong>{{ e.name }}</strong>
              <span class="badge" :class="e.reachable ? 'ok' : (e.installed ? 'warn' : '')">
                {{ e.reachable ? $t('databases.engine_reachable') : (e.installed ? $t('databases.engine_installed') : $t('databases.engine_available')) }}
              </span>
            </div>
            <div class="muted text-sm" style="margin-top: 4px">
              {{ $t('databases.recommended_ver') }}: <span class="mono">{{ e.recommended_version }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Site + Engine + Create DB / User -->
      <div class="card">
        <div class="row">
          <div style="flex: 1; min-width: 180px">
            <label>{{ $t('databases.site') }}</label>
            <select v-model="siteId" @change="loadAll">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <div style="flex: 0.9; min-width: 150px">
            <label>{{ $t('databases.engine') }}</label>
            <select v-model="selectedEngine">
              <option value="mariadb">MariaDB (12.3 LTS)</option>
              <option value="mysql">MySQL (8.4 / 9.7 / 26.10)</option>
              <option value="percona">Percona Server (8.4 / 9.7)</option>
              <option value="postgresql">PostgreSQL (16–19)</option>
            </select>
          </div>
          <div style="flex: 1; min-width: 160px">
            <label>{{ $t('databases.new_db_name') }}</label>
            <input v-model="newDb" :placeholder="$t('databases.placeholder_db')" />
          </div>
          <button class="btn primary" style="margin-top: 18px" @click="createDb">+ {{ $t('databases.add_db') }}</button>
          <div style="flex: 1; min-width: 160px">
            <label>{{ $t('databases.new_user') }}</label>
            <input v-model="newUser" :placeholder="$t('databases.placeholder_user')" />
          </div>
          <button class="btn primary" style="margin-top: 18px" @click="createUser">+ {{ $t('databases.add_user') }}</button>
        </div>
      </div>

      <!-- Databases List -->
      <div class="card">
        <h2>{{ $t('menu.databases') }}</h2>
        <table>
          <thead>
            <tr>
              <th>{{ $t('databases.name') }}</th>
              <th>{{ $t('databases.engine') }}</th>
              <th>{{ $t('databases.charset') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in dbs" :key="d.name">
              <td class="mono">{{ d.name }}</td>
              <td><span class="badge">{{ d.engine || 'mariadb' }}</span></td>
              <td>{{ d.charset }}</td>
              <td style="display: flex; gap: 6px; justify-content: flex-end; flex-wrap: wrap">
                <button class="btn btn-sm" @click="exportDb(d)">{{ $t('databases.export_btn') }}</button>
                <button class="btn btn-sm" @click="triggerImportDb(d)">{{ $t('databases.import_btn') }}</button>
                <button class="btn btn-sm" @click="selectForQuery(d)">{{ $t('databases.query_btn') }}</button>
                <button class="btn btn-sm" @click="openAdminer(d)">{{ $t('databases.open_adminer') }}</button>
                <button class="btn btn-sm danger" @click="dropDb(d)">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!dbs.length"><td colspan="4" class="muted">{{ $t('databases.no_db') }}</td></tr>
          </tbody>
        </table>
      </div>

      <!-- Database Users List -->
      <div class="card">
        <h2>{{ $t('databases.user') }}</h2>
        <table>
          <thead>
            <tr>
              <th>{{ $t('databases.user') }}</th>
              <th>{{ $t('databases.engine') }}</th>
              <th>{{ $t('databases.host') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in users" :key="u.username">
              <td class="mono">{{ u.username }}</td>
              <td><span class="badge">{{ u.engine || 'mariadb' }}</span></td>
              <td>{{ u.host }}</td>
              <td style="display: flex; gap: 6px; justify-content: flex-end; flex-wrap: wrap">
                <button class="btn btn-sm" @click="grant(u)">{{ $t('databases.grant') }}</button>
                <button class="btn btn-sm" @click="resetPw(u)">{{ $t('databases.password') }}</button>
                <button class="btn btn-sm danger" @click="dropUser(u)">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!users.length"><td colspan="4" class="muted">{{ $t('databases.no_users') }}</td></tr>
          </tbody>
        </table>
      </div>

      <input ref="importFileInput" type="file" accept=".sql,.gz" style="display: none" @change="onImportFileSelected" />

      <!-- Read-Only SQL Console -->
      <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
          <h2 style="margin: 0">{{ $t('databases.sql_console_title') }}</h2>
          <span class="badge ok">{{ $t('databases.sql_readonly_badge') }}</span>
        </div>
        <p class="muted text-sm" style="margin-top: 0">{{ $t('databases.sql_console_desc') }}</p>
        <div class="row" style="margin-bottom: 10px; align-items: flex-end">
          <div style="flex: 1; min-width: 200px">
            <label>{{ $t('databases.sql_target_db') }}</label>
            <select v-model="sqlDbName">
              <option value="" disabled>{{ $t('databases.sql_select_db') }}</option>
              <option v-for="d in dbs" :key="d.name" :value="d.name">{{ d.name }} ({{ d.engine || 'mariadb' }})</option>
            </select>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap">
            <button type="button" class="btn btn-sm" @click="sqlQuery = 'SELECT 1 AS ok'">SELECT 1</button>
            <button type="button" class="btn btn-sm" @click="sqlQuery = 'SHOW TABLES'">SHOW TABLES</button>
            <button type="button" class="btn btn-sm" @click="sqlQuery = `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`">PG Tables</button>
          </div>
        </div>
        <textarea
          v-model="sqlQuery"
          rows="3"
          class="mono"
          style="width: 100%; box-sizing: border-box"
          :placeholder="$t('databases.sql_placeholder')"
        ></textarea>
        <div style="display: flex; justify-content: flex-end; margin-top: 8px">
          <button class="btn primary" @click="runReadOnlySQL" :disabled="sqlRunning || !sqlDbName">
            {{ sqlRunning ? $t('common.loading') : '▶ ' + $t('databases.sql_run') }}
          </button>
        </div>

        <div v-if="sqlError" class="alert error" style="margin-top: 10px">{{ sqlError }}</div>
        <div v-if="sqlResult" style="margin-top: 12px">
          <div style="display: flex; gap: 10px; align-items: center; margin-bottom: 8px">
            <span class="badge">{{ sqlResult.engine }}</span>
            <span class="muted text-sm">{{ $t('databases.sql_meta', { rows: sqlResult.row_count, ms: sqlResult.duration_ms }) }}</span>
            <span v-if="sqlResult.truncated" class="badge warn">{{ $t('databases.sql_truncated') }}</span>
          </div>
          <div style="overflow-x: auto">
            <table>
              <thead>
                <tr>
                  <th v-for="(col, cIdx) in sqlResult.columns" :key="cIdx" class="mono">{{ col }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(row, idx) in sqlResult.rows" :key="idx">
                  <td v-for="(val, cIdx) in row" :key="cIdx" class="mono">{{ val === null ? 'NULL' : String(val) }}</td>
                </tr>
                <tr v-if="!sqlResult.rows || !sqlResult.rows.length">
                  <td :colspan="Math.max(1, (sqlResult.columns || []).length)" class="muted">{{ $t('databases.sql_no_rows') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Per-User Valkey / Redis Isolation -->
      <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
          <h2 style="margin: 0">{{ $t('databases.redis_title') }}</h2>
          <span class="badge" :class="redisState?.active ? 'ok' : (redisState?.enabled ? 'warn' : '')">
            {{ redisState?.active ? $t('databases.redis_active') : (redisState?.enabled ? $t('databases.redis_enabled') : $t('databases.redis_disabled')) }}
          </span>
        </div>
        <p class="muted text-sm" style="margin-top: 0">{{ $t('databases.redis_desc') }}</p>

        <div v-if="redisLoadError" class="alert error" style="margin-bottom: 10px">{{ redisLoadError }}</div>
        <div v-if="redisState" class="row" style="align-items: flex-end">
          <div style="flex: 0.7; min-width: 140px">
            <label>{{ $t('databases.redis_max_memory') }}</label>
            <input v-model.number="redisMemoryMB" type="number" min="16" max="16384" />
          </div>
          <div style="flex: 1.5; min-width: 240px" v-if="redisState.enabled">
            <label>{{ $t('databases.redis_socket') }}</label>
            <input :value="redisState.socket_path || ''" readonly class="mono" />
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap">
            <button class="btn primary" @click="enableRedis(false)" :disabled="redisBusy">
              {{ redisState.enabled ? $t('databases.redis_update') : $t('databases.redis_enable') }}
            </button>
            <button v-if="redisState.enabled" class="btn" @click="enableRedis(true)" :disabled="redisBusy">
              {{ $t('databases.redis_rotate_pw') }}
            </button>
            <button v-if="redisState.enabled" class="btn" @click="loadRedis(true)" :disabled="redisBusy">
              PING
            </button>
            <button v-if="redisState.enabled" class="btn danger" @click="disableRedis" :disabled="redisBusy">
              {{ $t('databases.redis_disable') }}
            </button>
          </div>
        </div>

        <div v-if="redisState?.enabled" class="muted text-sm mono" style="margin-top: 10px; display: flex; gap: 14px; flex-wrap: wrap">
          <span>backend={{ redisState.backend }}</span>
          <span v-if="redisState.slice_name">slice={{ redisState.slice_name }}</span>
          <span v-if="redisState.service_name">unit={{ redisState.service_name }}</span>
          <span v-if="redisState.pong">PING=PONG ({{ redisState.latency_ms }}ms)</span>
          <span v-else-if="redisState.ping_error" style="color: #ef4444">{{ redisState.ping_error }}</span>
        </div>
        <div v-if="redisPasswordOnce" class="alert ok mono" style="margin-top: 10px">
          {{ $t('databases.redis_password_once', { password: redisPasswordOnce }) }}
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useI18n } from 'vue-i18n'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const { sites, siteId, init: initSiteContext } = useSiteContext(() => loadAll())
const engines = ref([])
const selectedEngine = ref('mariadb')
const dbs = ref([])
const users = ref([])
const newDb = ref('')
const newUser = ref('')
const error = ref('')
const notice = ref('')
const importFileInput = ref(null)
const importTargetDb = ref('')

// Read-only SQL console state
const sqlDbName = ref('')
const sqlQuery = ref('SELECT 1 AS ok')
const sqlRunning = ref(false)
const sqlError = ref('')
const sqlResult = ref(null)

// Per-user Valkey/Redis state
const redisState = ref(null)
const redisLoadError = ref('')
const redisMemoryMB = ref(128)
const redisBusy = ref(false)
const redisPasswordOnce = ref('')

let siteReqSeq = 0
let lastLoadedSiteId = ''

async function loadEngines() {
  try {
    engines.value = await api('/databases/engines') || []
  } catch {
    engines.value = []
  }
}

async function loadRedis(ping = false) {
  if (!siteId.value) return
  const targetSite = siteId.value
  const reqId = siteReqSeq
  redisLoadError.value = ''
  try {
    const out = await api(`/sites/${targetSite}/redis${ping ? '?ping=1' : ''}`)
    if (reqId !== siteReqSeq || targetSite !== siteId.value) return
    redisState.value = out
    if (out?.max_memory_mb) {
      redisMemoryMB.value = out.max_memory_mb
    }
  } catch (e) {
    if (reqId === siteReqSeq) {
      redisLoadError.value = t('databases.redis_load_error', { error: e?.message || String(e) })
      redisState.value = null
    }
  }
}

async function loadAll() {
  if (!siteId.value) return
  const targetSite = siteId.value
  const siteChanged = targetSite !== lastLoadedSiteId
  lastLoadedSiteId = targetSite
  const reqId = ++siteReqSeq
  error.value = ''
  sqlError.value = ''
  if (siteChanged) {
    dbs.value = []
    users.value = []
    sqlDbName.value = ''
    sqlResult.value = null
    redisState.value = null
    redisLoadError.value = ''
    redisPasswordOnce.value = ''
  }

  const [dbRes, userRes] = await Promise.allSettled([
    api(`/sites/${targetSite}/databases`),
    api(`/sites/${targetSite}/db-users`),
  ])
  if (reqId !== siteReqSeq) return

  if (dbRes.status === 'fulfilled') {
    dbs.value = dbRes.value || []
  } else {
    error.value = dbRes.reason?.message || String(dbRes.reason)
    dbs.value = []
  }
  if (userRes.status === 'fulfilled') {
    users.value = userRes.value || []
  } else {
    users.value = []
  }
  // Preserve selected target DB when refreshing the same site if it still exists.
  const stillExists = !siteChanged && dbs.value.some(d => d.name === sqlDbName.value)
  if (!stillExists) {
    sqlDbName.value = dbs.value.length ? dbs.value[0].name : ''
  }
  await loadRedis(false)
}

async function createDb() {
  if (!newDb.value) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/databases`, {
      method: 'POST',
      body: { name: newDb.value, engine: selectedEngine.value },
    })
    newDb.value = ''
    await loadAll()
  } catch (e) {
    error.value = e.message
  }
}

async function dropDb(d) {
  if (!confirm(t('databases.delete_db_confirm', { name: d.name }))) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/databases/${d.name}`, { method: 'DELETE' })
    await loadAll()
  } catch (e) {
    error.value = e.message
  }
}

async function createUser() {
  if (!newUser.value) return
  error.value = ''
  try {
    const out = await api(`/sites/${siteId.value}/db-users`, {
      method: 'POST',
      body: { username: newUser.value, password: '', engine: selectedEngine.value },
    })
    notice.value = t('databases.user_created_notice', { password: out.password })
    newUser.value = ''
    await loadAll()
  } catch (e) {
    error.value = e.message
  }
}

async function dropUser(u) {
  if (!confirm(t('databases.delete_user_confirm', { name: u.username }))) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/db-users/${u.username}`, { method: 'DELETE' })
    await loadAll()
  } catch (e) {
    error.value = e.message
  }
}

async function grant(u) {
  const sameEngineDbs = dbs.value.filter(d => (d.engine || 'mariadb') === (u.engine || 'mariadb'))
  const db = prompt(t('databases.grant_prompt'), sameEngineDbs[0]?.name || dbs.value[0]?.name)
  if (!db) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/db-grant`, {
      method: 'POST',
      body: { username: u.username, database: db },
    })
    notice.value = t('databases.grant_success')
  } catch (e) {
    error.value = e.message
  }
}

function selectForQuery(d) {
  sqlDbName.value = d.name
  sqlError.value = ''
}

async function runReadOnlySQL() {
  if (!siteId.value || !sqlDbName.value || !sqlQuery.value.trim()) return
  const reqId = siteReqSeq
  const targetSite = siteId.value
  const targetDb = sqlDbName.value
  sqlRunning.value = true
  sqlError.value = ''
  sqlResult.value = null
  try {
    const out = await api(`/sites/${targetSite}/databases/${encodeURIComponent(targetDb)}/query`, {
      method: 'POST',
      body: { query: sqlQuery.value },
    })
    if (reqId !== siteReqSeq || targetSite !== siteId.value || targetDb !== sqlDbName.value) return
    sqlResult.value = out
  } catch (e) {
    if (reqId !== siteReqSeq || targetSite !== siteId.value) return
    sqlError.value = e.message
  } finally {
    if (reqId === siteReqSeq) {
      sqlRunning.value = false
    }
  }
}

async function enableRedis(rotatePassword) {
  if (!siteId.value) return
  redisBusy.value = true
  error.value = ''
  redisPasswordOnce.value = ''
  try {
    const out = await api(`/sites/${siteId.value}/redis`, {
      method: 'POST',
      body: { max_memory_mb: Number(redisMemoryMB.value) || 128, rotate_password: !!rotatePassword },
    })
    const { password, ...safeState } = out || {}
    redisState.value = safeState
    if (password) {
      redisPasswordOnce.value = password
    }
    notice.value = t('databases.redis_saved')
  } catch (e) {
    error.value = e.message
  } finally {
    redisBusy.value = false
  }
}

async function disableRedis() {
  if (!siteId.value || !confirm(t('databases.redis_disable_confirm'))) return
  redisBusy.value = true
  error.value = ''
  redisPasswordOnce.value = ''
  try {
    await api(`/sites/${siteId.value}/redis`, { method: 'DELETE' })
    notice.value = t('databases.redis_disabled_notice')
    await loadRedis(false)
  } catch (e) {
    error.value = e.message
  } finally {
    redisBusy.value = false
  }
}

async function openAdminer(d) {
  try {
    const out = await api('/adminer/open', {
      method: 'POST',
      body: { site_id: siteId.value, database_id: d.id },
    })
    notice.value = t('databases.adminer_token_notice', { token: out.token })
  } catch (e) {
    error.value = e.message
  }
}

async function resetPw(u) {
  try {
    const out = await api(`/sites/${siteId.value}/db-users/${u.username}/password`, {
      method: 'POST',
      body: { password: '' },
    })
    notice.value = t('databases.new_password_notice', { password: out.password })
  } catch (e) {
    error.value = e.message
  }
}

function exportDb(d) {
  if (!siteId.value) return
  window.open(`/api/v1/sites/${siteId.value}/databases/${encodeURIComponent(d.name)}/export`, '_blank')
}

function triggerImportDb(d) {
  importTargetDb.value = d.name
  importFileInput.value?.click()
}

async function onImportFileSelected(e) {
  const file = e.target.files?.[0]
  e.target.value = ''
  if (!file || !siteId.value || !importTargetDb.value) return
  error.value = ''
  notice.value = ''
  try {
    const csrf = document.cookie.match(/(?:^|;\s*)llstack_csrf=([^;]+)/)?.[1] || ''
    const resp = await fetch(`/api/v1/sites/${siteId.value}/databases/${encodeURIComponent(importTargetDb.value)}/import`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': decodeURIComponent(csrf) },
      body: file,
    })
    const out = await resp.json().catch(() => ({}))
    if (!resp.ok) throw new Error(out.error || `HTTP ${resp.status}`)
    notice.value = t('databases.import_ok', { db: importTargetDb.value })
  } catch (err) {
    error.value = err.message
  }
}

onMounted(async () => {
  await loadEngines()
  await initSiteContext()
})
</script>

<style scoped>
.engine-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px;
}
.engine-pill {
  border: 1px solid var(--border, #e2e8f0);
  border-radius: 8px;
  padding: 10px 12px;
  background: var(--bg-body, #f8fafc);
}
</style>
