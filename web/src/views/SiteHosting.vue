<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('hosting.title') }} <span class="mono muted text-sm">{{ siteId }}</span></h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('hosting.subtitle') }}</p>
        </div>
        <div class="row" style="gap: 8px">
          <router-link :to="'/sites/' + siteId + '/dashboard'" class="btn">← {{ $t('sites.dashboard') }}</router-link>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="h-tabs">
        <button type="button" class="tab-btn" :class="{ active: tab === 'domains' }" @click="tab = 'domains'">{{ $t('hosting.tab_domains') }}</button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'redirects' }" @click="tab = 'redirects'">{{ $t('hosting.tab_redirects') }}</button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'access' }" @click="tab = 'access'">{{ $t('hosting.tab_access') }}</button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'proxy' }" @click="tab = 'proxy'">{{ $t('hosting.tab_proxy') }}</button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'php' }" @click="openPhpTab">{{ $t('hosting.tab_php') }}</button>
      </div>

      <!-- Tab 1: Domains, Governance & Clone -->
      <template v-if="tab === 'domains'">
        <div class="card">
          <h2>{{ $t('hosting.domains_title') }}</h2>
          <div class="row" style="gap: 8px; margin-bottom: 14px">
            <input v-model="newAlias" type="text" placeholder="www.example.com" style="flex: 1" />
            <button type="button" class="btn primary" :disabled="busy || !newAlias" @click="addDomain">+ {{ $t('hosting.add_alias') }}</button>
          </div>
          <table>
            <thead>
              <tr><th>{{ $t('sites.domain') }}</th><th>{{ $t('hosting.kind') }}</th><th></th></tr>
            </thead>
            <tbody>
              <tr v-for="d in domains" :key="d.ID || d.id">
                <td class="mono"><strong>{{ d.Domain || d.domain }}</strong></td>
                <td><span class="badge" :class="(d.Kind || d.kind) === 'main' ? 'ok' : ''">{{ d.Kind || d.kind }}</span></td>
                <td style="text-align: right">
                  <div style="display: inline-flex; gap: 6px; justify-content: flex-end">
                    <button v-if="(d.Kind || d.kind) !== 'main'" type="button" class="btn btn-sm" @click="setPrimary(d.ID || d.id)">{{ $t('hosting.make_primary') }}</button>
                    <button v-if="(d.Kind || d.kind) !== 'main'" type="button" class="btn btn-sm danger" @click="removeDomain(d.ID || d.id)">{{ $t('common.delete') }}</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px">
            <h2 style="margin: 0">{{ $t('hosting.governance_title') }}</h2>
            <span class="badge" :class="hosting.status === 'active' ? 'ok' : 'warn'">{{ hosting.status }}</span>
          </div>
          <div class="form-grid">
            <div>
              <label>{{ $t('hosting.doc_root_label') }}</label>
              <input v-model="hosting.doc_root_rel" type="text" class="mono" placeholder="public" />
              <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('hosting.doc_root_help') }}</p>
            </div>
            <div style="display: flex; flex-direction: column; gap: 10px; justify-content: center">
              <label class="inline-check"><input type="checkbox" v-model="hosting.maintenance_mode" /> {{ $t('hosting.maintenance_label') }}</label>
              <label class="inline-check"><input type="checkbox" v-model="hosting.force_https" /> {{ $t('hosting.force_https_label') }}</label>
            </div>
          </div>
          <div class="row" style="gap: 8px; margin-top: 14px; flex-wrap: wrap">
            <button type="button" class="btn primary" :disabled="busy" @click="saveHosting">{{ $t('common.save') }}</button>
            <button v-if="hosting.status === 'active'" type="button" class="btn danger" :disabled="busy" @click="toggleSuspend(true)">{{ $t('hosting.suspend_btn') }}</button>
            <button v-else type="button" class="btn" :disabled="busy" @click="toggleSuspend(false)">{{ $t('hosting.resume_btn') }}</button>
          </div>
        </div>

        <div class="card">
          <h2>{{ $t('hosting.clone_title') }}</h2>
          <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('hosting.clone_desc') }}</p>
          <div class="row" style="gap: 8px">
            <input v-model="cloneDomain" type="text" placeholder="staging.example.com" style="flex: 1" />
            <button type="button" class="btn primary" :disabled="busy || !cloneDomain" @click="cloneSite">{{ $t('hosting.clone_btn') }}</button>
          </div>
        </div>
      </template>

      <!-- Tab 2: Redirects & Custom Error Pages -->
      <template v-if="tab === 'redirects'">
        <div class="card">
          <h2>{{ $t('hosting.redirects_title') }}</h2>
          <div class="row" style="gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
            <input v-model="redirForm.source_path" type="text" class="mono" placeholder="/old-path" style="flex: 1; min-width: 140px" />
            <input v-model="redirForm.target_url" type="text" class="mono" placeholder="https://example.com/new" style="flex: 2; min-width: 200px" />
            <select v-model.number="redirForm.status_code" style="width: 110px">
              <option :value="301">301</option>
              <option :value="302">302</option>
            </select>
            <button type="button" class="btn primary" :disabled="busy" @click="addRedirect">+ {{ $t('hosting.add_rule') }}</button>
          </div>
          <table>
            <thead><tr><th>{{ $t('hosting.source_path') }}</th><th>{{ $t('hosting.target_url') }}</th><th>HTTP</th><th></th></tr></thead>
            <tbody>
              <tr v-for="r in redirects" :key="r.id">
                <td class="mono">{{ r.source_path }}</td>
                <td class="mono">{{ r.target_url }}</td>
                <td><span class="badge">{{ r.status_code }}</span></td>
                <td style="text-align: right"><button type="button" class="btn btn-sm danger" @click="deleteRedirect(r.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!redirects.length"><td colspan="4" class="muted">{{ $t('hosting.empty') }}</td></tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <h2>{{ $t('hosting.error_pages_title') }}</h2>
          <div class="form-grid" style="margin-bottom: 12px">
            <div v-for="code in ERROR_CODES" :key="code">
              <label class="mono">HTTP {{ code }}</label>
              <input v-model="errorPagesMap[code]" type="text" class="mono" :placeholder="'/' + code + '.html'" />
            </div>
          </div>
          <button type="button" class="btn primary" :disabled="busy" @click="saveErrorPages">{{ $t('common.save') }}</button>
        </div>
      </template>

      <!-- Tab 3: Directory Privacy & IP Rules -->
      <template v-if="tab === 'access'">
        <div class="card">
          <h2>{{ $t('hosting.dir_auth_title') }}</h2>
          <div class="row" style="gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
            <input v-model="dirForm.path_prefix" type="text" class="mono" placeholder="/admin" style="width: 140px" />
            <input v-model="dirForm.username" type="text" class="mono" placeholder="username" style="width: 140px" />
            <input v-model="dirForm.password" type="password" placeholder="Password (8+ chars)" style="flex: 1; min-width: 150px" />
            <button type="button" class="btn primary" :disabled="busy" @click="addDirAuth">+ {{ $t('hosting.add_rule') }}</button>
          </div>
          <table>
            <thead><tr><th>{{ $t('hosting.path_prefix') }}</th><th>{{ $t('hosting.username') }}</th><th>{{ $t('hosting.realm') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="a in dirAuth" :key="a.id">
                <td class="mono">{{ a.path_prefix }}</td>
                <td class="mono">{{ a.username }}</td>
                <td>{{ a.realm }}</td>
                <td style="text-align: right"><button type="button" class="btn btn-sm danger" @click="deleteDirAuth(a.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!dirAuth.length"><td colspan="4" class="muted">{{ $t('hosting.empty') }}</td></tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <h2>{{ $t('hosting.ip_rules_title') }}</h2>
          <div class="row" style="gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
            <select v-model="ipForm.mode" style="width: 120px">
              <option value="deny">Deny</option>
              <option value="allow">Allow</option>
            </select>
            <input v-model="ipForm.cidr" type="text" class="mono" placeholder="203.0.113.0/24" style="flex: 1" />
            <input v-model="ipForm.note" type="text" placeholder="Note" style="flex: 1" />
            <button type="button" class="btn primary" :disabled="busy" @click="addIPRule">+ {{ $t('hosting.add_rule') }}</button>
          </div>
          <table>
            <thead><tr><th>Mode</th><th>CIDR</th><th>Note</th><th></th></tr></thead>
            <tbody>
              <tr v-for="r in ipRules" :key="r.id">
                <td><span class="badge" :class="r.mode === 'allow' ? 'ok' : 'err'">{{ r.mode }}</span></td>
                <td class="mono">{{ r.cidr }}</td>
                <td class="muted">{{ r.note || '—' }}</td>
                <td style="text-align: right"><button type="button" class="btn btn-sm danger" @click="deleteIPRule(r.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!ipRules.length"><td colspan="4" class="muted">{{ $t('hosting.empty') }}</td></tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- Tab 4: Generic Loopback Reverse Proxy -->
      <template v-if="tab === 'proxy'">
        <div class="card">
          <h2>{{ $t('hosting.proxy_title') }}</h2>
          <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('hosting.proxy_desc') }}</p>
          <div class="row" style="gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
            <input v-model="proxyForm.name" type="text" class="mono" placeholder="api_app" style="width: 130px" />
            <input v-model="proxyForm.path_prefix" type="text" class="mono" placeholder="/api" style="width: 130px" />
            <input v-model="proxyForm.upstream_addr" type="text" class="mono" placeholder="127.0.0.1:4000" style="flex: 1; min-width: 160px" />
            <label class="inline-check"><input type="checkbox" v-model="proxyForm.websocket" /> WebSocket</label>
            <button type="button" class="btn primary" :disabled="busy" @click="addProxy">+ {{ $t('hosting.add_rule') }}</button>
          </div>
          <table>
            <thead><tr><th>Name</th><th>Path</th><th>Upstream</th><th>WS</th><th></th></tr></thead>
            <tbody>
              <tr v-for="p in proxies" :key="p.id">
                <td class="mono"><strong>{{ p.name }}</strong></td>
                <td class="mono">{{ p.path_prefix }}</td>
                <td class="mono">{{ p.upstream_addr }}</td>
                <td><span class="badge" :class="p.websocket ? 'ok' : ''">{{ p.websocket ? 'ON' : 'OFF' }}</span></td>
                <td style="text-align: right"><button type="button" class="btn btn-sm danger" @click="deleteProxy(p.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!proxies.length"><td colspan="5" class="muted">{{ $t('hosting.empty') }}</td></tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- Tab 5: MultiPHP INI & Extensions -->
      <template v-if="tab === 'php'">
        <div class="card">
          <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 8px; flex-wrap: wrap">
            <div>
              <h2 style="margin: 0">{{ $t('hosting.php_ini_title') }}</h2>
              <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('hosting.php_ini_note') }}</p>
            </div>
            <div class="row" style="gap: 8px">
              <button type="button" class="btn" :disabled="busy" @click="resetOpcache">{{ $t('hosting.opcache_reset_btn') }}</button>
              <button type="button" class="btn primary" :disabled="busy" @click="savePhpIni">{{ $t('common.save') }}</button>
            </div>
          </div>
          <div class="form-grid">
            <div v-for="(val, key) in phpIni" :key="key">
              <label class="mono">{{ key }}</label>
              <input v-model="phpIni[key]" type="text" class="mono" />
            </div>
          </div>
        </div>

        <div class="card">
          <h2>{{ $t('hosting.php_ext_title') }} ({{ phpExts.length }})</h2>
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <span v-for="ext in phpExts" :key="ext" class="badge mono">{{ ext }}</span>
            <span v-if="!phpExts.length" class="muted text-sm">{{ $t('hosting.empty') }}</span>
          </div>
        </div>
      </template>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const route = useRoute()
const siteId = computed(() => route.params.id)

const tab = ref('domains')
const busy = ref(false)
const error = ref('')
const notice = ref('')

const domains = ref([])
const newAlias = ref('')
const hosting = reactive({ status: 'active', doc_root_rel: '', maintenance_mode: false, force_https: true })
const cloneDomain = ref('')

const ERROR_CODES = [400, 401, 403, 404, 500, 502, 503, 504]
const redirects = ref([])
const redirForm = reactive({ source_path: '', target_url: '', status_code: 301 })
const errorPagesMap = reactive({ 400: '', 401: '', 403: '', 404: '', 500: '', 502: '', 503: '', 504: '' })

const dirAuth = ref([])
const dirForm = reactive({ path_prefix: '/admin', username: '', password: '', realm: 'Restricted Area' })

const ipRules = ref([])
const ipForm = reactive({ mode: 'deny', cidr: '', note: '' })

const proxies = ref([])
const proxyForm = reactive({ name: '', path_prefix: '/api', upstream_addr: '127.0.0.1:4000', websocket: false })

const phpIni = ref({})
const phpExts = ref([])

async function loadAll() {
  const id = siteId.value
  if (!id) return
  error.value = ''
  const [doms, host, redirs, errs, auths, ips, prx] = await Promise.all([
    api(`/sites/${id}/domains`).catch(() => []),
    api(`/sites/${id}/hosting`).catch(() => null),
    api(`/sites/${id}/redirects`).catch(() => []),
    api(`/sites/${id}/error-pages`).catch(() => []),
    api(`/sites/${id}/dir-privacy`).catch(() => []),
    api(`/sites/${id}/ip-rules`).catch(() => []),
    api(`/sites/${id}/proxies`).catch(() => []),
  ])
  domains.value = Array.isArray(doms) ? doms : []
  if (host) Object.assign(hosting, host)
  redirects.value = Array.isArray(redirs) ? redirs : []
  for (const k of ERROR_CODES) errorPagesMap[k] = ''
  for (const ep of (Array.isArray(errs) ? errs : [])) {
    if (errorPagesMap[ep.status_code] !== undefined) errorPagesMap[ep.status_code] = ep.target_path
  }
  dirAuth.value = Array.isArray(auths) ? auths : []
  ipRules.value = Array.isArray(ips) ? ips : []
  proxies.value = Array.isArray(prx) ? prx : []
  // Keep PHP INI tab strictly synced with active siteId so site A's INI can never be written to site B.
  phpIni.value = {}
  phpExts.value = []
  if (tab.value === 'php') {
    await openPhpTab()
  }
}

async function openPhpTab() {
  tab.value = 'php'
  const id = siteId.value
  if (!id) return
  const [ini, ext] = await Promise.all([
    api(`/sites/${id}/php/ini`).catch(() => ({ settings: {} })),
    api(`/sites/${id}/php/extensions`).catch(() => ({ extensions: [] })),
  ])
  phpIni.value = { ...(ini?.settings || {}) }
  phpExts.value = Array.isArray(ext?.extensions) ? ext.extensions : []
}

async function runAction(fn, okMsg) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await fn()
    if (okMsg) notice.value = okMsg
    await loadAll()
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

const addDomain = () => runAction(async () => {
  await api(`/sites/${siteId.value}/domains`, { method: 'POST', body: { domain: newAlias.value.trim(), kind: 'alias' } })
  newAlias.value = ''
}, t('hosting.saved'))

const removeDomain = (domId) => runAction(() => api(`/sites/${siteId.value}/domains/${domId}`, { method: 'DELETE' }), t('hosting.deleted'))
const setPrimary = (domId) => runAction(() => api(`/sites/${siteId.value}/domains/${domId}/primary`, { method: 'POST', body: {} }), t('hosting.saved'))
const saveHosting = () => runAction(() => api(`/sites/${siteId.value}/hosting`, { method: 'PUT', body: { doc_root_rel: hosting.doc_root_rel, maintenance_mode: hosting.maintenance_mode, force_https: hosting.force_https } }), t('hosting.saved'))
const toggleSuspend = (s) => runAction(() => api(`/sites/${siteId.value}/${s ? 'suspend' : 'resume'}`, { method: 'POST', body: {} }), t('hosting.saved'))

const cloneSite = () => runAction(async () => {
  await api(`/sites/${siteId.value}/clone`, { method: 'POST', body: { target_domain: cloneDomain.value.trim() } })
  cloneDomain.value = ''
}, t('hosting.cloned'))

const addRedirect = () => runAction(async () => {
  await api(`/sites/${siteId.value}/redirects`, { method: 'POST', body: { ...redirForm, preserve_query: true } })
  redirForm.source_path = ''
  redirForm.target_url = ''
}, t('hosting.saved'))
const deleteRedirect = (id) => runAction(() => api(`/sites/${siteId.value}/redirects/${id}`, { method: 'DELETE' }), t('hosting.deleted'))

const saveErrorPages = () => runAction(() => {
  const pages = ERROR_CODES
    .filter((c) => errorPagesMap[c]?.trim())
    .map((c) => ({ status_code: c, target_path: errorPagesMap[c].trim() }))
  return api(`/sites/${siteId.value}/error-pages`, { method: 'PUT', body: { pages } })
}, t('hosting.saved'))

const addDirAuth = () => runAction(async () => {
  await api(`/sites/${siteId.value}/dir-privacy`, { method: 'POST', body: { ...dirForm } })
  dirForm.username = ''
  dirForm.password = ''
}, t('hosting.saved'))
const deleteDirAuth = (id) => runAction(() => api(`/sites/${siteId.value}/dir-privacy/${id}`, { method: 'DELETE' }), t('hosting.deleted'))

const addIPRule = () => runAction(async () => {
  await api(`/sites/${siteId.value}/ip-rules`, { method: 'POST', body: { ...ipForm } })
  ipForm.cidr = ''
  ipForm.note = ''
}, t('hosting.saved'))
const deleteIPRule = (id) => runAction(() => api(`/sites/${siteId.value}/ip-rules/${id}`, { method: 'DELETE' }), t('hosting.deleted'))

const addProxy = () => runAction(async () => {
  await api(`/sites/${siteId.value}/proxies`, { method: 'POST', body: { ...proxyForm } })
  proxyForm.name = ''
}, t('hosting.saved'))
const deleteProxy = (id) => runAction(() => api(`/sites/${siteId.value}/proxies/${id}`, { method: 'DELETE' }), t('hosting.deleted'))

const savePhpIni = () => runAction(() => api(`/sites/${siteId.value}/php/ini`, { method: 'PUT', body: { settings: phpIni.value } }), t('hosting.saved'))
const resetOpcache = () => runAction(() => api(`/sites/${siteId.value}/php/opcache-reset`, { method: 'POST', body: {} }), t('hosting.opcache_reset_ok'))

watch(siteId, loadAll)
onMounted(loadAll)
</script>

<style scoped>
.h-tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
.tab-btn { padding: 7px 14px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: 13px; font-weight: 550; cursor: pointer; }
.tab-btn.active { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
</style>
