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
            <button type="button" class="btn primary" :disabled="busy || !hostingLoaded" @click="saveHosting">{{ $t('common.save') }}</button>
            <button v-if="hosting.status === 'active'" type="button" class="btn danger" :disabled="busy || !hostingLoaded" @click="toggleSuspend(true)">{{ $t('hosting.suspend_btn') }}</button>
            <button v-else type="button" class="btn" :disabled="busy || !hostingLoaded" @click="toggleSuspend(false)">{{ $t('hosting.resume_btn') }}</button>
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
          <button type="button" class="btn primary" :disabled="busy || !errorPagesLoaded" @click="saveErrorPages">{{ $t('common.save') }}</button>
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

          <div class="form-grid" style="margin-bottom: 12px">
            <div>
              <label style="margin-top: 0">{{ $t('hosting.proxy_profile') }}</label>
              <select v-model="proxyForm.profile" @change="onProxyProfileChange">
                <option v-for="prof in PROXY_PROFILES" :key="prof" :value="prof">{{ prof }}</option>
              </select>
            </div>
            <div>
              <label style="margin-top: 0">Name</label>
              <input v-model="proxyForm.name" type="text" class="mono" placeholder="api_app" />
            </div>
            <div>
              <label style="margin-top: 0">{{ $t('hosting.path_prefix') }}</label>
              <input v-model="proxyForm.path_prefix" type="text" class="mono" placeholder="/api" />
            </div>
            <div>
              <label style="margin-top: 0">Upstream</label>
              <input v-model="proxyForm.upstream_addr" type="text" class="mono" placeholder="127.0.0.1:4000" />
            </div>
            <div>
              <label style="margin-top: 0">{{ $t('hosting.proxy_init_timeout') }}</label>
              <input v-model.number="proxyForm.init_timeout" type="number" min="5" max="600" />
            </div>
          </div>

          <div class="row" style="gap: 14px; flex-wrap: wrap; align-items: center; margin-bottom: 12px">
            <label class="inline-check"><input type="checkbox" v-model="proxyForm.websocket" /> WebSocket</label>
            <label class="inline-check"><input type="checkbox" v-model="proxyForm.streaming" /> {{ $t('hosting.proxy_streaming') }}</label>
            <label class="inline-check"><input type="checkbox" v-model="proxyForm.strip_prefix" /> {{ $t('hosting.proxy_strip_prefix') }}</label>
            <label class="inline-check"><input type="checkbox" v-model="proxyForm.enabled" /> {{ $t('hosting.proxy_lb_enabled') }}</label>
            <div class="spacer"></div>
            <button type="button" class="btn btn-sm" @click="lbExpanded = !lbExpanded">
              {{ $t('hosting.proxy_lb_toggle', { count: proxyForm.backends.length }) }}
            </button>
            <button v-if="editingProxyId !== null" type="button" class="btn" @click="resetProxyForm">
              {{ $t('hosting.proxy_cancel_edit') }}
            </button>
            <button type="button" class="btn primary" :disabled="busy" @click="submitProxy">
              {{ editingProxyId !== null ? $t('hosting.proxy_update_btn') : '+ ' + $t('hosting.add_rule') }}
            </button>
          </div>

          <!-- Collapsible Multi-Backend Weighted LB Editor -->
          <div v-if="lbExpanded" class="lb-box">
            <div v-for="(b, idx) in proxyForm.backends" :key="idx" class="row" style="gap: 8px; margin-bottom: 8px; align-items: center; flex-wrap: wrap">
              <input v-model="b.addr" type="text" class="mono" :placeholder="$t('hosting.proxy_lb_addr')" style="flex: 1; min-width: 180px" />
              <input v-model.number="b.weight" type="number" min="1" max="100" :placeholder="$t('hosting.proxy_lb_weight')" style="width: 90px" />
              <label class="inline-check"><input type="checkbox" v-model="b.enabled" /> {{ $t('hosting.proxy_lb_enabled') }}</label>
              <button type="button" class="btn btn-sm danger" @click="removeProxyBackend(idx)">{{ $t('common.delete') }}</button>
            </div>
            <button
              type="button"
              class="btn btn-sm"
              :disabled="proxyForm.backends.length >= 8"
              @click="addProxyBackend"
            >
              + {{ $t('hosting.proxy_lb_add') }}
            </button>
          </div>

          <div class="table-wrap" style="margin-top: 14px">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>{{ $t('hosting.path_prefix') }}</th>
                  <th>{{ $t('hosting.proxy_col_profile') }}</th>
                  <th>Upstream</th>
                  <th>{{ $t('hosting.proxy_col_flags') }}</th>
                  <th>{{ $t('hosting.proxy_col_timeout') }}</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="p in proxies" :key="p.id">
                  <td class="mono">
                    <strong>{{ p.name }}</strong>
                    <span v-if="p.enabled === false" class="badge warn" style="margin-left: 6px">{{ $t('hosting.proxy_disabled_badge') }}</span>
                  </td>
                  <td class="mono">
                    {{ p.path_prefix }}
                    <span v-if="p.strip_prefix" class="badge" style="margin-left: 4px">{{ $t('hosting.proxy_strip_badge') }}</span>
                  </td>
                  <td><span class="badge mono">{{ p.profile || 'custom' }}</span></td>
                  <td class="mono">
                    {{ p.upstream_addr }}
                    <span v-if="proxyBackendsOf(p).length > 1" class="badge ok" style="margin-left: 4px">
                      {{ $t('hosting.proxy_lb_badge', { count: proxyBackendsOf(p).length }) }}
                    </span>
                  </td>
                  <td>
                    <span class="badge" :class="p.websocket ? 'ok' : ''" style="margin-right: 4px">WS</span>
                    <span v-if="p.streaming" class="badge ok">{{ $t('hosting.proxy_sse_badge') }}</span>
                  </td>
                  <td class="mono">{{ p.init_timeout || 60 }}s</td>
                  <td style="text-align: right; white-space: nowrap">
                    <button type="button" class="btn btn-sm" style="margin-right: 6px" @click="startEditProxy(p)">{{ $t('hosting.proxy_edit_btn') }}</button>
                    <button type="button" class="btn btn-sm danger" @click="deleteProxy(p.id)">{{ $t('common.delete') }}</button>
                  </td>
                </tr>
                <tr v-if="!proxies.length"><td colspan="7" class="muted">{{ $t('hosting.empty') }}</td></tr>
              </tbody>
            </table>
          </div>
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
              <button type="button" class="btn primary" :disabled="busy || !phpLoaded" @click="savePhpIni">{{ $t('common.save') }}</button>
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

function defaultHosting() {
  return { status: 'active', doc_root_rel: '', maintenance_mode: false, force_https: true }
}
const domains = ref([])
const newAlias = ref('')
const hosting = reactive(defaultHosting())
const hostingLoaded = ref(false)
const cloneDomain = ref('')

const ERROR_CODES = [400, 401, 403, 404, 500, 502, 503, 504]
const redirects = ref([])
const redirForm = reactive({ source_path: '', target_url: '', status_code: 301 })
const errorPagesMap = reactive({ 400: '', 401: '', 403: '', 404: '', 500: '', 502: '', 503: '', 504: '' })
const errorPagesLoaded = ref(false)

const dirAuth = ref([])
const dirForm = reactive({ path_prefix: '/admin', username: '', password: '', realm: 'Restricted Area' })

const ipRules = ref([])
const ipForm = reactive({ mode: 'deny', cidr: '', note: '' })

const PROXY_PROFILES = ['custom', 'webapp', 'api', 'nextjs', 'ai-chat', 'ai-inference', 'websocket', 'mcp', 'spa']
const proxies = ref([])
const editingProxyId = ref(null)
const lbExpanded = ref(false)
function defaultProxyForm() {
  return {
    name: '',
    path_prefix: '/api',
    upstream_addr: '127.0.0.1:4000',
    websocket: false,
    profile: 'custom',
    streaming: false,
    init_timeout: 60,
    strip_prefix: false,
    enabled: true,
    backends: [],
  }
}
const proxyForm = reactive(defaultProxyForm())

function proxyBackendsOf(p) {
  if (Array.isArray(p?.backends)) return p.backends
  if (typeof p?.backends_json === 'string' && p.backends_json.trim() && p.backends_json.trim() !== '[]') {
    try {
      const parsed = JSON.parse(p.backends_json)
      return Array.isArray(parsed) ? parsed : []
    } catch {
      return []
    }
  }
  return []
}

function onProxyProfileChange() {
  if (['ai-chat', 'ai-inference', 'mcp'].includes(proxyForm.profile)) {
    proxyForm.streaming = true
    proxyForm.init_timeout = 300
  } else if (proxyForm.profile === 'websocket') {
    proxyForm.websocket = true
  }
}

function addProxyBackend() {
  if (proxyForm.backends.length >= 8) return
  proxyForm.backends.push({ addr: '', weight: 1, enabled: true })
}

function removeProxyBackend(idx) {
  proxyForm.backends.splice(idx, 1)
}

function startEditProxy(p) {
  editingProxyId.value = p.id
  const backends = proxyBackendsOf(p).map((b) => ({
    addr: b.addr || '',
    weight: Number(b.weight) || 1,
    enabled: b.enabled !== false,
  }))
  Object.assign(proxyForm, {
    name: p.name || '',
    path_prefix: p.path_prefix || '/api',
    upstream_addr: p.upstream_addr || '',
    websocket: Boolean(p.websocket),
    profile: p.profile || 'custom',
    streaming: Boolean(p.streaming),
    init_timeout: Number(p.init_timeout) || 60,
    strip_prefix: Boolean(p.strip_prefix),
    enabled: p.enabled !== false,
    backends,
  })
  lbExpanded.value = backends.length > 0
}

function resetProxyForm() {
  editingProxyId.value = null
  Object.assign(proxyForm, defaultProxyForm())
  lbExpanded.value = false
}

const phpIni = ref({})
const phpExts = ref([])
const phpLoaded = ref(false)

let loadSeq = 0
let phpSeq = 0

async function loadAll() {
  const seq = ++loadSeq
  const target = siteId.value
  // Immediately reset site-scoped state so stale data from site A can never leak into site B.
  Object.assign(hosting, defaultHosting())
  resetProxyForm()
  domains.value = []
  redirects.value = []
  for (const k of ERROR_CODES) errorPagesMap[k] = ''
  dirAuth.value = []
  ipRules.value = []
  proxies.value = []
  phpIni.value = {}
  phpExts.value = []
  hostingLoaded.value = false
  errorPagesLoaded.value = false
  phpLoaded.value = false
  busy.value = false
  error.value = ''
  if (!target) return

  const [domsRes, hostRes, redirsRes, errsRes, authsRes, ipsRes, prxRes] = await Promise.allSettled([
    api(`/sites/${target}/domains`),
    api(`/sites/${target}/hosting`),
    api(`/sites/${target}/redirects`),
    api(`/sites/${target}/error-pages`),
    api(`/sites/${target}/dir-privacy`),
    api(`/sites/${target}/ip-rules`),
    api(`/sites/${target}/proxies`),
  ])
  if (seq !== loadSeq || siteId.value !== target) return

  const errs = []
  if (domsRes.status === 'fulfilled') {
    domains.value = Array.isArray(domsRes.value) ? domsRes.value : []
  } else {
    errs.push(domsRes.reason?.message || 'domains load failed')
  }
  if (hostRes.status === 'fulfilled') {
    if (hostRes.value && typeof hostRes.value === 'object') {
      Object.assign(hosting, defaultHosting(), hostRes.value)
      hostingLoaded.value = true
    } else {
      errs.push('hosting settings unavailable')
    }
  } else {
    errs.push(hostRes.reason?.message || 'hosting load failed')
  }
  if (redirsRes.status === 'fulfilled') {
    redirects.value = Array.isArray(redirsRes.value) ? redirsRes.value : []
  } else {
    errs.push(redirsRes.reason?.message || 'redirects load failed')
  }
  if (errsRes.status === 'fulfilled') {
    for (const k of ERROR_CODES) errorPagesMap[k] = ''
    for (const ep of (Array.isArray(errsRes.value) ? errsRes.value : [])) {
      if (errorPagesMap[ep.status_code] !== undefined) errorPagesMap[ep.status_code] = ep.target_path
    }
    errorPagesLoaded.value = true
  } else {
    errs.push(errsRes.reason?.message || 'error pages load failed')
  }
  if (authsRes.status === 'fulfilled') {
    dirAuth.value = Array.isArray(authsRes.value) ? authsRes.value : []
  } else {
    errs.push(authsRes.reason?.message || 'dir-privacy load failed')
  }
  if (ipsRes.status === 'fulfilled') {
    ipRules.value = Array.isArray(ipsRes.value) ? ipsRes.value : []
  } else {
    errs.push(ipsRes.reason?.message || 'ip-rules load failed')
  }
  if (prxRes.status === 'fulfilled') {
    proxies.value = Array.isArray(prxRes.value) ? prxRes.value : []
  } else {
    errs.push(prxRes.reason?.message || 'proxies load failed')
  }
  if (errs.length) {
    error.value = errs.join('; ')
  }
  if (tab.value === 'php') {
    await openPhpTab({ preserveError: true })
  }
}

async function openPhpTab(opts = {}) {
  tab.value = 'php'
  const seq = ++phpSeq
  const target = siteId.value
  phpIni.value = {}
  phpExts.value = []
  phpLoaded.value = false
  if (!opts?.preserveError) error.value = ''
  if (!target) return
  const [iniRes, extRes] = await Promise.allSettled([
    api(`/sites/${target}/php/ini`),
    api(`/sites/${target}/php/extensions`),
  ])
  if (seq !== phpSeq || siteId.value !== target) return
  const phpErrs = []
  if (iniRes.status === 'fulfilled') {
    phpIni.value = { ...(iniRes.value?.settings || {}) }
    phpLoaded.value = true
  } else {
    phpErrs.push(iniRes.reason?.message || 'PHP INI load failed')
  }
  if (extRes.status === 'fulfilled') {
    phpExts.value = Array.isArray(extRes.value?.extensions) ? extRes.value.extensions : []
  } else {
    phpErrs.push(extRes.reason?.message || 'PHP extensions load failed')
  }
  if (phpErrs.length) {
    error.value = error.value ? `${error.value}; ${phpErrs.join('; ')}` : phpErrs.join('; ')
  }
}

async function runAction(fn, okMsg) {
  const target = siteId.value
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await fn(target)
    if (siteId.value !== target) return
    if (okMsg) notice.value = okMsg
    await loadAll()
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    if (siteId.value === target) busy.value = false
  }
}

const addDomain = () => runAction(async () => {
  await api(`/sites/${siteId.value}/domains`, { method: 'POST', body: { domain: newAlias.value.trim(), kind: 'alias' } })
  newAlias.value = ''
}, t('hosting.saved'))

const removeDomain = (domId) => runAction(() => api(`/sites/${siteId.value}/domains/${domId}`, { method: 'DELETE' }), t('hosting.deleted'))
const setPrimary = (domId) => runAction(() => api(`/sites/${siteId.value}/domains/${domId}/primary`, { method: 'POST', body: {} }), t('hosting.saved'))
const saveHosting = () => {
  if (!hostingLoaded.value) return
  return runAction((target) => api(`/sites/${target}/hosting`, { method: 'PUT', body: { doc_root_rel: hosting.doc_root_rel, maintenance_mode: hosting.maintenance_mode, force_https: hosting.force_https } }), t('hosting.saved'))
}
const toggleSuspend = (s) => {
  if (!hostingLoaded.value) return
  return runAction((target) => api(`/sites/${target}/${s ? 'suspend' : 'resume'}`, { method: 'POST', body: {} }), t('hosting.saved'))
}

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

const saveErrorPages = () => {
  if (!errorPagesLoaded.value) return
  return runAction((target) => {
    const pages = ERROR_CODES
      .filter((c) => errorPagesMap[c]?.trim())
      .map((c) => ({ status_code: c, target_path: errorPagesMap[c].trim() }))
    return api(`/sites/${target}/error-pages`, { method: 'PUT', body: { pages } })
  }, t('hosting.saved'))
}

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

const submitProxy = () => {
  const cleanBackends = proxyForm.backends
    .filter((b) => b.addr && b.addr.trim())
    .map((b) => ({ addr: b.addr.trim(), weight: Math.max(1, Number(b.weight) || 1), enabled: b.enabled !== false }))
  const firstEnabled = cleanBackends.find((b) => b.enabled)?.addr || cleanBackends[0]?.addr || ''
  const payload = {
    name: proxyForm.name.trim(),
    path_prefix: proxyForm.path_prefix.trim(),
    upstream_addr: proxyForm.upstream_addr.trim() || firstEnabled,
    websocket: Boolean(proxyForm.websocket),
    profile: proxyForm.profile || 'custom',
    streaming: Boolean(proxyForm.streaming),
    init_timeout: Math.min(600, Math.max(5, Number(proxyForm.init_timeout) || 60)),
    strip_prefix: Boolean(proxyForm.strip_prefix),
    backends: cleanBackends,
    enabled: Boolean(proxyForm.enabled),
  }
  const target = siteId.value
  const isEdit = editingProxyId.value !== null
  const url = isEdit
    ? `/sites/${target}/proxies/${editingProxyId.value}`
    : `/sites/${target}/proxies`
  return runAction(async () => {
    await api(url, { method: isEdit ? 'PUT' : 'POST', body: payload })
    if (siteId.value === target) resetProxyForm()
  }, isEdit ? t('hosting.proxy_updated') : t('hosting.saved'))
}
const deleteProxy = (id) => runAction((target) => api(`/sites/${target}/proxies/${id}`, { method: 'DELETE' }), t('hosting.deleted'))

const savePhpIni = () => {
  if (!phpLoaded.value) return
  return runAction((target) => api(`/sites/${target}/php/ini`, { method: 'PUT', body: { settings: phpIni.value } }), t('hosting.saved'))
}
const resetOpcache = () => runAction((target) => api(`/sites/${target}/php/opcache-reset`, { method: 'POST', body: {} }), t('hosting.opcache_reset_ok'))

watch(siteId, loadAll)
onMounted(loadAll)
</script>

<style scoped>
.h-tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
.tab-btn { padding: 7px 14px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: 13px; font-weight: 550; cursor: pointer; }
.tab-btn.active { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; margin: 0; }
.lb-box { padding: 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface-2); }
</style>
