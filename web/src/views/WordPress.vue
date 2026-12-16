<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1 style="margin: 0">{{ $t('wp_toolkit.title') }}</h1>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('wp_toolkit.subtitle') }}</p>
        </div>
        <div class="site-picker">
          <label style="margin: 0 0 4px">{{ $t('wp_toolkit.select_site') }}</label>
          <select v-model="selectedSite" @change="onSiteChange" style="min-width: 240px">
            <option value="" disabled>{{ $t('wp_toolkit.select_site_placeholder') }}</option>
            <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }} ({{ s.id }})</option>
          </select>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Wordfence Intelligence v2 CVE Database Banner -->
      <div class="card">
        <div class="row" style="align-items: center">
          <div>
            <h2 style="margin: 0">{{ $t('wp_toolkit.vuln_db_heading') }}</h2>
            <p class="muted" style="margin: 4px 0 0; font-size: 13px">
              {{ vulnStatus.source || 'Wordfence Intelligence v2' }} ·
              <strong>{{ vulnStatus.count ?? 0 }}</strong> {{ $t('wp_toolkit.vuln_db_entries') }}
              <span v-if="vulnStatus.last_updated"> · {{ $t('wp_toolkit.last_updated') }}: {{ formatTime(vulnStatus.last_updated) }}</span>
            </p>
          </div>
          <div class="spacer"></div>
          <button v-if="isAdmin" class="btn" :disabled="syncingVulns" @click="syncVulnDB">
            {{ syncingVulns ? $t('wp_toolkit.syncing') : $t('wp_toolkit.sync_vuln_db') }}
          </button>
        </div>
      </div>

      <!-- Admin Global WordPress Fleet Overview -->
      <div class="card" v-if="isAdmin && allInstances.length">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 10px;">
          <h2 style="margin: 0">{{ $t('wp_toolkit.global_instances_title') }} ({{ allInstances.length }})</h2>
          <button class="btn btn-sm" @click="loadGlobalInstances">{{ $t('common.refresh') }}</button>
        </div>
        <table>
          <thead>
            <tr>
              <th>{{ $t('sites.domain') }}</th>
              <th>{{ $t('wp_toolkit.kpi_version') }}</th>
              <th>{{ $t('wp_toolkit.kpi_redis_cache') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="inst in allInstances" :key="inst.site_id">
              <td class="mono">{{ inst.site_id }}</td>
              <td>{{ inst.wp_version || '-' }}</td>
              <td><span class="badge" :class="inst.redis_cache_configured ? 'ok' : 'warn'">{{ inst.redis_cache_configured ? $t('wp_toolkit.enabled') : $t('wp_toolkit.disabled') }}</span></td>
              <td style="text-align: right;">
                <button class="btn btn-sm" @click="selectedSite = inst.site_id">{{ $t('sites.manage') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="!selectedSite" class="card empty-box">
        <p class="muted">{{ $t('wp_toolkit.no_site') }}</p>
      </div>

      <template v-else>
        <!-- Action Bar -->
        <div class="card">
          <div class="row" style="align-items: center; gap: 10px; flex-wrap: wrap">
            <button class="btn primary" :disabled="busy" @click="runScan">
              {{ busy ? $t('wp_toolkit.working') : $t('wp_toolkit.btn_scan') }}
            </button>
            <button class="btn" :disabled="busy || !scanResult?.detected" @click="runSecurityScan">
              {{ $t('wp_toolkit.btn_security_scan') }}
            </button>
            <button class="btn" :disabled="busy || !scanResult?.detected" @click="runHardenAll">
              {{ $t('wp_toolkit.btn_harden_all') }}
            </button>
            <button class="btn" :disabled="busy || !scanResult?.detected" @click="wireRedisCache">
              {{ $t('wp_toolkit.btn_redis_cache') }}
            </button>
          </div>

          <div v-if="scanResult && !scanResult.detected" class="alert warn" style="margin-top: 14px">
            {{ $t('wp_toolkit.not_detected') }}
          </div>

          <div v-if="scanResult?.detected" class="kpi-grid" style="margin-top: 16px">
            <div class="kpi">
              <div class="kpi-label">{{ $t('wp_toolkit.kpi_version') }}</div>
              <div class="kpi-val">{{ scanResult.wp_version || '-' }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('wp_toolkit.kpi_score') }}</div>
              <div class="kpi-val" :class="scoreClass(securityReport?.score)">
                {{ securityReport ? `${securityReport.score} / 100` : '-' }}
              </div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('wp_toolkit.kpi_prefix') }}</div>
              <div class="kpi-val mono">{{ scanResult.table_prefix || 'wp_' }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('wp_toolkit.kpi_redis_cache') }}</div>
              <div class="kpi-val" :class="scanResult.redis_cache_configured ? 'kpi-ok' : 'kpi-warn'">
                {{ scanResult.redis_cache_configured ? $t('wp_toolkit.enabled') : $t('wp_toolkit.disabled') }}
              </div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('wp_toolkit.kpi_wp_cli') }}</div>
              <div class="kpi-val" :class="scanResult.wp_cli_available ? 'kpi-ok' : 'kpi-warn'">
                {{ scanResult.wp_cli_available ? $t('wp_toolkit.available') : $t('wp_toolkit.readonly_mode') }}
              </div>
            </div>
          </div>
        </div>

        <template v-if="scanResult?.detected">
          <div class="tabs">
            <button class="tab-btn" :class="{ active: subTab === 'security' }" @click="subTab = 'security'">
              {{ $t('wp_toolkit.tab_security') }}
            </button>
            <button class="tab-btn" :class="{ active: subTab === 'extensions' }" @click="subTab = 'extensions'">
              {{ $t('wp_toolkit.tab_extensions') }} ({{ (scanResult.plugins?.length || 0) + (scanResult.themes?.length || 0) }})
            </button>
            <button class="tab-btn" :class="{ active: subTab === 'policy' }" @click="subTab = 'policy'">
              {{ $t('wp_toolkit.tab_policy') }}
            </button>
            <button class="tab-btn" :class="{ active: subTab === 'options' }" @click="openOptionsTab">
              {{ $t('wp_toolkit.tab_options') }}
            </button>
          </div>

          <section v-if="subTab === 'options'" class="card">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px;">
              <h2 style="margin: 0">{{ $t('wp_toolkit.options_title') }}</h2>
              <button class="btn btn-sm primary" :disabled="savingOptions" @click="saveOptions">
                {{ savingOptions ? $t('common.loading') : $t('common.save') }}
              </button>
            </div>
            <div v-if="optionsLoading" class="muted">{{ $t('common.loading') }}</div>
            <div v-else class="form-grid">
              <div v-for="(val, key) in wpOptions" :key="key">
                <label class="mono">{{ key }}</label>
                <input v-model="wpOptions[key]" type="text" />
              </div>
              <div v-if="!Object.keys(wpOptions).length" class="muted">{{ $t('wp_toolkit.options_empty') }}</div>
            </div>
          </section>

          <!-- Sub-Tab 1: 10-Point Security Posture & CVEs -->
          <section v-if="subTab === 'security'">
            <div class="card" v-if="securityReport">
              <h2>{{ $t('wp_toolkit.checks_heading') }} ({{ securityReport.passed_count }} / {{ securityReport.total_checks }})</h2>
              <table>
                <thead>
                  <tr>
                    <th>{{ $t('wp_toolkit.col_check') }}</th>
                    <th>{{ $t('wp_toolkit.col_severity') }}</th>
                    <th>{{ $t('wp_toolkit.col_status') }}</th>
                    <th>{{ $t('wp_toolkit.col_detail') }}</th>
                    <th>{{ $t('wp_toolkit.col_action') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="c in securityReport.checks" :key="c.id">
                    <td>{{ c.title }}</td>
                    <td><span class="badge" :class="sevBadge(c.severity)">{{ c.severity }}</span></td>
                    <td>
                      <span class="badge" :class="c.passed ? 'ok' : 'err'">
                        {{ c.passed ? $t('wp_toolkit.pass') : $t('wp_toolkit.fail') }}
                      </span>
                    </td>
                    <td class="muted">{{ c.detail }}</td>
                    <td>
                      <button
                        v-if="!c.passed && c.harden_action"
                        class="btn btn-sm"
                        :disabled="busy"
                        @click="runHardenSingle(c.harden_action)"
                      >
                        {{ $t('wp_toolkit.btn_fix') }}
                      </button>
                      <span v-else class="muted">-</span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div class="card" v-if="securityReport">
              <h2>{{ $t('wp_toolkit.cves_heading') }} ({{ securityReport.vulnerabilities?.length || 0 }})</h2>
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>{{ $t('wp_toolkit.col_component') }}</th>
                    <th>{{ $t('wp_toolkit.col_version') }}</th>
                    <th>{{ $t('wp_toolkit.col_severity') }}</th>
                    <th>{{ $t('wp_toolkit.col_patched') }}</th>
                    <th>{{ $t('wp_toolkit.col_detail') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(v, idx) in securityReport.vulnerabilities || []" :key="idx">
                    <td class="mono">{{ v.cve || '-' }}</td>
                    <td class="mono">{{ v.component_type }}:{{ v.slug }}</td>
                    <td class="mono">{{ v.installed_version }}</td>
                    <td><span class="badge" :class="sevBadge(v.severity)">{{ v.severity }} ({{ v.cvss_score }})</span></td>
                    <td class="mono">{{ v.patched_versions || '-' }}</td>
                    <td>{{ v.title }}</td>
                  </tr>
                  <tr v-if="!securityReport.vulnerabilities?.length">
                    <td colspan="6" class="muted">{{ $t('wp_toolkit.no_cves') }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <!-- Sub-Tab 2: Plugins & Themes -->
          <section v-else-if="subTab === 'extensions'">
            <div class="card">
              <div class="row" style="align-items: center; margin-bottom: 12px">
                <h2 style="margin: 0">{{ $t('wp_toolkit.plugins_heading') }}</h2>
                <div class="spacer"></div>
                <template v-if="scanResult.wp_cli_available">
                  <input v-model="newPluginSlug" :placeholder="$t('wp_toolkit.plugin_slug_ph')" style="width: 220px" />
                  <button class="btn primary btn-sm" :disabled="busy || !newPluginSlug.trim()" @click="installPlugin">
                    {{ $t('wp_toolkit.btn_install') }}
                  </button>
                </template>
              </div>
              <table>
                <thead>
                  <tr>
                    <th>{{ $t('wp_toolkit.col_name') }}</th>
                    <th>Slug</th>
                    <th>{{ $t('wp_toolkit.col_version') }}</th>
                    <th>{{ $t('wp_toolkit.col_status') }}</th>
                    <th v-if="scanResult.wp_cli_available">{{ $t('wp_toolkit.col_action') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="p in scanResult.plugins || []" :key="p.slug">
                    <td>{{ p.name }}</td>
                    <td class="mono">{{ p.slug }}</td>
                    <td class="mono">{{ p.version || '-' }}</td>
                    <td>{{ p.status || 'installed' }}</td>
                    <td v-if="scanResult.wp_cli_available" class="row" style="gap: 6px">
                      <button class="btn btn-sm" :disabled="busy" @click="mutatePlugin(p.slug, 'activate')">{{ $t('wp_toolkit.btn_activate') }}</button>
                      <button class="btn btn-sm" :disabled="busy" @click="mutatePlugin(p.slug, 'deactivate')">{{ $t('wp_toolkit.btn_deactivate') }}</button>
                      <button class="btn btn-sm" :disabled="busy" @click="mutatePlugin(p.slug, 'update')">{{ $t('wp_toolkit.btn_update') }}</button>
                    </td>
                  </tr>
                  <tr v-if="!scanResult.plugins?.length">
                    <td :colspan="scanResult.wp_cli_available ? 5 : 4" class="muted">{{ $t('wp_toolkit.no_plugins') }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div class="card">
              <h2>{{ $t('wp_toolkit.themes_heading') }}</h2>
              <table>
                <thead>
                  <tr>
                    <th>{{ $t('wp_toolkit.col_name') }}</th>
                    <th>Slug</th>
                    <th>{{ $t('wp_toolkit.col_version') }}</th>
                    <th v-if="scanResult.wp_cli_available">{{ $t('wp_toolkit.col_action') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="th in scanResult.themes || []" :key="th.slug">
                    <td>{{ th.name }}</td>
                    <td class="mono">{{ th.slug }}</td>
                    <td class="mono">{{ th.version || '-' }}</td>
                    <td v-if="scanResult.wp_cli_available" class="row" style="gap: 6px">
                      <button class="btn btn-sm" :disabled="busy" @click="mutateTheme(th.slug, 'activate')">{{ $t('wp_toolkit.btn_activate') }}</button>
                      <button class="btn btn-sm" :disabled="busy" @click="mutateTheme(th.slug, 'update')">{{ $t('wp_toolkit.btn_update') }}</button>
                    </td>
                  </tr>
                  <tr v-if="!scanResult.themes?.length">
                    <td :colspan="scanResult.wp_cli_available ? 4 : 3" class="muted">{{ $t('wp_toolkit.no_themes') }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <!-- Sub-Tab 3: Auto-Update Policy -->
          <section v-else-if="subTab === 'policy'">
            <div class="card">
              <h2>{{ $t('wp_toolkit.auto_update_heading') }}</h2>
              <div class="form-grid" style="margin-bottom: 14px">
                <div>
                  <label>{{ $t('wp_toolkit.core_updates') }}</label>
                  <select v-model="autoUpdate.core">
                    <option value="none">{{ $t('wp_toolkit.core_none') }}</option>
                    <option value="minor">{{ $t('wp_toolkit.core_minor') }}</option>
                    <option value="major">{{ $t('wp_toolkit.core_major') }}</option>
                  </select>
                </div>
                <div style="display: flex; align-items: flex-end; gap: 16px">
                  <label class="inline-check">
                    <input type="checkbox" v-model="autoUpdate.plugins" style="width: auto" />
                    <span>{{ $t('wp_toolkit.auto_plugins') }}</span>
                  </label>
                  <label class="inline-check">
                    <input type="checkbox" v-model="autoUpdate.themes" style="width: auto" />
                    <span>{{ $t('wp_toolkit.auto_themes') }}</span>
                  </label>
                </div>
              </div>
              <button class="btn primary" :disabled="busy || !policyLoaded" @click="saveAutoUpdate">
                {{ $t('wp_toolkit.btn_save_policy') }}
              </button>
            </div>
          </section>
        </template>
      </template>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useAuth } from '../stores/auth'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin')

const { sites, siteId: selectedSite, init: initSiteContext } = useSiteContext(() => onSiteChange())
const subTab = ref('security')
const allInstances = ref([])
const wpOptions = ref({})
const optionsLoading = ref(false)
const savingOptions = ref(false)
const error = ref('')
const notice = ref('')
const busy = ref(false)
const syncingVulns = ref(false)

const vulnStatus = ref({ count: 0, last_updated: '', source: 'Wordfence Intelligence v2' })
const scanResult = ref(null)
const securityReport = ref(null)
const newPluginSlug = ref('')
const autoUpdate = reactive({ core: 'minor', plugins: false, themes: false })
const policyLoaded = ref(false)
let siteReqSeq = 0

function clearBanners() {
  error.value = ''
  notice.value = ''
}

function formatTime(ts) {
  if (!ts) return '-'
  return ts.replace('T', ' ').slice(0, 19)
}

function scoreClass(score) {
  if (score === undefined || score === null) return ''
  if (score >= 80) return 'kpi-ok'
  if (score >= 50) return 'kpi-warn'
  return 'kpi-err'
}

function sevBadge(sev) {
  if (sev === 'critical' || sev === 'high') return 'err'
  if (sev === 'medium') return 'warn'
  return 'ok'
}

async function loadVulnStatus() {
  try {
    vulnStatus.value = await api.get('/wordpress/vulnerabilities/status')
  } catch {
    // non-fatal
  }
}

async function syncVulnDB() {
  clearBanners()
  syncingVulns.value = true
  try {
    vulnStatus.value = await api.post('/wordpress/vulnerabilities/sync', {})
    notice.value = t('wp_toolkit.vuln_synced', { count: vulnStatus.value.count })
  } catch (e) {
    error.value = e.message
  } finally {
    syncingVulns.value = false
  }
}

async function onSiteChange() {
  clearBanners()
  scanResult.value = null
  securityReport.value = null
  policyLoaded.value = false
  Object.assign(autoUpdate, { core: 'minor', plugins: false, themes: false })
  if (!selectedSite.value) return
  await runScan()
}

async function runScan() {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const seq = ++siteReqSeq
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/wordpress/scan`, {})
    if (seq !== siteReqSeq || selectedSite.value !== target) return
    scanResult.value = res
    if (res.detected) {
      const [secRes, auRes] = await Promise.allSettled([
        api.post(`/sites/${target}/wordpress/security-scan`, {}),
        api.get(`/sites/${target}/wordpress/auto-update`),
      ])
      if (seq !== siteReqSeq || selectedSite.value !== target) return
      if (secRes.status === 'fulfilled') securityReport.value = secRes.value
      if (auRes.status === 'fulfilled' && auRes.value) {
        Object.assign(autoUpdate, auRes.value)
        policyLoaded.value = true
      } else {
        policyLoaded.value = false
        if (auRes.status === 'rejected') error.value = auRes.reason?.message || 'failed to load auto-update policy'
      }
    }
  } catch (e) {
    if (seq === siteReqSeq) error.value = e.message
  } finally {
    if (seq === siteReqSeq) busy.value = false
  }
}

async function runSecurityScan() {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    const rep = await api.post(`/sites/${target}/wordpress/security-scan`, {})
    if (selectedSite.value !== target) return
    securityReport.value = rep
    notice.value = t('wp_toolkit.security_scan_done', { score: rep.score })
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function runHardenAll() {
  await runHarden([])
}

async function runHardenSingle(action) {
  await runHarden([action])
}

async function runHarden(actions) {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/wordpress/harden`, { actions })
    if (selectedSite.value !== target) return
    if (res?.report) securityReport.value = res.report
    const rescanned = await api.post(`/sites/${target}/wordpress/scan`, {})
    if (selectedSite.value !== target) return
    scanResult.value = rescanned
    notice.value = t('wp_toolkit.hardened_notice', { count: res?.applied?.length || 0 })
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function wireRedisCache() {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/wordpress/redis-cache`, { auto_enable: true })
    if (selectedSite.value !== target) return
    notice.value = t('wp_toolkit.redis_wired', { socket: res.socket_path })
    const rescanned = await api.post(`/sites/${target}/wordpress/scan`, {})
    if (selectedSite.value !== target) return
    scanResult.value = rescanned
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function saveAutoUpdate() {
  if (!selectedSite.value || !policyLoaded.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    const res = await api.put(`/sites/${target}/wordpress/auto-update`, { ...autoUpdate })
    if (selectedSite.value !== target) return
    Object.assign(autoUpdate, res)
    notice.value = t('wp_toolkit.policy_saved')
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function installPlugin() {
  if (!selectedSite.value || !newPluginSlug.value.trim()) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    await api.post(`/sites/${target}/wordpress/plugins`, {
      slug: newPluginSlug.value.trim(),
      activate: true,
    })
    if (selectedSite.value !== target) return
    newPluginSlug.value = ''
    notice.value = t('wp_toolkit.plugin_action_ok')
    await runScan()
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function mutatePlugin(slug, action) {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    await api.patch(`/sites/${target}/wordpress/plugins/${encodeURIComponent(slug)}`, { action })
    if (selectedSite.value !== target) return
    notice.value = t('wp_toolkit.plugin_action_ok')
    await runScan()
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function mutateTheme(slug, action) {
  if (!selectedSite.value) return
  clearBanners()
  busy.value = true
  const target = selectedSite.value
  try {
    await api.patch(`/sites/${target}/wordpress/themes/${encodeURIComponent(slug)}`, { action })
    if (selectedSite.value !== target) return
    notice.value = t('wp_toolkit.plugin_action_ok')
    await runScan()
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) busy.value = false
  }
}

async function loadGlobalInstances() {
  if (!isAdmin.value) return
  try {
    const res = await api.get('/wordpress/instances')
    allInstances.value = Array.isArray(res?.instances) ? res.instances : []
  } catch {
    allInstances.value = []
  }
}

async function openOptionsTab() {
  subTab.value = 'options'
  if (!selectedSite.value) return
  optionsLoading.value = true
  try {
    const res = await api.get(`/sites/${selectedSite.value}/wordpress/options`)
    wpOptions.value = { ...(res?.options || {}) }
  } catch (e) {
    error.value = e.message
  } finally {
    optionsLoading.value = false
  }
}

async function saveOptions() {
  if (!selectedSite.value) return
  savingOptions.value = true
  clearBanners()
  try {
    await api.patch(`/sites/${selectedSite.value}/wordpress/options`, { options: wpOptions.value })
    notice.value = t('wp_toolkit.options_saved')
  } catch (e) {
    error.value = e.message
  } finally {
    savingOptions.value = false
  }
}

onMounted(async () => {
  await Promise.all([loadVulnStatus(), loadGlobalInstances()])
  try {
    await initSiteContext()
  } catch (e) {
    error.value = e.message
  }
})
</script>

<style scoped>
.page-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }
.tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
.tab-btn { padding: 7px 13px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface); color: var(--muted); cursor: pointer; font-size: 12.5px; font-weight: 500; transition: all var(--t-fast) var(--ease-swiss); }
.tab-btn:hover { color: var(--ink); background: var(--surface-hover); }
.tab-btn.active { background: var(--primary); border-color: var(--primary); color: var(--primary-fg); font-weight: 600; }
.empty-box { text-align: center; padding: 40px 20px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; margin: 0; font-size: 13px; cursor: pointer; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.kpi { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 12px 14px; background: var(--surface-2); }
.kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.kpi-val { font-size: 18px; font-weight: 700; }
.kpi-ok { color: var(--ok); }
.kpi-warn { color: var(--warn); }
.kpi-err { color: var(--danger); }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
</style>
