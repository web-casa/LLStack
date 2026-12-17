<template>
  <Layout>
    <div class="page">
      <h1>{{ $t('cloudflare.title') }}</h1>
      <div v-if="notice" class="alert ok">{{ notice }}</div>
      <div v-if="error" class="alert error">{{ error }}</div>

      <!-- Global Account Card -->
      <div class="card" style="margin-bottom:20px">
        <h2 style="display:flex;align-items:center;gap:12px;margin:0">
          {{ $t('cloudflare.account_title') }}
          <span v-if="isConnected" class="badge ok" style="font-size:12px;font-weight:normal">{{ $t('cloudflare.connected') }}</span>
          <span v-else class="badge err" style="font-size:12px;font-weight:normal">{{ $t('cloudflare.not_connected') }}</span>
        </h2>
        <p class="muted text-sm" style="margin-bottom:12px">
          {{ $t('cloudflare.account_desc') }}
        </p>
        <div class="row" style="gap:12px">
          <div style="flex:1">
            <label>{{ $t('cloudflare.email') }}</label>
            <input v-model="account.email" type="email" :placeholder="$t('cloudflare.email_placeholder')" />
          </div>
          <div style="flex:1">
            <label>{{ $t('cloudflare.api_token') }}</label>
            <input v-model="account.api_token" type="password" :placeholder="$t('cloudflare.api_token_placeholder')" />
          </div>
        </div>
        <div style="display:flex;gap:10px;margin-top:14px;align-items:center">
          <button class="btn primary" @click="saveAccount" :disabled="saving">
            {{ saving ? $t('cloudflare.saving') : $t('common.save') }}
          </button>
          <button v-if="isConnected" class="btn" @click="verifyToken" :disabled="verifying">
            {{ verifying ? $t('cloudflare.verifying') : $t('cloudflare.verify_token') }}
          </button>
          <button v-if="isConnected" class="btn" @click="loadZones" :disabled="loadingZones">
            {{ loadingZones ? $t('cloudflare.loading') : $t('cloudflare.refresh_zones') }}
          </button>
          <button v-if="isConnected" class="btn danger" style="margin-left:auto" @click="disconnectAccount" :disabled="saving">
            {{ $t('cloudflare.disconnect') }}
          </button>
        </div>

        <!-- Zone List -->
        <div v-if="zones.length" style="margin-top:16px">
          <table>
            <thead><tr><th>{{ $t('cloudflare.domain') }}</th><th>{{ $t('cloudflare.status') }}</th><th>{{ $t('cloudflare.plan') }}</th><th style="text-align:right">{{ $t('cloudflare.action') }}</th></tr></thead>
            <tbody>
              <tr v-for="z in zones" :key="z.id">
                <td><strong>{{ z.name }}</strong></td>
                <td><span class="badge" :class="z.status === 'active' ? 'ok' : 'err'">{{ z.status }}</span></td>
                <td class="muted">{{ z.plan?.name || '—' }}</td>
                <td style="text-align:right">
                  <template v-if="getSiteByDomain(z.name)">
                    <span v-if="hasZoneMapping(getSiteByDomain(z.name).id, z.id)" class="badge ok">{{ $t('cloudflare.added_to_panel') }}</span>
                    <button v-else class="btn primary btn-sm" @click="autoMapSite(getSiteByDomain(z.name).id, z.id)">{{ $t('cloudflare.map_btn') }}</button>
                  </template>
                  <button v-else class="btn primary btn-sm" @click="openImportModal(z)">{{ $t('cloudflare.import_btn') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Site Selector -->
      <div class="card" style="margin-bottom:20px">
        <div class="row" style="gap:12px;align-items:flex-end">
          <div style="flex:1">
            <label>{{ $t('cloudflare.select_site') }}</label>
            <select v-model="siteId" @change="onSiteChange">
              <option value="">{{ $t('cloudflare.select_site_placeholder') }}</option>
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <div v-if="siteId" style="flex:2">
            <label style="display:flex;justify-content:space-between">
              {{ $t('cloudflare.zone_id') }}
              <a v-if="!siteCF.zone_id && isConnected" href="#" @click.prevent="findAndMapZone" style="font-size:12px;text-decoration:none">{{ $t('cloudflare.find_and_map') }}</a>
            </label>
            <input v-model="siteCF.zone_id" placeholder="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" />
          </div>
          <div v-if="siteId" style="flex:1;display:flex;align-items:center;gap:8px;padding-top:18px">
            <input type="checkbox" v-model="siteCF.proxy_enabled" id="proxy" style="width:auto" />
            <label for="proxy" style="margin:0">{{ $t('cloudflare.proxy') }}</label>
          </div>
          <button v-if="siteId" class="btn primary" style="margin-top:18px" @click="saveSiteCF">{{ $t('common.save') }}</button>
        </div>
      </div>

      <!-- Tabbed Content (when site + zone_id selected) -->
      <div v-if="siteId && siteCF.zone_id">
        <div class="tab-nav" style="display:flex;gap:4px;margin-bottom:16px">
          <button v-for="tab in tabs" :key="tab.id"
            class="btn"
            :class="{ primary: activeTab === tab.id }"
            @click="switchTab(tab.id)">
            {{ $t(tab.labelKey) }}
          </button>
        </div>

        <!-- DNS Records -->
        <div v-if="activeTab === 'dns'" class="card">
          <h2>{{ $t('cloudflare.dns_title') }}</h2>
          <div class="row" style="gap:8px;margin-bottom:14px;flex-wrap:wrap">
            <select v-model="newRec.type" style="width:90px">
              <option>A</option><option>AAAA</option><option>CNAME</option>
              <option>MX</option><option>TXT</option><option>NS</option>
            </select>
            <input v-model="newRec.name" :placeholder="$t('cloudflare.dns_name_placeholder')" style="flex:1;min-width:120px" />
            <input v-model="newRec.content" :placeholder="$t('cloudflare.content_placeholder')" style="flex:2;min-width:160px" />
            <input v-model.number="newRec.ttl" type="number" placeholder="TTL" style="width:70px" />
            <label style="display:flex;align-items:center;gap:4px;margin:0">
              <input type="checkbox" v-model="newRec.proxied" style="width:auto" /> {{ $t('cloudflare.proxy') }}
            </label>
            <button class="btn primary" @click="createDNS" :disabled="!newRec.name || !newRec.content">+ {{ $t('cloudflare.add_record') }}</button>
          </div>
          <table>
            <thead><tr><th>{{ $t('cloudflare.type') }}</th><th>{{ $t('cloudflare.name') }}</th><th>{{ $t('cloudflare.content') }}</th><th>TTL</th><th>{{ $t('cloudflare.proxy') }}</th><th>{{ $t('cloudflare.last_modified') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="rec in dnsRecords" :key="rec.id">
                <td><span class="badge badge-secondary">{{ rec.type }}</span></td>
                <td class="mono">{{ rec.name }}</td>
                <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" :title="rec.content">{{ rec.content }}</td>
                <td class="muted">{{ rec.ttl === 1 ? $t('cloudflare.auto') : rec.ttl }}</td>
                <td>{{ rec.proxied ? 'PROXIED' : 'DNS ONLY' }}</td>
                <td class="muted" style="font-size:12px">{{ rec.modified?.split('T')[0] || '—' }}</td>
                <td><button class="btn danger btn-sm" @click="deleteDNS(rec.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!dnsRecords.length"><td colspan="7" class="muted">{{ $t('cloudflare.no_dns') }}</td></tr>
            </tbody>
          </table>
        </div>

        <!-- Zone Settings -->
        <div v-if="activeTab === 'settings'" class="card">
          <h2>{{ $t('cloudflare.zone_settings_title') }}</h2>
          <div v-if="zoneSettings && zoneSettings.error" class="alert error">
            <strong>{{ $t('cloudflare.settings_fetch_failed') }}</strong> {{ zoneSettings.error }} <br><br>
            {{ $t('cloudflare.settings_error_hint') }}
          </div>
          <div v-else-if="!zoneSettings" class="muted">{{ $t('cloudflare.loading') }}</div>
          <div v-else style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
            <div>
              <label>{{ $t('cloudflare.ssl_mode') }}</label>
              <select v-model="zoneSettings.ssl" @change="updateSetting('ssl', zoneSettings.ssl)">
                <option value="off">{{ $t('cloudflare.ssl_off') }}</option>
                <option value="flexible">Flexible</option>
                <option value="full">Full</option>
                <option value="strict">Full (Strict)</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.min_tls') }}</label>
              <select v-model="zoneSettings.min_tls_version" @change="updateSetting('min_tls_version', zoneSettings.min_tls_version)">
                <option value="1.0">TLS 1.0</option>
                <option value="1.1">TLS 1.1</option>
                <option value="1.2">TLS 1.2 ({{ $t('cloudflare.recommended') }})</option>
                <option value="1.3">TLS 1.3</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.security_level') }}</label>
              <select v-model="zoneSettings.security_level" @change="updateSetting('security_level', zoneSettings.security_level)">
                <option value="essentially_off">{{ $t('cloudflare.off') }}</option>
                <option value="low">{{ $t('cloudflare.sec_low') }}</option>
                <option value="medium">{{ $t('cloudflare.sec_medium') }}</option>
                <option value="high">{{ $t('cloudflare.sec_high') }}</option>
                <option value="under_attack">{{ $t('cloudflare.sec_under_attack') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.cache_level') }}</label>
              <select v-model="zoneSettings.cache_level" @change="updateSetting('cache_level', zoneSettings.cache_level)">
                <option value="simplified">{{ $t('cloudflare.cache_simplified') }}</option>
                <option value="basic">{{ $t('cloudflare.cache_basic') }}</option>
                <option value="aggressive">{{ $t('cloudflare.cache_aggressive') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.rocket_loader') }}</label>
              <select v-model="zoneSettings.rocket_loader" @change="updateSetting('rocket_loader', zoneSettings.rocket_loader)">
                <option value="off">{{ $t('cloudflare.off') }}</option>
                <option value="auto">{{ $t('cloudflare.auto') }}</option>
                <option value="on">{{ $t('cloudflare.on') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.bot_fight_mode') }}</label>
              <select v-model="zoneSettings.bot_fight_mode" @change="updateSetting('bot_fight_mode', zoneSettings.bot_fight_mode)">
                <option value="off">{{ $t('cloudflare.off') }}</option>
                <option value="on">{{ $t('cloudflare.on') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.always_https') }}</label>
              <select v-model="zoneSettings.always_https" @change="updateSetting('always_use_https', zoneSettings.always_https)">
                <option value="off">{{ $t('cloudflare.off') }}</option>
                <option value="on">{{ $t('cloudflare.on') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('cloudflare.browser_cache_ttl') }}</label>
              <input type="number" v-model.number="zoneSettings.browser_cache_ttl"
                @change="updateSetting('browser_cache_ttl', zoneSettings.browser_cache_ttl)" />
            </div>
            <div>
              <label>{{ $t('cloudflare.minify') }}</label>
              <div style="display:flex;gap:16px;padding-top:8px">
                <label style="margin:0;display:flex;gap:4px">
                  <input type="checkbox" v-model="zoneSettings.minify.css" style="width:auto"
                    @change="updateSetting('minify', minifyPayload)" /> CSS
                </label>
                <label style="margin:0;display:flex;gap:4px">
                  <input type="checkbox" v-model="zoneSettings.minify.html" style="width:auto"
                    @change="updateSetting('minify', minifyPayload)" /> HTML
                </label>
                <label style="margin:0;display:flex;gap:4px">
                  <input type="checkbox" v-model="zoneSettings.minify.js" style="width:auto"
                    @change="updateSetting('minify', minifyPayload)" /> JS
                </label>
              </div>
            </div>
          </div>
        </div>

        <!-- Cache -->
        <div v-if="activeTab === 'cache'" class="card">
          <h2>{{ $t('cloudflare.cache_title') }}</h2>
          <div class="row" style="gap:12px;margin-bottom:16px">
            <button class="btn danger" @click="purgeAll" :disabled="purging">
              {{ purging ? $t('cloudflare.purging') : $t('cloudflare.purge_all') }}
            </button>
          </div>
          <div>
            <label>{{ $t('cloudflare.purge_urls_label') }}</label>
            <textarea v-model="purgeURLsText" rows="4"
              :placeholder="$t('cloudflare.purge_urls_placeholder')"
              style="font-family:monospace;font-size:13px" />
            <button class="btn primary" style="margin-top:8px" @click="purgeURLs" :disabled="purging">
              {{ $t('cloudflare.purge_urls_btn') }}
            </button>
          </div>
        </div>

        <!-- Firewall -->
        <div v-if="activeTab === 'firewall'" class="card">
          <h2>{{ $t('cloudflare.firewall_title') }}</h2>
          <div style="background:var(--bg2);border-radius:8px;padding:14px;margin-bottom:16px">
            <h3 style="margin:0 0 10px">{{ $t('cloudflare.new_rule') }}</h3>
            <div class="row" style="gap:10px;flex-wrap:wrap">
              <input v-model="newRule.description" :placeholder="$t('cloudflare.rule_desc_placeholder')" style="flex:1;min-width:160px" />
              <select v-model="newRule.action" style="width:180px">
                <option value="block">{{ $t('cloudflare.action_block') }}</option>
                <option value="challenge">{{ $t('cloudflare.action_challenge') }}</option>
                <option value="js_challenge">{{ $t('cloudflare.action_js_challenge') }}</option>
                <option value="managed_challenge">{{ $t('cloudflare.action_managed_challenge') }}</option>
                <option value="allow">{{ $t('cloudflare.action_allow') }}</option>
                <option value="log">{{ $t('cloudflare.action_log') }}</option>
              </select>
            </div>
            <div style="margin-top:10px">
              <label>{{ $t('cloudflare.expression_label') }}</label>
              <input v-model="newRule.expression" placeholder='(ip.country eq "CN") or (cf.threat_score gt 25)' class="mono" />
              <small class="muted">{{ $t('cloudflare.expression_hint') }}</small>
            </div>
            <button class="btn primary" style="margin-top:10px" @click="createFirewallRule"
              :disabled="!newRule.expression || !newRule.action">
              + {{ $t('cloudflare.add_rule') }}
            </button>
          </div>
          <table>
            <thead><tr><th>{{ $t('cloudflare.description') }}</th><th>{{ $t('cloudflare.action') }}</th><th>{{ $t('cloudflare.expression') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="rule in firewallRules" :key="rule.id">
                <td>{{ rule.description || '—' }}</td>
                <td><span class="badge" :class="rule.action === 'block' ? 'err' : rule.action === 'allow' ? 'ok' : ''">{{ rule.action }}</span></td>
                <td class="mono" style="font-size:12px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" :title="rule.expression">{{ rule.expression }}</td>
                <td><button class="btn danger btn-sm" @click="deleteFirewallRule(rule.id)">{{ $t('common.delete') }}</button></td>
              </tr>
              <tr v-if="!firewallRules.length"><td colspan="4" class="muted">{{ $t('cloudflare.no_rules') }}</td></tr>
            </tbody>
          </table>
        </div>

        <!-- Analytics -->
        <div v-if="activeTab === 'analytics'" class="card">
          <h2>{{ $t('cloudflare.analytics_title') }}</h2>
          <div class="row" style="gap:10px;margin-bottom:16px">
            <button class="btn" :class="{ primary: analyticsPeriod === '-1440' }" @click="loadAnalytics('-1440')">{{ $t('cloudflare.last_24h') }}</button>
            <button class="btn" :class="{ primary: analyticsPeriod === '-10080' }" @click="loadAnalytics('-10080')">{{ $t('cloudflare.last_7d') }}</button>
            <button class="btn" :class="{ primary: analyticsPeriod === '-43200' }" @click="loadAnalytics('-43200')">{{ $t('cloudflare.last_30d') }}</button>
          </div>
          <div v-if="analytics" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px">
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.total_requests') }}</div>
              <div class="stat-value">{{ fmt(analytics.requests?.total) }}</div>
              <div class="stat-sub muted">{{ $t('cloudflare.cached_label') }}: {{ fmt(analytics.requests?.cached) }}</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.bandwidth') }}</div>
              <div class="stat-value">{{ fmtBytes(analytics.bandwidth?.total) }}</div>
              <div class="stat-sub muted">{{ $t('cloudflare.cached_label') }}: {{ fmtBytes(analytics.bandwidth?.cached) }}</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.threats') }}</div>
              <div class="stat-value" style="color:var(--danger)">{{ fmt(analytics.threats?.total) }}</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.pageviews') }}</div>
              <div class="stat-value">{{ fmt(analytics.pageviews?.total) }}</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.unique_visitors') }}</div>
              <div class="stat-value">{{ fmt(analytics.uniques?.all) }}</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">{{ $t('cloudflare.cache_ratio') }}</div>
              <div class="stat-value" style="color:var(--primary)">
                {{ analytics.requests?.total ? Math.round(analytics.requests.cached / analytics.requests.total * 100) : 0 }}%
              </div>
            </div>
          </div>
          <div v-else class="muted">{{ $t('cloudflare.analytics_loading') }}</div>
        </div>
      </div>

      <div v-else-if="siteId && !siteCF.zone_id" class="alert warn">
        {{ $t('cloudflare.no_zone_alert') }}
      </div>
    </div>

    <!-- Import Modal -->
    <div v-if="importModal.show" class="modal-overlay" @click.self="importModal.show = false">
      <div class="modal card">
        <h2>{{ $t('cloudflare.import_title') }}</h2>
        <p class="muted text-sm" style="margin-bottom:16px">
          <strong>{{ importModal.zone.name }}</strong> {{ $t('cloudflare.import_desc') }}
        </p>
        <div style="display:flex;flex-direction:column;gap:12px;margin-bottom:20px">
          <div>
            <label>{{ $t('cloudflare.domain') }}</label>
            <input :value="importModal.zone.name" disabled />
          </div>
          <div class="row" style="gap:12px">
            <div style="flex:1">
              <label>{{ $t('cloudflare.app_type') }}</label>
              <select v-model="importModal.app_type">
                <option value="php">PHP</option>
                <option value="nodejs">Node.js</option>
              </select>
            </div>
            <div style="flex:1" v-if="importModal.app_type === 'php'">
              <label>{{ $t('cloudflare.php_version') }}</label>
              <select v-model="importModal.php_version">
                <option value="8.5">8.5 ({{ $t('cloudflare.recommended') }})</option>
                <option value="8.4">8.4</option>
                <option value="8.3">8.3</option>
                <option value="8.2">8.2</option>
              </select>
            </div>
            <div style="flex:1" v-if="importModal.app_type === 'nodejs'">
              <label>{{ $t('cloudflare.node_version') }}</label>
              <select v-model="importModal.node_version">
                <option value="22">Node.js 22 LTS</option>
                <option value="24">Node.js 24 LTS</option>
                <option value="26">Node.js 26 Current</option>
              </select>
            </div>
          </div>
        </div>
        <div style="display:flex;gap:10px;justify-content:flex-end">
          <button class="btn" @click="importModal.show = false" :disabled="importModal.busy">{{ $t('common.cancel') }}</button>
          <button class="btn primary" @click="executeImport" :disabled="importModal.busy">
            {{ importModal.busy ? $t('cloudflare.creating') : $t('cloudflare.import_confirm') }}
          </button>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
let cfLoadSeq = 0

const notice = ref('')
const error  = ref('')
const { sites, siteId, init: initSiteContext } = useSiteContext(() => onSiteChange())
const zones  = ref([])
const saving = ref(false)
const verifying = ref(false)
const loadingZones = ref(false)
const purging = ref(false)
const purgeURLsText = ref('')
const analyticsPeriod = ref('-1440')

const account = ref({ email: '', api_token: '' })
const isConnected = computed(() => account.value.api_token.startsWith('••••') || account.value.api_token.length > 10)
const siteCF  = ref({ zone_id: '', proxy_enabled: true, api_token: '' })

const importModal = ref({
  show: false,
  busy: false,
  zone: null,
  app_type: 'php',
  php_version: '8.5',
  node_version: '24'
})

const tabs = [
  { id: 'dns',       labelKey: 'cloudflare.tab_dns' },
  { id: 'settings',  labelKey: 'cloudflare.tab_settings' },
  { id: 'cache',     labelKey: 'cloudflare.tab_cache' },
  { id: 'firewall',  labelKey: 'cloudflare.tab_firewall' },
  { id: 'analytics', labelKey: 'cloudflare.tab_analytics' },
]
const activeTab = ref('dns')

const dnsRecords = ref([])
const newRec = ref({ type: 'A', name: '', content: '', ttl: 1, proxied: false })

const zoneSettings = ref(null)
const minifyPayload = computed(() => ({
  css:  zoneSettings.value?.minify.css  ? 'on' : 'off',
  html: zoneSettings.value?.minify.html ? 'on' : 'off',
  js:   zoneSettings.value?.minify.js   ? 'on' : 'off',
}))

const firewallRules = ref([])
const newRule = ref({ description: '', expression: '', action: 'block', enabled: true })

const analytics = ref(null)

function fmt(n) { return n?.toLocaleString() ?? '—' }
function fmtBytes(b) {
  if (!b) return '—'
  if (b < 1024) return b + ' B'
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB'
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB'
  return (b / 1073741824).toFixed(2) + ' GB'
}

function clear() { notice.value = ''; error.value = '' }

async function loadAccount() {
  try {
    const a = await api('/cloudflare/account')
    account.value = { email: a.email || '', api_token: a.api_token || '' }
  } catch (e) { /* not configured yet */ }
}

async function disconnectAccount() {
  if (!confirm(t('cloudflare.confirm_disconnect'))) return
  clear(); saving.value = true
  try {
    await api('/cloudflare/account', { method: 'POST', body: { email: '', api_token: '', disconnect: true } })
    account.value = { email: '', api_token: '' }
    zones.value = []
    notice.value = t('cloudflare.disconnected')
  } catch (e) { error.value = e.message } finally { saving.value = false }
}

async function saveAccount() {
  clear(); saving.value = true
  try {
    await api('/cloudflare/account', { method: 'POST', body: account.value })
    notice.value = t('cloudflare.account_saved')
  } catch (e) { error.value = e.message } finally { saving.value = false }
}

async function verifyToken() {
  clear(); verifying.value = true
  try {
    const rawTok = account.value.api_token.startsWith('••••') ? '' : account.value.api_token
    await api('/cloudflare/verify', { method: 'POST', body: { token: rawTok } })
    notice.value = t('cloudflare.token_valid')
  } catch (e) { error.value = e.message } finally { verifying.value = false }
}

async function loadZones() {
  clear(); loadingZones.value = true
  try {
    zones.value = await api('/cloudflare/zones')
    if (siteId.value && !siteCF.value.zone_id) {
      await findAndMapZone()
    }
  }
  catch (e) { error.value = e.message } finally { loadingZones.value = false }
}

async function findAndMapZone() {
  if (!siteId.value || zones.value.length === 0) return
  const currentSite = sites.value.find(st => st.id === siteId.value)
  if (!currentSite) return
  const siteDomain = currentSite.name || currentSite.domain || ''
  const matchedZone = zones.value.find(z => siteDomain === z.name || siteDomain.endsWith('.' + z.name))
  if (matchedZone) {
    siteCF.value.zone_id = matchedZone.id
    await saveSiteCF()
  } else {
    notice.value = t('cloudflare.zone_not_found')
  }
}

function getSiteByDomain(domain) {
  return sites.value.find(s => (s.name || s.domain) === domain)
}

function hasZoneMapping() {
  return false
}

async function autoMapSite(matchedSiteId, zoneId) {
  clear()
  try {
    siteId.value = matchedSiteId
    await api(`/sites/${matchedSiteId}/cloudflare`, { method: 'POST', body: { zone_id: zoneId, proxy_enabled: true, api_token: '' } })
    notice.value = t('cloudflare.mapped_ok')
    await onSiteChange()
  } catch (e) {
    error.value = e.message
  }
}

function openImportModal(zone) {
  importModal.value = { show: true, busy: false, zone, app_type: 'php', php_version: '8.5', node_version: '24' }
}

async function executeImport() {
  const z = importModal.value.zone
  importModal.value.busy = true
  error.value = ''

  try {
    const out = await api('/sites', {
      method: 'POST',
      body: {
        domain: z.name,
        app_type: importModal.value.app_type,
        php_version: importModal.value.php_version,
        node_version: importModal.value.node_version,
        limits: { disk_mb: 5120, inodes: 100000, pids_max: 100, memory_max: 1073741824, memory_high: 858993459, cpu_max: 'max' }
      }
    })

    await api(`/sites/${out.id}/cloudflare`, {
      method: 'POST',
      body: { zone_id: z.id, proxy_enabled: true, api_token: '' }
    })

    sites.value = await api('/sites').catch(() => [])
    siteId.value = out.id
    importModal.value.show = false
    notice.value = t('cloudflare.import_done', { domain: z.name })
    await onSiteChange()
  } catch (e) {
    error.value = t('cloudflare.error', { message: e.message })
  } finally {
    importModal.value.busy = false
  }
}

async function onSiteChange() {
  const seq = ++cfLoadSeq
  const targetSite = siteId.value
  dnsRecords.value = []; zoneSettings.value = null; firewallRules.value = []; analytics.value = null
  siteCF.value = { zone_id: '', proxy_enabled: true, api_token: '' }
  if (!targetSite) return
  try {
    const s = await api(`/sites/${targetSite}/cloudflare`)
    if (seq !== cfLoadSeq || siteId.value !== targetSite) return
    siteCF.value = { zone_id: s.zone_id || '', proxy_enabled: s.proxy_enabled ?? true, api_token: '' }

    if (!siteCF.value.zone_id && zones.value.length > 0) {
      const currentSite = sites.value.find(st => st.id === targetSite)
      const siteDomain = currentSite?.name || currentSite?.domain || ''
      if (siteDomain) {
        const matchedZone = zones.value.find(z => z.name === siteDomain || siteDomain.endsWith('.' + z.name))
        if (matchedZone) {
          siteCF.value.zone_id = matchedZone.id
          await saveSiteCF()
          return
        }
      }
    }

    if (siteCF.value.zone_id) await switchTab('dns')
  } catch (e) { if (seq === cfLoadSeq) error.value = e.message }
}

async function saveSiteCF() {
  clear()
  try {
    await api(`/sites/${siteId.value}/cloudflare`, { method: 'POST', body: siteCF.value })
    notice.value = t('cloudflare.settings_saved')
    if (siteCF.value.zone_id) switchTab('dns')
  } catch (e) { error.value = e.message }
}

async function switchTab(tab) {
  activeTab.value = tab
  clear()
  const seq = cfLoadSeq
  const targetSite = siteId.value
  if (!targetSite || !siteCF.value.zone_id) return
  try {
    if (tab === 'dns' && !dnsRecords.value.length) {
      const out = await api(`/sites/${targetSite}/cloudflare/dns`)
      if (seq !== cfLoadSeq || siteId.value !== targetSite) return
      dnsRecords.value = out
    }
    if (tab === 'settings' && !zoneSettings.value) {
      try {
        const out = await api(`/sites/${targetSite}/cloudflare/settings`)
        if (seq !== cfLoadSeq || siteId.value !== targetSite) return
        zoneSettings.value = out
      } catch (err) {
        if (seq !== cfLoadSeq || siteId.value !== targetSite) return
        zoneSettings.value = { error: err.message }
      }
    }
    if (tab === 'firewall' && !firewallRules.value.length) {
      const out = await api(`/sites/${targetSite}/cloudflare/firewall`)
      if (seq !== cfLoadSeq || siteId.value !== targetSite) return
      firewallRules.value = out
    }
    if (tab === 'analytics')
      loadAnalytics(analyticsPeriod.value)
  } catch (e) {
    if (seq === cfLoadSeq && siteId.value === targetSite) error.value = e.message
  }
}

async function createDNS() {
  clear()
  try {
    const rec = await api(`/sites/${siteId.value}/cloudflare/dns`, { method: 'POST', body: newRec.value })
    dnsRecords.value.unshift(rec)
    newRec.value = { type: 'A', name: '', content: '', ttl: 1, proxied: false }
    notice.value = t('cloudflare.dns_added')
  } catch (e) { error.value = e.message }
}

async function deleteDNS(id) {
  if (!confirm(t('cloudflare.confirm_delete_dns'))) return
  clear()
  try {
    await api(`/sites/${siteId.value}/cloudflare/dns/${id}`, { method: 'DELETE' })
    dnsRecords.value = dnsRecords.value.filter(r => r.id !== id)
    notice.value = t('cloudflare.dns_deleted')
  } catch (e) { error.value = e.message }
}

async function updateSetting(key, value) {
  clear()
  try {
    await api(`/sites/${siteId.value}/cloudflare/settings/${key}`, { method: 'PATCH', body: { value } })
    notice.value = t('cloudflare.setting_updated', { key })
  } catch (e) { error.value = e.message }
}

async function purgeAll() {
  if (!confirm(t('cloudflare.confirm_purge'))) return
  clear(); purging.value = true
  try {
    await api(`/sites/${siteId.value}/cloudflare/purge`, { method: 'POST', body: {} })
    notice.value = t('cloudflare.cache_purged')
  } catch (e) { error.value = e.message } finally { purging.value = false }
}

async function purgeURLs() {
  const urls = purgeURLsText.value.split('\n').map(u => u.trim()).filter(Boolean)
  if (!urls.length) return
  clear(); purging.value = true
  try {
    await api(`/sites/${siteId.value}/cloudflare/purge-urls`, { method: 'POST', body: { urls } })
    notice.value = t('cloudflare.urls_purged', { count: urls.length })
    purgeURLsText.value = ''
  } catch (e) { error.value = e.message } finally { purging.value = false }
}

async function createFirewallRule() {
  clear()
  try {
    const rule = await api(`/sites/${siteId.value}/cloudflare/firewall`, { method: 'POST', body: newRule.value })
    firewallRules.value.unshift(rule)
    newRule.value = { description: '', expression: '', action: 'block', enabled: true }
    notice.value = t('cloudflare.rule_added')
  } catch (e) { error.value = e.message }
}

async function deleteFirewallRule(id) {
  if (!confirm(t('cloudflare.confirm_delete_rule'))) return
  clear()
  try {
    await api(`/sites/${siteId.value}/cloudflare/firewall/${id}`, { method: 'DELETE' })
    firewallRules.value = firewallRules.value.filter(r => r.id !== id)
    notice.value = t('cloudflare.rule_deleted')
  } catch (e) { error.value = e.message }
}

async function loadAnalytics(period) {
  analyticsPeriod.value = period; clear()
  const seq = cfLoadSeq
  const targetSite = siteId.value
  if (!targetSite) return
  try {
    const out = await api(`/sites/${targetSite}/cloudflare/analytics?since=${period}`)
    if (seq !== cfLoadSeq || siteId.value !== targetSite || analyticsPeriod.value !== period) return
    analytics.value = out
  } catch (e) {
    if (seq === cfLoadSeq && siteId.value === targetSite) error.value = e.message
  }
}

onMounted(async () => {
  await loadAccount()
  if (isConnected.value) {
    await loadZones()
  }
  await initSiteContext()
})
</script>

<style scoped>
.stat-card {
  background: var(--bg2);
  border-radius: 10px;
  padding: 16px;
  text-align: center;
}
.stat-label { font-size: 12px; color: var(--text-muted); text-transform: uppercase; margin-bottom: 6px; }
.stat-value { font-size: 28px; font-weight: 700; }
.modal-overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: rgba(0,0,0,0.5); display: flex; align-items: center; justify-content: center; z-index: 999; }
.modal { background: var(--surface); border: 1px solid var(--border); width: 450px; max-width: 90vw; padding: 24px; border-radius: var(--radius-lg); box-shadow: var(--shadow-overlay); }
.stat-sub   { font-size: 12px; margin-top: 4px; }
.mono       { font-family: monospace; }
</style>
