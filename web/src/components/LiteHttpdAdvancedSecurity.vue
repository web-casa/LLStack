<template>
  <div class="m5-adv">
    <div v-if="error" class="alert error">{{ error }}</div>
    <div v-if="notice" class="alert ok">{{ notice }}</div>

    <!-- Opt-In Feature Flag Gate -->
    <div class="card flag-card">
      <div class="row" style="align-items: center; gap: 12px; flex-wrap: wrap">
        <div>
          <div style="display: flex; align-items: center; gap: 8px">
            <h2 style="margin: 0">{{ $t('m5.adv_title') }}</h2>
            <span class="badge" :class="featureEnabled ? 'ok' : 'warn'">
              {{ featureEnabled ? $t('m5.flag_enabled') : $t('m5.flag_disabled') }}
            </span>
          </div>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.adv_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn" :class="featureEnabled ? 'danger' : 'primary'" :disabled="toggling" @click="toggleFeature">
          {{ featureEnabled ? $t('m5.disable_feature') : $t('m5.enable_feature') }}
        </button>
      </div>
    </div>

    <!-- 1. ModSecurity 3.0.17: Separated .htaccess Bridge vs Native OLS CRS -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px">
        <h2 style="margin: 0">{{ $t('m5.modsec_title') }}</h2>
        <span class="badge warn">{{ $t('m5.experimental_badge') }}</span>
      </div>
      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.modsec_bridge_title') }}</h3>
          <p class="muted" style="font-size: 12px">{{ $t('m5.modsec_bridge_note') }}</p>
          <div class="row" style="gap: 10px; align-items: center; margin-top: 10px">
            <select v-model="modsecMode" :disabled="!siteId || !featureEnabled || modsecBusy || siteLoading">
              <option value="inherit">{{ $t('m5.modsec_inherit') }}</option>
              <option value="on">SecRuleEngine On</option>
              <option value="off">SecRuleEngine Off</option>
            </select>
            <button class="btn primary" :disabled="!siteId || !featureEnabled || modsecBusy || siteLoading" @click="saveModSecBridge">
              {{ $t('common.save') }}
            </button>
          </div>
        </div>
        <div class="sub-box">
          <h3>{{ $t('m5.modsec_native_title') }}</h3>
          <p class="muted" style="font-size: 12px">{{ $t('m5.modsec_native_note') }}</p>
          <div v-if="modsecNative" class="kv-list">
            <div><span class="muted">mod_security.so:</span> <span class="mono">{{ modsecNative.module_installed ? modsecNative.module_path : $t('m5.not_installed') }}</span></div>
            <div><span class="muted">OWASP CRS:</span> <span class="mono">{{ modsecNative.crs_installed ? modsecNative.crs_path : $t('m5.not_installed') }}</span></div>
            <div><span class="muted">OLS Config:</span> <span class="badge" :class="modsecNative.module_configured ? 'ok' : 'warn'">{{ modsecNative.module_configured ? 'loaded' : 'inactive' }}</span></div>
          </div>
        </div>
      </div>
    </div>

    <!-- 2. AIPolicy + VerifiedBot + AIPolicyVerify (with Fail-Closed 500 Preflight) -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.ai_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.ai_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn btn-sm" :disabled="botsBusy" @click="checkVerifiedBots">{{ $t('m5.check_bundle') }}</button>
        <button class="btn btn-sm primary" :disabled="!featureEnabled || botsBusy" @click="updateVerifiedBots">{{ $t('m5.sync_bundle') }}</button>
      </div>

      <div v-if="botsCheck" class="alert" :class="botsCheck.valid ? 'ok' : 'warn'" style="margin-bottom: 14px">
        <strong style="margin-right: 6px">verified-bots.conf:</strong>
        <span v-if="botsCheck.valid">
          OK (bots={{ botsCheck.bots_count }}, cidrs={{ botsCheck.cidrs_count }}, keys={{ botsCheck.active_keys_count }}, mode={{ botsCheck.mode }})
        </span>
        <span v-else>{{ String(botsCheck.reason || '').replace(/^verified-bots\.conf\s*:?\s*/i, '') }}</span>
      </div>

      <div v-if="aiCacheWarning" class="alert warn" style="margin-bottom: 14px">
        {{ aiCacheWarning }}
      </div>

      <div class="grid-3">
        <label class="inline-check">
          <input type="checkbox" v-model="ai.enabled" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>{{ $t('m5.ai_enable') }}</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" v-model="ai.signal_header" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>AIPolicySignal (Content-Signal)</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" v-model="ai.nonce_replay" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>VerifiedBotNonceReplay</span>
        </label>
      </div>

      <div class="grid-3" style="margin-top: 12px">
        <div>
          <label>search</label>
          <select v-model="ai.search_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
        <div>
          <label>ai-train</label>
          <select v-model="ai.ai_train_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
        <div>
          <label>ai-input</label>
          <select v-model="ai.ai_input_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
      </div>

      <div class="grid-3" style="margin-top: 12px">
        <div>
          <label>AIPolicyVerify</label>
          <select v-model="ai.verify_mode" :disabled="!featureEnabled || !siteId">
            <option value="off">Off</option>
            <option value="spoof-deny">spoof-deny</option>
            <option value="spoof-challenge">spoof-challenge</option>
            <option value="require-verified">require-verified</option>
          </select>
        </div>
        <div>
          <label>VerifiedBotSigPolicy</label>
          <select v-model="ai.sig_policy" :disabled="!featureEnabled || !siteId">
            <option value="strict">strict</option>
            <option value="compat">compat</option>
          </select>
        </div>
        <div>
          <label>AIPolicyLicense URL</label>
          <input v-model="ai.license_url" placeholder="/licenses/rsl.xml" :disabled="!featureEnabled || !siteId" />
        </div>
      </div>

      <div class="row" style="margin-top: 14px">
        <button class="btn primary" :disabled="!siteId || !featureEnabled || aiBusy || siteLoading" @click="saveAIPolicy">
          {{ $t('m5.save_ai_policy') }}
        </button>
      </div>
      <pre v-if="aiRendered" class="code-box">{{ aiRendered }}</pre>
    </div>

    <!-- 3. Ed25519 .htaccess Policy Integrity -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.policy_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.policy_lkg_note') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn btn-sm" @click="loadPolicyStatus">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="policyStatus" class="kv-list" style="margin-bottom: 12px">
        <div><span class="muted">CLI:</span> <span class="mono">{{ policyStatus.cli_available ? policyStatus.cli_path : $t('m5.not_installed') }}</span></div>
        <div><span class="muted">Private Key:</span> <span class="badge" :class="policyStatus.priv_key_exists ? 'ok' : 'warn'">{{ policyStatus.priv_key_exists ? policyStatus.priv_key_mode : 'missing' }}</span></div>
        <div><span class="muted">Active Key IDs:</span> <span class="mono">{{ (policyStatus.active_kids || []).join(', ') || '-' }}</span></div>
        <div v-if="policyStatus.site_policy">
          <span class="muted">Site Version / Mode:</span>
          <span class="mono">v{{ policyStatus.site_policy.policy_version }} ({{ policyStatus.site_policy.mode }} / {{ policyStatus.site_policy.on_error }})</span>
        </div>
      </div>

      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.policy_keygen_title') }}</h3>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <input v-model="keygenKid" placeholder="prod-2026" style="max-width: 180px" :disabled="!featureEnabled" />
            <label class="inline-check">
              <input type="checkbox" v-model="keygenRotate" style="width: auto" :disabled="!featureEnabled" />
              <span>{{ $t('m5.policy_rotate') }}</span>
            </label>
            <button class="btn btn-sm primary" :disabled="!featureEnabled || policyBusy || !keygenKid" @click="runKeygen">
              {{ $t('m5.policy_keygen_btn') }}
            </button>
          </div>
          <div class="row" style="gap: 8px; margin-top: 10px">
            <input v-model="revokeKid" placeholder="old-kid" style="max-width: 180px" :disabled="!featureEnabled" />
            <button class="btn btn-sm danger" :disabled="!featureEnabled || policyBusy || !revokeKid" @click="runRevokeKey">
              {{ $t('m5.policy_revoke_btn') }}
            </button>
          </div>
        </div>

        <div class="sub-box">
          <h3>{{ $t('m5.policy_site_actions') }}</h3>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <select v-model="signForm.mode" :disabled="!featureEnabled || !siteId" style="max-width: 150px">
              <option value="verify">verify</option>
              <option value="enforce-root">enforce-root</option>
            </select>
            <select v-model="signForm.on_error" :disabled="!featureEnabled || !siteId" style="max-width: 170px">
              <option value="last-known-good">last-known-good</option>
              <option value="fail-closed">fail-closed</option>
            </select>
            <input v-model="signForm.expires" placeholder="+30d" style="max-width: 90px" :disabled="!featureEnabled || !siteId" />
            <label class="inline-check">
              <input type="checkbox" v-model="signForm.generate_manifest" style="width: auto" :disabled="!featureEnabled || !siteId" />
              <span>manifest</span>
            </label>
          </div>
          <div class="row" style="gap: 8px; margin-top: 10px; flex-wrap: wrap">
            <button class="btn btn-sm primary" :disabled="!featureEnabled || !siteId || policyBusy || siteLoading" @click="runSignSite">{{ $t('m5.policy_sign_btn') }}</button>
            <button class="btn btn-sm" :disabled="!siteId || policyBusy || siteLoading" @click="runVerifySite">{{ $t('m5.policy_verify_btn') }}</button>
            <button class="btn btn-sm danger" :disabled="!siteId || policyBusy || siteLoading" @click="runEmergencyUnlock">{{ $t('m5.policy_unlock_btn') }}</button>
          </div>
          <div v-if="verifyResult" class="muted mono" style="margin-top: 8px; font-size: 12px">
            verified={{ verifyResult.verified }} (exit={{ verifyResult.exit_code }}) {{ verifyResult.stderr || verifyResult.stdout }}
          </div>
        </div>
      </div>
    </div>

    <!-- 4. litehttpd-firewalld & Restricted SHM Metrics -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.fw_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.fw_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn btn-sm" :disabled="fwBusy" @click="loadFirewalld">{{ $t('common.refresh') }}</button>
      </div>

      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.fw_status_title') }}</h3>
          <div v-if="fwStatus">
            <span class="badge" :class="fwStatus.state === 'ok' ? 'ok' : 'warn'">{{ fwStatus.state }}</span>
            <p v-if="!fwStatus.available" class="muted" style="font-size: 12px; margin-top: 6px">{{ fwStatus.reason }}</p>
            <pre v-else class="code-box">{{ JSON.stringify(fwStatus.status, null, 2) }}</pre>
          </div>
        </div>
        <div class="sub-box">
          <h3>{{ $t('m5.fw_metrics_title') }}</h3>
          <div v-if="fwMetrics">
            <span class="badge" :class="fwMetrics.state === 'ok' ? 'ok' : 'warn'">{{ fwMetrics.state }}</span>
            <p v-if="!fwMetrics.available" class="muted" style="font-size: 12px; margin-top: 6px">{{ fwMetrics.reason }}</p>
            <pre v-else class="code-box">{{ JSON.stringify(fwMetrics.metrics, null, 2) }}</pre>
          </div>
        </div>
      </div>

      <div class="row" style="gap: 8px; margin-top: 12px; flex-wrap: wrap; align-items: center">
        <input v-model="banForm.target" placeholder="203.0.113.42 or /24" style="max-width: 220px" :disabled="!featureEnabled" />
        <input v-model.number="banForm.ttl" type="number" min="0" max="2592000" placeholder="TTL (s, 0=perm)" style="max-width: 140px" :disabled="!featureEnabled" />
        <button class="btn btn-sm primary" :disabled="!featureEnabled || fwBusy || !banForm.target" @click="runBan">{{ $t('m5.fw_ban_btn') }}</button>
        <button class="btn btn-sm" :disabled="!featureEnabled || fwBusy || !banForm.target" @click="runUnban">{{ $t('m5.fw_unban_btn') }}</button>
        <div class="spacer"></div>
        <button class="btn btn-sm danger" :disabled="!featureEnabled || fwBusy" @click="runFlushAll">{{ $t('m5.fw_flush_all_btn') }}</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'

const props = defineProps({
  siteId: { type: String, default: '' },
})

const { t } = useI18n()
const error = ref('')
const notice = ref('')

const featureEnabled = ref(false)
const toggling = ref(false)

const modsecMode = ref('inherit')
const modsecNative = ref(null)
const modsecBusy = ref(false)

const botsCheck = ref(null)
const botsBusy = ref(false)

function defaultAIConfig() {
  return {
    enabled: false,
    search_action: 'allow',
    ai_train_action: 'deny',
    ai_input_action: 'allow',
    signal_header: true,
    license_url: '',
    verified_bot: false,
    nonce_replay: false,
    max_window: 300,
    sig_policy: 'strict',
    verify_mode: 'off',
  }
}

const aiBusy = ref(false)
const aiRendered = ref('')
const aiCacheWarning = ref('')
const ai = reactive(defaultAIConfig())
const siteLoading = ref(false)

const policyStatus = ref(null)
const policyBusy = ref(false)
const keygenKid = ref('prod-2026')
const keygenRotate = ref(false)
const revokeKid = ref('')
const verifyResult = ref(null)
const signForm = reactive({
  mode: 'verify',
  on_error: 'last-known-good',
  expires: '+30d',
  generate_manifest: true,
})

const fwStatus = ref(null)
const fwMetrics = ref(null)
const fwBusy = ref(false)
const banForm = reactive({ target: '', ttl: 3600 })

let loadSeq = 0
let policySeq = 0

function clearBanners() {
  error.value = ''
  notice.value = ''
}

async function loadFlags() {
  try {
    const res = await api.get('/features/m5')
    featureEnabled.value = Boolean(res?.litehttpd_advanced)
  } catch (e) {
    error.value = e.message
  }
}

async function toggleFeature() {
  clearBanners()
  toggling.value = true
  try {
    const res = await api.put('/features/m5', { litehttpd_advanced: !featureEnabled.value })
    featureEnabled.value = Boolean(res?.litehttpd_advanced)
    notice.value = featureEnabled.value ? t('m5.flag_enabled') : t('m5.flag_disabled')
  } catch (e) {
    error.value = e.message
  } finally {
    toggling.value = false
  }
}

async function loadSiteScoped() {
  const seq = ++loadSeq
  const target = props.siteId
  // Immediately clear stale site-scoped state to prevent cross-site form carry-over.
  modsecMode.value = 'inherit'
  Object.assign(ai, defaultAIConfig())
  aiRendered.value = ''
  aiCacheWarning.value = ''
  verifyResult.value = null
  if (!target) {
    siteLoading.value = false
    await loadPolicyStatus()
    return
  }
  siteLoading.value = true
  try {
    const [ms, ap] = await Promise.all([
      api.get(`/sites/${target}/litehttpd/modsec-bridge`),
      api.get(`/sites/${target}/litehttpd/ai-policy`),
    ])
    if (seq !== loadSeq || props.siteId !== target) return
    modsecMode.value = ms?.bridge?.mode || 'inherit'
    if (ms?.native) modsecNative.value = ms.native
    if (ap?.config) Object.assign(ai, defaultAIConfig(), ap.config)
    aiRendered.value = ap?.rendered_block || ''
    aiCacheWarning.value = ap?.cache_warning || ''
    if (ap?.verified_bots_check) botsCheck.value = ap.verified_bots_check
    await loadPolicyStatus()
  } catch (e) {
    if (seq === loadSeq && props.siteId === target) error.value = e.message
  } finally {
    if (seq === loadSeq) siteLoading.value = false
  }
}

async function checkVerifiedBots() {
  clearBanners()
  botsBusy.value = true
  try {
    botsCheck.value = await api.get('/litehttpd/verified-bots')
  } catch (e) {
    error.value = e.message
  } finally {
    botsBusy.value = false
  }
}

async function updateVerifiedBots() {
  clearBanners()
  botsBusy.value = true
  try {
    botsCheck.value = await api.post('/litehttpd/verified-bots/update', {})
    notice.value = t('m5.bundle_synced')
  } catch (e) {
    error.value = e.message
  } finally {
    botsBusy.value = false
  }
}

async function saveModSecBridge() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  modsecBusy.value = true
  try {
    await api.put(`/sites/${target}/litehttpd/modsec-bridge`, { mode: modsecMode.value })
    if (props.siteId === target) notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    modsecBusy.value = false
  }
}

async function saveAIPolicy() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  aiBusy.value = true
  try {
    const res = await api.put(`/sites/${target}/litehttpd/ai-policy`, { ...ai })
    if (props.siteId !== target) return
    if (res?.config) Object.assign(ai, defaultAIConfig(), res.config)
    aiRendered.value = res?.rendered_block || ''
    aiCacheWarning.value = res?.cache_warning || ''
    notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    aiBusy.value = false
  }
}

async function loadPolicyStatus() {
  const seq = ++policySeq
  const target = props.siteId
  try {
    const q = target ? `?site=${encodeURIComponent(target)}` : ''
    const res = await api.get(`/litehttpd/policy/status${q}`)
    if (seq !== policySeq || props.siteId !== target) return
    policyStatus.value = res
  } catch (e) {
    if (seq === policySeq && props.siteId === target) error.value = e.message
  }
}

async function runKeygen() {
  clearBanners()
  policyBusy.value = true
  try {
    await api.post('/litehttpd/policy/keygen', { kid: keygenKid.value, rotate: keygenRotate.value })
    notice.value = t('m5.saved_ok')
    await loadPolicyStatus()
  } catch (e) {
    error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runRevokeKey() {
  clearBanners()
  policyBusy.value = true
  try {
    await api.post('/litehttpd/policy/revoke', { kid: revokeKid.value })
    revokeKid.value = ''
    notice.value = t('m5.saved_ok')
    await loadPolicyStatus()
  } catch (e) {
    error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runSignSite() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  policyBusy.value = true
  try {
    await api.post(`/sites/${target}/litehttpd/policy/sign`, { ...signForm })
    if (props.siteId === target) {
      notice.value = t('m5.saved_ok')
      await loadPolicyStatus()
    }
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runVerifySite() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  policyBusy.value = true
  try {
    const res = await api.post(`/sites/${target}/litehttpd/policy/verify`, {})
    if (props.siteId === target) verifyResult.value = res
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runEmergencyUnlock() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  const expected = `UNLOCK-POLICY-${target}`
  const typed = window.prompt(t('m5.unlock_prompt', { token: expected }))
  if (typed !== expected) return
  clearBanners()
  policyBusy.value = true
  try {
    await api.post(`/sites/${target}/litehttpd/policy/unlock`, { confirm: typed })
    if (props.siteId === target) {
      notice.value = t('m5.policy_unlocked')
      await loadPolicyStatus()
    }
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function loadFirewalld() {
  fwBusy.value = true
  try {
    const [st, mt] = await Promise.all([
      api.get('/litehttpd/firewalld/status'),
      api.get('/litehttpd/firewalld/metrics'),
    ])
    fwStatus.value = st
    fwMetrics.value = mt
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runBan() {
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/ban', { target: banForm.target, ttl: Number(banForm.ttl) || 0, source: 'manual' })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runUnban() {
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/unban', { target: banForm.target })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runFlushAll() {
  const token = window.prompt(t('m5.flush_prompt'))
  if (token !== 'FLUSH-ALL-BANS') return
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/flush', { all: true, confirm: token })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

watch(() => props.siteId, () => {
  loadSiteScoped()
})

onMounted(async () => {
  await Promise.all([loadFlags(), checkVerifiedBots(), loadFirewalld()])
  try {
    modsecNative.value = await api.get('/litehttpd/modsec/native')
  } catch {
    // ignore if unavailable
  }
  await loadSiteScoped()
})
</script>

<style scoped>
.m5-adv { display: flex; flex-direction: column; gap: 16px; }
.flag-card { border-color: var(--warn-border); background: var(--warn-soft); }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.sub-box { padding: 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface-2); }
.sub-box h3 { margin: 0 0 8px; font-size: 13.5px; }
.kv-list { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
.code-box { margin-top: 10px; padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: #0c0c0f; color: #e4e4e7; font-size: 12px; overflow-x: auto; max-height: 220px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
.row { display: flex; align-items: center; }
.spacer { flex: 1; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
