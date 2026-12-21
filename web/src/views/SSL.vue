<template>
  <Layout>
    <div class="page">
      <h1>{{ $t('menu.ssl') }}</h1>
      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="card">
        <div class="row">
          <div style="flex: 1">
            <label>{{ $t('ssl.site') }}</label>
            <select v-model="siteId">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <button class="btn primary" style="margin-top: 18px" :disabled="actionBusy || !siteId" @click="enableLE">
            {{ $t('ssl.install_le') }}
          </button>
          <button class="btn" style="margin-top: 18px" :disabled="prechecking || !siteId" @click="runPrecheck">
            {{ prechecking ? $t('common.loading') : $t('ssl.dns_precheck_btn') }}
          </button>
          <button class="btn" style="margin-top: 18px" :disabled="diagnosing || !siteId" @click="runDiagnose">
            {{ diagnosing ? $t('common.loading') : $t('ssl.diag_btn') }}
          </button>
          <button class="btn danger" style="margin-top: 18px" :disabled="actionBusy || !siteId" @click="disable">
            {{ $t('ssl.disable_ssl') }}
          </button>
        </div>
        <div v-if="precheckResults.length" style="margin-top: 12px; display: flex; flex-wrap: wrap; gap: 8px">
          <span v-for="c in precheckResults" :key="c.domain" class="badge mono" :class="c.resolved ? 'ok' : 'warn'">
            {{ c.domain }}: {{ c.resolved ? (c.ips || []).join(', ') : 'unresolved' }}
          </span>
        </div>
      </div>

      <!-- 3-Way TLS & Post-Quantum PQC Diagnostics Card -->
      <div class="card" v-if="diag">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 8px; flex-wrap: wrap">
          <div>
            <h2 style="margin: 0">{{ $t('ssl.diag_heading') }}</h2>
            <p class="muted text-sm mono" style="margin: 4px 0 0">{{ diag.domain }} · {{ $t('ssl.diag_checked_at') }}: {{ diag.checked_at }}</p>
          </div>
          <span v-if="diag.summary" class="badge" :class="(diag.warnings || []).length ? 'warn' : 'ok'">
            {{ diag.summary }}
          </span>
        </div>

        <div v-if="(diag.warnings || []).length" class="alert warn" style="margin-bottom: 12px">
          <strong>{{ $t('ssl.diag_warnings') }}:</strong>
          <ul style="margin: 6px 0 0 18px; padding: 0">
            <li v-for="(w, i) in diag.warnings" :key="i" style="font-size: 12.5px">{{ w }}</li>
          </ul>
        </div>

        <div class="diag-grid">
          <!-- Column 1: Disk PEM Certificate -->
          <div class="sub-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 8px">
              <h3 style="margin: 0">{{ $t('ssl.diag_disk_title') }}</h3>
              <span class="badge" :class="diag.disk_cert?.exists ? (diag.disk_cert.days_remaining < 15 ? 'warn' : 'ok') : 'err'">
                {{ diag.disk_cert?.exists ? `${diag.disk_cert.days_remaining}d` : 'missing' }}
              </span>
            </div>
            <p v-if="!diag.disk_cert?.exists" class="muted text-sm">
              {{ diag.disk_cert?.error || $t('ssl.diag_disk_missing') }}
            </p>
            <div v-else class="kv-list">
              <div><span class="muted">{{ $t('ssl.diag_subject') }}:</span> <span class="mono">{{ diag.disk_cert.subject || '-' }}</span></div>
              <div><span class="muted">{{ $t('ssl.diag_issuer') }}:</span> <span class="mono">{{ diag.disk_cert.issuer || '-' }}</span></div>
              <div><span class="muted">{{ $t('ssl.diag_sans') }}:</span> <span class="mono">{{ (diag.disk_cert.sans || []).join(', ') || '-' }}</span></div>
              <div><span class="muted">{{ $t('ssl.diag_days_remaining') }}:</span> <strong class="mono">{{ diag.disk_cert.days_remaining }}</strong></div>
              <div><span class="muted">{{ $t('ssl.diag_not_after') }}:</span> <span class="mono">{{ diag.disk_cert.not_after || '-' }}</span></div>
              <div><span class="muted">{{ $t('ssl.diag_sha256') }}:</span> <span class="mono wrap-break">{{ diag.disk_cert.sha256 || '-' }}</span></div>
            </div>
          </div>

          <!-- Column 2: Local OLS SNI Handshake -->
          <div class="sub-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 8px">
              <h3 style="margin: 0">{{ $t('ssl.diag_local_title') }}</h3>
              <span v-if="diag.local_handshake?.tls_version" class="badge ok mono">{{ diag.local_handshake.tls_version }}</span>
            </div>
            <div class="kv-list">
              <div><span class="muted">{{ $t('ssl.diag_target_addr') }}:</span> <span class="mono">{{ diag.local_handshake?.target_addr || '-' }}</span></div>
              <div>
                <span class="muted">{{ $t('ssl.diag_pqc') }}:</span>
                <span class="badge mono" :class="diag.local_handshake?.pqc_enabled ? 'ok' : 'warn'" style="margin-left: 4px">
                  {{ diag.local_handshake?.pqc_enabled ? ($t('ssl.diag_pqc_enabled') + ' · ' + (diag.local_handshake.pqc_curve || 'X25519MLKEM768')) : $t('ssl.diag_pqc_disabled') }}
                </span>
                <div v-if="diag.local_handshake?.pqc_error" class="muted text-sm mono">{{ diag.local_handshake.pqc_error }}</div>
              </div>
              <div>
                <span class="muted">{{ $t('ssl.diag_classic') }}:</span>
                <span class="badge mono" :class="diag.local_handshake?.classic_fallback_ok ? 'ok' : 'err'" style="margin-left: 4px">
                  {{ diag.local_handshake?.classic_fallback_ok ? ($t('ssl.diag_classic_ok') + ' · ' + (diag.local_handshake.classic_curve || 'X25519')) : $t('ssl.diag_classic_fail') }}
                </span>
                <div v-if="diag.local_handshake?.classic_error" class="muted text-sm mono">{{ diag.local_handshake.classic_error }}</div>
              </div>
              <div>
                <span class="muted">{{ $t('ssl.diag_fingerprint_match') }}:</span>
                <span class="badge" :class="diag.local_handshake?.disk_matches_live ? 'ok' : 'warn'" style="margin-left: 4px">
                  {{ diag.local_handshake?.disk_matches_live ? $t('ssl.diag_match_ok') : $t('ssl.diag_match_mismatch') }}
                </span>
              </div>

              <div class="diag-divider">
                <strong style="font-size: 12px">{{ $t('ssl.diag_observed_cert') }}</strong>
                <div class="text-sm"><span class="muted">{{ $t('ssl.diag_subject') }}:</span> <span class="mono">{{ diag.local_handshake?.observed_subject || '-' }}</span></div>
                <div class="text-sm"><span class="muted">{{ $t('ssl.diag_issuer') }}:</span> <span class="mono">{{ diag.local_handshake?.observed_issuer || '-' }}</span></div>
                <div class="text-sm"><span class="muted">{{ $t('ssl.diag_sha256') }}:</span> <span class="mono wrap-break">{{ diag.local_handshake?.observed_sha256 || '-' }}</span></div>
              </div>

              <div class="diag-divider">
                <strong style="font-size: 12px">{{ $t('ssl.diag_chain_verify') }}</strong>
                <div style="margin-top: 4px">
                  <span class="badge" :class="diag.local_handshake?.chain_verified ? 'ok' : 'err'">
                    {{ diag.local_handshake?.chain_verified ? $t('ssl.diag_chain_ok') : $t('ssl.diag_chain_fail') }}
                  </span>
                  <div v-if="diag.local_handshake?.chain_verify_error" class="muted text-sm mono" style="margin-top: 4px">
                    {{ diag.local_handshake.chain_verify_error }}
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- Column 3: Public DNS Resolution -->
          <div class="sub-box">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 8px">
              <h3 style="margin: 0">{{ $t('ssl.diag_dns_title') }}</h3>
              <span class="badge" :class="diag.public_dns?.resolved ? 'ok' : 'warn'">
                {{ diag.public_dns?.resolved ? $t('ssl.diag_dns_resolved') : $t('ssl.diag_dns_unresolved') }}
              </span>
            </div>
            <div class="kv-list">
              <div>
                <span class="muted">{{ $t('ssl.diag_dns_ips') }}:</span>
                <div v-if="(diag.public_dns?.ips || []).length" style="display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px">
                  <span v-for="ip in diag.public_dns.ips" :key="ip" class="badge mono">{{ ip }}</span>
                </div>
                <span v-else class="mono muted"> -</span>
              </div>
              <div v-if="diag.public_dns?.error" class="muted text-sm mono">{{ diag.public_dns.error }}</div>
              <div class="alert info" style="margin: 8px 0 0; font-size: 12px">
                {{ $t('ssl.diag_dns_cdn_note') }}
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="card" v-if="info && info.enabled">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h2 style="margin: 0">{{ $t('ssl.active_cert') }}</h2>
          <button class="btn btn-sm primary" :disabled="actionBusy || renewing || !siteId" @click="renewNow">
            {{ renewing ? $t('common.loading') : $t('ssl.renew_now') }}
          </button>
        </div>
        <div style="background: var(--surface-2); padding: 16px; border-radius: var(--radius); font-size: 14px; border: 1px solid var(--border);">
          <p><strong>{{ $t('ssl.domain') }}:</strong> <span class="mono">{{ info.domain }}</span></p>
          <p><strong>{{ $t('ssl.issuer') }}:</strong> {{ info.issuer }}</p>
          <p><strong>{{ $t('ssl.valid_from') }}:</strong> {{ new Date(info.not_before).toLocaleString() }}</p>
          <p><strong>{{ $t('ssl.valid_to') }}:</strong> {{ new Date(info.not_after).toLocaleString() }}</p>
          <p><strong>{{ $t('ssl.auto_renew') }}:</strong>
            <span :class="info.auto_renew ? 'badge ok' : 'badge err'">
              {{ info.auto_renew ? $t('ssl.on') : $t('ssl.off') }}
            </span>
          </p>
        </div>
      </div>

      <div class="card" v-if="isAdmin">
        <div class="row" style="justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;">
          <div>
            <h2 style="margin: 0">{{ $t('ssl.acme_rotate_title') }}</h2>
            <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('ssl.acme_rotate_desc') }}</p>
          </div>
          <button class="btn danger" :disabled="rotatingAcme" @click="rotateAcmeAccount">
            {{ rotatingAcme ? $t('common.loading') : $t('ssl.acme_rotate_btn') }}
          </button>
        </div>
      </div>

      <div class="card">
        <h2>{{ $t('ssl.custom_cert') }}</h2>
        <label>{{ $t('ssl.cert_pem') }}</label>
        <textarea v-model="certPem" rows="6" class="mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
        <label>{{ $t('ssl.key_pem') }}</label>
        <textarea v-model="keyPem" rows="6" class="mono" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
        <button class="btn primary" style="margin-top: 10px" :disabled="actionBusy || !siteId" @click="installCustom">{{ $t('ssl.install') }}</button>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useI18n } from 'vue-i18n'
import { useAuth } from '../stores/auth'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin' || auth.user?.role_id === 1)

const { sites, siteId, init: initSiteContext } = useSiteContext(() => loadInfo())
const certPem = ref('')
const keyPem = ref('')
const error = ref('')
const notice = ref('')
const info = ref(null)
const actionBusy = ref(false)
const renewing = ref(false)
const rotatingAcme = ref(false)
const prechecking = ref(false)
const precheckResults = ref([])
const diagnosing = ref(false)
const diag = ref(null)

let loadSeq = 0
let precheckSeq = 0
let diagnoseSeq = 0

async function loadInfo(opts = {}) {
  const seq = ++loadSeq
  ++precheckSeq
  ++diagnoseSeq
  const targetSite = siteId.value
  info.value = null
  diag.value = null
  prechecking.value = false
  diagnosing.value = false
  if (!opts?.preserveBanners) {
    certPem.value = ''
    keyPem.value = ''
    precheckResults.value = []
    actionBusy.value = false
    renewing.value = false
    error.value = ''
    notice.value = ''
  }
  if (!targetSite) {
    return
  }
  try {
    const out = await api(`/sites/${targetSite}/ssl`)
    if (seq !== loadSeq || siteId.value !== targetSite) return
    info.value = out
  } catch (e) {
    if (seq !== loadSeq || siteId.value !== targetSite) return
    info.value = null
    error.value = e.message
  }
}

async function enableLE() {
  if (!siteId.value || actionBusy.value) return
  const target = siteId.value
  actionBusy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${target}/ssl/letsencrypt`, { method: 'POST', body: {} })
    if (siteId.value !== target) return
    notice.value = t('ssl.le_success')
    await loadInfo({ preserveBanners: true })
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    if (siteId.value === target) actionBusy.value = false
  }
}

async function disable() {
  if (!siteId.value || actionBusy.value || !confirm(t('ssl.disable_confirm'))) return
  const target = siteId.value
  actionBusy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${target}/ssl/disable`, { method: 'POST', body: {} })
    if (siteId.value !== target) return
    notice.value = t('ssl.disable_success')
    await loadInfo({ preserveBanners: true })
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    if (siteId.value === target) actionBusy.value = false
  }
}

async function installCustom() {
  if (!siteId.value || actionBusy.value || !certPem.value || !keyPem.value) return
  const target = siteId.value
  actionBusy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${target}/ssl/custom`, {
      method: 'POST',
      body: { cert_pem: certPem.value, key_pem: keyPem.value },
    })
    if (siteId.value !== target) return
    notice.value = t('ssl.custom_cert_success')
    certPem.value = ''
    keyPem.value = ''
    await loadInfo({ preserveBanners: true })
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    if (siteId.value === target) actionBusy.value = false
  }
}

async function renewNow() {
  if (!siteId.value || actionBusy.value) return
  const target = siteId.value
  actionBusy.value = true
  renewing.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${target}/ssl/renew`, { method: 'POST', body: {} })
    if (siteId.value !== target) return
    notice.value = t('ssl.renew_success')
    await loadInfo({ preserveBanners: true })
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    if (siteId.value === target) {
      actionBusy.value = false
      renewing.value = false
    }
  }
}

async function runPrecheck() {
  if (!siteId.value) return
  const seq = ++precheckSeq
  const target = siteId.value
  prechecking.value = true
  error.value = ''
  try {
    const res = await api(`/sites/${target}/ssl/precheck`)
    if (seq !== precheckSeq || siteId.value !== target) return
    precheckResults.value = Array.isArray(res?.checks) ? res.checks : []
  } catch (e) {
    if (seq !== precheckSeq || siteId.value !== target) return
    precheckResults.value = []
    error.value = e.message
  } finally {
    if (seq === precheckSeq) prechecking.value = false
  }
}

async function runDiagnose() {
  if (!siteId.value) return
  const seq = ++diagnoseSeq
  const target = siteId.value
  diagnosing.value = true
  error.value = ''
  try {
    const res = await api(`/sites/${target}/ssl/diagnose`, { method: 'POST', body: {} })
    if (seq === diagnoseSeq && siteId.value === target) diag.value = res
  } catch (e) {
    if (seq === diagnoseSeq && siteId.value === target) error.value = e.message
  } finally {
    if (seq === diagnoseSeq) diagnosing.value = false
  }
}

async function rotateAcmeAccount() {
  if (!confirm(t('ssl.acme_rotate_confirm'))) return
  rotatingAcme.value = true
  error.value = ''
  notice.value = ''
  try {
    await api('/ssl/acme-account/rotate', { method: 'POST', body: {} })
    notice.value = t('ssl.acme_rotate_success')
  } catch (e) {
    error.value = e.message
  } finally {
    rotatingAcme.value = false
  }
}

onMounted(async () => {
  await initSiteContext()
})
</script>

<style scoped>
.diag-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 14px;
}
.sub-box {
  padding: 14px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}
.kv-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 13px;
}
.diag-divider {
  margin-top: 6px;
  padding-top: 8px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.wrap-break {
  word-break: break-all;
  font-size: 11px;
}
</style>
