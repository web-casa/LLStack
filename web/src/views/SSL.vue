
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
            <select v-model="siteId" @change="loadInfo">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <button class="btn primary" style="margin-top: 18px" @click="enableLE">
            {{ $t('ssl.install_le') }}
          </button>
          <button class="btn" style="margin-top: 18px" :disabled="prechecking" @click="runPrecheck">
            {{ prechecking ? $t('common.loading') : $t('ssl.dns_precheck_btn') }}
          </button>
          <button class="btn danger" style="margin-top: 18px" @click="disable">
            {{ $t('ssl.disable_ssl') }}
          </button>
        </div>
        <div v-if="precheckResults.length" style="margin-top: 12px; display: flex; flex-wrap: wrap; gap: 8px">
          <span v-for="c in precheckResults" :key="c.domain" class="badge mono" :class="c.resolved ? 'ok' : 'warn'">
            {{ c.domain }}: {{ c.resolved ? (c.ips || []).join(', ') : 'unresolved' }}
          </span>
        </div>
      </div>

      <div class="card" v-if="info && info.enabled">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h2 style="margin: 0">{{ $t('ssl.active_cert') }}</h2>
          <button class="btn btn-sm primary" :disabled="renewing" @click="renewNow">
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
        <button class="btn primary" style="margin-top: 10px" @click="installCustom">{{ $t('ssl.install') }}</button>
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
const renewing = ref(false)
const rotatingAcme = ref(false)
const prechecking = ref(false)
const precheckResults = ref([])

let loadSeq = 0

async function loadInfo() {
  const seq = ++loadSeq
  const targetSite = siteId.value
  info.value = null
  if (!targetSite) {
    return
  }
  try {
    const out = await api(`/sites/${targetSite}/ssl`)
    if (seq !== loadSeq || siteId.value !== targetSite) return
    info.value = out
  } catch (e) {
    if (seq === loadSeq) info.value = null
  }
}

async function enableLE() {
  if (!siteId.value) return
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/ssl/letsencrypt`, { method: 'POST', body: {} })
    notice.value = t('ssl.le_success')
    await loadInfo()
  } catch (e) {
    error.value = e.message
  }
}

async function disable() {
  if (!siteId.value || !confirm(t('ssl.disable_confirm'))) return
  try {
    await api(`/sites/${siteId.value}/ssl/disable`, { method: 'POST', body: {} })
    notice.value = t('ssl.disable_success')
    await loadInfo()
  } catch (e) {
    error.value = e.message
  }
}

async function installCustom() {
  if (!siteId.value || !certPem.value || !keyPem.value) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/ssl/custom`, {
      method: 'POST',
      body: { cert_pem: certPem.value, key_pem: keyPem.value },
    })
    notice.value = t('ssl.custom_cert_success')
    certPem.value = ''
    keyPem.value = ''
    await loadInfo()
  } catch (e) {
    error.value = e.message
  }
}

async function renewNow() {
  if (!siteId.value) return
  renewing.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/ssl/renew`, { method: 'POST', body: {} })
    notice.value = t('ssl.renew_success')
    await loadInfo()
  } catch (e) {
    error.value = e.message
  } finally {
    renewing.value = false
  }
}

async function runPrecheck() {
  if (!siteId.value) return
  prechecking.value = true
  error.value = ''
  try {
    const res = await api(`/sites/${siteId.value}/ssl/precheck`)
    precheckResults.value = Array.isArray(res?.checks) ? res.checks : []
  } catch (e) {
    error.value = e.message
  } finally {
    prechecking.value = false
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
