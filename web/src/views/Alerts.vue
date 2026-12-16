<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('alerts.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('alerts.subtitle') }}</p>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Create Channel -->
      <div class="card">
        <h2>{{ $t('alerts.add_channel') }}</h2>
        <div class="form-grid" style="margin-bottom: 12px">
          <div>
            <label>{{ $t('alerts.name') }}</label>
            <input v-model="form.name" placeholder="Ops Webhook" />
          </div>
          <div>
            <label>{{ $t('alerts.kind') }}</label>
            <select v-model="form.kind">
              <option value="webhook">HTTPS Webhook</option>
              <option value="telegram">Telegram Bot</option>
              <option value="smtp">SMTP Relay</option>
            </select>
          </div>
          <template v-if="form.kind === 'webhook'">
            <div><label>Webhook HTTPS URL</label><input v-model="form.url" class="mono" placeholder="https://hooks.example.com/llstack" /></div>
            <div><label>HMAC Secret (optional)</label><input v-model="form.secret" type="password" /></div>
          </template>
          <template v-else-if="form.kind === 'telegram'">
            <div><label>Bot Token</label><input v-model="form.bot_token" type="password" /></div>
            <div><label>Chat ID</label><input v-model="form.chat_id" class="mono" placeholder="-100123456789" /></div>
          </template>
          <template v-else>
            <div><label>SMTP Host</label><input v-model="form.smtp_host" class="mono" placeholder="smtp.postmarkapp.com" /></div>
            <div><label>SMTP Port</label><input v-model.number="form.smtp_port" type="number" /></div>
            <div><label>Username</label><input v-model="form.smtp_user" /></div>
            <div><label>Password</label><input v-model="form.smtp_pass" type="password" /></div>
            <div><label>From</label><input v-model="form.smtp_from" placeholder="alerts@example.com" /></div>
            <div><label>To</label><input v-model="form.smtp_to" placeholder="ops@example.com" /></div>
          </template>
        </div>
        <button type="button" class="btn primary" :disabled="busy || !form.name" @click="addChannel">+ {{ $t('alerts.add_btn') }}</button>
      </div>

      <!-- Channels List -->
      <div class="card">
        <h2>{{ $t('alerts.channels_title') }}</h2>
        <table>
          <thead><tr><th>{{ $t('alerts.name') }}</th><th>{{ $t('alerts.kind') }}</th><th>Status</th><th></th></tr></thead>
          <tbody>
            <tr v-for="c in channels" :key="c.id">
              <td><strong>{{ c.name }}</strong></td>
              <td><span class="badge mono">{{ c.kind }}</span></td>
              <td><span class="badge" :class="c.enabled ? 'ok' : 'warn'">{{ c.enabled ? 'active' : 'off' }}</span></td>
              <td style="text-align: right; display: flex; gap: 6px; justify-content: flex-end">
                <button type="button" class="btn btn-sm" :disabled="busy" @click="testChannel(c.id)">{{ $t('alerts.test_btn') }}</button>
                <button type="button" class="btn btn-sm danger" @click="deleteChannel(c.id)">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!channels.length"><td colspan="4" class="muted">{{ $t('alerts.empty') }}</td></tr>
          </tbody>
        </table>
      </div>

      <!-- Mail DNS Deliverability Check (SPF / DKIM / DMARC / MX) -->
      <div class="card">
        <h2>{{ $t('alerts.mail_dns_title') }}</h2>
        <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('alerts.mail_dns_desc') }}</p>
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <input v-model="dnsDomain" type="text" class="mono" placeholder="example.com" style="flex: 2; min-width: 180px" />
          <input v-model="dkimSelector" type="text" class="mono" placeholder="default" style="flex: 1; min-width: 120px" />
          <button type="button" class="btn primary" :disabled="checkingDns || !dnsDomain" @click="checkMailDns">
            {{ checkingDns ? $t('common.loading') : $t('alerts.check_dns_btn') }}
          </button>
        </div>
        <div v-if="dnsReport" style="margin-top: 14px; display: flex; flex-direction: column; gap: 8px">
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <span class="badge" :class="dnsReport.spf_ok ? 'ok' : 'warn'">SPF: {{ dnsReport.spf_ok ? 'OK' : 'MISSING' }}</span>
            <span class="badge" :class="dnsReport.dmarc_ok ? 'ok' : 'warn'">DMARC: {{ dnsReport.dmarc_ok ? 'OK' : 'MISSING' }}</span>
            <span class="badge" :class="dnsReport.dkim_ok ? 'ok' : 'warn'">DKIM ({{ dnsReport.dkim_selector }}): {{ dnsReport.dkim_ok ? 'OK' : 'MISSING' }}</span>
          </div>
          <div v-if="dnsReport.spf_record" class="mono text-sm muted">SPF: {{ dnsReport.spf_record }}</div>
          <div v-if="dnsReport.dmarc_record" class="mono text-sm muted">DMARC: {{ dnsReport.dmarc_record }}</div>
          <div v-if="dnsReport.mx_records?.length" class="mono text-sm muted">MX: {{ dnsReport.mx_records.join(', ') }}</div>
        </div>
      </div>

      <!-- Recent Delivery History -->
      <div class="card" v-if="deliveries.length">
        <h2>{{ $t('alerts.deliveries_title') }}</h2>
        <table>
          <thead><tr><th>Time</th><th>Event</th><th>Status</th><th>Detail</th></tr></thead>
          <tbody>
            <tr v-for="d in deliveries" :key="d.id">
              <td class="mono text-sm muted">{{ (d.created_at || '').slice(0, 19).replace('T', ' ') }}</td>
              <td class="mono text-sm">{{ d.event_type }}</td>
              <td><span class="badge" :class="d.status === 'sent' ? 'ok' : 'err'">{{ d.status }}</span></td>
              <td class="text-sm muted">{{ d.error_message || d.summary }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const channels = ref([])
const deliveries = ref([])
const busy = ref(false)
const error = ref('')
const notice = ref('')

const form = reactive({
  name: '', kind: 'webhook',
  url: '', secret: '',
  bot_token: '', chat_id: '',
  smtp_host: '', smtp_port: 587, smtp_user: '', smtp_pass: '', smtp_from: '', smtp_to: '',
})

const dnsDomain = ref('')
const dkimSelector = ref('default')
const checkingDns = ref(false)
const dnsReport = ref(null)

async function loadAll() {
  const [chs, dels] = await Promise.all([
    api('/alerts/channels').catch(() => []),
    api('/alerts/deliveries').catch(() => []),
  ])
  channels.value = Array.isArray(chs) ? chs : []
  deliveries.value = Array.isArray(dels) ? dels : []
}

async function addChannel() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    let config = {}
    if (form.kind === 'webhook') config = { url: form.url.trim(), secret: form.secret }
    else if (form.kind === 'telegram') config = { bot_token: form.bot_token.trim(), chat_id: form.chat_id.trim() }
    else config = { host: form.smtp_host.trim(), port: form.smtp_port, username: form.smtp_user, password: form.smtp_pass, from: form.smtp_from.trim(), to: form.smtp_to.trim(), use_tls: form.smtp_port === 465 }

    await api('/alerts/channels', { method: 'POST', body: { name: form.name.trim(), kind: form.kind, config, enabled: true } })
    form.name = ''
    form.url = ''
    form.secret = ''
    notice.value = t('alerts.created')
    await loadAll()
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function testChannel(id) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api(`/alerts/channels/${id}/test`, { method: 'POST', body: {} })
    notice.value = t('alerts.test_sent')
    await loadAll()
  } catch (e) {
    error.value = e.message
    await loadAll()
  } finally {
    busy.value = false
  }
}

async function deleteChannel(id) {
  try {
    await api(`/alerts/channels/${id}`, { method: 'DELETE' })
    await loadAll()
  } catch (e) {
    error.value = e.message
  }
}

async function checkMailDns() {
  checkingDns.value = true
  error.value = ''
  try {
    dnsReport.value = await api(`/alerts/mail-dns?domain=${encodeURIComponent(dnsDomain.value.trim())}&selector=${encodeURIComponent(dkimSelector.value.trim())}`)
  } catch (e) {
    error.value = e.message
  } finally {
    checkingDns.value = false
  }
}

onMounted(loadAll)
</script>

<style scoped>
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
</style>
