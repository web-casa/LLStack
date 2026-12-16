<template>
  <Layout>
    <div class="page">
      <h1>{{ $t('menu.sftp') }}</h1>
      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>
      <div v-if="createdCreds" class="alert warning" style="background:#fffbeb; color:#92400e; border:1px solid #fcd34d;">
        <strong>{{ $t('sftp.password_warning') }}</strong> {{ $t('sftp.password_desc') }}
        <div class="mono" style="margin-top:6px; padding:6px 8px; background:#fef3c7; border-radius:4px">
          <div>sftp -P {{ createdCreds.port }} {{ createdCreds.login_username }}@{{ hostName }}</div>
          <div style="margin-top:4px">Password: <strong>{{ createdCreds.password }}</strong></div>
        </div>
      </div>

      <div class="card">
        <div class="row">
          <div style="flex: 1">
            <label>{{ $t('sftp.select_site') }}</label>
            <select v-model="siteId" @change="loadAccounts">
              <option value="" disabled>{{ $t('sftp.please_select') }}</option>
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <div style="flex: 1">
            <label>{{ $t('sftp.new_account') }}</label>
            <input v-model="newUser" :placeholder="$t('sftp.new_account_ph')" />
          </div>
          <button class="btn primary" style="margin-top: 18px" :disabled="!siteId || !newUser" @click="createAccount">➕ {{ $t('sftp.create') }}</button>
        </div>
        <div style="margin-top: 10px">
          <label>SSH Public Key (optional, Ed25519 / RSA / ECDSA)</label>
          <input v-model="newPubkey" class="mono" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..." />
        </div>
      </div>

      <div class="card" v-if="siteId">
        <h2>{{ $t('sftp.existing', { id: siteId }) }}</h2>
        <table>
          <thead><tr><th>{{ $t('sftp.account_name') }}</th><th>Login</th><th>{{ $t('sftp.port') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="a in accounts" :key="a.username">
              <td class="mono">{{ a.username }}</td>
              <td class="mono">sftp -P {{ sftpPort }} {{ a.username }}@{{ hostName }}</td>
              <td class="mono">{{ sftpPort }} (Standalone SFTP)</td>
              <td style="text-align: right;">
                <button class="btn danger" @click="deleteAccount(a.username)">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!accounts.length"><td colspan="4" class="muted">{{ $t('sftp.no_accounts') }}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useAuth } from '../stores/auth'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
const auth = useAuth()
const route = useRoute()
const hostName = window.location.hostname
const sftpPort = ref(auth.user?.sftp_port || 2222)

const sites = ref([])
const siteId = ref('')
const accounts = ref([])
const newUser = ref('')
const newPubkey = ref('')
const error = ref('')
const notice = ref('')
const createdCreds = ref(null)
let loadSeq = 0

onMounted(async () => {
  try {
    const raw = await api('/sites')
    sites.value = raw || []
    if (sites.value.length) {
      const qSite = typeof route.query.site === 'string' ? route.query.site : ''
      const matched = qSite && sites.value.find(s => s.id === qSite)
      if (matched) {
        siteId.value = matched.id
        await loadAccounts()
      }
    }
  } catch (e) {
    error.value = e.message
  }
})

async function loadAccounts() {
  if (!siteId.value) return
  const seq = ++loadSeq
  const targetSite = siteId.value
  accounts.value = []
  error.value = ''
  notice.value = ''
  createdCreds.value = null
  try {
    const out = await api(`/sites/${targetSite}/sftp`) || []
    if (seq !== loadSeq || siteId.value !== targetSite) return
    accounts.value = out
  } catch (e) {
    if (seq === loadSeq) error.value = e.message
  }
}

async function createAccount() {
  error.value = ''
  notice.value = ''
  createdCreds.value = null
  if (!newUser.value) return
  try {
    const res = await api(`/sites/${siteId.value}/sftp`, {
      method: 'POST',
      body: { username: newUser.value, password: '', ssh_pubkey: newPubkey.value.trim() }
    })
    const port = res.port || sftpPort.value || 2222
    sftpPort.value = port
    createdCreds.value = {
      login_username: res.login_username || `${siteId.value}-${newUser.value}`,
      password: res.password,
      port,
    }
    notice.value = t('sftp.created', { name: newUser.value })
    newUser.value = ''
    newPubkey.value = ''
    await loadAccounts()
  } catch (e) {
    error.value = e.message
  }
}

async function deleteAccount(username) {
  if (!confirm(t('sftp.delete_confirm', { name: username }))) return
  error.value = ''
  notice.value = ''
  createdCreds.value = null
  try {
    await api(`/sites/${siteId.value}/sftp/${username}`, { method: 'DELETE' })
    await loadAccounts()
  } catch (e) {
    error.value = e.message
  }
}
</script>
