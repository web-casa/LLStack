
<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <h1>{{ $t('menu.settings') }}</h1>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="settings-grid">
        <!-- Sol Sütun: Güvenlik & Hesap -->
        <div class="settings-col">
          <!-- Change Username -->
          <div class="card">
            <h2>{{ $t('settings.change_username') }}</h2>
            <p class="muted text-sm" style="margin-bottom: 12px">{{ $t('settings.current_username') }}: <strong class="mono">{{ me.username }}</strong></p>
            <div style="margin-top: 10px">
              <label>{{ $t('settings.current_pw') }}</label>
              <input v-model="unPw" type="password" :placeholder="$t('settings.current_pw')" />
            </div>
            <div style="margin-top: 10px">
              <label>{{ $t('settings.new_username') }}</label>
              <input v-model="newUsername" type="text" :placeholder="$t('settings.new_username')" />
            </div>
            <button class="btn primary" style="margin-top: 14px" @click="changeUsername">{{ $t('settings.change') }}</button>
          </div>

          <!-- Change Password -->
          <div class="card">
            <h2>{{ $t('settings.change_password') }}</h2>
            <div v-if="auth.user?.must_change_password" class="alert warn">
              {{ $t('settings.must_change_pw') }}
            </div>
            <div style="margin-top: 10px">
              <label>{{ $t('settings.current_pw') }}</label>
              <input v-model="oldPw" type="password" />
            </div>
            <div style="margin-top: 10px">
              <label>{{ $t('settings.new_pw') }}</label>
              <input v-model="newPw" type="password" />
            </div>
            <button class="btn primary" style="margin-top: 14px" @click="changePw">{{ $t('settings.change') }}</button>
          </div>

          <!-- TOTP 2FA -->
          <div class="card">
            <h2>{{ $t('settings.two_factor') }}</h2>
            <template v-if="!me.totp_enabled">
              <p class="muted text-sm" style="margin-bottom: 12px">{{ $t('settings.totp_description') }}</p>
              <button class="btn" @click="mfaStart">{{ $t('settings.setup_totp') }}</button>
              <div v-if="mfaSecret" style="margin-top: 12px">
                <div class="alert warn">{{ $t('settings.totp_secret_desc') }}</div>
                <div class="mono" style="padding: 10px 12px; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-sm); word-break: break-all">
                  {{ mfaSecret }}
                </div>
                <div class="muted text-sm" style="margin: 8px 0">{{ $t('settings.otpauth_url_label') }} <span class="mono">{{ mfaUrl }}</span></div>
                <label>{{ $t('settings.verify_code') }}</label>
                <input v-model="mfaCode" inputmode="numeric" maxlength="6" />
                <button class="btn primary" style="margin-top: 10px" @click="mfaEnable">{{ $t('settings.verify_enable') }}</button>
              </div>
            </template>
            <template v-else>
              <div style="display: flex; align-items: center; justify-content: space-between; margin-top: 8px">
                <span class="badge ok"><span class="status-dot"></span> {{ $t('settings.totp_enabled') }}</span>
              </div>
              <div style="margin-top: 12px">
                <label>{{ $t('settings.current_pw') }}</label>
                <input v-model="mfaDisablePw" type="password" />
              </div>
              <div style="margin-top: 8px">
                <label>{{ $t('settings.verify_code') }}</label>
                <input v-model="mfaDisableCode" inputmode="numeric" maxlength="6" placeholder="123456" />
              </div>
              <button class="btn danger btn-sm" style="margin-top: 10px" @click="mfaDisable">{{ $t('settings.turn_off') }}</button>
            </template>
          </div>

          <!-- Bot Protection (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>{{ $t('settings.security') }}</h2>
            <div>
              <label>{{ $t('settings.provider') }}</label>
              <select v-model="captchaProvider">
                <option value="altcha">{{ $t('settings.captcha_altcha') }}</option>
                <option value="turnstile">{{ $t('settings.captcha_turnstile') }}</option>
                <option value="recaptcha">{{ $t('settings.captcha_recaptcha') }}</option>
                <option value="">{{ $t('settings.provider_disabled') }}</option>
              </select>
            </div>
            <template v-if="captchaProvider === 'altcha'">
              <p class="muted text-sm" style="margin: 10px 0 0">{{ $t('settings.captcha_altcha_hint') }}</p>
              <div style="margin-top: 10px">
                <label>{{ $t('settings.captcha_mode') }}</label>
                <select v-model="captchaMode">
                  <option value="always">{{ $t('settings.captcha_mode_always') }}</option>
                  <option value="adaptive">{{ $t('settings.captcha_mode_adaptive') }}</option>
                </select>
              </div>
              <div style="margin-top: 10px">
                <label>{{ $t('settings.captcha_difficulty') }}</label>
                <select v-model="captchaDifficulty">
                  <option value="low">{{ $t('settings.captcha_diff_low') }}</option>
                  <option value="medium">{{ $t('settings.captcha_diff_medium') }}</option>
                  <option value="high">{{ $t('settings.captcha_diff_high') }}</option>
                </select>
              </div>
            </template>
            <template v-else-if="captchaProvider">
              <div style="margin-top: 10px">
                <label>{{ $t('settings.captcha_mode') }}</label>
                <select v-model="captchaMode">
                  <option value="always">{{ $t('settings.captcha_mode_always') }}</option>
                  <option value="adaptive">{{ $t('settings.captcha_mode_adaptive') }}</option>
                </select>
              </div>
              <div style="margin-top: 10px">
                <label>{{ $t('settings.site_key') }}</label>
                <input v-model="captchaSiteKey" :placeholder="$t('settings.site_key_placeholder')" />
              </div>
              <div style="margin-top: 10px">
                <label>{{ $t('settings.secret_key') }}</label>
                <input v-model="captchaSecret" type="password" :placeholder="hasCaptchaSecret ? $t('settings.s3_secret_existing') : $t('settings.secret_placeholder')" />
              </div>
            </template>
            <button class="btn primary" style="margin-top: 14px" @click="saveCaptchaSettings">{{ $t('settings.save_settings') }}</button>
          </div>

          <!-- LiteHTTPD WebAdmin URL (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>LiteHTTPD WebAdmin URL</h2>
            <p class="muted text-sm" style="margin-bottom: 12px">Customize the LiteHTTPD WebAdmin URL linked from the top bar.</p>
            <div style="margin-top: 10px">
              <label>WebAdmin URL</label>
              <input v-model="olsUrl" placeholder="https://127.0.0.1:7080" />
              <small class="muted" style="display: block; margin-top: 2px">Leave blank to use default port 7080.</small>
            </div>
            <button class="btn primary" style="margin-top: 14px" @click="saveOlsSettings">{{ $t('settings.save_settings') }}</button>
          </div>

          <!-- Panel Own Domain & Auto-HTTPS (M7-a, Admin Only) -->
          <div class="card" v-if="isAdmin">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 8px">
              <h2 style="margin: 0">{{ $t('settings.panel_domain_title') }}</h2>
              <span class="badge" :class="panelDomain.status === 'https_active' ? 'ok' : (panelDomain.domain ? 'warn' : '')">
                {{ panelDomain.status || 'unbound' }}
              </span>
            </div>
            <p class="muted text-sm" style="margin: 0 0 10px">{{ $t('settings.panel_domain_desc') }}</p>
            <div class="alert warn text-sm mono" style="margin-bottom: 10px">
              {{ $t('settings.panel_domain_emergency') }}: {{ panelEmergencyUrl }}
            </div>
            <div style="margin-top: 8px">
              <label>{{ $t('settings.panel_domain_label') }}</label>
              <div class="row" style="gap: 8px">
                <input v-model="panelDomain.domain" placeholder="panel.example.com" style="flex: 1" />
                <button type="button" class="btn" :disabled="panelDomainBusy || !panelDomain.domain" @click="precheckPanelDomain">
                  {{ $t('settings.panel_domain_precheck') }}
                </button>
              </div>
              <small v-if="panelDnsResult" class="muted mono" style="display: block; margin-top: 4px">
                DNS: {{ panelDnsResult.resolved ? (panelDnsResult.ips || []).join(', ') : 'unresolved' }}
              </small>
            </div>
            <div style="margin-top: 10px">
              <label>ACME Email</label>
              <input v-model="panelDomain.acme_email" type="email" placeholder="admin@example.com" />
            </div>
            <div class="row" style="gap: 16px; margin-top: 10px; flex-wrap: wrap">
              <label style="margin: 0; display: inline-flex; align-items: center; gap: 6px; cursor: pointer">
                <input type="checkbox" v-model="panelDomain.https_enabled" style="width: auto" />
                <span>{{ $t('settings.panel_domain_https') }}</span>
              </label>
              <label style="margin: 0; display: inline-flex; align-items: center; gap: 6px; cursor: pointer">
                <input type="checkbox" v-model="panelDomain.hsts_enabled" style="width: auto" />
                <span>HSTS (Strict-Transport-Security)</span>
              </label>
            </div>
            <div class="row" style="gap: 8px; margin-top: 14px">
              <button type="button" class="btn primary" :disabled="panelDomainBusy || !panelDomain.domain" @click="savePanelDomain">
                {{ $t('settings.panel_domain_bind_btn') }}
              </button>
              <button v-if="panelDomain.status && panelDomain.status !== 'unbound'" type="button" class="btn danger" :disabled="panelDomainBusy" @click="unbindPanelDomain">
                {{ $t('settings.unbind_btn') }}
              </button>
            </div>
          </div>
        </div>

        <!-- Right Column: Remote Storage & API -->
        <div class="settings-col">
          <!-- S3 / Cloudflare R2 (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>{{ $t('settings.s3_title') }}</h2>
            <p class="muted text-sm" style="margin-bottom: 12px">{{ $t('settings.s3_subtitle') }}</p>
            
            <div style="margin-bottom: 12px">
              <label style="margin: 0; display: flex; align-items: center; gap: 8px; cursor: pointer">
                <input type="checkbox" v-model="s3Form.enabled" style="width: auto" />
                <strong>{{ $t('settings.s3_enabled_label') }}</strong>
              </label>
            </div>

            <template v-if="s3Form.enabled">
              <div style="margin-top: 10px">
                <label>{{ $t('settings.s3_endpoint') }}</label>
                <input v-model="s3Form.endpoint" :placeholder="$t('settings.s3_endpoint_placeholder')" />
                <small class="muted" style="display: block; margin-top: 2px">{{ $t('settings.s3_providers_hint') }}</small>
              </div>

              <div class="row" style="margin-top: 10px">
                <div style="flex: 1">
                  <label>{{ $t('settings.s3_bucket') }}</label>
                  <input v-model="s3Form.bucket" :placeholder="$t('settings.s3_bucket_placeholder')" />
                </div>
                <div style="flex: 1">
                  <label>{{ $t('settings.s3_region') }}</label>
                  <input v-model="s3Form.region" :placeholder="$t('settings.s3_region_placeholder')" />
                </div>
              </div>

              <div style="margin-top: 10px">
                <label>{{ $t('settings.s3_access_key') }}</label>
                <input v-model="s3Form.access_key" :placeholder="$t('settings.s3_access_key_placeholder')" />
              </div>

              <div style="margin-top: 10px">
                <label>{{ $t('settings.s3_secret_key') }}</label>
                <input v-model="s3Form.secret_key" type="password" :placeholder="s3Form.has_secret ? $t('settings.s3_secret_existing') : $t('settings.s3_secret_key_placeholder')" />
              </div>
            </template>

            <div style="display: flex; gap: 10px; margin-top: 14px">
              <button class="btn primary" @click="saveS3Settings">{{ $t('settings.save_settings') }}</button>
              <button v-if="s3Form.enabled" class="btn" @click="testS3Connection" :disabled="testingS3">
                {{ testingS3 ? $t('settings.s3_testing') : $t('settings.s3_test_btn') }}
              </button>
            </div>
          </div>

          <!-- Global Automatic Backup (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>{{ $t('settings.global_backup_title') }}</h2>
            <p class="muted text-sm" style="margin-bottom:12px">{{ $t('settings.global_backup_desc') }}</p>

            <div style="margin-bottom:12px">
              <label style="margin:0;display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" v-model="globalBackup.enabled" style="width:auto" />
                <strong>{{ $t('settings.global_backup_enable') }}</strong>
              </label>
            </div>

            <template v-if="globalBackup.enabled">
              <div class="row" style="margin-top:10px;gap:12px">
                <div style="flex:1">
                  <label>{{ $t('settings.backup_time') }}</label>
                  <input type="time" v-model="globalBackup.time" />
                </div>
                <div style="flex:1">
                  <label>{{ $t('settings.backup_frequency') }}</label>
                  <select v-model="globalBackup.frequency">
                    <option value="daily">{{ $t('settings.freq_daily') }}</option>
                    <option value="monday">{{ $t('settings.freq_monday') }}</option>
                    <option value="tuesday">{{ $t('settings.freq_tuesday') }}</option>
                    <option value="wednesday">{{ $t('settings.freq_wednesday') }}</option>
                    <option value="thursday">{{ $t('settings.freq_thursday') }}</option>
                    <option value="friday">{{ $t('settings.freq_friday') }}</option>
                    <option value="saturday">{{ $t('settings.freq_saturday') }}</option>
                    <option value="sunday">{{ $t('settings.freq_sunday') }}</option>
                  </select>
                </div>
                <div style="flex:1">
                  <label>{{ $t('settings.backup_kind') }}</label>
                  <select v-model="globalBackup.kind">
                    <option value="full">{{ $t('settings.kind_full') }}</option>
                    <option value="files">{{ $t('settings.kind_files') }}</option>
                    <option value="db">{{ $t('settings.kind_db') }}</option>
                  </select>
                </div>
              </div>
            </template>

            <div style="margin-top:14px">
              <button class="btn primary" @click="saveGlobalBackup">{{ $t('common.save') }}</button>
            </div>
          </div>

          <!-- Personal Access Tokens (PAT) -->
          <div class="card">
            <h2>{{ $t('settings.pat') }}</h2>
            <div class="row" style="gap: 8px; flex-wrap: wrap">
              <input v-model="patName" :placeholder="$t('settings.token_name')" style="flex: 1; min-width: 140px" />
              <select v-model="patScopes" style="width: 190px">
                <option value="api:full">api:full (Full API)</option>
                <option value="mcp:read">mcp:read</option>
                <option value="mcp:read,mcp:write">mcp:read,mcp:write</option>
              </select>
              <button class="btn primary" @click="patCreate">{{ $t('settings.create') }}</button>
            </div>
            <div v-if="newToken" class="alert warn mono" style="margin-top: 10px; word-break: break-all">
              {{ $t('settings.new_token_warning') }} {{ newToken }}
            </div>
            <table style="margin-top: 12px">
              <thead><tr><th>{{ $t('settings.name') }}</th><th>Scopes</th><th>{{ $t('settings.created_at') }}</th><th>{{ $t('settings.last_used') }}</th><th></th></tr></thead>
              <tbody>
                <tr v-for="p in pats" :key="p.id">
                  <td><strong>{{ p.name }}</strong></td>
                  <td class="mono text-sm"><span class="badge">{{ p.scopes || '*' }}</span></td>
                  <td class="muted">{{ p.created_at }}</td>
                  <td class="muted">{{ p.last_used_at || '—' }}</td>
                  <td style="text-align: right"><button class="btn danger btn-sm" @click="patDelete(p.id)">{{ $t('common.delete') }}</button></td>
                </tr>
                <tr v-if="!pats.length"><td colspan="5" class="muted">{{ $t('settings.no_pats') }}</td></tr>
              </tbody>
            </table>
          </div>

          <!-- Active Login Sessions (M6-3) -->
          <div class="card">
            <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 10px">
              <h2 style="margin: 0">{{ $t('settings.sessions_title') }}</h2>
              <button class="btn btn-sm" @click="loadSessions">{{ $t('common.refresh') }}</button>
            </div>
            <table>
              <thead><tr><th>IP</th><th>{{ $t('settings.session_agent') }}</th><th>{{ $t('settings.last_used') }}</th><th></th></tr></thead>
              <tbody>
                <tr v-for="se in sessions" :key="se.id">
                  <td class="mono text-sm">
                    {{ se.ip || '-' }}
                    <span v-if="se.is_current" class="badge ok" style="margin-left: 6px">{{ $t('settings.session_current') }}</span>
                  </td>
                  <td class="text-sm muted" style="max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">{{ se.user_agent || '-' }}</td>
                  <td class="mono text-sm muted">{{ (se.last_seen_at || se.created_at || '').slice(0, 19).replace('T', ' ') }}</td>
                  <td style="text-align: right">
                    <button v-if="!se.is_current" class="btn danger btn-sm" @click="revokeSession(se.id)">{{ $t('settings.revoke_btn') }}</button>
                  </td>
                </tr>
                <tr v-if="!sessions.length"><td colspan="4" class="muted">—</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useAuth } from '../stores/auth'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin' || me.value?.role === 'admin')
const me = ref({})
const oldPw = ref('')
const newPw = ref('')
const unPw = ref('')
const newUsername = ref('')
const mfaSecret = ref('')
const mfaUrl = ref('')
const mfaCode = ref('')
const mfaDisablePw = ref('')
const mfaDisableCode = ref('')
const patName = ref('')
const patScopes = ref('api:full')
const pats = ref([])
const sessions = ref([])
const panelDomain = ref({ domain: '', https_enabled: false, hsts_enabled: false, acme_email: '', status: 'unbound' })
const panelEmergencyUrl = ref('http://127.0.0.1:8080')
const panelDnsResult = ref(null)
const panelDomainBusy = ref(false)
const newToken = ref('')
const error = ref('')
const notice = ref('')

const captchaProvider = ref('altcha')
const captchaMode = ref('always')
const captchaDifficulty = ref('medium')
const captchaSiteKey = ref('')
const hasCaptchaSecret = ref(false)
const olsUrl = ref('')

async function saveOlsSettings() {
  error.value = ''
  notice.value = ''
  try {
    await api('/settings', {
      method: 'POST',
      body: {
        ols_url: olsUrl.value,
      },
    })
    notice.value = t('settings.ols_updated')
    await auth.me()
  } catch (e) {
    error.value = e.message
  }
}

const captchaSecret = ref('')

async function changeUsername() {
  error.value = ''
  notice.value = ''
  try {
    await api('/auth/change-username', {
      method: 'POST',
      body: { password: unPw.value, new_username: newUsername.value },
    })
    notice.value = t('settings.username_updated')
    unPw.value = ''
    newUsername.value = ''
    await auth.me()
    me.value = auth.user || {}
  } catch (e) {
    error.value = e.message
  }
}

async function changePw() {
  error.value = ''
  notice.value = ''
  try {
    await api('/auth/change-password', {
      method: 'POST',
      body: { old_password: oldPw.value, new_password: newPw.value },
    })
    notice.value = t('settings.pw_changed')
    oldPw.value = ''
    newPw.value = ''
    await auth.me()
  } catch (e) {
    error.value = e.message
  }
}

async function mfaStart() {
  try {
    const out = await api('/auth/mfa/start')
    mfaSecret.value = out.secret
    mfaUrl.value = out.otpauth_url
  } catch (e) {
    error.value = e.message
  }
}

async function mfaEnable() {
  try {
    await api('/auth/mfa/enable', {
      method: 'POST',
      body: { secret: mfaSecret.value, code: mfaCode.value },
    })
    notice.value = t('settings.totp_setup_success')
    mfaSecret.value = ''
    await auth.me()
    me.value = auth.user || {}
  } catch (e) {
    error.value = e.message
  }
}

async function mfaDisable() {
  error.value = ''
  notice.value = ''
  try {
    await api('/auth/mfa/disable', {
      method: 'POST',
      body: { password: mfaDisablePw.value, code: mfaDisableCode.value },
    })
    mfaDisablePw.value = ''
    mfaDisableCode.value = ''
    notice.value = t('settings.totp_disabled')
    await auth.me()
    me.value = auth.user || {}
  } catch (e) {
    error.value = e.message
  }
}

async function saveCaptchaSettings() {
  error.value = ''
  notice.value = ''
  const prov = captchaProvider.value
  if ((prov === 'turnstile' || prov === 'recaptcha') && !captchaSecret.value.trim() && !hasCaptchaSecret.value) {
    error.value = t('settings.secret_placeholder')
    return
  }
  try {
    const payload = {
      captcha_provider: prov,
      captcha_mode: captchaMode.value,
      captcha_difficulty: captchaDifficulty.value,
      captcha_sitekey: captchaSiteKey.value,
    }
    if (captchaSecret.value.trim()) {
      payload.captcha_secret = captchaSecret.value.trim()
    }
    await api('/settings', {
      method: 'POST',
      body: payload,
    })
    if (captchaSecret.value.trim()) {
      hasCaptchaSecret.value = true
      captchaSecret.value = ''
    }
    notice.value = t('settings.settings_saved')
  } catch (e) {
    error.value = e.message
  }
}

const s3Form = ref({
  endpoint: '',
  bucket: '',
  region: 'auto',
  access_key: '',
  secret_key: '',
  enabled: false,
  has_secret: false
})
const testingS3 = ref(false)

async function loadS3Settings() {
  if (!isAdmin.value) return
  try {
    const data = await api('/settings/s3')
    s3Form.value = {
      endpoint: data.endpoint || '',
      bucket: data.bucket || '',
      region: data.region || 'auto',
      access_key: data.access_key || '',
      secret_key: '',
      enabled: !!data.enabled,
      has_secret: !!data.has_secret
    }
  } catch (err) {
    console.error('S3 settings read error:', err)
  }
}

async function saveS3Settings() {
  error.value = ''
  notice.value = ''
  try {
    await api('/settings/s3', {
      method: 'POST',
      body: {
        endpoint: s3Form.value.endpoint,
        bucket: s3Form.value.bucket,
        region: s3Form.value.region,
        access_key: s3Form.value.access_key,
        secret_key: s3Form.value.secret_key,
        enabled: s3Form.value.enabled,
      },
    })
    notice.value = t('settings.s3_saved_success')
    await loadS3Settings()
  } catch (e) {
    error.value = e.message || t('settings.s3_save_failed')
  }
}

async function testS3Connection() {
  error.value = ''
  notice.value = ''
  testingS3.value = true
  try {
    await api('/backups/s3/test', {
      method: 'POST',
      body: {
        endpoint: s3Form.value.endpoint,
        bucket: s3Form.value.bucket,
        region: s3Form.value.region,
        access_key: s3Form.value.access_key,
        secret_key: s3Form.value.secret_key,
      },
    })
    notice.value = t('settings.s3_test_success')
  } catch (e) {
    error.value = t('settings.s3_test_failed') + ': ' + (e.message || t('settings.s3_connection_failed'))
  } finally {
    testingS3.value = false
  }
}

async function patCreate() {
  try {
    const out = await api('/auth/pat', { method: 'POST', body: { name: patName.value, scopes: patScopes.value } })
    newToken.value = out.token
    patName.value = ''
    await loadPats()
  } catch (e) {
    error.value = e.message
  }
}

async function loadPanelDomain() {
  if (!isAdmin.value) return
  try {
    const res = await api('/panel-domain')
    if (res?.config) {
      panelDomain.value = {
        domain: res.config.domain || '',
        https_enabled: Boolean(res.config.https_enabled),
        hsts_enabled: Boolean(res.config.hsts_enabled),
        acme_email: res.config.acme_email || '',
        status: res.config.status || 'unbound',
      }
    }
    if (res?.emergency_loopback) {
      panelEmergencyUrl.value = res.emergency_loopback
    }
  } catch {
    // ignore
  }
}

async function precheckPanelDomain() {
  error.value = ''
  notice.value = ''
  panelDomainBusy.value = true
  try {
    panelDnsResult.value = await api('/panel-domain/precheck', {
      method: 'POST',
      body: { domain: panelDomain.value.domain },
    })
  } catch (e) {
    error.value = e.message
  } finally {
    panelDomainBusy.value = false
  }
}

async function savePanelDomain() {
  error.value = ''
  notice.value = ''
  panelDomainBusy.value = true
  try {
    const res = await api('/panel-domain', {
      method: 'PUT',
      body: {
        domain: panelDomain.value.domain,
        https_enabled: panelDomain.value.https_enabled,
        hsts_enabled: panelDomain.value.hsts_enabled,
        acme_email: panelDomain.value.acme_email,
      },
    })
    if (res?.config) panelDomain.value = res.config
    notice.value = t('settings.panel_domain_saved')
  } catch (e) {
    error.value = e.message
  } finally {
    panelDomainBusy.value = false
  }
}

async function unbindPanelDomain() {
  error.value = ''
  notice.value = ''
  panelDomainBusy.value = true
  try {
    await api('/panel-domain', { method: 'DELETE' })
    panelDomain.value = { domain: '', https_enabled: false, hsts_enabled: false, acme_email: '', status: 'unbound' }
    panelDnsResult.value = null
    notice.value = t('settings.panel_domain_unbound')
  } catch (e) {
    error.value = e.message
  } finally {
    panelDomainBusy.value = false
  }
}

async function patDelete(id) {
  try {
    await api(`/auth/pat/${id}`, { method: 'DELETE' })
    await loadPats()
  } catch (e) {
    error.value = e.message
  }
}
async function loadPats() {
  pats.value = await api('/auth/pat').catch(() => [])
}

// ── Global Otomatik Yedekleme ────────────────────────────────────────────────
const globalBackup = ref({ enabled: false, time: '03:00', frequency: 'daily', kind: 'full' })

async function saveGlobalBackup() {
  error.value = ''
  notice.value = ''
  try {
    await api('/settings', {
      method: 'POST',
      body: {
        backup_global_enabled: globalBackup.value.enabled ? '1' : '0',
        backup_global_time: globalBackup.value.time,
        backup_global_frequency: globalBackup.value.frequency,
        backup_global_kind: globalBackup.value.kind,
      },
    })
    notice.value = t('settings.settings_saved')
  } catch (e) { error.value = e.message }
}


async function loadSessions() {
  try {
    const res = await api('/auth/sessions')
    sessions.value = Array.isArray(res) ? res : []
  } catch {
    sessions.value = []
  }
}

async function revokeSession(id) {
  error.value = ''
  try {
    await api(`/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' })
    notice.value = t('settings.session_revoked')
    await loadSessions()
  } catch (e) {
    error.value = e.message
  }
}

onMounted(async () => {
  try {
    await auth.me()
    me.value = auth.user || {}
  } catch {
    me.value = {}
  }
  if (isAdmin.value) {
    try {
      const s = await api('/settings')
      captchaProvider.value = s.captcha_provider ?? 'altcha'
      captchaMode.value = s.captcha_mode || 'always'
      captchaDifficulty.value = s.captcha_difficulty || 'medium'
      captchaSiteKey.value = s.captcha_sitekey || ''
      hasCaptchaSecret.value = !!s.has_captcha_secret
      olsUrl.value = s.ols_url || ''
      captchaSecret.value = ''
      globalBackup.value = {
        enabled: s.backup_global_enabled === '1',
        time: s.backup_global_time || '03:00',
        frequency: s.backup_global_frequency || 'daily',
        kind: s.backup_global_kind || 'full',
      }
    } catch (e) {
      console.error('Settings read error', e)
    }
    await Promise.all([loadS3Settings(), loadPanelDomain()])
  }
  await Promise.all([loadPats(), loadSessions()])
})
</script>

<style scoped>
.settings-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  align-items: start;
}

.settings-col {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.settings-col .card {
  margin-bottom: 0;
}

@media (max-width: 1024px) {
  .settings-grid {
    grid-template-columns: 1fr;
  }
}
</style>
