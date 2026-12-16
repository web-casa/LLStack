
<template>
  <Layout>
    <div class="page">
      <div style="margin-bottom: 20px">
        <h1 style="margin: 0">{{ $t('menu.settings') }}</h1>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="settings-grid">
        <!-- Sol Sütun: Güvenlik & Hesap -->
        <div class="settings-col">
          <!-- Kullanıcı Adı Değiştir -->
          <div class="card">
            <h2>👤 Kullanıcı Adı Değiştir</h2>
            <p class="muted text-sm" style="margin-bottom: 12px">Mevcut kullanıcı adınız: <strong>{{ me.username }}</strong></p>
            <div style="margin-top: 10px">
              <label>{{ $t('settings.current_pw') }}</label>
              <input v-model="unPw" type="password" placeholder="Mevcut Şifreniz" />
            </div>
            <div style="margin-top: 10px">
              <label>Yeni Kullanıcı Adı</label>
              <input v-model="newUsername" type="text" placeholder="Yeni Kullanıcı Adı" />
            </div>
            <button class="btn primary" style="margin-top: 14px" @click="changeUsername">{{ $t('settings.change') }}</button>
          </div>

          <!-- Şifre Değiştir -->
          <div class="card">
            <h2>🔑 {{ $t('settings.change_password') }}</h2>
            <div v-if="auth.user?.must_change_password" class="alert warn">
              ⚠️ {{ $t('settings.must_change_pw') }}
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
            <h2>🛡️ {{ $t('settings.two_factor') }}</h2>
            <template v-if="!me.totp_enabled">
              <p class="muted text-sm" style="margin-bottom: 12px">{{ $t('settings.totp_description') }}</p>
              <button class="btn" @click="mfaStart">{{ $t('settings.setup_totp') }}</button>
              <div v-if="mfaSecret" style="margin-top: 12px">
                <div class="alert warn">{{ $t('settings.totp_secret_desc') }}</div>
                <div class="mono" style="padding: 8px; background: rgba(0,0,0,0.04); border-radius: 8px; word-break: break-all">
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
                <span class="badge ok">✓ {{ $t('settings.totp_enabled') }}</span>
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
            <h2>🤖 {{ $t('settings.security') }}</h2>
            <div>
              <label>{{ $t('settings.provider') }}</label>
              <select v-model="captchaProvider">
                <option value="">{{ $t('settings.provider_disabled') }}</option>
                <option value="turnstile">{{ $t('settings.captcha_turnstile') }}</option>
                <option value="recaptcha">{{ $t('settings.captcha_recaptcha') }}</option>
              </select>
            </div>
            <template v-if="captchaProvider">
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
            <h2>⚡ LiteHTTPD WebAdmin URL</h2>
            <p class="muted text-sm" style="margin-bottom: 12px">Customize the LiteHTTPD WebAdmin URL linked from the top bar.</p>
            <div style="margin-top: 10px">
              <label>WebAdmin URL</label>
              <input v-model="olsUrl" placeholder="https://127.0.0.1:7080" />
              <small class="muted" style="display: block; margin-top: 2px">Leave blank to use default port 7080.</small>
            </div>
            <button class="btn primary" style="margin-top: 14px" @click="saveOlsSettings">{{ $t('settings.save_settings') }}</button>
          </div>
        </div>

        <!-- Right Column: Remote Storage & API -->
        <div class="settings-col">
          <!-- S3 / Cloudflare R2 (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>☁️ {{ $t('settings.s3_title') }}</h2>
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
                {{ testingS3 ? $t('settings.s3_testing') : '🔌 ' + $t('settings.s3_test_btn') }}
              </button>
            </div>
          </div>

          <!-- Global Automatic Backup (Admin Only) -->
          <div class="card" v-if="isAdmin">
            <h2>🕐 Otomatik Yedekleme (Global)</h2>
            <p class="muted text-sm" style="margin-bottom:12px">Tüm siteleri belirtilen saatte otomatik olarak yedekler. Her site için ayrıca site bazlı zamanlama da yapılabilir.</p>

            <div style="margin-bottom:12px">
              <label style="margin:0;display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" v-model="globalBackup.enabled" style="width:auto" />
                <strong>Global otomatik yedeklemeyi aktif et</strong>
              </label>
            </div>

            <template v-if="globalBackup.enabled">
              <div class="row" style="margin-top:10px;gap:12px">
                <div style="flex:1">
                  <label>Yedekleme Saati</label>
                  <input type="time" v-model="globalBackup.time" />
                </div>
                <div style="flex:1">
                  <label>Sıklık</label>
                  <select v-model="globalBackup.frequency">
                    <option value="daily">Her gün</option>
                    <option value="monday">Pazartesi</option>
                    <option value="tuesday">Salı</option>
                    <option value="wednesday">Çarşamba</option>
                    <option value="thursday">Perşembe</option>
                    <option value="friday">Cuma</option>
                    <option value="saturday">Cumartesi</option>
                    <option value="sunday">Pazar</option>
                  </select>
                </div>
                <div style="flex:1">
                  <label>Yedek Türü</label>
                  <select v-model="globalBackup.kind">
                    <option value="full">Tam (Dosya + DB)</option>
                    <option value="files">Sadece Dosyalar</option>
                    <option value="db">Sadece Veritabanı</option>
                  </select>
                </div>
              </div>
            </template>

            <div style="margin-top:14px">
              <button class="btn primary" @click="saveGlobalBackup">Kaydet</button>
            </div>
          </div>

          <!-- Personal Access Tokens (PAT) -->
          <div class="card">
            <h2>🔑 {{ $t('settings.pat') }}</h2>
            <div class="row">
              <input v-model="patName" :placeholder="$t('settings.token_name')" style="flex: 1" />
              <button class="btn primary" @click="patCreate">{{ $t('settings.create') }}</button>
            </div>
            <div v-if="newToken" class="alert warn mono" style="margin-top: 10px">
              {{ $t('settings.new_token_warning') }} {{ newToken }}
            </div>
            <table style="margin-top: 12px">
              <thead><tr><th>{{ $t('settings.name') }}</th><th>{{ $t('settings.created_at') }}</th><th>{{ $t('settings.last_used') }}</th><th></th></tr></thead>
              <tbody>
                <tr v-for="p in pats" :key="p.id">
                  <td><strong>{{ p.name }}</strong></td>
                  <td class="muted">{{ p.created_at }}</td>
                  <td class="muted">{{ p.last_used_at || '—' }}</td>
                  <td style="text-align: right"><button class="btn danger btn-sm" @click="patDelete(p.id)">{{ $t('common.delete') }}</button></td>
                </tr>
                <tr v-if="!pats.length"><td colspan="4" class="muted">{{ $t('settings.no_pats') }}</td></tr>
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
const pats = ref([])
const newToken = ref('')
const error = ref('')
const notice = ref('')

const captchaProvider = ref('')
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
    notice.value = 'OLS ayarları kaydedildi.'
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
    notice.value = 'Kullanıcı adı başarıyla değiştirildi.'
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
  try {
    const payload = {
      captcha_provider: captchaProvider.value,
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
      body: s3Form.value,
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
      body: s3Form.value,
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
    const out = await api('/auth/pat', { method: 'POST', body: { name: patName.value } })
    newToken.value = out.token
    await loadPats()
  } catch (e) {
    error.value = e.message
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
    notice.value = 'Global yedekleme ayarları kaydedildi.'
  } catch (e) { error.value = e.message }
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
      captchaProvider.value = s.captcha_provider || ''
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
    await loadS3Settings()
  }
  await loadPats()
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
