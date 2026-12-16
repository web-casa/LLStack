
<template>
  <div class="login-wrap">
    <form class="card login-card" @submit.prevent="submit">
      <div class="brand"><img src="/logo.svg" :alt="$t('login.brand_alt')" height="40" /></div>
      <p class="muted">{{ $t('login.subtitle') }}</p>
      <div v-if="error" class="alert error">{{ error }}</div>
      <label>{{ $t('login.username') }}</label>
      <input v-model="username" autocomplete="username" required />
      <label>{{ $t('login.password') }}</label>
      <input v-model="password" type="password" autocomplete="current-password" required />
      <label>{{ $t('login.totp') }}</label>
      <input v-model="totp" inputmode="numeric" :placeholder="$t('login.totp_placeholder')" />
      
      <div v-if="captchaSiteKey" style="margin-top: 16px;">
        <div v-if="captchaProvider === 'turnstile'" class="cf-turnstile" :data-sitekey="captchaSiteKey"></div>
        <div v-else-if="captchaProvider === 'recaptcha'" class="g-recaptcha" :data-sitekey="captchaSiteKey"></div>
      </div>

      <button class="btn primary" style="margin-top: 16px; width: 100%" :disabled="busy">
        {{ busy ? $t('login.submitting') : $t('login.submit') }}
      </button>
      <div class="login-footer">
        <a :href="sourceUrl" target="_blank" rel="noopener noreferrer" :title="$t('common.agpl_source_notice')">
          {{ $t('common.source_code') }} (AGPLv3) · {{ appVersion }}<span v-if="appCommit && appCommit !== 'none'"> ({{ appCommit }})</span>
        </a>
      </div>
    </form>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useAuth } from '../stores/auth'
import { api } from '../api'

const auth = useAuth()
const router = useRouter()
const username = ref('')
const password = ref('')
const totp = ref('')
const error = ref('')
const busy = ref(false)

const captchaProvider = ref('')
const captchaSiteKey = ref('')
const sourceUrl = ref('https://github.com/web-casa/LLStack/tree/v2')
const appVersion = ref('v2')
const appCommit = ref('')

onMounted(async () => {
  try {
    const s = await api('/settings/public')
    captchaProvider.value = s.captcha_provider || ''
    captchaSiteKey.value = s.captcha_sitekey || ''
    if (s.source_url) sourceUrl.value = s.source_url
    if (s.version) appVersion.value = s.version
    if (s.commit) appCommit.value = s.commit

    if (captchaSiteKey.value) {
      const script = document.createElement('script')
      script.async = true
      script.defer = true
      if (captchaProvider.value === 'turnstile') {
        script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js'
      } else if (captchaProvider.value === 'recaptcha') {
        script.src = 'https://www.google.com/recaptcha/api.js'
      }
      document.head.appendChild(script)
    }
  } catch (e) {
    // skip
  }
})

async function submit() {
  busy.value = true
  error.value = ''
  
  let captcha = ''
  if (captchaSiteKey.value) {
    const el = document.querySelector('[name=cf-turnstile-response]') || document.querySelector('[name=g-recaptcha-response]')
    if (el) captcha = el.value
  }

  try {
    await auth.login(username.value, password.value, totp.value, captcha)
    router.push('/')
  } catch (e) {
    error.value = e.message
    if (window.turnstile) window.turnstile.reset()
    if (window.grecaptcha) window.grecaptcha.reset()
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}
.login-card { width: 360px; padding: 28px; }
.brand { font-size: 22px; font-weight: 700; margin-bottom: 6px; }
.login-footer { margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border, #e2e8f0); text-align: center; font-size: 12px; }
.login-footer a { color: #64748b; text-decoration: none; }
.login-footer a:hover { color: var(--primary); text-decoration: underline; }
</style>
