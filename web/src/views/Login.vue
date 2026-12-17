<template>
  <div class="login-shell">
    <!-- Left Architectural Swiss Grid Manifesto -->
    <section class="login-aside">
      <div class="aside-top">
        <BrandMark :size="24" badge="v2" />
        <span class="badge ok">
          <span class="status-dot" aria-hidden="true"></span>
          EL9 / EL10
        </span>
      </div>

      <div class="aside-hero">
        <div class="aside-kicker mono">
          <span class="kicker-num">01</span>
          <span class="kicker-rule" aria-hidden="true"></span>
          <span>INFRASTRUCTURE CONTROL PLANE</span>
        </div>
        <h1 class="aside-title">
          <span class="title-chunk">{{ $t('login.headline_prefix') }}</span>{{ ' ' }}<span class="title-chunk">{{ $t('login.headline_accent') }}</span>
        </h1>
        <p class="aside-lead">{{ $t('login.lead') }}</p>
      </div>

      <div class="aside-specs">
        <div class="spec-cell">
          <span class="spec-k mono">{{ $t('login.spec_selinux_k') }}</span>
          <strong class="spec-v mono">{{ $t('login.spec_selinux_v') }}</strong>
        </div>
        <div class="spec-cell">
          <span class="spec-k mono">{{ $t('login.spec_engine_k') }}</span>
          <strong class="spec-v mono">{{ $t('login.spec_engine_v') }}</strong>
        </div>
        <div class="spec-cell">
          <span class="spec-k mono">{{ $t('login.spec_priv_k') }}</span>
          <strong class="spec-v mono">{{ $t('login.spec_priv_v') }}</strong>
        </div>
      </div>
    </section>

    <!-- Right High-Contrast Authentication Stage -->
    <section class="login-stage">
      <div class="stage-controls">
        <select v-model="locale" @change="changeLang" class="lang-select" aria-label="Language">
          <option value="en">EN</option>
          <option value="zh">简体中文</option>
          <option value="zh-TW">繁體中文</option>
        </select>
        <button
          type="button"
          class="btn btn-sm"
          data-testid="theme-toggle"
          @click="theme.toggle()"
          :title="$t('common.theme_toggle')"
          :aria-label="$t('common.theme_toggle')"
        >
          <svg v-if="theme.isDark" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></svg>
          <svg v-else viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 14.5A8.2 8.2 0 0 1 9.5 3.8a8.5 8.5 0 1 0 10.7 10.7Z" /></svg>
          <span class="mono">{{ theme.isDark ? $t('common.theme_light') : $t('common.theme_dark') }}</span>
        </button>
      </div>

      <div class="login-center">
        <form class="login-card swiss-enter" @submit.prevent="submit">
          <div class="mobile-brand">
            <BrandMark :size="22" badge="v2" />
          </div>
          <h2 class="form-title">{{ $t('login.form_title') }}</h2>
          <p class="muted form-sub" style="text-wrap: balance">{{ $t('login.subtitle') }}</p>

          <div v-if="error" class="alert error" role="alert">{{ error }}</div>

          <label for="ll-login-user">{{ $t('login.username') }}</label>
          <input id="ll-login-user" v-model="username" autocomplete="username" required />

          <label for="ll-login-pass">{{ $t('login.password') }}</label>
          <input id="ll-login-pass" v-model="password" type="password" autocomplete="current-password" required />

          <label for="ll-login-totp">{{ $t('login.totp') }}</label>
          <input id="ll-login-totp" v-model="totp" inputmode="numeric" :placeholder="$t('login.totp_placeholder')" />

          <div v-if="captchaSiteKey" class="captcha-slot">
            <div v-if="captchaProvider === 'turnstile'" class="cf-turnstile" :data-sitekey="captchaSiteKey"></div>
            <div v-else-if="captchaProvider === 'recaptcha'" class="g-recaptcha" :data-sitekey="captchaSiteKey"></div>
          </div>

          <button type="submit" class="btn primary submit-btn" :disabled="busy">
            {{ busy ? $t('login.submitting') : $t('login.submit') }}
          </button>

          <div class="login-footer mono">
            <a :href="sourceUrl" target="_blank" rel="noopener noreferrer" :title="$t('common.agpl_source_notice')">
              {{ $t('common.source_code') }} (AGPLv3) · {{ appVersion }}<span v-if="appCommit && appCommit !== 'none'"> ({{ appCommit }})</span>
            </a>
          </div>
        </form>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuth } from '../stores/auth'
import { useTheme } from '../stores/theme'
import { api } from '../api'
import { syncDocumentLang } from '../i18n'
import BrandMark from '../components/BrandMark.vue'

const auth = useAuth()
const theme = useTheme()
const router = useRouter()
const { locale } = useI18n()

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

function changeLang(e) {
  localStorage.setItem('llstack_lang', e.target.value)
  syncDocumentLang(e.target.value)
}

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
  } catch {
    // keep defaults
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
.login-shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 1.15fr 1fr;
  background: var(--bg);
}

.login-aside {
  border-right: 1px solid var(--border);
  background-color: var(--surface-2);
  background-image: radial-gradient(var(--border) 1px, transparent 1px);
  background-size: 28px 28px;
  padding: 36px 48px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}

.aside-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.aside-hero {
  max-width: 580px;
}

.aside-kicker {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.1em;
  color: var(--muted);
  margin-bottom: 18px;
}

.kicker-num {
  color: var(--brand-p1);
}

.kicker-rule {
  width: 28px;
  height: 1px;
  background: var(--border-strong);
  display: inline-block;
}

.aside-title {
  font-size: clamp(26px, 2.35vw, 34px);
  font-weight: 800;
  line-height: 1.24;
  letter-spacing: -0.025em;
  color: var(--ink);
  margin: 0 0 16px;
  text-wrap: balance;
}

.title-chunk {
  display: inline-block;
  white-space: nowrap;
}

.aside-lead {
  margin: 0;
  font-size: 14.5px;
  line-height: 1.65;
  color: var(--ink-secondary);
  text-wrap: balance;
}

.aside-specs {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  overflow: hidden;
}

.spec-cell {
  padding: 14px 16px;
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
  transition: background-color var(--t-fast) var(--ease-swiss);
}

.spec-cell:hover {
  background: var(--surface-2);
}

.spec-cell:last-child {
  border-right: 0;
}

.spec-k {
  font-size: 10px;
  letter-spacing: 0.07em;
  color: var(--muted);
}

.spec-v {
  font-size: clamp(10.5px, 0.9vw, 12px);
  font-weight: 650;
  color: var(--ink);
}

.login-stage {
  display: flex;
  flex-direction: column;
  padding: 24px 32px;
  background: var(--bg);
}

.stage-controls {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
}

.stage-controls .lang-select {
  width: auto;
  height: 29px;
  padding: 0 26px 0 10px;
  font-size: 12px;
  line-height: 27px;
  background-color: var(--surface);
  color: var(--ink);
  cursor: pointer;
}

.login-center {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 0;
}

.login-card {
  width: 100%;
  max-width: 380px;
  padding: 32px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
}

.mobile-brand {
  display: none;
  margin-bottom: 18px;
}

.form-title {
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin: 0 0 4px;
}

.form-sub {
  margin: 0 0 18px;
  font-size: 13px;
}

.captcha-slot {
  margin-top: 14px;
}

.submit-btn {
  margin-top: 18px;
  width: 100%;
  height: 38px;
  font-size: 13px;
}

.login-footer {
  margin-top: 20px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  text-align: center;
  font-size: 11px;
  color: var(--muted);
}

.login-footer a {
  color: var(--muted);
}

.login-footer a:hover {
  color: var(--ink);
}

@media (max-width: 960px) {
  .login-shell {
    grid-template-columns: 1fr;
  }
  .login-aside {
    display: none;
  }
  .mobile-brand {
    display: block;
  }
  .login-stage {
    padding: 18px 16px;
  }
  .login-card {
    padding: 24px 20px;
  }
}
</style>
