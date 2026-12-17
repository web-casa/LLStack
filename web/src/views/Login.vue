<template>
  <div class="login-shell">
    <!-- Left Swiss Editorial Manifesto over Twin-Pillar 12° Signal Field (L04 × L06) -->
    <section class="login-aside">
      <svg class="aside-field" viewBox="0 0 800 900" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
        <defs>
          <linearGradient id="ll-beam-a" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--brand-p1)" stop-opacity="0.14" />
            <stop offset="100%" stop-color="var(--brand-p2)" stop-opacity="0.01" />
          </linearGradient>
          <linearGradient id="ll-beam-b" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="var(--brand-p2)" stop-opacity="0.085" />
            <stop offset="100%" stop-color="var(--brand-p1)" stop-opacity="0" />
          </linearGradient>
        </defs>
        <polygon points="480,-40 610,-40 430,940 300,940" fill="url(#ll-beam-a)" />
        <polygon points="650,-40 780,-40 600,940 470,940" fill="url(#ll-beam-b)" />
        <g class="aside-contours" fill="none" stroke="currentColor" stroke-width="1">
          <path d="M-40 650 Q 220 550 440 680 T 860 610" />
          <path d="M-40 700 Q 240 600 460 730 T 860 660" />
          <path d="M-40 750 Q 260 650 480 780 T 860 710" />
          <path d="M-40 800 Q 280 700 500 830 T 860 760" />
        </g>
      </svg>

      <div class="aside-top">
        <BrandMark :size="24" badge="v2" />
        <span class="badge ok">
          <span class="status-dot" aria-hidden="true"></span>
          EL9 / EL10
        </span>
      </div>

      <div class="aside-hero">
        <div class="aside-ver mono" aria-hidden="true">v2.0</div>
        <h1 class="aside-title">
          <span class="title-chunk">{{ $t('login.headline_prefix') }}</span>
          <span class="title-chunk">{{ $t('login.headline_accent') }}</span>
        </h1>
        <p class="aside-lead">{{ $t('login.lead') }}</p>
      </div>

      <div class="aside-ledger">
        <div class="ledger-cell">
          <span class="ledger-idx mono">01</span>
          <strong class="ledger-title">{{ $t('login.spec_selinux_k') }}</strong>
          <span class="ledger-desc">{{ $t('login.spec_selinux_v') }}</span>
        </div>
        <div class="ledger-cell">
          <span class="ledger-idx mono">02</span>
          <strong class="ledger-title">{{ $t('login.spec_engine_k') }}</strong>
          <span class="ledger-desc">{{ $t('login.spec_engine_v') }}</span>
        </div>
        <div class="ledger-cell">
          <span class="ledger-idx mono">03</span>
          <strong class="ledger-title">{{ $t('login.spec_priv_k') }}</strong>
          <span class="ledger-desc">{{ $t('login.spec_priv_v') }}</span>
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

          <div v-if="captchaProvider === 'altcha' && captchaRequired" class="captcha-slot">
            <AltchaWidget
              ref="altchaRef"
              v-model="altchaToken"
              :challenge-url="captchaChallengeUrl"
              :username="username"
            />
          </div>
          <div v-else-if="captchaSiteKey && captchaRequired" class="captcha-slot">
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
import { ref, nextTick, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuth } from '../stores/auth'
import { useTheme } from '../stores/theme'
import { api } from '../api'
import { syncDocumentLang } from '../i18n'
import BrandMark from '../components/BrandMark.vue'
import AltchaWidget from '../components/AltchaWidget.vue'

const auth = useAuth()
const theme = useTheme()
const router = useRouter()
const { locale, t } = useI18n()

const username = ref('')
const password = ref('')
const totp = ref('')
const error = ref('')
const busy = ref(false)

const captchaProvider = ref('')
const captchaSiteKey = ref('')
const captchaRequired = ref(false)
const captchaChallengeUrl = ref('/api/v1/auth/captcha/challenge')
const altchaToken = ref('')
const altchaRef = ref(null)
const sourceUrl = ref('https://github.com/web-casa/LLStack/tree/v2')
const appVersion = ref('v2')
const appCommit = ref('')

let externalCaptchaLoaded = false

function loadExternalCaptchaScript(provider) {
  if (externalCaptchaLoaded || !captchaSiteKey.value) return
  if (provider !== 'turnstile' && provider !== 'recaptcha') return
  externalCaptchaLoaded = true
  const script = document.createElement('script')
  script.async = true
  script.defer = true
  script.src = provider === 'turnstile'
    ? 'https://challenges.cloudflare.com/turnstile/v0/api.js'
    : 'https://www.google.com/recaptcha/api.js'
  document.head.appendChild(script)
}

function changeLang(e) {
  localStorage.setItem('llstack_lang', e.target.value)
  syncDocumentLang(e.target.value)
}

async function loadPublicSettings() {
  try {
    const s = await api('/settings/public')
    captchaProvider.value = s.captcha_provider || ''
    captchaSiteKey.value = s.captcha_sitekey || ''
    if (s.captcha_challenge_url) captchaChallengeUrl.value = s.captcha_challenge_url
    captchaRequired.value = s.captcha_required !== undefined
      ? Boolean(s.captcha_required)
      : Boolean(captchaProvider.value === 'altcha' || captchaSiteKey.value)
    if (s.source_url) sourceUrl.value = s.source_url
    if (s.version) appVersion.value = s.version
    if (s.commit) appCommit.value = s.commit

    if (captchaRequired.value && captchaSiteKey.value) {
      loadExternalCaptchaScript(captchaProvider.value)
    }
    return true
  } catch {
    return false
  }
}

onMounted(() => {
  loadPublicSettings()
})

async function submit() {
  busy.value = true
  error.value = ''

  let captcha = ''
  try {
    if (captchaProvider.value === 'altcha' && captchaRequired.value) {
      captcha = altchaRef.value ? await altchaRef.value.ensureSolved() : altchaToken.value
      if (!captcha) {
        error.value = t('altcha.failed')
        return
      }
    } else if (captchaSiteKey.value && captchaRequired.value) {
      const el = document.querySelector('[name=cf-turnstile-response]') || document.querySelector('[name=g-recaptcha-response]')
      if (el) captcha = el.value
    }

    await auth.login(username.value, password.value, totp.value, captcha)
    router.push('/')
  } catch (e) {
    // Seamless single auto-retry when server escalated ALTCHA difficulty for the entered username.
    if (e?.data?.retry_captcha && captchaProvider.value === 'altcha' && altchaRef.value) {
      try {
        const refreshed = await altchaRef.value.refresh()
        if (refreshed) {
          await auth.login(username.value, password.value, totp.value, refreshed)
          router.push('/')
          return
        }
      } catch (retryErr) {
        e = retryErr
      }
    }
    error.value = e.message
    if (e?.data?.captcha_required) {
      const wasVisible = captchaRequired.value
      if (!captchaProvider.value) {
        const loaded = await loadPublicSettings()
        if (!loaded || !captchaProvider.value) {
          captchaProvider.value = 'altcha'
        }
      }
      captchaRequired.value = true
      if (captchaProvider.value === 'altcha') {
        await nextTick()
        if (wasVisible) altchaRef.value?.refresh().catch(() => {})
      } else if (captchaSiteKey.value) {
        loadExternalCaptchaScript(captchaProvider.value)
      }
    } else if (captchaProvider.value === 'altcha' && captchaRequired.value) {
      altchaRef.value?.refresh().catch(() => {})
    }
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
  position: relative;
  overflow: hidden;
  border-right: 1px solid var(--border);
  background: var(--surface);
  display: grid;
  grid-template-rows: auto 1fr auto;
}

.aside-field {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  z-index: 0;
  color: var(--ink);
}

.aside-contours {
  opacity: var(--aside-contour-opacity);
}

.aside-top,
.aside-hero,
.aside-ledger {
  position: relative;
  z-index: 1;
}

.aside-top {
  padding: 28px 46px 24px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.aside-hero {
  padding: 40px 46px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  max-width: 620px;
}

.aside-ver {
  font-size: clamp(54px, 4.8vw, 72px);
  font-weight: 800;
  line-height: 0.92;
  letter-spacing: -0.05em;
  color: var(--aside-ver-color);
  margin-bottom: 18px;
  user-select: none;
}

.aside-title {
  font-size: clamp(28px, 2.55vw, 40px);
  font-weight: 800;
  line-height: 1.2;
  letter-spacing: -0.032em;
  color: var(--ink);
  margin: 0 0 16px;
}

.title-chunk {
  display: block;
  white-space: nowrap;
}

.aside-lead {
  margin: 0;
  max-width: 500px;
  font-size: 14.5px;
  line-height: 1.7;
  color: var(--ink-secondary);
  text-wrap: balance;
}

.aside-ledger {
  border-top: 1px solid var(--border);
  background: color-mix(in srgb, var(--surface) 80%, transparent);
  backdrop-filter: blur(8px);
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.ledger-cell {
  padding: 20px 22px 22px 26px;
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
  transition: background-color var(--t-fast) var(--ease-swiss);
}

.ledger-cell:first-child {
  padding-left: 46px;
}

.ledger-cell:last-child {
  border-right: 0;
  padding-right: 32px;
}

.ledger-cell:hover {
  background: color-mix(in srgb, var(--surface-subtle) 65%, transparent);
}

.ledger-idx {
  font-size: 11px;
  font-weight: 700;
  color: var(--brand-p1);
  letter-spacing: 0.04em;
}

.ledger-title {
  font-size: 13px;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.3;
}

.ledger-desc {
  font-size: 11.5px;
  line-height: 1.55;
  color: var(--muted);
  word-break: keep-all;
  overflow-wrap: break-word;
  text-wrap: balance;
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
