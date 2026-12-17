<template>
  <div
    class="altcha-strip"
    :class="['is-' + status]"
    :data-testid="status === 'verified' ? 'altcha-verified' : 'altcha-' + status"
    role="status"
    aria-live="polite"
  >
    <div class="altcha-left">
      <span v-if="status === 'solving'" class="altcha-spinner" aria-hidden="true"></span>
      <span v-else-if="status === 'verified'" class="altcha-check" aria-hidden="true">
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3.2 8.4 6.5 11.7 12.8 4.6" />
        </svg>
      </span>
      <span v-else class="altcha-warn" aria-hidden="true">!</span>

      <span class="altcha-label">
        <template v-if="status === 'solving'">{{ $t('altcha.solving') }}</template>
        <template v-else-if="status === 'verified'">{{ $t('altcha.verified') }}</template>
        <template v-else-if="status === 'expired'">{{ $t('altcha.expired') }}</template>
        <template v-else>{{ $t('altcha.failed') }}</template>
      </span>
    </div>

    <div class="altcha-right mono">
      <span v-if="status === 'verified' && tookMs > 0" class="altcha-meta">{{ tookMs }}ms</span>
      <span v-else-if="status === 'solving'" class="altcha-meta">ALTCHA PoW</span>
      <button
        v-if="status !== 'solving'"
        type="button"
        class="altcha-retry"
        :title="$t('altcha.refresh')"
        :aria-label="$t('altcha.refresh')"
        @click="refresh"
      >
        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 12a9 9 0 1 1-2.64-6.36L21 8" />
          <path d="M21 3v5h-5" />
        </svg>
      </button>
    </div>
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { solveAltchaChallenge } from '../utils/altchaSolver'

const props = defineProps({
  modelValue: { type: String, default: '' },
  challengeUrl: { type: String, default: '/api/v1/auth/captcha/challenge' },
  username: { type: String, default: '' },
  auto: { type: Boolean, default: true },
})

const emit = defineEmits(['update:modelValue'])

const status = ref('solving') // solving | verified | expired | error
const tookMs = ref(0)

const EXPIRY_SAFETY_BUFFER_MS = 10_000
const MIN_REFRESH_DELAY_MS = 15_000
const MAX_AUTO_CONSECUTIVE_ERRORS = 3

let currentAbort = null
let inflightPromise = null
let expiryTimer = null
let usernameDebounceTimer = null
let currentToken = ''
let tokenDeadlineMs = 0
let solvedForUsername = ''
let consecutiveErrors = 0

function clearExpiryTimer() {
  if (expiryTimer) {
    clearTimeout(expiryTimer)
    expiryTimer = null
  }
}

function clearUsernameDebounce() {
  if (usernameDebounceTimer) {
    clearTimeout(usernameDebounceTimer)
    usernameDebounceTimer = null
  }
}

function computeRelativeTtlMs(ch, headerDateStr) {
  // 1. Prefer server-declared relative TTL (immune to client/server clock skew).
  if (typeof ch?.ttl_seconds === 'number' && Number.isFinite(ch.ttl_seconds) && ch.ttl_seconds > 0) {
    return Math.min(300_000, Math.max(20_000, ch.ttl_seconds * 1000))
  }
  // 2. Fallback: compare salt `expires` against server HTTP `Date` header when available.
  const m = String(ch?.salt || '').match(/[?&]expires=(\d+)/)
  if (m) {
    const expMs = Number(m[1]) * 1000
    const serverNow = headerDateStr ? Date.parse(headerDateStr) : NaN
    const refNow = Number.isFinite(serverNow) ? serverNow : Date.now()
    const rem = expMs - refNow
    if (rem >= 20_000) {
      return Math.min(300_000, rem)
    }
  }
  return 120_000
}

function isTokenFresh() {
  return Boolean(
    status.value === 'verified' &&
    currentToken &&
    tokenDeadlineMs > 0 &&
    Date.now() < tokenDeadlineMs - 5_000,
  )
}

function scheduleExpiryRefresh(ttlMs) {
  clearExpiryTimer()
  const now = Date.now()
  tokenDeadlineMs = now + ttlMs
  // Auto-refresh 10s before server TTL expires so idle tabs stay verified seamlessly.
  // Floor at 15s and cap at 300s to avoid hot refresh loops or 32-bit setTimeout overflow.
  const delay = Math.min(300_000, Math.max(MIN_REFRESH_DELAY_MS, ttlMs - EXPIRY_SAFETY_BUFFER_MS))
  expiryTimer = setTimeout(() => {
    currentToken = ''
    tokenDeadlineMs = 0
    emit('update:modelValue', '')
    status.value = 'expired'
    if (props.auto && consecutiveErrors < MAX_AUTO_CONSECUTIVE_ERRORS) {
      refresh().catch(() => {})
    }
  }, delay)
}

function refresh() {
  clearExpiryTimer()
  clearUsernameDebounce()
  if (currentAbort) {
    currentAbort.abort()
    currentAbort = null
  }
  const ac = new AbortController()
  currentAbort = ac
  currentToken = ''
  tokenDeadlineMs = 0
  emit('update:modelValue', '')
  status.value = 'solving'
  tookMs.value = 0

  const reqUsername = String(props.username || '').trim()

  const promise = (async () => {
    const q = reqUsername ? `?username=${encodeURIComponent(reqUsername)}` : ''
    const res = await fetch(`${props.challengeUrl}${q}`, {
      method: 'GET',
      cache: 'no-store',
      signal: ac.signal,
    })
    if (!res.ok) {
      throw new Error(`challenge HTTP ${res.status}`)
    }
    const headerDate = typeof res.headers?.get === 'function' ? res.headers.get('Date') : ''
    const ch = await res.json()
    const ttlMs = computeRelativeTtlMs(ch, headerDate)
    const solved = await solveAltchaChallenge(ch, { signal: ac.signal })
    if (ac.signal.aborted) return ''

    consecutiveErrors = 0
    solvedForUsername = reqUsername
    currentToken = solved.payload
    tookMs.value = solved.took
    status.value = 'verified'
    emit('update:modelValue', solved.payload)
    scheduleExpiryRefresh(ttlMs)
    return solved.payload
  })()
    .catch((err) => {
      if (!ac.signal.aborted) {
        consecutiveErrors++
        status.value = 'error'
        currentToken = ''
        tokenDeadlineMs = 0
        emit('update:modelValue', '')
      }
      throw err
    })
    .finally(() => {
      if (inflightPromise === promise) {
        inflightPromise = null
      }
    })

  inflightPromise = promise
  return promise
}

async function ensureSolved() {
  const targetUser = String(props.username || '').trim()
  if (isTokenFresh() && (!targetUser || solvedForUsername === targetUser)) {
    return currentToken
  }
  if (inflightPromise && (!targetUser || solvedForUsername === targetUser)) {
    return inflightPromise
  }
  return refresh()
}

// Re-mint challenge (debounced) when username changes so adaptive PoW difficulty matches target account.
watch(
  () => String(props.username || '').trim(),
  (nextUser) => {
    clearUsernameDebounce()
    if (!props.auto) return
    if (nextUser === solvedForUsername && isTokenFresh()) return
    if (!nextUser) return
    usernameDebounceTimer = setTimeout(() => {
      if (nextUser !== solvedForUsername) {
        refresh().catch(() => {})
      }
    }, 500)
  },
)

onMounted(() => {
  if (props.auto) {
    refresh().catch(() => {})
  }
})

onBeforeUnmount(() => {
  clearExpiryTimer()
  clearUsernameDebounce()
  if (currentAbort) {
    currentAbort.abort()
    currentAbort = null
  }
})

defineExpose({ refresh, ensureSolved })
</script>

<style scoped>
.altcha-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 42px;
  padding: 0 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 12.5px;
  color: var(--ink-secondary);
  transition: border-color var(--t-fast) var(--ease-swiss), background-color var(--t-fast) var(--ease-swiss);
}

.altcha-strip.is-verified {
  border-color: var(--ok-border);
  background: var(--ok-soft);
  color: var(--ink);
}

.altcha-strip.is-error,
.altcha-strip.is-expired {
  border-color: var(--warn-border);
  background: var(--warn-soft);
  color: var(--warn);
}

.altcha-left {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.altcha-label {
  font-weight: 550;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.altcha-spinner {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  border-radius: 999px;
  border: 2px solid var(--border-strong);
  border-top-color: var(--brand-p1);
  animation: altcha-spin 0.7s linear infinite;
}

@keyframes altcha-spin {
  to {
    transform: rotate(360deg);
  }
}

.altcha-check {
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  border-radius: 999px;
  background: var(--brand-p1);
  color: #ffffff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.altcha-warn {
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  border-radius: 999px;
  background: var(--warn);
  color: #ffffff;
  font-weight: 800;
  font-size: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.altcha-right {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-shrink: 0;
}

.altcha-meta {
  font-size: 10.5px;
  color: var(--muted);
  letter-spacing: 0.03em;
}

.altcha-strip.is-verified .altcha-meta {
  color: var(--ok);
  font-weight: 600;
}

.altcha-retry {
  width: 24px;
  height: 24px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 5px;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: color var(--t-fast) ease, background-color var(--t-fast) ease, border-color var(--t-fast) ease;
}

.altcha-retry:hover {
  color: var(--ink);
  background: var(--surface);
  border-color: var(--border);
}
</style>
