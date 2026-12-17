import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import i18n from './i18n'
import { safeGetItem } from './utils/safeStorage'
import './fonts.css'
import './style.css'

function extractRequestUrl(resource) {
  if (typeof resource === 'string') return resource
  if (resource instanceof URL) return resource.toString()
  if (typeof Request !== 'undefined' && resource instanceof Request) return resource.url
  return ''
}

function isApiV1Url(resource) {
  const raw = extractRequestUrl(resource)
  if (!raw) return false
  try {
    const u = new URL(raw, window.location.origin)
    if (u.origin !== window.location.origin) return false
    return u.pathname === '/api/v1' || u.pathname.startsWith('/api/v1/')
  } catch {
    return false
  }
}

async function boot() {
  const isDemo = import.meta.env.VITE_DEMO_MODE === 'true'
  let demoHandler = null
  let demoBridge = null

  if (isDemo) {
    const [mockMod, bridgeMod] = await Promise.all([
      import('./demo/mockServer'),
      import('./demo/demoBridge'),
    ])
    demoHandler = mockMod.handleDemoFetch
    demoBridge = bridgeMod
    bridgeMod.applyDemoBootParams()
  }

  // Global fetch wrapper: handles Demo interception (when VITE_DEMO_MODE === 'true')
  // and ensures bare /api/v1 mutating fetches carry the CSRF header.
  const originalFetch = window.fetch
  window.fetch = async function (resource, config) {
    if (isApiV1Url(resource)) {
      if (isDemo && demoHandler) {
        return demoHandler(resource, config)
      }
      const method = (
        (config && config.method) ||
        (typeof Request !== 'undefined' && resource instanceof Request ? resource.method : 'GET')
      ).toUpperCase()
      if (method !== 'GET' && method !== 'HEAD') {
        const nextConfig = { ...(config || {}) }
        const csrf = safeGetItem('ap_csrf')
        if (csrf) {
          const headers = new Headers(
            nextConfig.headers ||
              (typeof Request !== 'undefined' && resource instanceof Request ? resource.headers : undefined),
          )
          if (!headers.has('X-CSRF-Token')) {
            headers.set('X-CSRF-Token', csrf)
          }
          nextConfig.headers = headers
        }
        return originalFetch.call(this, resource, nextConfig)
      }
    }
    return originalFetch.call(this, resource, config)
  }

  const pinia = createPinia()
  const app = createApp(App).use(pinia).use(router).use(i18n)

  // Install demo bridge BEFORE mount so initial navigation and parent handshake cannot race.
  if (isDemo && demoBridge) {
    demoBridge.installDemoBridge(router, i18n, pinia)
  }

  app.mount('#app')

  if (isDemo && demoBridge) {
    demoBridge.notifyDemoReady(router, pinia)
  }
}

boot().catch((err) => {
  console.error('[LLStack] Failed to initialize application:', err)
  const root = document.getElementById('app')
  if (root) {
    root.textContent = 'Unable to load LLStack Console. Please refresh the page.'
  }
})
