import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import i18n from './i18n'
import './fonts.css'
import './style.css'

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

  // Tüm `fetch` çağrılarına otomatik olarak CSRF token ekleyen global interceptor.
  const originalFetch = window.fetch
  window.fetch = async function (resource, config) {
    if (typeof resource === 'string' && resource.startsWith('/api/v1')) {
      if (isDemo && demoHandler) {
        return demoHandler(resource, config)
      }
      const method = (config && config.method) ? config.method.toUpperCase() : 'GET'
      if (method !== 'GET' && method !== 'HEAD') {
        config = config || {}
        config.headers = config.headers || {}
        const csrf = localStorage.getItem('ap_csrf')
        if (csrf) {
          if (config.headers instanceof Headers) {
            config.headers.set('X-CSRF-Token', csrf)
          } else if (Array.isArray(config.headers)) {
            config.headers.push(['X-CSRF-Token', csrf])
          } else {
            config.headers['X-CSRF-Token'] = csrf
          }
        }
      }
    }
    return originalFetch.call(this, resource, config)
  }

  const pinia = createPinia()
  createApp(App).use(pinia).use(router).use(i18n).mount('#app')

  if (isDemo && demoBridge) {
    demoBridge.installDemoBridge(router, i18n, pinia)
  }
}

boot()
