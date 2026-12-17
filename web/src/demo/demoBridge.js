// Coordinates theme, language, and perspective/route sync between the parent
// LLStack Fumadocs website and the live Vue 3 console demo sandbox (/demo/).
import { syncDocumentLang } from '../i18n'
import { useTheme } from '../stores/theme'
import { useWorkspace } from '../stores/workspace'

export function applyDemoBootParams() {
  if (typeof window === 'undefined') return
  const params = new URLSearchParams(window.location.search)
  const lang = params.get('lang')
  if (lang === 'zh' || lang === 'en' || lang === 'zh-TW') {
    localStorage.setItem('llstack_lang', lang)
  }
  const theme = params.get('theme')
  if (theme === 'dark' || theme === 'light') {
    localStorage.setItem('llstack_theme', theme)
  }
  const persp = params.get('persp')
  if (persp === 'whm' || persp === 'sites') {
    localStorage.setItem('llstack_perspective', persp)
  }
  localStorage.setItem('llstack_active_site_id', localStorage.getItem('llstack_active_site_id') || 'shop')
}

export function installDemoBridge(router, i18n, pinia) {
  if (typeof window === 'undefined') return
  const params = new URLSearchParams(window.location.search)
  const isEmbedded = params.get('embed') === '1' || window.self !== window.top

  const themeStore = useTheme(pinia)
  const workspaceStore = useWorkspace(pinia)

  // Standalone full-screen /demo/ subtle top ribbon
  if (!isEmbedded) {
    const isEn = i18n.global.locale.value === 'en'
    const bar = document.createElement('div')
    bar.setAttribute('data-demo-ribbon', '1')
    bar.style.cssText = [
      'display:flex',
      'align-items:center',
      'justify-content:space-between',
      'gap:12px',
      'padding:7px 16px',
      'font-size:12.5px',
      'line-height:1.4',
      'background:#059669',
      'color:#ffffff',
      'font-family:system-ui,-apple-system,sans-serif',
      'position:sticky',
      'top:0',
      'z-index:9999',
    ].join(';')
    bar.innerHTML = isEn
      ? `<span><strong>LLStack v2 Live Interactive Sandbox</strong> — Real Vue 3 console running in browser memory. Refresh resets all demo changes.</span><a href="/en/" style="color:#fff;font-weight:600;text-decoration:none;border:1px solid rgba(255,255,255,.35);padding:3px 10px;border-radius:6px;white-space:nowrap">← Back to Website</a>`
      : `<span><strong>LLStack v2 实时互动沙箱</strong> — 真实 Vue 3 控制台前端，所有操作在浏览器内存模拟，刷新即重置。</span><a href="/" style="color:#fff;font-weight:600;text-decoration:none;border:1px solid rgba(255,255,255,.35);padding:3px 10px;border-radius:6px;white-space:nowrap">← 返回官网</a>`
    document.body.prepend(bar)
  }

  // Listen for live commands from the parent Fumadocs showcase wrapper
  window.addEventListener('message', (ev) => {
    if (ev.origin !== window.location.origin) return
    const msg = ev.data
    if (!msg || typeof msg !== 'object') return

    if (msg.type === 'llstack-demo:theme' && (msg.theme === 'light' || msg.theme === 'dark')) {
      themeStore.setTheme(msg.theme)
    } else if (msg.type === 'llstack-demo:lang' && (msg.lang === 'zh' || msg.lang === 'en' || msg.lang === 'zh-TW')) {
      i18n.global.locale.value = msg.lang
      localStorage.setItem('llstack_lang', msg.lang)
      syncDocumentLang(msg.lang)
    } else if (msg.type === 'llstack-demo:navigate' && typeof msg.route === 'string') {
      if (msg.perspective === 'whm' || msg.perspective === 'sites') {
        workspaceStore.setPerspective(msg.perspective)
      }
      if (msg.siteId) {
        workspaceStore.selectSite(msg.siteId)
      }
      if (router.currentRoute.value.fullPath !== msg.route) {
        router.push(msg.route).catch(() => {})
      }
    }
  })

  // Notify parent frame whenever user navigates inside the embedded console
  router.afterEach((to) => {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(
        {
          type: 'llstack-demo:route',
          route: to.fullPath,
          perspective: workspaceStore.perspective,
        },
        window.location.origin,
      )
    }
  })
}
