// Coordinates theme, language, and perspective/route sync between the parent
// LLStack Fumadocs website and the live Vue 3 console demo sandbox (/demo/).
import { syncDocumentLang } from '../i18n'
import { useTheme } from '../stores/theme'
import { useWorkspace } from '../stores/workspace'
import { safeGetItem, safeSetItem } from '../utils/safeStorage'

const ALLOWED_ROUTE_PREFIXES = [
  '/',
  '/login',
  '/whm',
  '/sites',
  '/files',
  '/databases',
  '/ssl',
  '/sftp',
  '/cron',
  '/security',
  '/litehttpd',
  '/wordpress',
  '/optimizer',
  '/terminal',
  '/logs',
  '/backups',
  '/cloudflare',
  '/drift',
  '/audit',
  '/advisor',
  '/plans',
  '/alerts',
  '/mcp-hub',
  '/migrate',
  '/settings',
  '/server/dashboard',
  '/users',
]

function isAllowedDemoRoute(route) {
  if (typeof route !== 'string' || !route.startsWith('/') || route.startsWith('//')) return false
  const clean = route.split('?')[0].split('#')[0]
  return ALLOWED_ROUTE_PREFIXES.some((prefix) =>
    prefix === '/' ? clean === '/' : clean === prefix || clean.startsWith(`${prefix}/`),
  )
}

export function applyDemoBootParams() {
  if (typeof window === 'undefined') return
  const params = new URLSearchParams(window.location.search)
  const lang = params.get('lang')
  if (lang === 'zh' || lang === 'en' || lang === 'zh-TW') {
    safeSetItem('llstack_lang', lang)
  }
  const theme = params.get('theme')
  if (theme === 'dark' || theme === 'light') {
    safeSetItem('llstack_theme', theme)
  }
  const persp = params.get('persp')
  if (persp === 'whm' || persp === 'sites') {
    safeSetItem('llstack_perspective', persp)
  }
  safeSetItem('llstack_active_site_id', safeGetItem('llstack_active_site_id') || 'shop')
}

function mountStandaloneRibbon(isEn) {
  if (document.querySelector('[data-demo-ribbon="1"]')) return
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

  const label = document.createElement('span')
  const strong = document.createElement('strong')
  strong.textContent = isEn ? 'LLStack v2 Live Interactive Sandbox' : 'LLStack v2 实时互动沙箱'
  label.appendChild(strong)
  label.appendChild(
    document.createTextNode(
      isEn
        ? ' — Real Vue 3 console running in browser memory. Refresh resets all demo changes.'
        : ' — 真实 Vue 3 控制台前端，所有操作在浏览器内存模拟，刷新即重置。',
    ),
  )

  const backLink = document.createElement('a')
  backLink.href = isEn ? '/en/' : '/'
  backLink.textContent = isEn ? '← Back to Website' : '← 返回官网'
  backLink.style.cssText =
    'color:#fff;font-weight:600;text-decoration:none;border:1px solid rgba(255,255,255,.35);padding:3px 10px;border-radius:6px;white-space:nowrap'

  bar.appendChild(label)
  bar.appendChild(backLink)
  document.body.prepend(bar)
}

export function installDemoBridge(router, i18n, pinia) {
  if (typeof window === 'undefined') return
  const params = new URLSearchParams(window.location.search)
  const isEmbedded = params.get('embed') === '1' || window.self !== window.top

  const themeStore = useTheme(pinia)
  const workspaceStore = useWorkspace(pinia)

  if (!isEmbedded) {
    mountStandaloneRibbon(i18n.global.locale.value === 'en')
  }

  // Listen strictly for verified same-origin parent commands
  window.addEventListener('message', (ev) => {
    if (ev.origin !== window.location.origin) return
    if (isEmbedded && ev.source !== window.parent) return
    const msg = ev.data
    if (!msg || typeof msg !== 'object') return

    if (msg.type === 'llstack-demo:theme' && (msg.theme === 'light' || msg.theme === 'dark')) {
      themeStore.setTheme(msg.theme)
    } else if (msg.type === 'llstack-demo:lang' && (msg.lang === 'zh' || msg.lang === 'en' || msg.lang === 'zh-TW')) {
      i18n.global.locale.value = msg.lang
      safeSetItem('llstack_lang', msg.lang)
      syncDocumentLang(msg.lang)
    } else if (msg.type === 'llstack-demo:navigate' && isAllowedDemoRoute(msg.route)) {
      if (msg.perspective === 'whm' || msg.perspective === 'sites') {
        workspaceStore.setPerspective(msg.perspective)
      }
      if (typeof msg.siteId === 'string' && /^[a-z0-9-]{1,32}$/i.test(msg.siteId)) {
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

export function notifyDemoReady(router, pinia) {
  if (typeof window === 'undefined' || !window.parent || window.parent === window) return
  const workspaceStore = useWorkspace(pinia)
  router.isReady().then(() => {
    window.parent.postMessage(
      {
        type: 'llstack-demo:ready',
        route: router.currentRoute.value.fullPath,
        perspective: workspaceStore.perspective,
      },
      window.location.origin,
    )
  })
}
