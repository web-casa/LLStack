import { createI18n } from 'vue-i18n'
import en from './locales/en.json'
import zh from './locales/zh.json'
import zhTW from './locales/zh-TW.json'
import { safeGetItem, safeSetItem } from './utils/safeStorage'

const SUPPORTED_LOCALES = ['en', 'zh', 'zh-TW']

function resolveInitialLocale() {
  if (import.meta.env.VITE_DEMO_MODE === 'true' && typeof window !== 'undefined') {
    const qLang = new URLSearchParams(window.location.search).get('lang')
    if (qLang && SUPPORTED_LOCALES.includes(qLang)) {
      safeSetItem('llstack_lang', qLang)
      return qLang
    }
  }
  const saved = safeGetItem('llstack_lang')
  if (saved && SUPPORTED_LOCALES.includes(saved)) {
    return saved
  }
  const nav = (typeof navigator !== 'undefined' && navigator.language) ? navigator.language : ''
  if (/^zh-(TW|HK|MO|Hant)/i.test(nav)) return 'zh-TW'
  if (/^zh/i.test(nav)) return 'zh'
  return 'en'
}

export function syncDocumentLang(loc) {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = loc === 'zh' ? 'zh-CN' : (loc || 'en')
  }
}

const initialLocale = resolveInitialLocale()
syncDocumentLang(initialLocale)

const i18n = createI18n({
  legacy: false,
  locale: initialLocale,
  fallbackLocale: 'en',
  messages: {
    en,
    zh,
    'zh-TW': zhTW,
  },
})

export default i18n
