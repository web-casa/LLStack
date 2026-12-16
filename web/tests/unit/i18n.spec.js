import { describe, it, expect } from 'vitest'
import en from '../../src/locales/en.json'
import zh from '../../src/locales/zh.json'
import zhTW from '../../src/locales/zh-TW.json'
import i18n, { syncDocumentLang } from '../../src/i18n'

function flattenKeys(obj, prefix = '') {
  const out = []
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      out.push(...flattenKeys(v, key))
    } else {
      out.push(key)
    }
  }
  return out.sort()
}

describe('trilingual i18n integrity', () => {
  it('keeps en, zh, and zh-TW key sets 100% synchronized with non-empty values', () => {
    const enKeys = flattenKeys(en)
    const zhKeys = flattenKeys(zh)
    const twKeys = flattenKeys(zhTW)
    expect(enKeys.length).toBeGreaterThan(800)
    expect(zhKeys).toEqual(enKeys)
    expect(twKeys).toEqual(enKeys)
  })

  it('switches locales dynamically and updates document.documentElement.lang', () => {
    i18n.global.locale.value = 'zh'
    syncDocumentLang('zh')
    expect(document.documentElement.lang).toBe('zh-CN')
    expect(i18n.global.t('common.logout')).toBeTruthy()

    i18n.global.locale.value = 'zh-TW'
    syncDocumentLang('zh-TW')
    expect(document.documentElement.lang).toBe('zh-TW')
    expect(i18n.global.t('common.logout')).toBeTruthy()

    i18n.global.locale.value = 'en'
    syncDocumentLang('en')
    expect(document.documentElement.lang).toBe('en')
  })
})
