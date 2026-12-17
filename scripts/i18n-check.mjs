#!/usr/bin/env node
/**
 * LLStack Panel v2 i18n consistency & coverage checker.
 * Verifies:
 *   1. Exact key-set parity across en.json, zh.json, zh-TW.json
 *   2. Placeholder ({var}) parity between en and all translations
 *   3. No empty translations
 *   4. Every static $t('...') / t('...') key in web/src exists in all locales
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const rootDir = path.resolve(__dirname, '..')
const localesDir = path.join(rootDir, 'web', 'src', 'locales')
const srcDir = path.join(rootDir, 'web', 'src')
const LOCALES = ['en', 'zh', 'zh-TW']

function flatten(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      flatten(v, key, out)
    } else {
      out[key] = v
    }
  }
  return out
}

function extractPlaceholders(str) {
  const found = new Set()
  const re = /\{([a-zA-Z0-9_]+)\}/g
  let m
  while ((m = re.exec(str))) found.add(m[1])
  return [...found].sort()
}

function walkVueAndJs(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === 'locales') continue
      walkVueAndJs(p, files)
    } else if (/\.(vue|js)$/.test(entry.name) && entry.name !== 'i18n.js') {
      files.push(p)
    }
  }
  return files
}

const maps = {}
for (const loc of LOCALES) {
  const filePath = path.join(localesDir, `${loc}.json`)
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'))
  maps[loc] = flatten(parsed)
}

const enKeys = new Set(Object.keys(maps.en))
let errors = 0

for (const loc of LOCALES) {
  const keys = new Set(Object.keys(maps[loc]))
  for (const k of enKeys) {
    if (!keys.has(k)) {
      console.error(`[MISSING] ${loc}.json is missing key: ${k}`)
      errors++
    } else if (typeof maps[loc][k] !== 'string' || maps[loc][k].trim() === '') {
      console.error(`[EMPTY] ${loc}.json has empty value for key: ${k}`)
      errors++
    } else {
      // vue-i18n v9+ interprets unescaped '@' as a linked-message token (throws SyntaxError 10 at runtime).
      const strippedAt = maps[loc][k].replace(/\{'@'\}/g, '')
      if (strippedAt.includes('@')) {
        console.error(`[UNESCAPED_AT] ${loc}.json key ${k} contains unescaped '@' (use {'@'}): ${maps[loc][k]}`)
        errors++
      }
      if (loc !== 'en') {
        const enPh = extractPlaceholders(maps.en[k]).join(',')
        const locPh = extractPlaceholders(maps[loc][k]).join(',')
        if (enPh !== locPh) {
          console.error(`[PLACEHOLDER] ${loc}.json key ${k} has {${locPh}} vs en {${enPh}}`)
          errors++
        }
      }
    }
  }
  for (const k of keys) {
    if (!enKeys.has(k)) {
      console.error(`[EXTRA] ${loc}.json has extra key not in en.json: ${k}`)
      errors++
    }
  }
}

const usedKeys = new Set()
for (const file of walkVueAndJs(srcDir)) {
  const content = fs.readFileSync(file, 'utf8')
  const re = /(?:\$t|\bt)\(\s*['"]([a-z0-9_]+(?:\.[a-z0-9_]+)+)['"]/g
  let m
  while ((m = re.exec(content))) {
    usedKeys.add(m[1])
  }
  // Also validate dynamic menu keys constructed in Layout.vue: $t('menu.' + group.title / item.label)
  if (path.basename(file) === 'Layout.vue') {
    const dynRe = /\b(?:title|label):\s*['"]([a-z0-9_]+)['"]/g
    while ((m = dynRe.exec(content))) {
      usedKeys.add(`menu.${m[1]}`)
    }
  }
}

for (const k of [...usedKeys].sort()) {
  if (!enKeys.has(k)) {
    console.error(`[UNDEFINED] Key referenced in web/src but missing from locales: ${k}`)
    errors++
  }
}

if (errors > 0) {
  console.error(`\ni18n check FAILED with ${errors} error(s).`)
  process.exit(1)
}

console.log(
  `i18n check PASSED: ${enKeys.size} keys synced across [${LOCALES.join(', ')}], ${usedKeys.size} static references verified.`
)
