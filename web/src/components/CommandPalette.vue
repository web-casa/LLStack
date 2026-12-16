<template>
  <Teleport to="body">
    <Transition name="cmdk-fade">
      <div v-if="open" class="cmdk-backdrop" @click.self="close" role="dialog" aria-modal="true" :aria-label="$t('common.command_shortcut')">
        <div class="cmdk-panel">
          <div class="cmdk-input-row">
            <svg class="cmdk-search-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="11" cy="11" r="7" />
              <path d="m20 20-3.5-3.5" />
            </svg>
            <input
              ref="inputEl"
              v-model="query"
              type="text"
              class="cmdk-input"
              :placeholder="$t('command.placeholder')"
              @keydown.down.prevent="move(1)"
              @keydown.up.prevent="move(-1)"
              @keydown.enter.prevent="runSelected"
              @keydown.esc.prevent="close"
            />
            <span class="kbd">ESC</span>
          </div>

          <div class="cmdk-list" v-if="filtered.length">
            <template v-for="(item, idx) in filtered" :key="item.id">
              <div v-if="idx === 0 || filtered[idx - 1].group !== item.group" class="cmdk-group">
                {{ item.group }}
              </div>
              <button
                type="button"
                class="cmdk-item"
                :class="{ 'is-active': idx === activeIdx }"
                @mouseenter="activeIdx = idx"
                @click="execute(item)"
              >
                <span class="cmdk-item-l">
                  <span class="cmdk-item-ico" v-html="item.icon"></span>
                  <span class="cmdk-item-label">{{ item.label }}</span>
                </span>
                <span v-if="item.hint" class="kbd">{{ item.hint }}</span>
              </button>
            </template>
          </div>
          <div v-else class="cmdk-empty">{{ $t('command.empty') }}</div>

          <div class="cmdk-foot">
            <span><span class="kbd">↑</span> <span class="kbd">↓</span> {{ $t('command.hint_nav') }}</span>
            <span><span class="kbd">↵</span> {{ $t('command.hint_select') }}</span>
            <span><span class="kbd">ESC</span> {{ $t('command.hint_close') }}</span>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<script setup>
import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useTheme } from '../stores/theme'
import { syncDocumentLang } from '../i18n'

const props = defineProps({
  open: { type: Boolean, default: false },
  navItems: { type: Array, default: () => [] },
})
const emit = defineEmits(['update:open'])

const router = useRouter()
const { t, locale } = useI18n()
const theme = useTheme()

const inputEl = ref(null)
const query = ref('')
const activeIdx = ref(0)

const ICON_THEME = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
const ICON_GLOBE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 0 0 18M12 3a13.5 13.5 0 0 1 0 18"/></svg>'

const allCommands = computed(() => {
  const navGroup = t('command.group_nav')
  const prefGroup = t('command.group_actions')
  const navCmds = props.navItems.map((it) => ({
    id: `nav:${it.to}`,
    group: navGroup,
    label: t(`menu.${it.label}`),
    keywords: `${it.to} ${it.label} ${t(`menu.${it.label}`)}`.toLowerCase(),
    icon: it.icon,
    hint: it.to,
    run: () => router.push(it.to),
  }))

  const prefCmds = [
    {
      id: 'pref:theme',
      group: prefGroup,
      label: t('command.toggle_theme'),
      keywords: 'theme dark light mode 主题 深色 浅色',
      icon: ICON_THEME,
      hint: theme.isDark ? 'LIGHT' : 'DARK',
      run: () => theme.toggle(),
    },
    {
      id: 'pref:lang-en',
      group: prefGroup,
      label: t('command.lang_en'),
      keywords: 'language english en 语言 英文',
      icon: ICON_GLOBE,
      hint: 'EN',
      run: () => setLang('en'),
    },
    {
      id: 'pref:lang-zh',
      group: prefGroup,
      label: t('command.lang_zh'),
      keywords: 'language chinese zh 简体中文 语言',
      icon: ICON_GLOBE,
      hint: 'ZH',
      run: () => setLang('zh'),
    },
    {
      id: 'pref:lang-zh-tw',
      group: prefGroup,
      label: t('command.lang_zh_tw'),
      keywords: 'language traditional chinese zh-tw 繁體中文',
      icon: ICON_GLOBE,
      hint: 'ZH-TW',
      run: () => setLang('zh-TW'),
    },
  ]

  return [...navCmds, ...prefCmds]
})

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return allCommands.value
  return allCommands.value.filter(
    (c) => c.label.toLowerCase().includes(q) || c.keywords.includes(q),
  )
})

watch(
  () => props.open,
  async (val) => {
    if (val) {
      query.value = ''
      activeIdx.value = 0
      await nextTick()
      inputEl.value?.focus()
    }
  },
)

watch(filtered, () => {
  activeIdx.value = 0
})

function setLang(code) {
  locale.value = code
  localStorage.setItem('llstack_lang', code)
  syncDocumentLang(code)
}

function close() {
  emit('update:open', false)
}

function move(delta) {
  const len = filtered.value.length
  if (!len) return
  activeIdx.value = (activeIdx.value + delta + len) % len
}

function execute(item) {
  if (!item) return
  item.run()
  close()
}

function runSelected() {
  execute(filtered.value[activeIdx.value])
}

function onGlobalKeydown(e) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    emit('update:open', !props.open)
  } else if (e.key === 'Escape' && props.open) {
    e.preventDefault()
    close()
  }
}

onMounted(() => window.addEventListener('keydown', onGlobalKeydown))
onBeforeUnmount(() => window.removeEventListener('keydown', onGlobalKeydown))
</script>

<style scoped>
.cmdk-backdrop {
  position: fixed;
  inset: 0;
  z-index: 90;
  background: rgba(9, 9, 11, 0.54);
  backdrop-filter: blur(4px);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: min(14vh, 112px) 16px 24px;
}

.cmdk-panel {
  width: 100%;
  max-width: 540px;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-overlay);
  overflow: hidden;
}

.cmdk-input-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--border);
}

.cmdk-search-ico {
  width: 16px;
  height: 16px;
  color: var(--muted);
  flex-shrink: 0;
}

.cmdk-input {
  flex: 1;
  border: 0;
  padding: 2px 0;
  background: transparent;
  color: var(--ink);
  font-size: 13.5px;
  box-shadow: none !important;
}

.cmdk-list {
  max-height: 360px;
  overflow-y: auto;
  padding: 6px;
}

.cmdk-group {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
  padding: 8px 10px 4px;
}

.cmdk-item {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--ink-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8.5px 10px;
  border-radius: var(--radius-sm);
  font-family: var(--font-sans);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  text-align: left;
  transition: background-color 100ms ease, color 100ms ease;
}

.cmdk-item.is-active {
  background: var(--primary);
  color: var(--primary-fg);
}

.cmdk-item.is-active .kbd {
  background: color-mix(in srgb, var(--primary-fg) 14%, transparent);
  border-color: color-mix(in srgb, var(--primary-fg) 22%, transparent);
  color: var(--primary-fg);
}

.cmdk-item-l {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.cmdk-item-ico {
  width: 15px;
  height: 15px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  opacity: 0.85;
}

.cmdk-item-ico :deep(svg) {
  width: 15px;
  height: 15px;
}

.cmdk-empty {
  padding: 32px 16px;
  text-align: center;
  font-size: 13px;
  color: var(--muted);
}

.cmdk-foot {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 9px 14px;
  border-top: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 11px;
  color: var(--muted);
}

.cmdk-fade-enter-active,
.cmdk-fade-leave-active {
  transition: opacity 140ms var(--ease-swiss);
}
.cmdk-fade-enter-active .cmdk-panel,
.cmdk-fade-leave-active .cmdk-panel {
  transition: transform 150ms var(--ease-swiss), opacity 140ms var(--ease-swiss);
}
.cmdk-fade-enter-from,
.cmdk-fade-leave-to {
  opacity: 0;
}
.cmdk-fade-enter-from .cmdk-panel,
.cmdk-fade-leave-to .cmdk-panel {
  opacity: 0;
  transform: translateY(-6px) scale(0.985);
}
</style>
