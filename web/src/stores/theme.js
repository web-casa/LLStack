import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

const STORAGE_KEY = 'llstack_theme'

function resolveInitialTheme() {
  if (import.meta.env.VITE_DEMO_MODE === 'true' && typeof window !== 'undefined') {
    const qTheme = new URLSearchParams(window.location.search).get('theme')
    if (qTheme === 'dark' || qTheme === 'light') {
      try { localStorage.setItem(STORAGE_KEY, qTheme) } catch {}
      return qTheme
    }
  }
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    if (saved === 'dark' || saved === 'light') return saved
  } catch {
    // ignore storage failures in restricted contexts
  }
  if (typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  }
  return 'light'
}

export function applyThemeToDocument(mode) {
  if (typeof document === 'undefined') return
  const isDark = mode === 'dark'
  document.documentElement.classList.toggle('dark', isDark)
  document.documentElement.dataset.theme = isDark ? 'dark' : 'light'
  document.documentElement.style.colorScheme = isDark ? 'dark' : 'light'
}

export const useTheme = defineStore('theme', () => {
  const mode = ref(resolveInitialTheme())
  const isDark = computed(() => mode.value === 'dark')

  applyThemeToDocument(mode.value)

  function setTheme(next) {
    const normalized = next === 'dark' ? 'dark' : 'light'
    mode.value = normalized
    applyThemeToDocument(normalized)
    try {
      localStorage.setItem(STORAGE_KEY, normalized)
    } catch {
      // ignore
    }
  }

  function toggle() {
    setTheme(mode.value === 'dark' ? 'light' : 'dark')
  }

  return { mode, isDark, setTheme, toggle }
})
