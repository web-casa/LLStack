import { describe, it, expect, beforeEach } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { useTheme } from '../../src/stores/theme'

describe('useTheme store', () => {
  beforeEach(() => {
    localStorage.clear()
    document.documentElement.classList.remove('dark')
    delete document.documentElement.dataset.theme
    document.documentElement.style.colorScheme = ''
    setActivePinia(createPinia())
  })

  it('defaults to light when no preference is stored and syncs DOM attributes', () => {
    const theme = useTheme()
    expect(theme.mode).toBe('light')
    expect(theme.isDark).toBe(false)
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    expect(document.documentElement.dataset.theme).toBe('light')
  })

  it('toggles between light and dark, persisting to localStorage', () => {
    const theme = useTheme()
    theme.toggle()
    expect(theme.mode).toBe('dark')
    expect(theme.isDark).toBe(true)
    expect(localStorage.getItem('llstack_theme')).toBe('dark')
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(document.documentElement.dataset.theme).toBe('dark')

    theme.toggle()
    expect(theme.mode).toBe('light')
    expect(theme.isDark).toBe(false)
    expect(localStorage.getItem('llstack_theme')).toBe('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
  })

  it('restores saved dark mode from localStorage on initialization', () => {
    localStorage.setItem('llstack_theme', 'dark')
    setActivePinia(createPinia())
    const theme = useTheme()
    expect(theme.mode).toBe('dark')
    expect(theme.isDark).toBe(true)
    expect(document.documentElement.classList.contains('dark')).toBe(true)
  })
})
