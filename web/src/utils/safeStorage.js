// Exception-safe localStorage wrapper with in-memory fallback for restricted iframes / Safari private mode.
const memStore = new Map()

export function safeGetItem(key) {
  try {
    if (typeof localStorage !== 'undefined') {
      return localStorage.getItem(key)
    }
  } catch {
    // fall back to in-memory store
  }
  return memStore.has(key) ? memStore.get(key) : null
}

export function safeSetItem(key, value) {
  const str = String(value)
  memStore.set(key, str)
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, str)
    }
  } catch {
    // ignore quota / security errors
  }
}

export function safeRemoveItem(key) {
  memStore.delete(key)
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(key)
    }
  } catch {
    // ignore
  }
}
