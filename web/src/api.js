import { safeGetItem } from './utils/safeStorage'

// API istemcisi: oturum cookie + CSRF başlığı, hata normalizasyonu.
export async function api(path, opts = {}) {
  const method = opts.method || 'GET'
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) }
  const csrf = safeGetItem('ap_csrf')
  if (csrf && !['GET', 'HEAD'].includes(method)) headers['X-CSRF-Token'] = csrf

  const res = await fetch('/api/v1' + path, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  })
  if (res.status === 401 && !path.startsWith('/auth/login')) {
    if (import.meta.env.VITE_DEMO_MODE === 'true') {
      window.location.hash = '#/login'
    } else {
      window.location = '/login'
    }
    throw new Error('session required')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = new Error(data.error || `request failed (${res.status})`)
    err.status = res.status
    err.data = data
    throw err
  }
  return data
}

api.get = (path) => api(path)
api.post = (path, body) => api(path, { method: 'POST', body })
api.put = (path, body) => api(path, { method: 'PUT', body })
api.patch = (path, body) => api(path, { method: 'PATCH', body })
api.delete = (path) => api(path, { method: 'DELETE' })

export function b64encode(s) {
  const bytes = new TextEncoder().encode(s)
  let bin = ''
  bytes.forEach((b) => (bin += String.fromCharCode(b)))
  return btoa(bin)
}

export function b64decode(b) {
  const bin = atob(b)
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
  return new TextDecoder().decode(bytes)
}
