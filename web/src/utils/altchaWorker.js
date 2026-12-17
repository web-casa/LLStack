/**
 * Same-origin dedicated Web Worker for ALTCHA v1 SHA-256 Proof-of-Work.
 * Bundled as a static same-origin asset by Vite (zero `blob:` URL required,
 * fully compatible with strict `worker-src 'self'` CSP policies).
 */
import { createSaltSha256Matcher } from './altchaSha256'

self.onmessage = (ev) => {
  const { salt, challenge, maxnumber } = ev.data || {}
  if (!salt || !challenge || typeof maxnumber !== 'number') {
    self.postMessage({ ok: false, error: 'invalid altcha challenge' })
    return
  }
  const t0 = performance.now()
  const matches = createSaltSha256Matcher(salt, challenge)
  for (let n = 0; n <= maxnumber; n++) {
    if (matches(n)) {
      self.postMessage({
        ok: true,
        number: n,
        took: Math.max(1, Math.round(performance.now() - t0)),
      })
      return
    }
  }
  self.postMessage({ ok: false, error: 'solution not found' })
}
