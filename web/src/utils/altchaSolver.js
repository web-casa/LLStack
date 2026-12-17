/**
 * Zero-dependency ALTCHA v1 SHA-256 Proof-of-Work solver.
 *
 * Execution strategy:
 *  1. Same-origin dedicated Web Worker bundled by Vite (`./altchaWorker.js`), running
 *     zero-allocation pure-JS SHA-256 (works identically on HTTPS and plain-HTTP LAN IPs
 *     without requiring `blob:` in `Content-Security-Policy` `worker-src`).
 *  2. Automatic abort-aware, chunked async main-thread fallback whenever `Worker` is
 *     unavailable OR blocked at runtime (e.g. strict browser/proxy CSP policies).
 */

import { createSaltSha256Matcher, sha256HexSync } from './altchaSha256'

export { sha256HexSync }

function encodePayload(ch, number, took) {
  const json = JSON.stringify({
    algorithm: ch.algorithm || 'SHA-256',
    challenge: ch.challenge,
    number,
    salt: ch.salt,
    signature: ch.signature,
    took,
  })
  return btoa(json)
}

function nowMs() {
  return typeof performance !== 'undefined' ? performance.now() : Date.now()
}

function solveInWorker(ch, signal) {
  return new Promise((resolve, reject) => {
    let worker = null
    try {
      worker = new Worker(new URL('./altchaWorker.js', import.meta.url), { type: 'module' })
    } catch (err) {
      reject(Object.assign(new Error(err?.message || 'worker init blocked'), { workerFallback: true }))
      return
    }

    let settled = false
    const cleanup = () => {
      if (worker) {
        worker.terminate()
        worker = null
      }
      signal?.removeEventListener('abort', onAbort)
    }
    const onAbort = () => {
      if (settled) return
      settled = true
      cleanup()
      reject(new Error('aborted'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })

    worker.onmessage = (ev) => {
      if (settled) return
      settled = true
      cleanup()
      if (ev.data?.ok) {
        resolve({
          payload: encodePayload(ch, ev.data.number, ev.data.took),
          number: ev.data.number,
          took: ev.data.took,
        })
      } else {
        reject(new Error(ev.data?.error || 'altcha solve failed'))
      }
    }
    worker.onerror = (err) => {
      if (settled) return
      settled = true
      cleanup()
      reject(Object.assign(new Error(err?.message || 'altcha worker error'), { workerFallback: true }))
    }

    try {
      worker.postMessage({
        salt: ch.salt,
        challenge: ch.challenge,
        maxnumber: ch.maxnumber,
      })
    } catch (err) {
      if (!settled) {
        settled = true
        cleanup()
        reject(Object.assign(new Error(err?.message || 'worker postMessage failed'), { workerFallback: true }))
      }
    }
  })
}

async function solveInlineChunked(ch, signal) {
  const matches = createSaltSha256Matcher(ch.salt, ch.challenge)
  const t0 = nowMs()
  const chunkSize = 4096

  for (let start = 0; start <= ch.maxnumber; start += chunkSize) {
    if (signal?.aborted) throw new Error('aborted')
    const end = Math.min(ch.maxnumber, start + chunkSize - 1)
    for (let n = start; n <= end; n++) {
      if (matches(n)) {
        const took = Math.max(1, Math.round(nowMs() - t0))
        return {
          payload: encodePayload(ch, n, took),
          number: n,
          took,
        }
      }
    }
    if (end < ch.maxnumber) {
      await new Promise((r) => setTimeout(r, 0))
    }
  }
  throw new Error('altcha solution not found')
}

/**
 * Solves an ALTCHA v1 challenge without blocking the main UI thread.
 * Returns { payload, number, took }.
 */
export async function solveAltchaChallenge(ch, { signal } = {}) {
  if (!ch || !ch.challenge || !ch.salt || typeof ch.maxnumber !== 'number') {
    throw new Error('invalid altcha challenge')
  }
  if (signal?.aborted) {
    throw new Error('aborted')
  }

  if (typeof Worker !== 'undefined') {
    try {
      return await solveInWorker(ch, signal)
    } catch (err) {
      if (signal?.aborted || err?.message === 'aborted') {
        throw new Error('aborted')
      }
      if (!err?.workerFallback) {
        throw err
      }
      // Fall through cleanly to chunked main-thread solver when Worker is blocked by CSP or runtime policy.
    }
  }

  return solveInlineChunked(ch, signal)
}
