import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import i18n from '../../src/i18n'
import { sha256HexSync, solveAltchaChallenge } from '../../src/utils/altchaSolver'
import AltchaWidget from '../../src/components/AltchaWidget.vue'

describe('altchaSolver & AltchaWidget', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('matches NIST FIPS 180-4 SHA-256 vectors in pure-JS fallback', () => {
    expect(sha256HexSync('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    expect(sha256HexSync('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect(sha256HexSync('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    )
  })

  it('solves an ALTCHA v1 challenge and encodes a valid base64 JSON payload', async () => {
    const salt = 'a1b2c3d4e5f6a1b2c3d4e5f6?expires=2000000000&max=5000'
    const secretNum = 1337
    const challenge = sha256HexSync(salt + secretNum)
    const res = await solveAltchaChallenge({
      algorithm: 'SHA-256',
      challenge,
      maxnumber: 5000,
      salt,
      signature: 'deadbeef',
    })
    expect(res.number).toBe(secretNum)
    const decoded = JSON.parse(atob(res.payload))
    expect(decoded.number).toBe(secretNum)
    expect(decoded.challenge).toBe(challenge)
    expect(decoded.salt).toBe(salt)
    expect(decoded.signature).toBe('deadbeef')
  })

  it('auto-solves on mount, emits verified token, and resolves ensureSolved()', async () => {
    const exp = Math.floor(Date.now() / 1000) + 120
    const salt = `0123456789abcdef01234567?expires=${exp}&max=2000`
    const secretNum = 421
    const challenge = sha256HexSync(salt + secretNum)

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          algorithm: 'SHA-256',
          challenge,
          maxnumber: 2000,
          salt,
          signature: 'sig-ok',
        }),
      }),
    )

    const wrapper = mount(AltchaWidget, {
      global: { plugins: [i18n] },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="altcha-verified"]').exists()).toBe(true)
    const emitted = wrapper.emitted('update:modelValue') || []
    const lastToken = emitted[emitted.length - 1]?.[0]
    expect(typeof lastToken).toBe('string')
    expect(JSON.parse(atob(lastToken)).number).toBe(secretNum)

    const ensured = await wrapper.vm.ensureSolved()
    expect(ensured).toBe(lastToken)
  })

  it('falls back cleanly to chunked inline solver when Worker constructor throws SecurityError (strict CSP)', async () => {
    const salt = 'fedcba9876543210fedcba98?expires=2000000000&max=6000'
    const secretNum = 4321
    const challenge = sha256HexSync(salt + secretNum)

    class BlockedWorker {
      constructor() {
        throw new Error('SecurityError: Worker blocked by CSP')
      }
    }
    vi.stubGlobal('Worker', BlockedWorker)

    const res = await solveAltchaChallenge({
      algorithm: 'SHA-256',
      challenge,
      maxnumber: 6000,
      salt,
      signature: 'csp-sig',
    })
    expect(res.number).toBe(secretNum)
    expect(JSON.parse(atob(res.payload)).number).toBe(secretNum)
    vi.unstubAllGlobals()
  })

  it('re-solves in ensureSolved() if wall-clock moved past TTL during browser sleep', async () => {
    const salt1 = '111111111111111111111111?expires=2000000000&max=1000'
    const salt2 = '222222222222222222222222?expires=2000000200&max=1000'
    const ch1 = sha256HexSync(salt1 + 123)
    const ch2 = sha256HexSync(salt2 + 456)
    let calls = 0

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async () => {
        calls++
        const isFirst = calls === 1
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({
            algorithm: 'SHA-256',
            challenge: isFirst ? ch1 : ch2,
            maxnumber: 1000,
            salt: isFirst ? salt1 : salt2,
            signature: isFirst ? 'sig1' : 'sig2',
            ttl_seconds: 30,
          }),
        }
      }),
    )

    const baseNow = 1_700_000_000_000
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(baseNow)

    const wrapper = mount(AltchaWidget, {
      global: { plugins: [i18n] },
    })
    await flushPromises()
    expect(calls).toBe(1)

    // Simulate laptop sleep jumping wall clock 40s ahead without setTimeout firing.
    nowSpy.mockReturnValue(baseNow + 40_000)
    const fresh = await wrapper.vm.ensureSolved()
    expect(calls).toBe(2)
    expect(JSON.parse(atob(fresh)).number).toBe(456)
    vi.unstubAllGlobals()
  })
})
