'use client';

import { useState } from 'react';
import { CheckCircle2, Play, RotateCw } from 'lucide-react';
import type { Locale } from '@/lib/i18n';

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Words(buf: Uint8Array, len: number, dv: DataView, w: Uint32Array, out: Uint32Array) {
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  buf[len] = 0x80;
  buf.fill(0, len + 1, paddedLen - 8);
  const bitLen = len * 8;
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  out[0] = h0; out[1] = h1; out[2] = h2; out[3] = h3;
  out[4] = h4; out[5] = h5; out[6] = h6; out[7] = h7;
}

function writeNumBytes(buf: Uint8Array, offset: number, n: number, digits: Uint8Array): number {
  let len = offset;
  if (n === 0) {
    buf[len++] = 48;
    return len;
  }
  let x = n;
  let d = 0;
  while (x > 0) {
    digits[d++] = 48 + (x % 10);
    x = Math.floor(x / 10);
  }
  for (let i = d - 1; i >= 0; i--) buf[len++] = digits[i];
  return len;
}

interface PoWResult {
  number: number;
  tookMs: number;
  rateKhs: number;
  hashPrefix: string;
}

export function LiveAltchaDemo({ locale }: { locale: Locale }) {
  const isEn = locale === 'en';
  const [tier, setTier] = useState<25000 | 50000>(50000);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<PoWResult | null>(null);

  async function runLiveChallenge() {
    if (running) return;
    setRunning(true);
    // Yield one frame so running state renders cleanly before hashing
    await new Promise((r) => setTimeout(r, 16));

    const enc = new TextEncoder();
    const salt = `llstack-demo-${Math.floor(Math.random() * 1e6).toString(16)}?max=${tier}&n=`;
    const saltBytes = enc.encode(salt);
    const secret = Math.floor(tier * 0.25 + Math.random() * (tier * 0.65));

    const maxPadded = Math.ceil((saltBytes.length + 20 + 9) / 64) * 64;
    const buf = new Uint8Array(maxPadded);
    buf.set(saltBytes);
    const dv = new DataView(buf.buffer);
    const w = new Uint32Array(64);
    const target = new Uint32Array(8);
    const out = new Uint32Array(8);
    const digits = new Uint8Array(20);

    const secretLen = writeNumBytes(buf, saltBytes.length, secret, digits);
    sha256Words(buf, secretLen, dv, w, target);

    const t0 = performance.now();
    const chunk = 5000;
    let found = -1;
    for (let start = 0; start <= tier; start += chunk) {
      const end = Math.min(tier, start + chunk - 1);
      for (let n = start; n <= end; n++) {
        const len = writeNumBytes(buf, saltBytes.length, n, digits);
        sha256Words(buf, len, dv, w, out);
        if (
          out[0] === target[0] &&
          out[1] === target[1] &&
          out[2] === target[2] &&
          out[3] === target[3] &&
          out[4] === target[4] &&
          out[5] === target[5] &&
          out[6] === target[6] &&
          out[7] === target[7]
        ) {
          found = n;
          break;
        }
      }
      if (found >= 0) break;
      await new Promise((r) => setTimeout(r, 0));
    }

    const elapsed = Math.max(1, Math.round(performance.now() - t0));
    const rateKhs = Math.round((found / Math.max(elapsed, 1)));
    const hashPrefix =
      target[0].toString(16).padStart(8, '0') + target[1].toString(16).padStart(8, '0');

    setResult({ number: found, tookMs: elapsed, rateKhs, hashPrefix });
    setRunning(false);
  }

  return (
    <div className="mt-5 rounded-xl border border-fd-border bg-fd-background p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-fd-border pb-2.5">
        <div className="inline-flex items-center gap-1 rounded-md border border-fd-border bg-fd-muted/35 p-0.5 font-mono text-[11px]">
          <button
            type="button"
            onClick={() => setTier(25000)}
            className={`rounded px-2 py-0.5 transition-colors ${
              tier === 25000
                ? 'bg-fd-background font-semibold text-fd-foreground'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            Low · 25k
          </button>
          <button
            type="button"
            onClick={() => setTier(50000)}
            className={`rounded px-2 py-0.5 transition-colors ${
              tier === 50000
                ? 'bg-fd-background font-semibold text-fd-foreground'
                : 'text-fd-muted-foreground hover:text-fd-foreground'
            }`}
          >
            Medium · 50k
          </button>
        </div>

        <button
          type="button"
          onClick={runLiveChallenge}
          disabled={running}
          className="ll-spring inline-flex items-center gap-1.5 rounded-md bg-fd-primary px-2.5 py-1 text-xs font-medium text-fd-primary-foreground transition-opacity hover:opacity-90 disabled:opacity-60"
        >
          {running ? (
            <RotateCw className="size-3 animate-spin" />
          ) : (
            <Play className="size-3 fill-current" />
          )}
          <span>
            {running
              ? isEn
                ? 'Solving…'
                : '求解中…'
              : result
                ? isEn
                  ? 'Re-run PoW'
                  : '再测一次'
                : isEn
                  ? 'Run Live PoW'
                  : '试跑实时 PoW'}
          </span>
        </button>
      </div>

      <div className="mt-3 font-mono text-[11px] leading-relaxed">
        {result ? (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-fd-primary">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <CheckCircle2 className="size-3.5" />
                {isEn ? 'VERIFIED · ZERO EXTERNAL CALLS' : '本地校验通过 · 零外联请求'}
              </span>
              <span className="ll-nums font-semibold">{result.tookMs} ms</span>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-fd-muted-foreground">
              <span className="ll-nums">nonce={result.number.toLocaleString()}</span>
              <span className="ll-nums">~{result.rateKhs} kH/s</span>
              <span>sha256={result.hashPrefix}…</span>
            </div>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-3 text-fd-muted-foreground">
            <span>
              {isEn
                ? 'Click to solve a real SHA-256 challenge locally'
                : '点击立即在当前浏览器运行一次真实 SHA-256 挑战'}
            </span>
            <span className="ll-nums shrink-0 text-fd-foreground">~80 ms</span>
          </div>
        )}
      </div>
    </div>
  );
}
