#!/usr/bin/env node
/**
 * Ensures the live Vue 3 interactive console demo (`docs/public/demo/`) is up to date
 * before `next build` exports the static website. Computes a deterministic SHA-256 stamp
 * across `web/src`, `web/public`, `web/vite.demo.config.js`, and `web/package*.json`
 * so stale demo bundles are never silently reused.
 */
import { execSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DOCS_DIR = process.cwd();
const DEMO_DIR = path.join(DOCS_DIR, 'public', 'demo');
const DEMO_INDEX = path.join(DEMO_DIR, 'index.html');
const DEMO_STAMP = path.join(DEMO_DIR, '.build-stamp');
const WEB_DIR = path.resolve(DOCS_DIR, '..', 'web');
const LOCK_STAMP = path.join(WEB_DIR, 'node_modules', '.llstack-lock-sha256');

function hashTree(hash, absPath, relPrefix) {
  if (!fs.existsSync(absPath)) return;
  const stat = fs.statSync(absPath);
  if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(absPath).sort()) {
      if (entry === 'node_modules' || entry === 'dist') continue;
      hashTree(hash, path.join(absPath, entry), `${relPrefix}/${entry}`);
    }
  } else if (stat.isFile()) {
    hash.update(`F:${relPrefix}\0`);
    hash.update(fs.readFileSync(absPath));
  }
}

function computeDemoInputHash() {
  const h = crypto.createHash('sha256');
  for (const rel of ['src', 'public', 'index.html', 'vite.demo.config.js', 'package.json', 'package-lock.json']) {
    hashTree(h, path.join(WEB_DIR, rel), rel);
  }
  return h.digest('hex');
}

function computeLockHash() {
  const lockFile = path.join(WEB_DIR, 'package-lock.json');
  if (!fs.existsSync(lockFile)) return '';
  return crypto.createHash('sha256').update(fs.readFileSync(lockFile)).digest('hex');
}

if (!fs.existsSync(path.join(WEB_DIR, 'package.json'))) {
  if (fs.existsSync(DEMO_INDEX)) {
    console.log('[ensure-demo] ../web not present; using prebuilt public/demo/index.html');
    process.exit(0);
  }
  console.error('[ensure-demo] Missing ../web/package.json and public/demo/index.html');
  process.exit(1);
}

const expectedStamp = computeDemoInputHash();
const currentStamp = fs.existsSync(DEMO_STAMP) ? fs.readFileSync(DEMO_STAMP, 'utf8').trim() : '';

if (
  process.env.FORCE_REBUILD_DEMO !== '1' &&
  fs.existsSync(DEMO_INDEX) &&
  currentStamp === expectedStamp
) {
  console.log(`[ensure-demo] Demo bundle fresh (${expectedStamp.slice(0, 12)}), skipping rebuild`);
  process.exit(0);
}

const lockHash = computeLockHash();
const installedLockHash = fs.existsSync(LOCK_STAMP) ? fs.readFileSync(LOCK_STAMP, 'utf8').trim() : '';
if (!fs.existsSync(path.join(WEB_DIR, 'node_modules')) || (lockHash && installedLockHash && installedLockHash !== lockHash)) {
  console.log('[ensure-demo] Installing ../web dependencies via npm ci...');
  execSync('npm ci --no-fund', { cwd: WEB_DIR, stdio: 'inherit' });
  if (lockHash) {
    fs.writeFileSync(LOCK_STAMP, `${lockHash}\n`);
  }
} else if (lockHash && !installedLockHash) {
  fs.writeFileSync(LOCK_STAMP, `${lockHash}\n`);
}

console.log('[ensure-demo] Building live Vue 3 console demo into docs/public/demo/...');
execSync('npm run build:demo', { cwd: WEB_DIR, stdio: 'inherit' });
fs.writeFileSync(DEMO_STAMP, `${expectedStamp}\n`);
