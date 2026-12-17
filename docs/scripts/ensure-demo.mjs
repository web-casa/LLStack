#!/usr/bin/env node
/**
 * Ensures the live Vue 3 interactive console demo (`docs/public/demo/index.html`)
 * is built before `next build` exports the static website.
 */
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DOCS_DIR = process.cwd();
const DEMO_INDEX = path.join(DOCS_DIR, 'public', 'demo', 'index.html');
const WEB_DIR = path.resolve(DOCS_DIR, '..', 'web');

if (fs.existsSync(DEMO_INDEX) && process.env.FORCE_REBUILD_DEMO !== '1') {
  console.log('[ensure-demo] Reusing existing public/demo/index.html');
  process.exit(0);
}

if (!fs.existsSync(path.join(WEB_DIR, 'package.json'))) {
  console.error('[ensure-demo] Missing ../web/package.json and public/demo/index.html');
  process.exit(1);
}

if (!fs.existsSync(path.join(WEB_DIR, 'node_modules'))) {
  console.log('[ensure-demo] Installing ../web dependencies...');
  execSync('npm ci --no-fund', { cwd: WEB_DIR, stdio: 'inherit' });
}

console.log('[ensure-demo] Building live Vue 3 console demo into docs/public/demo/...');
execSync('npm run build:demo', { cwd: WEB_DIR, stdio: 'inherit' });
