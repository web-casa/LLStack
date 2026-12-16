import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '../../..')
const port = process.env.LLSTACK_E2E_PORT || '18089'
const statePath = process.env.LLSTACK_E2E_STATE_FILE || path.join(os.tmpdir(), `llstack-e2e-state-${port}.json`)

const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'llstack-e2e-srv-'))
const dataDir = path.join(workDir, 'data')
const sitesDir = path.join(workDir, 'sites')
const backupDir = path.join(workDir, 'backups')
const trashDir = path.join(workDir, 'trash')
const acmeDir = path.join(workDir, 'acme')
for (const d of [dataDir, sitesDir, backupDir, trashDir, acmeDir]) {
  fs.mkdirSync(d, { recursive: true })
}

let binPath = (process.env.LLSTACK_E2E_BIN || '').trim()
if (!binPath) {
  binPath = path.join(workDir, 'llstack-e2e-bin')
  console.log(`[e2e-server] Building real llstack binary -> ${binPath} ...`)
  execFileSync('go', ['build', '-o', binPath, './cmd/llstack'], {
    cwd: repoRoot,
    env: { ...process.env, CGO_ENABLED: '0' },
    stdio: 'inherit',
  })
}

const cfgPath = path.join(workDir, 'llstack.yaml')
fs.writeFileSync(
  cfgPath,
  [
    'listen:',
    `  address: "127.0.0.1:${port}"`,
    '  mode: "private"',
    '  trusted_proxies:',
    '    - "127.0.0.1/32"',
    '    - "::1/128"',
    'sftp:',
    '  enabled: false',
    'ssl:',
    `  acme_webroot: "${acmeDir}"`,
    'database:',
    `  path: "${path.join(dataDir, 'llstack.db')}"`,
    'log:',
    '  level: "info"',
    '  format: "json"',
    'paths:',
    `  data_dir: "${dataDir}"`,
    `  sites_root: "${sitesDir}"`,
    `  backup_dir: "${backupDir}"`,
    `  trash_dir: "${trashDir}"`,
    '',
  ].join('\n'),
  { mode: 0o600 },
)

const credsFile = path.join(dataDir, '.initial-admin-credentials')
fs.writeFileSync(
  statePath,
  JSON.stringify({ workDir, dataDir, cfgPath, credsFile, port: Number(port) }),
  { mode: 0o600 },
)

// Non-TTY piped stdio guarantees cmd/llstack writes .initial-admin-credentials cleanly.
const child = spawn(binPath, ['-config', cfgPath], {
  cwd: workDir,
  stdio: ['ignore', 'pipe', 'pipe'],
})

child.stdout.on('data', (d) => process.stdout.write(d))
child.stderr.on('data', (d) => process.stderr.write(d))

function cleanup(sig) {
  try {
    child.kill(sig || 'SIGTERM')
  } catch {
    // ignore
  }
  try {
    fs.rmSync(workDir, { recursive: true, force: true })
    fs.rmSync(statePath, { force: true })
  } catch {
    // ignore
  }
  process.exit(0)
}

process.on('SIGTERM', () => cleanup('SIGTERM'))
process.on('SIGINT', () => cleanup('SIGINT'))
child.on('exit', (code) => {
  process.exit(code ?? 1)
})
