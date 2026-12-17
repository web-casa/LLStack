// Pure-frontend interactive sandbox mock backend for LLStack Panel v2 Demo (/demo/).
// Tree-shaken completely out of the production Go-embedded build unless VITE_DEMO_MODE === 'true'.

function nowIso(offsetMin = 0) {
  return new Date(Date.now() + offsetMin * 60_000).toISOString()
}

function makeMetricsSeries() {
  const out = []
  const now = Date.now()
  for (let i = 23; i >= 0; i--) {
    const ts = new Date(now - i * 3600_000).toISOString()
    const wave = Math.sin(i / 3.2) * 180 + Math.cos(i / 1.9) * 90
    out.push({
      ts,
      timestamp: ts,
      requests: Math.max(420, Math.round(1480 + wave)),
      rps: Number((28 + wave / 35).toFixed(1)),
      bandwidth_mb: Number((62 + wave / 18).toFixed(1)),
      errors_5xx: i === 7 ? 1 : 0,
      avg_latency_ms: Number((4.8 + Math.abs(Math.sin(i)) * 2.1).toFixed(2)),
    })
  }
  return out
}

// Pure JS SHA-256 hex for browser-local ALTCHA challenge synthesis (works on HTTP & HTTPS)
const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])

function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str)
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64
  const buf = new Uint8Array(paddedLen)
  buf.set(bytes)
  buf[bytes.length] = 0x80
  const dv = new DataView(buf.buffer)
  const bitLen = bytes.length * 8
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false)
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false)
  const w = new Uint32Array(64)
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false)
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3)
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      const ch = (e & f) ^ (~e & g)
      const t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) >>> 0
      h = g; g = f; f = e; e = (d + t1) >>> 0
      d = c; c = b; b = a; a = (t1 + t2) >>> 0
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, '0')).join('')
}

function createInitialState() {
  const sites = [
    {
      id: 'shop',
      name: 'shop.acme-demo.test',
      domain: 'shop.acme-demo.test',
      runtime: 'php',
      app_type: 'php',
      php_version: '8.4',
      status: 'active',
      linux_user: 'www-shop',
      home_dir: '/srv/llstack/sites/shop/home',
      doc_root: '/srv/llstack/sites/shop/home/public_html',
      ssl_enabled: true,
      created_at: nowIso(-4320),
    },
    {
      id: 'api',
      name: 'api.acme-demo.test',
      domain: 'api.acme-demo.test',
      runtime: 'php',
      app_type: 'php',
      php_version: '8.5',
      status: 'active',
      linux_user: 'www-api',
      home_dir: '/srv/llstack/sites/api/home',
      doc_root: '/srv/llstack/sites/api/home/public_html/public',
      ssl_enabled: true,
      created_at: nowIso(-2880),
    },
    {
      id: 'app',
      name: 'app.acme-demo.test',
      domain: 'app.acme-demo.test',
      runtime: 'nodejs',
      app_type: 'nodejs',
      php_version: '',
      status: 'active',
      linux_user: 'www-app',
      home_dir: '/srv/llstack/sites/app/home',
      doc_root: '/srv/llstack/sites/app/home/public_html',
      ssl_enabled: true,
      created_at: nowIso(-1440),
    },
    {
      id: 'staging',
      name: 'staging.acme-demo.test',
      domain: 'staging.acme-demo.test',
      runtime: 'php',
      app_type: 'php',
      php_version: '8.4',
      status: 'active',
      linux_user: 'www-staging',
      home_dir: '/srv/llstack/sites/staging/home',
      doc_root: '/srv/llstack/sites/staging/home/public_html',
      ssl_enabled: false,
      created_at: nowIso(-360),
    },
  ]

  const filesBySite = {
    shop: {
      '': [
        { Name: 'public_html', Path: 'public_html', IsDir: true, Size: 4096, ModTime: nowIso(-25) },
        { Name: 'logs', Path: 'logs', IsDir: true, Size: 4096, ModTime: nowIso(-10) },
        { Name: '.htpasswd', Path: '.htpasswd', IsDir: false, Size: 184, ModTime: nowIso(-600) },
      ],
      public_html: [
        { Name: 'wp-admin', Path: 'public_html/wp-admin', IsDir: true, Size: 4096, ModTime: nowIso(-420) },
        { Name: 'wp-content', Path: 'public_html/wp-content', IsDir: true, Size: 4096, ModTime: nowIso(-18) },
        { Name: '.htaccess', Path: 'public_html/.htaccess', IsDir: false, Size: 612, ModTime: nowIso(-45) },
        { Name: 'wp-config.php', Path: 'public_html/wp-config.php', IsDir: false, Size: 3142, ModTime: nowIso(-1400) },
        { Name: 'index.php', Path: 'public_html/index.php', IsDir: false, Size: 405, ModTime: nowIso(-4200) },
      ],
      'public_html/wp-content': [
        { Name: 'plugins', Path: 'public_html/wp-content/plugins', IsDir: true, Size: 4096, ModTime: nowIso(-90) },
        { Name: 'themes', Path: 'public_html/wp-content/themes', IsDir: true, Size: 4096, ModTime: nowIso(-210) },
        { Name: 'object-cache.php', Path: 'public_html/wp-content/object-cache.php', IsDir: false, Size: 9421, ModTime: nowIso(-120) },
      ],
      logs: [
        { Name: 'access.log', Path: 'logs/access.log', IsDir: false, Size: 482190, ModTime: nowIso(-2) },
        { Name: 'error.log', Path: 'logs/error.log', IsDir: false, Size: 1240, ModTime: nowIso(-15) },
      ],
    },
  }

  const fileContents = {
    'public_html/.htaccess': `# BEGIN WordPress + LSCache\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n`,
    'public_html/index.php': `<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n`,
    'public_html/wp-config.php': `<?php\ndefine( 'DB_NAME', 'shop_wp' );\ndefine( 'DB_USER', 'shop_user' );\ndefine( 'DB_HOST', '127.0.0.1' );\ndefine( 'WP_REDIS_PATH', '/run/llstack-valkey/shop.sock' );\ndefine( 'DISALLOW_FILE_EDIT', true );\n`,
  }

  return {
    loggedIn: true,
    user: {
      id: 1,
      username: 'admin',
      role: 'admin',
      role_id: 1,
      sftp_port: 2222,
      mfa_enabled: true,
      must_change_password: false,
    },
    sites,
    filesBySite,
    fileContents,
    databases: {
      shop: [
        { name: 'shop_wp', engine: 'mariadb', charset: 'utf8mb4', size_mb: 142.8 },
        { name: 'shop_analytics', engine: 'postgresql', charset: 'UTF8', size_mb: 38.4 },
      ],
      api: [{ name: 'api_prod', engine: 'postgresql', charset: 'UTF8', size_mb: 84.1 }],
      app: [{ name: 'app_main', engine: 'postgresql', charset: 'UTF8', size_mb: 29.0 }],
      staging: [{ name: 'staging_wp', engine: 'mariadb', charset: 'utf8mb4', size_mb: 138.2 }],
    },
    dbUsers: {
      shop: [
        { username: 'shop_user', engine: 'mariadb', host: '127.0.0.1' },
        { username: 'shop_ro', engine: 'postgresql', host: '127.0.0.1' },
      ],
      api: [{ username: 'api_app', engine: 'postgresql', host: '127.0.0.1' }],
    },
    sftp: {
      shop: [{ username: 'shop_deploy', uid: 2001, home: '/srv/llstack/sites/shop/home', has_pubkey: true }],
      api: [{ username: 'api_ci', uid: 2002, home: '/srv/llstack/sites/api/home', has_pubkey: true }],
    },
    crons: {
      shop: [
        { id: 1, label: 'WordPress Cron (wp-cron.php)', schedule: '*/5 * * * *', command: '/usr/bin/php84 /srv/llstack/sites/shop/home/public_html/wp-cron.php', enabled: true, last_status: 'ok', last_run_at: nowIso(-3) },
        { id: 2, label: 'WooCommerce Action Scheduler', schedule: '*/15 * * * *', command: 'wp action-scheduler run --path=/srv/llstack/sites/shop/home/public_html', enabled: true, last_status: 'ok', last_run_at: nowIso(-11) },
      ],
    },
    securityProfile: { shop: { profile: 'strict', waf_enabled: true }, api: { profile: 'strict', waf_enabled: true } },
    ssl: {
      shop: {
        enabled: true,
        domain: 'shop.acme-demo.test',
        issuer: "Let's Encrypt E6 (ECDSA P-256)",
        not_before: nowIso(-14400),
        not_after: nowIso(115200),
        auto_renew: true,
      },
      api: {
        enabled: true,
        domain: 'api.acme-demo.test',
        issuer: "Let's Encrypt E6 (ECDSA P-256)",
        not_before: nowIso(-7200),
        not_after: nowIso(122400),
        auto_renew: true,
      },
    },
    backups: {
      shop: [
        { id: 101, location: 'shop-full-20261217-0400.llbak.enc', kind: 'full', storage: 's3', status: 'success', size_bytes: 144179200, created_at: nowIso(-320) },
        { id: 100, location: 'shop-db-20261216-0400.llbak.enc', kind: 'db', storage: 'local', status: 'success', size_bytes: 28940120, created_at: nowIso(-1760) },
      ],
      api: [
        { id: 102, location: 'api-full-20261217-0400.llbak.enc', kind: 'full', storage: 's3', status: 'success', size_bytes: 51204100, created_at: nowIso(-300) },
      ],
    },
    rehearsals: {
      shop: [
        {
          id: 1,
          backup_location: 'shop-full-20261217-0400.llbak.enc',
          tier: 'L2',
          status: 'passed',
          signature_ok: true,
          aead_ok: true,
          archive_ok: true,
          files_verified: 4707,
          rpo_sec: 19200,
          rto_ms: 1681,
          created_at: nowIso(-290),
        },
      ],
    },
    signingKey: {
      active_version: 'v3',
      keys: [
        { version: 'v3', fingerprint: 'ed25519:9a4f:c81e:3b72:0d91', active: true, created_at: nowIso(-20160) },
        { version: 'v2', fingerprint: 'ed25519:4e11:7a92:f021:6b14', active: false, created_at: nowIso(-86400) },
      ],
    },
    mcp: {
      enabled: true,
      allow_write: true,
      endpoint: 'https://panel.acme-demo.test/mcp',
      protocol_version: '2025-03-26',
      tools_count: 26,
      snippets: {
        claude_code: 'claude mcp add --transport http llstack https://panel.acme-demo.test/mcp \\\n  --header "Authorization: Bearer $LLSTACK_PAT"',
        codex_toml: '[mcp_servers.llstack]\nurl = "https://panel.acme-demo.test/mcp"\nbearer_token_env_var = "LLSTACK_PAT"',
        cursor_json: '{\n  "mcpServers": {\n    "llstack": {\n      "url": "https://panel.acme-demo.test/mcp",\n      "headers": { "Authorization": "Bearer ${LLSTACK_PAT}" }\n    }\n  }\n}',
      },
    },
    mcpProposals: [
      { token: 'prop_7a9c1f402d8e4b19', tool: 'backup_run', summary: 'Run encrypted full backup for site shop (S3/R2)', state: 'executed', created_at: nowIso(-95) },
      { token: 'prop_3e2b8c901f4a7c12', tool: 'site_php_switch', summary: 'Switch site api PHP LSAPI runtime from 8.4 → 8.5', state: 'executed', created_at: nowIso(-410) },
    ],
    wpScan: {
      detected: true,
      wp_version: '6.8.1',
      table_prefix: 'lls_',
      redis_cache_configured: true,
      wp_cli_available: true,
      plugins: [
        { slug: 'woocommerce', name: 'WooCommerce', version: '9.6.2', status: 'active', update_available: false, vulnerabilities: [] },
        { slug: 'litespeed-cache', name: 'LiteSpeed Cache', version: '6.5.4', status: 'active', update_available: false, vulnerabilities: [] },
        { slug: 'redis-cache', name: 'Redis Object Cache', version: '2.5.4', status: 'active', update_available: false, vulnerabilities: [] },
        { slug: 'wordpress-seo', name: 'Yoast SEO', version: '24.4', status: 'active', update_available: false, vulnerabilities: [] },
        { slug: 'wordfence', name: 'Wordfence Security', version: '8.0.3', status: 'active', update_available: false, vulnerabilities: [] },
      ],
      themes: [
        { slug: 'storefront', name: 'Storefront', version: '4.6.1', status: 'active' },
        { slug: 'twentytwentyfive', name: 'Twenty Twenty-Five', version: '1.1', status: 'inactive' },
      ],
    },
    advisor: {
      score: 96,
      max_score: 100,
      grade: 'A+',
      passed_count: 11,
      warn_count: 1,
      fail_count: 0,
      generated_at: nowIso(-4),
      checks: [
        { id: 'selinux', title: 'SELinux Enforcing Mode & Zero AVC', category: 'security', status: 'pass', earned: 15, weight: 15, detail: 'Enforcing active (llstack_t / llstack_priv_t), 0 AVC denials in last 24h.' },
        { id: 'privsock', title: 'Zero-sudo SO_PEERCRED Privilege Boundary', category: 'security', status: 'pass', earned: 15, weight: 15, detail: '/run/llstack/priv.sock 0660 root:llstack verified.' },
        { id: 'altcha', title: 'Adaptive ALTCHA v1 Login Guard', category: 'auth', status: 'pass', earned: 10, weight: 10, detail: 'Medium profile enabled with SQLite replay guard.' },
        { id: 'audit', title: 'Ed25519 Audit Chain Integrity', category: 'integrity', status: 'pass', earned: 10, weight: 10, detail: '1,248 events verified against signed checkpoint #18.' },
        { id: 'backup', title: 'Signed AEAD Backup & Rehearsal Freshness', category: 'dr', status: 'pass', earned: 10, weight: 10, detail: 'L2 rehearsal passed 4h ago (RTO 1.68s, 4,707 files).' },
        { id: 'sftp', title: 'Standalone Pure-Go SFTP (:2222)', category: 'isolation', status: 'pass', earned: 10, weight: 10, detail: 'Host sshd_config untouched; per-site chroot enforced.' },
        { id: 'staging_ssl', title: 'TLS Certificate Coverage (staging.acme-demo.test)', category: 'tls', status: 'warn', earned: 6, weight: 10, detail: 'Staging site has HTTP only; enable Let\'s Encrypt for full coverage.', action_route: '/ssl' },
      ],
    },
    services: {
      llstack: 'active',
      'llstack-priv': 'active',
      lshttpd: 'active',
      mariadb: 'active',
      'postgresql-17': 'active',
      valkey: 'active',
      firewalld: 'active',
      fail2ban: 'active',
    },
    firewallRules: [
      { port: 22, proto: 'tcp', comment: 'SSH' },
      { port: 80, proto: 'tcp', comment: 'HTTP (LiteHTTPD)' },
      { port: 443, proto: 'tcp', comment: 'HTTPS / HTTP3' },
      { port: 2222, proto: 'tcp', comment: 'LLStack Pure-Go SFTP' },
      { port: 8080, proto: 'tcp', comment: 'LLStack Panel' },
    ],
    plans: [
      { id: 1, name: 'Starter', disk_mb: 5120, memory_mb: 1024, cpu_quota_pct: 100, pids_max: 128, max_sites: 3, max_dbs: 5, allow_ssh_sftp: true, allow_nodejs: false },
      { id: 2, name: 'Business', disk_mb: 25600, memory_mb: 4096, cpu_quota_pct: 200, pids_max: 256, max_sites: 15, max_dbs: 30, allow_ssh_sftp: true, allow_nodejs: true },
      { id: 3, name: 'Agency Pro', disk_mb: 102400, memory_mb: 8192, cpu_quota_pct: 400, pids_max: 512, max_sites: 50, max_dbs: 100, allow_ssh_sftp: true, allow_nodejs: true },
    ],
    users: [
      { ID: 1, Username: 'admin', Role: 'admin', Status: 'active', PlanID: 3, CreatedAt: nowIso(-43200) },
      { ID: 2, Username: 'acme_ops', Role: 'user', Status: 'active', PlanID: 2, CreatedAt: nowIso(-14400) },
      { ID: 3, Username: 'studio_dev', Role: 'user', Status: 'active', PlanID: 1, CreatedAt: nowIso(-4320) },
    ],
    pats: [
      { id: 1, name: 'claude-code-readonly', prefix: 'llp_demo_8f2a', scopes: 'mcp:read', created_at: nowIso(-2160), last_used_at: nowIso(-18) },
    ],
    settings: {
      panel_name: 'LLStack Panel v2',
      ols_webadmin_url: 'https://panel.acme-demo.test:7080',
      captcha_provider: 'altcha',
      altcha_difficulty: 'medium',
      sftp_port: 2222,
      s3_endpoint: 'https://r2.acme-demo.example',
      s3_bucket: 'llstack-dr-backups',
      s3_region: 'auto',
    },
    botChallenge: {
      enabled: true,
      mode: 'adaptive',
      difficulty: 'medium',
      cookie_ttl_sec: 1800,
      exempt_verified_bots: true,
    },
  }
}

let state = createInitialState()

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      Date: new Date().toUTCString(),
    },
  })
}

export async function handleDemoFetch(resource, config = {}) {
  const urlObj = new URL(resource, window.location.origin)
  const rawPath = urlObj.pathname.replace(/^\/api\/v1/, '') || '/'
  const method = String(config.method || 'GET').toUpperCase()
  let body = {}
  if (config.body && typeof config.body === 'string') {
    try { body = JSON.parse(config.body) } catch { body = {} }
  }

  // Tiny authentic feel latency (non-blocking)
  await new Promise((r) => setTimeout(r, 25))

  // Health & Status
  if (rawPath === '/health') {
    return jsonResp({
      overall: true,
      selinux: 'Enforcing',
      avc_denials_24h: 0,
      checks: [
        { name: 'llstack-priv (SO_PEERCRED)', ok: true, detail: '0660 root:llstack' },
        { name: 'LiteHTTPD (lshttpd)', ok: true, detail: 'active · 4 vhosts' },
        { name: 'MariaDB 12.3 LTS + PostgreSQL 17', ok: true, detail: 'reachable' },
        { name: 'SELinux Enforcing', ok: true, detail: '0 AVC denials' },
      ],
    })
  }

  if (rawPath === '/status') {
    return jsonResp({
      version: '2.0.0',
      license: 'AGPL-3.0-or-later',
      source_url: 'https://github.com/web-casa/LLStack',
      os: 'AlmaLinux 10.3 (EL10 · x86_64)',
      selinux: 'Enforcing',
      ols_webadmin_url: state.settings.ols_webadmin_url,
      demo_mode: true,
    })
  }

  if (rawPath === '/system/stats') {
    return jsonResp({
      cpu: { cores: 4, usage: 6.4 },
      ram: { used: 1.42 * 1024 ** 3, total: 4.0 * 1024 ** 3, usage: 35.5 },
      disk: { used: 18.6 * 1024 ** 3, total: 80.0 * 1024 ** 3, usage: 23.3 },
      uptime_sec: 1249200,
    })
  }

  if (rawPath === '/system/quota') {
    return jsonResp({ enabled: true, filesystem: 'xfs', soft_mb: 25600, hard_mb: 30720, used_mb: 1480 })
  }

  if (rawPath === '/php/versions') {
    return jsonResp([
      { version: '8.5', binary: '/opt/remi/php85/root/usr/bin/lsphp', installed: true },
      { version: '8.4', binary: '/opt/remi/php84/root/usr/bin/lsphp', installed: true },
      { version: '8.3', binary: '/opt/remi/php83/root/usr/bin/lsphp', installed: true },
    ])
  }

  // Auth & ALTCHA
  if (rawPath === '/settings/public') {
    return jsonResp({
      panel_name: state.settings.panel_name,
      captcha_provider: 'altcha',
      altcha_enabled: true,
      altcha_challenge_url: '/api/v1/auth/altcha/challenge',
      demo_mode: true,
    })
  }

  if (rawPath === '/auth/altcha/challenge') {
    const salt = `llstack-demo-${Math.floor(Math.random() * 1e6).toString(16)}?expires=${Math.floor(Date.now() / 1000) + 180}&`
    const secret = 2200 + Math.floor(Math.random() * 4500)
    const challenge = sha256Hex(`${salt}${secret}`)
    return jsonResp({
      algorithm: 'SHA-256',
      challenge,
      maxnumber: 12000,
      salt,
      signature: sha256Hex(`demo-sig:${challenge}`),
    })
  }

  if (rawPath === '/auth/me') {
    if (!state.loggedIn) return jsonResp({ error: 'session required' }, 401)
    return jsonResp(state.user)
  }

  if (rawPath === '/auth/login' && method === 'POST') {
    state.loggedIn = true
    return jsonResp({ username: state.user.username, csrf_token: 'demo-csrf-token', must_change_password: false })
  }

  if (rawPath === '/auth/logout' && method === 'POST') {
    state.loggedIn = false
    return jsonResp({ ok: true })
  }

  if (rawPath === '/auth/pat') {
    if (method === 'POST') {
      const id = Date.now()
      const token = `llp_demo_${Math.random().toString(36).slice(2, 14)}`
      state.pats.unshift({ id, name: body.name || 'demo-pat', prefix: token.slice(0, 13), scopes: body.scopes || 'mcp:read', created_at: nowIso(), last_used_at: '' })
      return jsonResp({ id, token, scopes: body.scopes || 'mcp:read' })
    }
    return jsonResp(state.pats)
  }

  if (rawPath.startsWith('/auth/pat/') && method === 'DELETE') {
    const id = Number(rawPath.split('/').pop())
    state.pats = state.pats.filter((p) => p.id !== id)
    return jsonResp({ ok: true })
  }

  if (rawPath === '/auth/sessions') {
    return jsonResp([
      { id: 'sess_current', ip: '198.51.100.24', user_agent: 'Demo Browser Session', current: true, created_at: nowIso(-20), last_seen_at: nowIso() },
    ])
  }

  // Sites CRUD
  if (rawPath === '/sites') {
    if (method === 'POST') {
      const domain = String(body.domain || body.name || 'new-site.acme-demo.test').trim()
      const id = domain.split('.')[0].replace(/[^a-z0-9-]/gi, '').toLowerCase() || `site${state.sites.length + 1}`
      const created = {
        id,
        name: domain,
        domain,
        runtime: body.runtime || 'php',
        php_version: body.php_version || '8.4',
        status: 'active',
        linux_user: `www-${id}`,
        home_dir: `/srv/llstack/sites/${id}/home`,
        doc_root: `/srv/llstack/sites/${id}/home/public_html`,
        ssl_enabled: false,
        created_at: nowIso(),
      }
      state.sites.push(created)
      return jsonResp(created, 201)
    }
    return jsonResp(state.sites)
  }

  const siteMatch = rawPath.match(/^\/sites\/([^/]+)(\/.*)?$/)
  if (siteMatch) {
    const siteId = decodeURIComponent(siteMatch[1])
    const sub = siteMatch[2] || ''
    const site = state.sites.find((s) => s.id === siteId) || state.sites[0]

    if (!sub && method === 'DELETE') {
      state.sites = state.sites.filter((s) => s.id !== siteId)
      return jsonResp({ ok: true })
    }
    if (sub === '/metrics') return jsonResp(makeMetricsSeries())
    if (sub === '/domains') {
      if (method === 'POST') return jsonResp({ id: Date.now(), domain: body.domain, kind: body.kind || 'alias', is_primary: false }, 201)
      return jsonResp([
        { id: 1, domain: site.name, kind: 'primary', is_primary: true },
        { id: 2, domain: `www.${site.name}`, kind: 'alias', is_primary: false },
      ])
    }
    if (sub === '/hosting') {
      return jsonResp({ doc_root_rel: 'public_html', maintenance_mode: false, force_https: true, php_version: site.php_version || '8.4' })
    }
    if (sub === '/php/switch' && method === 'POST') {
      site.php_version = body.version || '8.4'
      return jsonResp({ ok: true, php_version: site.php_version })
    }
    if (sub === '/php/ini') {
      return jsonResp({
        settings: { memory_limit: '256M', upload_max_filesize: '64M', post_max_size: '64M', max_execution_time: '60', 'opcache.enable': '1' },
      })
    }
    if (sub === '/php/extensions') {
      return jsonResp({
        extensions: [
          { name: 'opcache', enabled: true },
          { name: 'redis', enabled: true },
          { name: 'intl', enabled: true },
          { name: 'imagick', enabled: true },
          { name: 'mbstring', enabled: true },
          { name: 'pdo_mysql', enabled: true },
          { name: 'pdo_pgsql', enabled: true },
        ],
      })
    }
    if (sub === '/redirects') return jsonResp([{ id: 1, source: '/old-blog', target: '/blog', code: 301 }])
    if (sub === '/error-pages') return jsonResp({ pages: { '404': '/404.html', '503': '/maintenance.html' } })
    if (sub === '/dir-privacy' || sub === '/ip-rules' || sub === '/proxies') return jsonResp([])
    if (sub === '/limits') return jsonResp({ memory_mb: 2048, cpu_quota_pct: 200, pids_max: 256, disk_mb: 25600 })

    // Files
    if (sub === '/files') {
      const p = urlObj.searchParams.get('path') || ''
      const tree = state.filesBySite[siteId] || state.filesBySite.shop
      return jsonResp({ entries: tree[p] || [] })
    }
    if (sub === '/files/content') {
      const p = urlObj.searchParams.get('path') || 'public_html/.htaccess'
      if (method === 'PUT' || method === 'POST') {
        state.fileContents[p] = body.content_b64 ? atob(body.content_b64) : (body.content || '')
        return jsonResp({ ok: true })
      }
      const txt = state.fileContents[p] || `# ${p}\n# LLStack Demo Sandbox File\n`
      return jsonResp({ path: p, content: btoa(unescape(encodeURIComponent(txt))) })
    }
    if (sub === '/files/mkdir' && method === 'POST') {
      const p = String(body.path || '').replace(/^\/+/, '')
      const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : ''
      const name = p.includes('/') ? p.slice(p.lastIndexOf('/') + 1) : p
      const tree = state.filesBySite[siteId] || state.filesBySite.shop
      tree[parent] = tree[parent] || []
      tree[parent].unshift({ Name: name, Path: p, IsDir: true, Size: 4096, ModTime: nowIso() })
      tree[p] = []
      return jsonResp({ ok: true })
    }

    // Databases & SQL
    if (sub === '/databases') {
      if (method === 'POST') {
        state.databases[siteId] = state.databases[siteId] || []
        const db = { name: body.name || `${siteId}_db`, engine: body.engine || 'mariadb', charset: 'utf8mb4', size_mb: 0.2 }
        state.databases[siteId].push(db)
        return jsonResp(db, 201)
      }
      return jsonResp(state.databases[siteId] || state.databases.shop)
    }
    if (sub.match(/^\/databases\/[^/]+\/query$/) && method === 'POST') {
      const sql = String(body.query || '').trim().toUpperCase()
      if (sql.includes('SHOW TABLES')) {
        return jsonResp({ columns: ['Tables_in_shop_wp'], rows: [['lls_posts'], ['lls_options'], ['lls_users'], ['lls_wc_orders'], ['lls_postmeta']], row_count: 5, duration_ms: 1.4 })
      }
      return jsonResp({ columns: ['ok'], rows: [['1']], row_count: 1, duration_ms: 0.8 })
    }
    if (sub === '/db-users') {
      if (method === 'POST') {
        state.dbUsers[siteId] = state.dbUsers[siteId] || []
        const u = { username: body.username || `${siteId}_app`, engine: body.engine || 'mariadb', host: '127.0.0.1' }
        state.dbUsers[siteId].push(u)
        return jsonResp({ ...u, password: `Demo!${Math.random().toString(36).slice(2, 10)}` }, 201)
      }
      return jsonResp(state.dbUsers[siteId] || state.dbUsers.shop)
    }
    if (sub === '/redis') {
      return jsonResp({ enabled: true, socket: `/run/llstack-valkey/${siteId}.sock`, ping: 'PONG', used_memory_human: '14.2M', connected_clients: 4 })
    }

    // SSL
    if (sub === '/ssl') return jsonResp(state.ssl[siteId] || { enabled: false, domain: site.name })
    if (sub === '/ssl/precheck') return jsonResp({ results: [{ domain: site.name, resolved: true, ips: ['203.0.113.42'] }] })
    if (sub === '/ssl/letsencrypt' || sub === '/ssl/renew') {
      state.ssl[siteId] = { enabled: true, domain: site.name, issuer: "Let's Encrypt E6 (ECDSA P-256)", not_before: nowIso(), not_after: nowIso(129600), auto_renew: true }
      return jsonResp(state.ssl[siteId])
    }
    if (sub === '/ssl/disable') {
      state.ssl[siteId] = { enabled: false, domain: site.name }
      return jsonResp({ ok: true })
    }

    // SFTP
    if (sub === '/sftp') {
      if (method === 'POST') {
        const login = `${siteId}_${body.username || 'dev'}`
        state.sftp[siteId] = state.sftp[siteId] || []
        state.sftp[siteId].push({ username: login, uid: 2001, home: site.home_dir, has_pubkey: Boolean(body.public_key) })
        return jsonResp({ login_username: login, port: 2222, password: `Sftp!${Math.random().toString(36).slice(2, 10)}` }, 201)
      }
      return jsonResp(state.sftp[siteId] || state.sftp.shop)
    }
    if (sub.startsWith('/sftp/') && method === 'DELETE') {
      const uname = decodeURIComponent(sub.slice('/sftp/'.length))
      state.sftp[siteId] = (state.sftp[siteId] || []).filter((a) => a.username !== uname)
      return jsonResp({ ok: true })
    }

    // Crons
    if (sub === '/crons') {
      if (method === 'POST') {
        state.crons[siteId] = state.crons[siteId] || []
        const item = { id: Date.now(), label: body.label || 'Custom Job', schedule: body.schedule || '0 * * * *', command: body.command || 'php artisan schedule:run', enabled: true, last_status: 'ok', last_run_at: nowIso() }
        state.crons[siteId].push(item)
        return jsonResp(item, 201)
      }
      return jsonResp(state.crons[siteId] || state.crons.shop)
    }

    // Security Profile
    if (sub === '/security') {
      const cur = state.securityProfile[siteId] || { profile: 'strict', waf_enabled: true }
      if (method === 'POST') {
        cur.profile = body.profile || cur.profile
        state.securityProfile[siteId] = cur
        return jsonResp({ ok: true, current_profile: cur.profile })
      }
      return jsonResp({
        current_profile: cur.profile,
        waf_enabled: cur.waf_enabled,
        profiles: [
          { id: 'strict', label: 'Strict Enterprise', description: 'Zero-trust PHP isolation + SELinux Enforcing + disabled dangerous functions.', settings: ['open_basedir=/srv/llstack/sites/<site>/home', 'disable_functions=exec,passthru,shell_exec,system,proc_open', 'expose_php=Off', 'allow_url_include=Off'] },
          { id: 'balanced', label: 'Balanced Web App', description: 'Recommended for WordPress, WooCommerce & Laravel production workloads.', settings: ['open_basedir=/srv/llstack/sites/<site>/home:/tmp', 'disable_functions=exec,shell_exec,system', 'expose_php=Off'] },
          { id: 'compat', label: 'Legacy Compatibility', description: 'Relaxed limits for legacy CMS plugins requiring proc_open.', settings: ['open_basedir=/srv/llstack/sites/<site>/home:/tmp', 'expose_php=Off'] },
        ],
      })
    }
    if (sub === '/security/waf' && method === 'POST') {
      const cur = state.securityProfile[siteId] || { profile: 'strict', waf_enabled: true }
      cur.waf_enabled = Boolean(body.enabled)
      state.securityProfile[siteId] = cur
      return jsonResp({ ok: true, waf_enabled: cur.waf_enabled })
    }

    // LiteHTTPD
    if (sub === '/litehttpd/audit' && method === 'POST') {
      return jsonResp({
        passed: true,
        job_id: 'audit_demo_20261217',
        summary: { files_scanned: 2, supported: 14, partial: 0, unsupported: 0 },
        findings: [],
        report: {
          engine: 'LiteHTTPD 2.0',
          strict: Boolean(body.strict),
          files_scanned: 2,
          supported: 14,
          partial: 0,
          unsupported: 0,
          status: 'PASS',
        },
      })
    }
    if (sub === '/litehttpd/explain' && method === 'POST') {
      return jsonResp({
        matched: true,
        uri: body.uri || '/wp-admin/',
        method: body.method || 'GET',
        final_action: 'PASS -> lsphp84 (www-shop)',
        steps: [
          { stage: '1. VirtualHost Match', result: `${site.name} (TLS 1.3 + HTTP/3)` },
          { stage: '2. .htaccess RewriteCond', result: 'REQUEST_FILENAME !-f matched' },
          { stage: '3. FilesMatch Guard', result: 'Protected secrets (.env, wp-config.php) untouched' },
          { stage: '4. BotChallenge & WAF', result: 'Verified clean request -> forward to lsphp84' },
        ],
      })
    }
    if (sub === '/litehttpd/bot-challenge') {
      if (method === 'PUT') {
        state.botChallenge = { ...state.botChallenge, ...body }
      }
      return jsonResp({ ...state.botChallenge, server_block: `# Generated by LLStack\nBotChallenge on\nBotChallengeMode ${state.botChallenge.mode}\nBotChallengeDifficulty ${state.botChallenge.difficulty}\n` })
    }
    if (sub === '/litehttpd/ai-policy') {
      return jsonResp({ enabled: true, block_training_crawlers: true, allow_search_bots: true, signed: true, key_version: 'v3' })
    }
    if (sub === '/litehttpd/modsec-bridge') {
      return jsonResp({ enabled: true, mode: 'On', ruleset: 'OWASP CRS 4.x', blocked_24h: 19 })
    }

    // WordPress Toolkit
    if (sub === '/wordpress/scan') return jsonResp(state.wpScan)
    if (sub === '/wordpress/security-scan') {
      return jsonResp({
        score: 94,
        passed_count: 9,
        total_checks: 10,
        checks: [
          { id: 'wp_config_perm', title: 'wp-config.php permissions (0640)', severity: 'high', passed: true, detail: 'Owned by www-shop, unreadable by other tenants.' },
          { id: 'disallow_edit', title: 'DISALLOW_FILE_EDIT enabled', severity: 'medium', passed: true, detail: 'Dashboard PHP file editing blocked.' },
          { id: 'xmlrpc', title: 'xmlrpc.php brute-force protection', severity: 'medium', passed: true, detail: 'Protected by LiteHTTPD BotChallenge + rate limit.' },
          { id: 'table_prefix', title: 'Non-default DB table prefix (lls_)', severity: 'low', passed: true, detail: 'Custom table prefix verified.' },
          { id: 'redis', title: 'Per-site Valkey Object Cache', severity: 'low', passed: true, detail: 'Connected via isolated Unix socket.' },
        ],
      })
    }
    if (sub === '/wordpress/auto-update') {
      return jsonResp({ core: 'minor', plugins: true, themes: true, smart_update_check: true })
    }
    if (sub === '/wordpress/options') {
      return jsonResp({ blogname: 'Acme Commerce Demo', siteurl: `https://${site.name}`, blog_public: '1' })
    }
    if (sub.startsWith('/wordpress/plugins/') && method === 'PATCH') {
      const slug = decodeURIComponent(sub.slice('/wordpress/plugins/'.length))
      const pl = state.wpScan.plugins.find((p) => p.slug === slug)
      if (pl) pl.status = body.action === 'deactivate' ? 'inactive' : 'active'
      return jsonResp({ ok: true })
    }

    // Backups & Rehearsals
    if (sub === '/backups') return jsonResp(state.backups[siteId] || state.backups.shop)
    if (sub === '/backups/rehearsals') return jsonResp({ rehearsals: state.rehearsals[siteId] || state.rehearsals.shop })
    if (sub === '/backups/run' && method === 'POST') {
      const id = Date.now()
      const item = { id, location: `${siteId}-${body.kind || 'full'}-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-now.llbak.enc`, kind: body.kind || 'full', storage: body.storage || 'local', status: 'success', size_bytes: 142000000, created_at: nowIso() }
      state.backups[siteId] = state.backups[siteId] || []
      state.backups[siteId].unshift(item)
      return jsonResp(item, 201)
    }
    if (sub.match(/^\/backups\/\d+\/rehearse$/) && method === 'POST') {
      const tier = body.tier || 'L1'
      const rep = { id: Date.now(), backup_location: `${siteId}-verified-${tier}.llbak.enc`, tier, status: 'passed', signature_ok: true, aead_ok: true, archive_ok: true, files_verified: 4707, rpo_sec: 120, rto_ms: tier === 'L2' ? 1640 : 412, created_at: nowIso() }
      state.rehearsals[siteId] = state.rehearsals[siteId] || []
      state.rehearsals[siteId].unshift(rep)
      return jsonResp(rep)
    }
    if (sub === '/backup-schedule') {
      return jsonResp({ enabled: true, cron: '0 4 * * *', storage: 's3', retention_days: 14, kind: 'full' })
    }

    // Git / Node.js / Staging / CDN / Cloudflare per-site
    if (sub === '/git') return jsonResp({ configured: true, repo_url: 'https://github.com/acme-demo/shop-theme.git', branch: 'main', auto_deploy: true, webhook_url: `https://panel.acme-demo.test/api/v1/webhooks/git/${siteId}` })
    if (sub === '/git/history') return jsonResp([{ id: 1, commit: 'a8f41c2', branch: 'main', status: 'success', duration_ms: 4210, created_at: nowIso(-180) }])
    if (sub === '/nodejs') return jsonResp([{ id: 'web-next', name: 'Next.js Storefront', entry: 'server.js', port: 3101, node_version: '22.14.0', status: 'running', memory_mb: 128 }])
    if (sub === '/staging') return jsonResp([{ id: 'stg-1', domain: 'staging.acme-demo.test', created_at: nowIso(-360), status: 'ready' }])
    if (sub === '/cdn/stats') return jsonResp({ hit_ratio: 94.8, total_requests: 128400, cache_hits: 121723, origin_saved_gb: 48.2 })
    if (sub === '/cdn/rules') return jsonResp([{ id: 1, pattern: '/wp-admin/*', action: 'bypass' }, { id: 2, pattern: '/assets/*', action: 'cache_30d' }])
    if (sub === '/cloudflare') return jsonResp({ connected: false, zone_id: '', domain: site.name })

    return jsonResp({ ok: true, demo: true })
  }

  // Global Admin endpoints
  if (rawPath === '/databases/engines') {
    return jsonResp([
      { id: 'mariadb', name: 'MariaDB', installed: true, reachable: true, recommended_version: '12.3 LTS' },
      { id: 'postgresql', name: 'PostgreSQL', installed: true, reachable: true, recommended_version: '17.4' },
      { id: 'mysql', name: 'MySQL', installed: false, reachable: false, recommended_version: '8.4 LTS' },
      { id: 'percona', name: 'Percona Server', installed: false, reachable: false, recommended_version: '8.4' },
    ])
  }

  if (rawPath === '/wordpress/instances') {
    return jsonResp([
      { site_id: 'shop', domain: 'shop.acme-demo.test', wp_version: '6.8.1', redis_cache_configured: true },
      { site_id: 'staging', domain: 'staging.acme-demo.test', wp_version: '6.8.1', redis_cache_configured: true },
    ])
  }
  if (rawPath === '/wordpress/vulnerabilities/status' || rawPath === '/wordpress/vulnerabilities/sync') {
    return jsonResp({ source: 'Wordfence Intelligence v2', count: 21840, last_updated: nowIso(-60) })
  }

  if (rawPath === '/backups/signing-key') return jsonResp(state.signingKey)
  if (rawPath === '/backups/signing-key/rotate' && method === 'POST') {
    const nextNum = state.signingKey.keys.length + 2
    state.signingKey.keys.forEach((k) => { k.active = false })
    state.signingKey.active_version = `v${nextNum}`
    state.signingKey.keys.unshift({ version: `v${nextNum}`, fingerprint: `ed25519:${Math.random().toString(16).slice(2, 6)}:demo:91ab`, active: true, created_at: nowIso() })
    return jsonResp(state.signingKey)
  }

  if (rawPath === '/mcp/status') return jsonResp(state.mcp)
  if (rawPath === '/mcp/config' && method === 'PUT') {
    state.mcp.enabled = Boolean(body.enabled)
    state.mcp.allow_write = Boolean(body.allow_write)
    return jsonResp(state.mcp)
  }
  if (rawPath === '/mcp/proposals') return jsonResp(state.mcpProposals)

  if (rawPath === '/advisor') return jsonResp(state.advisor)
  if (rawPath === '/advisor/fix') return jsonResp({ ok: true })

  if (rawPath === '/server/metrics') {
    return jsonResp({ cpu_percent: 6.4, ram_used_mb: 1454, ram_total_mb: 4096, ram_percent: 35.5, disk_used_gb: 18.6, disk_total_gb: 80.0, disk_percent: 23.3, uptime_sec: 1249200 })
  }
  if (rawPath === '/server/services') return jsonResp(state.services)
  if (rawPath === '/server/firewall') {
    if (method === 'POST') {
      state.firewallRules.push({ port: Number(body.port), proto: body.proto || 'tcp', comment: body.comment || 'custom' })
    } else if (method === 'DELETE') {
      state.firewallRules = state.firewallRules.filter((r) => r.port !== Number(body.port))
    }
    return jsonResp({ rules: state.firewallRules })
  }
  if (rawPath === '/upgrade/status') return jsonResp({ current_version: '2.0.0', channel: 'stable', selinux_policy_version: '2.0.0-1.el10', last_checked_at: nowIso(-30) })
  if (rawPath === '/upgrade/check') return jsonResp({ current_version: '2.0.0', latest_version: '2.0.0', up_to_date: true })

  if (rawPath === '/audit/verify') return jsonResp({ valid: true, total_events: 1248, broken_links: 0, latest_checkpoint: '#18 (Ed25519 Verified)' })
  if (rawPath === '/audit/logs') {
    return jsonResp([
      { id: 1248, actor: 'admin', action: 'backup.rehearse', target: 'shop', status: 'ok', created_at: nowIso(-12) },
      { id: 1247, actor: 'mcp:claude-code', action: 'site.php.switch', target: 'api', status: 'ok', created_at: nowIso(-48) },
      { id: 1246, actor: 'admin', action: 'litehttpd.policy.sign', target: 'shop', status: 'ok', created_at: nowIso(-115) },
      { id: 1245, actor: 'admin', action: 'auth.login', target: 'altcha_pow_tier0', status: 'ok', created_at: nowIso(-140) },
    ])
  }
  if (rawPath === '/audit/checkpoints') {
    return jsonResp([{ id: 18, seq_end: 1248, root_hash: 'sha256:9f2a4c...81e2', signer: 'ed25519:v3', created_at: nowIso(-60) }])
  }
  if (rawPath === '/jobs') {
    return jsonResp([
      { id: 'job_914', kind: 'backup.rehearse.l2', site_id: 'shop', state: 'completed', duration_ms: 1681, created_at: nowIso(-12) },
      { id: 'job_913', kind: 'litehttpd.audit', site_id: 'shop', state: 'completed', duration_ms: 84, created_at: nowIso(-45) },
      { id: 'job_912', kind: 'ssl.renew.check', site_id: 'api', state: 'completed', duration_ms: 312, created_at: nowIso(-240) },
    ])
  }

  if (rawPath === '/drift') return jsonResp({ drifted: 0, checked: 14, last_scan_at: nowIso(-15), items: [] })
  if (rawPath === '/plans') {
    if (method === 'POST') {
      const p = { id: Date.now(), ...body }
      state.plans.push(p)
      return jsonResp(p, 201)
    }
    return jsonResp(state.plans)
  }
  if (rawPath.startsWith('/plans/') && method === 'DELETE') {
    const id = Number(rawPath.split('/').pop())
    state.plans = state.plans.filter((p) => p.id !== id)
    return jsonResp({ ok: true })
  }

  if (rawPath === '/users') {
    if (method === 'POST') {
      const u = { ID: Date.now(), Username: body.username, Role: body.role || 'user', Status: 'active', PlanID: 1, CreatedAt: nowIso() }
      state.users.push(u)
      return jsonResp(u, 201)
    }
    return jsonResp(state.users)
  }
  if (rawPath.startsWith('/users/')) {
    const id = Number(rawPath.split('/').pop())
    if (method === 'DELETE') {
      state.users = state.users.filter((u) => u.ID !== id)
      return jsonResp({ ok: true })
    }
    const u = state.users.find((x) => x.ID === id)
    if (u && method === 'PUT') {
      if (body.status) u.Status = body.status
      if (body.plan_id !== undefined) u.PlanID = Number(body.plan_id)
    }
    return jsonResp(u || { ok: true })
  }

  if (rawPath === '/optimizer/recommend') {
    return jsonResp({
      tier: urlObj.searchParams.get('tier') || '2c4g',
      services: [
        { name: 'LiteHTTPD', params: { maxConnections: 4000, lsphpMaxConns: 35 } },
        { name: 'MariaDB 12.3', params: { innodb_buffer_pool_size: '1024M', max_connections: 150 } },
        { name: 'PHP 8.4 OPcache', params: { 'opcache.memory_consumption': 192, 'opcache.jit': 'tracing' } },
        { name: 'Valkey', params: { maxmemory: '256mb', maxmemory_policy: 'allkeys-lru' } },
      ],
    })
  }
  if (rawPath === '/optimizer/snapshots') return jsonResp([])
  if (rawPath === '/features/m5') return jsonResp({ web_terminal_enabled: false, max_sessions_per_site: 2, max_sessions_global: 8, private_network: true })
  if (rawPath === '/terminal/sessions') return jsonResp([])
  if (rawPath === '/alerts/channels') return jsonResp([{ id: 1, name: 'Ops Webhook', kind: 'webhook', enabled: true }])
  if (rawPath === '/alerts/deliveries') return jsonResp([])
  if (rawPath === '/cloudflare/account') return jsonResp({ email: '', api_token: '', connected: false })
  if (rawPath === '/cloudflare/zones') return jsonResp([])
  if (rawPath === '/panel-domain') return jsonResp({ enabled: true, domain: 'panel.acme-demo.test', ssl_active: true, issuer: "Let's Encrypt E6" })
  if (rawPath === '/settings' || rawPath === '/settings/s3') {
    if (method === 'PUT' || method === 'POST') state.settings = { ...state.settings, ...body }
    return jsonResp(state.settings)
  }
  if (rawPath.startsWith('/litehttpd/policy/status')) {
    return jsonResp({ signed: true, active_key: 'v3', verified_at: nowIso(-20), detection_only_rejected: true })
  }
  if (rawPath === '/litehttpd/firewalld/status') return jsonResp({ running: true, zone: 'public', banned_ips: [] })
  if (rawPath === '/litehttpd/firewalld/metrics') return jsonResp({ active_bans: 0, total_blocked_24h: 42 })
  if (rawPath === '/litehttpd/modsec/native') return jsonResp({ available: true, version: '3.0.13', owasp_crs: '4.9.0' })
  if (rawPath === '/litehttpd/verified-bots') return jsonResp({ updated_at: nowIso(-720), count: 18, bots: ['Googlebot', 'Bingbot', 'DuckDuckBot', 'Applebot'] })

  return jsonResp(method === 'GET' ? {} : { ok: true, demo: true })
}
