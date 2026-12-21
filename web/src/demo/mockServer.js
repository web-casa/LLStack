// Pure-frontend interactive sandbox mock backend for LLStack Panel v2 Demo (/demo/).
// Tree-shaken completely out of the production Go-embedded build unless VITE_DEMO_MODE === 'true'.

function nowIso(offsetMin = 0) {
  return new Date(Date.now() + offsetMin * 60_000).toISOString()
}

function encodeUtf8Base64(text) {
  const bytes = new TextEncoder().encode(String(text))
  let bin = ''
  bytes.forEach((b) => { bin += String.fromCharCode(b) })
  return btoa(bin)
}

function decodeUtf8Base64(b64) {
  const bin = atob(String(b64))
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
  return new TextDecoder().decode(bytes)
}

function sleepWithSignal(ms, signal) {
  if (signal?.aborted) {
    return Promise.reject(new DOMException('The operation was aborted.', 'AbortError'))
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    function onAbort() {
      clearTimeout(timer)
      reject(new DOMException('The operation was aborted.', 'AbortError'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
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

function makeDefaultFileTree(siteId) {
  return {
    '': [
      { Name: 'public_html', Path: 'public_html', IsDir: true, Size: 4096, ModTime: nowIso(-20) },
      { Name: 'logs', Path: 'logs', IsDir: true, Size: 4096, ModTime: nowIso(-5) },
    ],
    public_html: [
      { Name: '.htaccess', Path: 'public_html/.htaccess', IsDir: false, Size: 318, ModTime: nowIso(-30) },
      { Name: 'index.php', Path: 'public_html/index.php', IsDir: false, Size: 240, ModTime: nowIso(-180) },
    ],
    logs: [
      { Name: 'access.log', Path: 'logs/access.log', IsDir: false, Size: 84210, ModTime: nowIso(-2) },
    ],
  }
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
      php_version: '8.6',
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
    api: makeDefaultFileTree('api'),
    app: makeDefaultFileTree('app'),
    staging: makeDefaultFileTree('staging'),
  }

  // Per-site isolated file content store (`${siteId}:${relPath}`)
  const fileContents = {
    'shop:public_html/.htaccess': `# BEGIN WordPress + LSCache\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n`,
    'shop:public_html/index.php': `<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n`,
    'shop:public_html/wp-config.php': `<?php\ndefine( 'DB_NAME', 'shop_wp' );\ndefine( 'DB_USER', 'shop_user' );\ndefine( 'DB_HOST', '127.0.0.1' );\ndefine( 'WP_REDIS_PATH', '/run/llstack-valkey/shop.sock' );\ndefine( 'DISALLOW_FILE_EDIT', true );\n`,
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
    uploads: {},
    domainsBySite: {
      shop: [
        { id: 1, domain: 'shop.acme-demo.test', kind: 'primary', is_primary: true },
        { id: 2, domain: 'www.shop.acme-demo.test', kind: 'alias', is_primary: false },
      ],
    },
    hostingBySite: {
      shop: { doc_root_rel: 'public_html', maintenance_mode: false, force_https: true },
    },
    redirectsBySite: {
      shop: [{ id: 1, source: '/old-blog', target: '/blog', code: 301, preserve_query: true }],
    },
    errorPagesBySite: {
      shop: [
        { status_code: 404, target_path: '/404.html' },
        { status_code: 503, target_path: '/maintenance.html' },
      ],
    },
    dirPrivacyBySite: {},
    ipRulesBySite: {},
    proxiesBySite: {},
    phpIniBySite: {
      shop: { memory_limit: '256M', upload_max_filesize: '64M', post_max_size: '64M', max_execution_time: '60', 'opcache.enable': '1' },
    },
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
    backupScheduleBySite: {
      shop: { enabled: '1', time: '04:00', frequency: 'daily', kind: 'full' },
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
      { token: 'prop_3e2b8c901f4a7c12', tool: 'site_php_switch', summary: 'Switch site api PHP LSAPI runtime from 8.4 → 8.6', state: 'executed', created_at: nowIso(-410) },
    ],
    wpInstances: [
      { site_id: 'shop', domain: 'shop.acme-demo.test', wp_version: '6.8.1', redis_cache_configured: true },
      { site_id: 'staging', domain: 'staging.acme-demo.test', wp_version: '6.8.1', redis_cache_configured: true },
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
      'postgresql-19': 'active',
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
    panelDomain: {
      domain: 'panel.acme-demo.test',
      https_enabled: true,
      hsts_enabled: true,
      acme_email: 'ops@acme-demo.test',
      status: 'active',
    },
    m5Flags: {
      litehttpd_advanced: true,
      web_terminal: false,
      web_terminal_private_network: true,
    },
    aiPolicyBySite: {},
    modsecBridgeBySite: {},
    edgeAuthVersionBySite: {},
    auditCheckpoints: [
      {
        id: 18,
        anchor_id: 1248,
        chain_head: '9f2a4c7d8e1b0a3f5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f81e2',
        chained_entries: 1248,
        total_entries: 1248,
        key_version: 'v3',
        destination: 'local',
        status: 'local_only',
        created_at: nowIso(-60),
      },
    ],
    driftEvents: [],
    driftAutoRepair: false,
    alertsChannels: [{ id: 1, name: 'Ops Webhook', kind: 'webhook', enabled: true, config: { url: 'https://hooks.acme-demo.test/ops' } }],
    alertsDeliveries: [],
    cloudflareAccount: { email: '', api_token: '', connected: false },
    cloudflareBySite: {},
    optimizerSnapshots: [],
    botChallengeBySite: {
      shop: {
        enabled: true,
        mode: 'adaptive',
        difficulty: 'medium',
        cookie_ttl: 1800,
        exempt_verified_bots: true,
        exempt_ua: '',
      },
    },
  }
}

let state = createInitialState()

function ensureSiteFiles(siteId) {
  if (!state.filesBySite[siteId]) {
    state.filesBySite[siteId] = makeDefaultFileTree(siteId)
  }
  return state.filesBySite[siteId]
}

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
  const urlStr =
    typeof resource === 'string'
      ? resource
      : resource instanceof URL
        ? resource.toString()
        : resource?.url || ''
  const urlObj = new URL(urlStr, window.location.origin)
  const rawPath = urlObj.pathname.replace(/^\/api\/v1/, '') || '/'
  const method = String(config.method || resource?.method || 'GET').toUpperCase()
  let body = {}
  if (config.body && typeof config.body === 'string') {
    try { body = JSON.parse(config.body) } catch { body = {} }
  }

  await sleepWithSignal(20, config.signal)

  // Health & Status
  if (rawPath === '/health' && method === 'GET') {
    return jsonResp({
      overall: true,
      selinux: 'Enforcing',
      avc_denials_24h: 0,
      checks: [
        { name: 'llstack-priv (SO_PEERCRED)', ok: true, detail: '0660 root:llstack' },
        { name: 'LiteHTTPD (lshttpd)', ok: true, detail: `active · ${state.sites.length} vhosts` },
        { name: 'MariaDB 12.3 LTS + PostgreSQL 19', ok: true, detail: 'reachable' },
        { name: 'SELinux Enforcing', ok: true, detail: '0 AVC denials' },
      ],
    })
  }

  if (rawPath === '/status' && method === 'GET') {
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

  if (rawPath === '/system/stats' && method === 'GET') {
    return jsonResp({
      cpu: { cores: 4, usage: 6.4 },
      ram: { used: 1.42 * 1024 ** 3, total: 4.0 * 1024 ** 3, usage: 35.5 },
      disk: { used: 18.6 * 1024 ** 3, total: 80.0 * 1024 ** 3, usage: 23.3 },
      uptime_sec: 1249200,
    })
  }

  if (rawPath === '/system/quota' && method === 'GET') {
    return jsonResp({ enabled: true, filesystem: 'xfs', soft_mb: 25600, hard_mb: 30720, used_mb: 1480 })
  }

  if (rawPath === '/php/versions' && method === 'GET') {
    return jsonResp([
      { version: '8.6', binary: '/opt/remi/php86/root/usr/bin/lsphp', installed: true },
      { version: '8.5', binary: '/opt/remi/php85/root/usr/bin/lsphp', installed: true },
      { version: '8.4', binary: '/opt/remi/php84/root/usr/bin/lsphp', installed: true },
      { version: '8.3', binary: '/opt/remi/php83/root/usr/bin/lsphp', installed: true },
    ])
  }

  // Auth & ALTCHA
  if (rawPath === '/settings/public' && method === 'GET') {
    return jsonResp({
      panel_name: state.settings.panel_name,
      captcha_provider: 'altcha',
      altcha_enabled: true,
      altcha_challenge_url: '/api/v1/auth/altcha/challenge',
      demo_mode: true,
    })
  }

  if (rawPath === '/auth/altcha/challenge' && method === 'GET') {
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

  if (rawPath === '/auth/me' && method === 'GET') {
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

  if (rawPath === '/auth/mfa/start') {
    const secret = 'JBSWY3DPEHPK3PXP'
    return jsonResp({ secret, otpauth_url: `otpauth://totp/LLStack:${state.user.username}?secret=${secret}&issuer=LLStack` })
  }
  if (rawPath === '/auth/mfa/enable' && method === 'POST') {
    state.user.mfa_enabled = true
    return jsonResp({ ok: true, mfa_enabled: true })
  }
  if (rawPath === '/auth/mfa/disable' && method === 'POST') {
    state.user.mfa_enabled = false
    return jsonResp({ ok: true, mfa_enabled: false })
  }
  if ((rawPath === '/auth/change-username' || rawPath === '/auth/change-password') && method === 'POST') {
    return jsonResp({ ok: true })
  }

  if (rawPath === '/auth/pat') {
    if (method === 'POST') {
      const id = Date.now()
      const token = `llp_demo_${Math.random().toString(36).slice(2, 14)}`
      state.pats.unshift({ id, name: body.name || 'demo-pat', prefix: token.slice(0, 13), scopes: body.scopes || 'mcp:read', created_at: nowIso(), last_used_at: '' })
      return jsonResp({ id, token, scopes: body.scopes || 'mcp:read' })
    }
    if (method === 'GET') return jsonResp(state.pats)
  }

  if (rawPath.startsWith('/auth/pat/') && method === 'DELETE') {
    const id = Number(rawPath.split('/').pop())
    state.pats = state.pats.filter((p) => p.id !== id)
    return jsonResp({ ok: true })
  }

  if (rawPath === '/auth/sessions' && method === 'GET') {
    return jsonResp([
      { id: 'sess_current', ip: '198.51.100.24', user_agent: 'Demo Browser Session', current: true, created_at: nowIso(-20), last_seen_at: nowIso() },
    ])
  }

  // Chunked Upload (FileManager)
  if (rawPath === '/upload/init' && method === 'POST') {
    const uploadId = `up_${Date.now()}`
    state.uploads[uploadId] = { siteId: body.site_id || 'shop', path: body.path || '', name: body.filename || 'uploaded.txt', chunks: [] }
    return jsonResp({ upload_id: uploadId })
  }
  if (rawPath === '/upload/chunk' && method === 'POST') {
    return jsonResp({ ok: true })
  }
  if (rawPath === '/upload/finalize' && method === 'POST') {
    const up = state.uploads[body.upload_id]
    if (up) {
      const tree = ensureSiteFiles(up.siteId)
      const dir = up.path || ''
      tree[dir] = tree[dir] || []
      const fullPath = dir ? `${dir}/${up.name}` : up.name
      tree[dir].push({ Name: up.name, Path: fullPath, IsDir: false, Size: 1024, ModTime: nowIso() })
      delete state.uploads[body.upload_id]
    }
    return jsonResp({ ok: true })
  }
  if (rawPath === '/upload/abort' && method === 'POST') {
    delete state.uploads[body.upload_id]
    return jsonResp({ ok: true })
  }

  if (rawPath === '/adminer/open' && method === 'POST') {
    return jsonResp({ error: 'Adminer redirect is disabled in browser-only Demo mode.' }, 400)
  }

  // Sites CRUD
  if (rawPath === '/sites') {
    if (method === 'POST') {
      const domain = String(body.domain || body.name || 'new-site.acme-demo.test').trim()
      const id = domain.split('.')[0].replace(/[^a-z0-9-]/gi, '').toLowerCase() || `site${state.sites.length + 1}`
      const runtime = body.app_type || body.runtime || 'php'
      const created = {
        id,
        name: domain,
        domain,
        runtime,
        app_type: runtime,
        php_version: body.php_version || (runtime === 'nodejs' ? '' : '8.4'),
        status: 'active',
        linux_user: `www-${id}`,
        home_dir: `/srv/llstack/sites/${id}/home`,
        doc_root: `/srv/llstack/sites/${id}/home/public_html`,
        ssl_enabled: false,
        created_at: nowIso(),
      }
      state.sites.push(created)
      ensureSiteFiles(id)
      return jsonResp(created, 201)
    }
    if (method === 'GET') return jsonResp(state.sites)
  }

  const siteMatch = rawPath.match(/^\/sites\/([^/]+)(\/.*)?$/)
  if (siteMatch) {
    const siteId = decodeURIComponent(siteMatch[1])
    const sub = siteMatch[2] || ''
    const site = state.sites.find((s) => s.id === siteId)
    if (!site) return jsonResp({ error: `site not found: ${siteId}` }, 404)

    if (!sub && method === 'DELETE') {
      state.sites = state.sites.filter((s) => s.id !== siteId)
      return jsonResp({ ok: true })
    }
    if (sub === '/metrics' && method === 'GET') return jsonResp(makeMetricsSeries())

    // Hosting: domains, settings, redirects, error-pages, dir-privacy, ip-rules, proxies, limits
    if (sub === '/domains') {
      state.domainsBySite[siteId] = state.domainsBySite[siteId] || [{ id: 1, domain: site.name, kind: 'primary', is_primary: true }]
      if (method === 'POST') {
        const added = { id: Date.now(), domain: body.domain, kind: body.kind || 'alias', is_primary: false }
        state.domainsBySite[siteId].push(added)
        return jsonResp(added, 201)
      }
      if (method === 'GET') return jsonResp(state.domainsBySite[siteId])
    }
    const domMatch = sub.match(/^\/domains\/(\d+)(\/primary)?$/)
    if (domMatch) {
      const domId = Number(domMatch[1])
      state.domainsBySite[siteId] = state.domainsBySite[siteId] || []
      if (domMatch[2] && method === 'POST') {
        state.domainsBySite[siteId].forEach((d) => { d.is_primary = d.id === domId })
        return jsonResp({ ok: true })
      }
      if (!domMatch[2] && method === 'DELETE') {
        state.domainsBySite[siteId] = state.domainsBySite[siteId].filter((d) => d.id !== domId)
        return jsonResp({ ok: true })
      }
    }

    if (sub === '/hosting') {
      state.hostingBySite[siteId] = state.hostingBySite[siteId] || { doc_root_rel: 'public_html', maintenance_mode: false, force_https: true }
      if (method === 'PUT') {
        state.hostingBySite[siteId] = { ...state.hostingBySite[siteId], ...body }
      }
      return jsonResp({ ...state.hostingBySite[siteId], status: site.status || 'active', php_version: site.php_version || '8.4' })
    }
    if ((sub === '/suspend' || sub === '/resume') && method === 'POST') {
      site.status = sub === '/suspend' ? 'suspended' : 'active'
      return jsonResp({ ok: true, status: site.status })
    }
    if (sub === '/clone' && method === 'POST') {
      const domain = String(body.target_domain || `clone.${site.name}`).trim()
      const id = domain.split('.')[0].replace(/[^a-z0-9-]/gi, '').toLowerCase() || `clone${Date.now()}`
      const cloned = { ...site, id, name: domain, domain, linux_user: `www-${id}`, home_dir: `/srv/llstack/sites/${id}/home` }
      state.sites.push(cloned)
      ensureSiteFiles(id)
      return jsonResp(cloned, 201)
    }

    if (sub === '/php/switch' && method === 'POST') {
      site.php_version = body.version || '8.4'
      return jsonResp({ ok: true, php_version: site.php_version })
    }
    if (sub === '/php/verify-ini' && method === 'POST') return jsonResp({ ok: true, valid: true })
    if (sub === '/php/opcache-reset' && method === 'POST') return jsonResp({ ok: true })
    if (sub === '/php/ini') {
      state.phpIniBySite[siteId] = state.phpIniBySite[siteId] || { memory_limit: '256M', upload_max_filesize: '64M', post_max_size: '64M', max_execution_time: '60', 'opcache.enable': '1' }
      if (method === 'PUT' && body.settings) state.phpIniBySite[siteId] = { ...state.phpIniBySite[siteId], ...body.settings }
      return jsonResp({ settings: state.phpIniBySite[siteId] })
    }
    if (sub === '/php/extensions' && method === 'GET') {
      return jsonResp({
        extensions: ['opcache', 'redis', 'intl', 'imagick', 'mbstring', 'pdo_mysql', 'pdo_pgsql'],
      })
    }

    if (sub === '/redirects') {
      state.redirectsBySite[siteId] = state.redirectsBySite[siteId] || []
      if (method === 'POST') {
        const r = { id: Date.now(), ...body }
        state.redirectsBySite[siteId].push(r)
        return jsonResp(r, 201)
      }
      return jsonResp(state.redirectsBySite[siteId])
    }
    if (sub.startsWith('/redirects/') && method === 'DELETE') {
      const id = Number(sub.split('/').pop())
      state.redirectsBySite[siteId] = (state.redirectsBySite[siteId] || []).filter((r) => r.id !== id)
      return jsonResp({ ok: true })
    }
    if (sub === '/error-pages') {
      state.errorPagesBySite[siteId] = Array.isArray(state.errorPagesBySite[siteId]) ? state.errorPagesBySite[siteId] : []
      if (method === 'PUT' && Array.isArray(body.pages)) {
        state.errorPagesBySite[siteId] = body.pages.map((ep) => ({
          status_code: Number(ep.status_code),
          target_path: String(ep.target_path || ''),
        }))
      }
      return jsonResp(state.errorPagesBySite[siteId])
    }
    for (const [key, store] of [
      ['/dir-privacy', state.dirPrivacyBySite],
      ['/ip-rules', state.ipRulesBySite],
      ['/proxies', state.proxiesBySite],
    ]) {
      if (sub === key) {
        store[siteId] = store[siteId] || []
        if (method === 'POST') {
          const extra = key === '/proxies'
            ? {
                profile: body.profile || 'custom',
                streaming: Boolean(body.streaming),
                init_timeout: Number(body.init_timeout) || 60,
                strip_prefix: Boolean(body.strip_prefix),
                backends_json: JSON.stringify(Array.isArray(body.backends) ? body.backends : []),
                enabled: body.enabled !== false,
              }
            : {}
          const item = { id: Date.now(), ...body, ...extra }
          store[siteId].push(item)
          return jsonResp(item, 201)
        }
        return jsonResp(store[siteId])
      }
      if (key === '/proxies' && sub.startsWith('/proxies/') && method === 'PUT') {
        const id = Number(sub.split('/').pop())
        store[siteId] = store[siteId] || []
        const idx = store[siteId].findIndex((i) => i.id === id)
        if (idx < 0) return jsonResp({ error: 'proxy rule not found' }, 404)
        const updated = {
          ...store[siteId][idx],
          ...body,
          backends_json: JSON.stringify(Array.isArray(body.backends) ? body.backends : []),
        }
        store[siteId][idx] = updated
        return jsonResp(updated)
      }
      if (sub.startsWith(`${key}/`) && method === 'DELETE') {
        const id = Number(sub.split('/').pop())
        store[siteId] = (store[siteId] || []).filter((i) => i.id !== id)
        return jsonResp({ ok: true })
      }
    }
    if (sub === '/limits') {
      if (method === 'PUT' || method === 'POST') return jsonResp({ ok: true, ...body })
      return jsonResp({ memory_mb: 2048, cpu_quota_pct: 200, pids_max: 256, disk_mb: 25600 })
    }

    // Files (exact FileManager.vue contract: GET /files returns array, GET /files/content returns { content_b64, modified_at })
    if (sub === '/files' && method === 'GET') {
      const p = urlObj.searchParams.get('path') || ''
      const tree = ensureSiteFiles(siteId)
      return jsonResp(tree[p] || [])
    }
    if (sub === '/files/search' && method === 'GET') {
      const q = (urlObj.searchParams.get('q') || '').toLowerCase()
      const tree = ensureSiteFiles(siteId)
      const all = Object.values(tree).flat().filter((e) => (e.Name || '').toLowerCase().includes(q))
      return jsonResp(all)
    }
    if (sub === '/files/content') {
      const p = urlObj.searchParams.get('path') || 'public_html/.htaccess'
      const key = `${siteId}:${p}`
      if (method === 'PUT' || method === 'POST') {
        const content = body.content_b64 ? decodeUtf8Base64(body.content_b64) : (body.content || '')
        state.fileContents[key] = content
        const tree = ensureSiteFiles(siteId)
        const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : ''
        const name = p.includes('/') ? p.slice(p.lastIndexOf('/') + 1) : p
        tree[parent] = tree[parent] || []
        const existing = tree[parent].find((e) => e.Path === p)
        if (existing) {
          existing.Size = content.length
          existing.ModTime = nowIso()
        } else {
          tree[parent].push({ Name: name, Path: p, IsDir: false, Size: content.length, ModTime: nowIso() })
        }
        return jsonResp({ ok: true, modified_at: nowIso() })
      }
      const txt = state.fileContents[key] ?? `# ${site.name} :: ${p}\n# LLStack Demo Sandbox File\n`
      return jsonResp({ path: p, content_b64: encodeUtf8Base64(txt), modified_at: nowIso() })
    }
    if (sub === '/files/mkdir' && method === 'POST') {
      const p = String(body.path || '').replace(/^\/+/, '')
      const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : ''
      const name = p.includes('/') ? p.slice(p.lastIndexOf('/') + 1) : p
      const tree = ensureSiteFiles(siteId)
      tree[parent] = tree[parent] || []
      if (!tree[parent].some((e) => e.Path === p)) {
        tree[parent].unshift({ Name: name, Path: p, IsDir: true, Size: 4096, ModTime: nowIso() })
      }
      tree[p] = tree[p] || []
      return jsonResp({ ok: true })
    }
    if (sub === '/files/delete' && method === 'POST') {
      const targets = Array.isArray(body.paths) ? body.paths : [body.path].filter(Boolean)
      const tree = ensureSiteFiles(siteId)
      for (const dir of Object.keys(tree)) {
        tree[dir] = tree[dir].filter((e) => !targets.includes(e.Path))
      }
      return jsonResp({ ok: true })
    }
    if ((sub === '/files/rename' || sub === '/files/copy' || sub === '/files/chmod' || sub === '/files/symlink' || sub === '/archive' || sub === '/trash/empty') && method === 'POST') {
      return jsonResp({ ok: true })
    }

    // Databases & SQL
    if (sub === '/databases') {
      state.databases[siteId] = state.databases[siteId] || []
      if (method === 'POST') {
        const db = { name: body.name || `${siteId}_db`, engine: body.engine || 'mariadb', charset: 'utf8mb4', size_mb: 0.2 }
        state.databases[siteId].push(db)
        return jsonResp(db, 201)
      }
      if (method === 'GET') return jsonResp(state.databases[siteId])
    }
    const dbNameMatch = sub.match(/^\/databases\/([^/]+)(\/query|\/import)?$/)
    if (dbNameMatch) {
      const dbName = decodeURIComponent(dbNameMatch[1])
      const action = dbNameMatch[2] || ''
      if (!action && method === 'DELETE') {
        state.databases[siteId] = (state.databases[siteId] || []).filter((d) => d.name !== dbName)
        return jsonResp({ ok: true })
      }
      if (action === '/query' && method === 'POST') {
        const sql = String(body.query || '').trim().toUpperCase()
        if (sql.includes('SHOW TABLES') || sql.includes('PG_TABLES')) {
          return jsonResp({ columns: ['table_name'], rows: [['lls_posts'], ['lls_options'], ['lls_users'], ['lls_wc_orders'], ['lls_postmeta']], row_count: 5, duration_ms: 1.4 })
        }
        return jsonResp({ columns: ['ok'], rows: [['1']], row_count: 1, duration_ms: 0.8 })
      }
      if (action === '/import' && method === 'POST') {
        return jsonResp({ ok: true, imported: true })
      }
    }
    if (sub === '/db-users') {
      state.dbUsers[siteId] = state.dbUsers[siteId] || []
      if (method === 'POST') {
        const u = { username: body.username || `${siteId}_app`, engine: body.engine || 'mariadb', host: '127.0.0.1' }
        state.dbUsers[siteId].push(u)
        return jsonResp({ ...u, password: `Demo!${Math.random().toString(36).slice(2, 10)}` }, 201)
      }
      if (method === 'GET') return jsonResp(state.dbUsers[siteId])
    }
    const dbUserMatch = sub.match(/^\/db-users\/([^/]+)(\/password)?$/)
    if (dbUserMatch) {
      const uname = decodeURIComponent(dbUserMatch[1])
      if (dbUserMatch[2] && method === 'POST') {
        return jsonResp({ username: uname, password: `Reset!${Math.random().toString(36).slice(2, 10)}` })
      }
      if (!dbUserMatch[2] && method === 'DELETE') {
        state.dbUsers[siteId] = (state.dbUsers[siteId] || []).filter((u) => u.username !== uname)
        return jsonResp({ ok: true })
      }
    }
    if (sub === '/db-grant' && method === 'POST') return jsonResp({ ok: true })
    if (sub === '/redis') {
      return jsonResp({ enabled: true, socket: `/run/llstack-valkey/${siteId}.sock`, ping: 'PONG', used_memory_human: '14.2M', connected_clients: 4 })
    }

    // SSL (exact SSL.vue contract: precheck returns { checks })
    if (sub === '/ssl' && method === 'GET') return jsonResp(state.ssl[siteId] || { enabled: false, domain: site.name })
    if (sub === '/ssl/precheck' && method === 'GET') {
      return jsonResp({ checks: [{ domain: site.name, resolved: true, ips: ['203.0.113.42'] }] })
    }
    if (sub === '/ssl/diagnose' && method === 'POST') {
      return jsonResp({
        domain: site.name,
        checked_at: nowIso(),
        disk_cert: {
          exists: true,
          subject: `CN=${site.name}`,
          issuer: "CN=E6, O=Let's Encrypt, C=US",
          sans: [site.name, `www.${site.name}`],
          not_before: nowIso(-14400),
          not_after: nowIso(115200),
          days_remaining: 80,
          sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        },
        local_handshake: {
          target_addr: '127.0.0.1:443',
          pqc_enabled: true,
          pqc_curve: 'X25519MLKEM768',
          classic_fallback_ok: true,
          classic_curve: 'X25519',
          tls_version: 'TLS 1.3',
          observed_subject: `CN=${site.name}`,
          observed_issuer: "CN=E6, O=Let's Encrypt, C=US",
          observed_sans: [site.name, `www.${site.name}`],
          observed_not_after: nowIso(115200),
          observed_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
          chain_verified: true,
          disk_matches_live: true,
        },
        public_dns: {
          resolved: true,
          ips: ['203.0.113.42', '104.21.48.9'],
          note: 'DNS-only lookup; no connection is made to public IPs. Different IPs are normal when behind a CDN.',
        },
        summary: 'Healthy (TLS 1.3 + PQC X25519MLKEM768)',
        warnings: [],
      })
    }
    if ((sub === '/ssl/letsencrypt' || sub === '/ssl/renew' || sub === '/ssl/custom') && method === 'POST') {
      state.ssl[siteId] = { enabled: true, domain: site.name, issuer: sub === '/ssl/custom' ? 'Custom Certificate' : "Let's Encrypt E6 (ECDSA P-256)", not_before: nowIso(), not_after: nowIso(129600), auto_renew: sub !== '/ssl/custom' }
      return jsonResp(state.ssl[siteId])
    }
    if (sub === '/ssl/disable' && method === 'POST') {
      state.ssl[siteId] = { enabled: false, domain: site.name }
      return jsonResp({ ok: true })
    }

    // SFTP
    if (sub === '/sftp') {
      state.sftp[siteId] = state.sftp[siteId] || []
      if (method === 'POST') {
        const login = `${siteId}_${body.username || 'dev'}`
        state.sftp[siteId].push({ username: login, uid: 2001, home: site.home_dir, has_pubkey: Boolean(body.public_key) })
        return jsonResp({ login_username: login, port: 2222, password: `Sftp!${Math.random().toString(36).slice(2, 10)}` }, 201)
      }
      if (method === 'GET') return jsonResp(state.sftp[siteId])
    }
    if (sub.startsWith('/sftp/') && method === 'DELETE') {
      const uname = decodeURIComponent(sub.slice('/sftp/'.length))
      state.sftp[siteId] = (state.sftp[siteId] || []).filter((a) => a.username !== uname)
      return jsonResp({ ok: true })
    }

    // Crons
    if (sub === '/crons') {
      state.crons[siteId] = state.crons[siteId] || []
      if (method === 'POST') {
        const item = { id: Date.now(), label: body.label || 'Custom Job', schedule: body.schedule || '0 * * * *', command: body.command || 'php artisan schedule:run', enabled: true, last_status: 'ok', last_run_at: nowIso() }
        state.crons[siteId].push(item)
        return jsonResp(item, 201)
      }
      if (method === 'GET') return jsonResp(state.crons[siteId])
    }
    const cronMatch = sub.match(/^\/crons\/(\d+)(\/run)?$/)
    if (cronMatch) {
      const cid = Number(cronMatch[1])
      if (cronMatch[2] && method === 'POST') return jsonResp({ ok: true, output: 'Executed cleanly (exit 0)' })
      if (!cronMatch[2] && method === 'DELETE') {
        state.crons[siteId] = (state.crons[siteId] || []).filter((c) => c.id !== cid)
        return jsonResp({ ok: true })
      }
    }

    // Security Profile (exact Security.vue contract: returns { profile, profiles, waf_enabled })
    if (sub === '/security') {
      const cur = state.securityProfile[siteId] || { profile: 'strict', waf_enabled: true }
      if (method === 'POST') {
        cur.profile = body.profile || cur.profile
        state.securityProfile[siteId] = cur
        return jsonResp({ ok: true, profile: cur.profile })
      }
      return jsonResp({
        profile: cur.profile,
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

    // LiteHTTPD (exact LiteHttpd.vue contract: bot-challenge returns { config, rendered_block })
    if (sub === '/litehttpd/audit' && method === 'POST') {
      return jsonResp({
        passed: true,
        job_id: 'audit_demo_20261221',
        report: {
          engine: 'LiteHTTPD 3.4.1',
          strict: Boolean(body.strict),
          summary: { files_scanned: 2, supported: 14, partial: 0, unsupported: 0 },
          files: [],
          status: 'PASS',
        },
      })
    }
    if (sub === '/litehttpd/explain' && method === 'POST') {
      return jsonResp({
        exit_code: 0,
        result: {
          matched: true,
          uri: body.uri || '/wp-admin/',
          method: body.method || 'GET',
          used_auth_file: Boolean(body.auth_header),
          custom_headers: body.headers || [],
          use_bot_bundle: Boolean(body.use_bot_bundle),
          final_action: 'PASS -> lsphp85 (www-shop)',
          parity_annotations: [
            {
              code: 'APACHE-PARITY-001',
              title: 'Header evaluation order',
              message: 'LiteHTTPD evaluates EdgeApiKey / EdgeJwtVerify before RewriteRule dispatch, whereas Apache checks auth modules in separate request phases.',
            },
            {
              code: 'APACHE-PARITY-002',
              title: 'SecRuleEngine DetectionOnly',
              message: 'In LiteHTTPD .htaccess bridge mode, DetectionOnly is rejected by strict audit; configure observation mode natively in OLS.',
            },
          ],
          steps: [
            { stage: '1. VirtualHost Match', result: `${site.name} (TLS 1.3 + PQC X25519MLKEM768 + HTTP/3)` },
            { stage: '2. .htaccess RewriteCond', result: 'REQUEST_FILENAME !-f matched' },
            { stage: '3. FilesMatch Guard', result: 'Protected secrets (.env, wp-config.php) untouched' },
            { stage: '4. BotChallenge & EdgeAuth', result: 'Verified clean request -> forward to lsphp85' },
          ],
        },
      })
    }
    if (sub === '/litehttpd/bot-challenge') {
      const cur = state.botChallengeBySite[siteId] || {
        enabled: true,
        mode: 'on-demand',
        provider: 'altcha',
        difficulty: 16,
        ttl: 3600,
        preset: 'wp-dynamic',
        fail_limit: 12,
        fail_window: 300,
        conn_limit: 0,
        max_tries: 5,
        block_ttl: 600,
        action: 'challenge',
        escalate: 'none',
        debug_header: false,
        exempt_ua: '',
      }
      if (method === 'PUT') {
        state.botChallengeBySite[siteId] = { ...cur, ...body }
      }
      const cfg = state.botChallengeBySite[siteId] || cur
      return jsonResp({
        config: cfg,
        rendered_block: `# BEGIN LLStack BotChallenge\nBotChallenge ${cfg.enabled ? 'On' : 'Off'}\nBotChallengeMode ${cfg.mode}\nBotChallengeProvider ${cfg.provider}\nBotChallengeDifficulty ${cfg.difficulty}\n${cfg.preset ? `BotChallengePreset ${cfg.preset}\n` : ''}# END LLStack BotChallenge\n`,
      })
    }
    if (sub === '/litehttpd/edge-auth') {
      state.edgeAuthBySite = state.edgeAuthBySite || {}
      state.edgeAuthVersionBySite = state.edgeAuthVersionBySite || {}
      if (!state.edgeAuthVersionBySite[siteId]) state.edgeAuthVersionBySite[siteId] = 1
      const cur = state.edgeAuthBySite[siteId] || {
        enabled: true,
        api_key_header: 'X-API-Key',
        api_keys: [
          {
            id: 'k_demo01',
            label: 'partner-sync',
            sha256: '4f3c2b1a0987654321fedcba0123456789abcdef0123456789abcdef4f3c2b1a',
            rate_count: 120,
            rate_window: 60,
            created_at: nowIso(-1440),
          },
        ],
        jwt_rules: [
          {
            id: 'jwt_ed_1',
            mode: 'eddsa',
            eddsa_pub_key: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
            issuer: 'https://auth.acme-demo.test',
            audience: site.name,
            leeway: 30,
          },
        ],
      }
      if (method === 'PUT') {
        if (
          body.expected_version !== undefined &&
          body.expected_version !== null &&
          body.expected_version !== '' &&
          Number(body.expected_version) !== state.edgeAuthVersionBySite[siteId]
        ) {
          return jsonResp({ error: 'edge-auth version conflict' }, 409)
        }
        state.edgeAuthBySite[siteId] = {
          enabled: Boolean(body.enabled),
          api_key_header: body.api_key_header || '',
          api_keys: Array.isArray(body.api_keys) ? body.api_keys : [],
          jwt_rules: Array.isArray(body.jwt_rules) ? body.jwt_rules : [],
        }
        state.edgeAuthVersionBySite[siteId] += 1
      }
      const cfg = state.edgeAuthBySite[siteId] || cur
      const lines = []
      if (cfg.enabled && (cfg.api_key_header || cfg.api_keys.length || cfg.jwt_rules.length)) {
        lines.push('# BEGIN LLStack EdgeAuth')
        if (cfg.api_key_header) lines.push(`EdgeApiKeyHeader ${cfg.api_key_header}`)
        for (const k of cfg.api_keys) {
          lines.push(`EdgeApiKey sha256:${k.sha256}${k.label ? ` label=${k.label}` : ''}${k.rate_count > 0 ? ` rate=${k.rate_count}/${k.rate_window}s` : ''}`)
        }
        for (const r of cfg.jwt_rules) {
          lines.push(`EdgeJwtVerify ${r.mode === 'eddsa' ? `eddsa:pub:${r.eddsa_pub_key}` : `hs256:file:/etc/litehttpd/edge-jwt/${siteId}-${r.hs256_secret_id}.key`}${r.issuer ? ` iss=${r.issuer}` : ''}${r.audience ? ` aud=${r.audience}` : ''}${r.leeway ? ` leeway=${r.leeway}` : ''}`)
        }
        lines.push('# END LLStack EdgeAuth')
      }
      return jsonResp({ version: state.edgeAuthVersionBySite[siteId], config: cfg, rendered_block: lines.join('\n') })
    }
    if (sub === '/litehttpd/edge-auth/keys' && method === 'POST') {
      state.edgeAuthBySite = state.edgeAuthBySite || {}
      state.edgeAuthVersionBySite = state.edgeAuthVersionBySite || {}
      if (!state.edgeAuthVersionBySite[siteId]) state.edgeAuthVersionBySite[siteId] = 1
      const cur = state.edgeAuthBySite[siteId] || { enabled: true, api_key_header: 'X-API-Key', api_keys: [], jwt_rules: [] }
      const plaintext = `lhtk_${sha256Hex(`${Date.now()}:${Math.random()}`)}`
      const entry = {
        id: `k_${Date.now().toString(16)}`,
        label: body.label || '',
        sha256: sha256Hex(plaintext),
        rate_count: Number(body.rate_count) || 0,
        rate_window: Number(body.rate_count) > 0 ? Number(body.rate_window) || 60 : 0,
        created_at: nowIso(),
      }
      cur.api_keys = [...(cur.api_keys || []), entry]
      state.edgeAuthBySite[siteId] = cur
      state.edgeAuthVersionBySite[siteId] += 1
      return jsonResp({ version: state.edgeAuthVersionBySite[siteId], entry, plaintext_key: plaintext, config: cur, rendered_block: `# BEGIN LLStack EdgeAuth\nEdgeApiKey sha256:${entry.sha256}\n# END LLStack EdgeAuth` }, 201)
    }
    if (sub.startsWith('/litehttpd/edge-auth/keys/') && method === 'DELETE') {
      const keyId = decodeURIComponent(sub.split('/').pop())
      state.edgeAuthBySite = state.edgeAuthBySite || {}
      state.edgeAuthVersionBySite = state.edgeAuthVersionBySite || {}
      if (!state.edgeAuthVersionBySite[siteId]) state.edgeAuthVersionBySite[siteId] = 1
      const cur = state.edgeAuthBySite[siteId] || { enabled: false, api_key_header: '', api_keys: [], jwt_rules: [] }
      cur.api_keys = (cur.api_keys || []).filter((k) => k.id !== keyId)
      state.edgeAuthBySite[siteId] = cur
      state.edgeAuthVersionBySite[siteId] += 1
      return jsonResp({ version: state.edgeAuthVersionBySite[siteId], config: cur, rendered_block: '' })
    }
    if (sub === '/litehttpd/edge-auth/jwt-secrets' && method === 'POST') {
      return jsonResp({ ok: true, site: siteId, secret_id: body.secret_id, path: `/etc/litehttpd/edge-jwt/${siteId}-${body.secret_id}.key` })
    }
    if (sub.startsWith('/litehttpd/edge-auth/jwt-secrets/') && method === 'DELETE') {
      return jsonResp({ ok: true, deleted: true })
    }
    if (sub === '/litehttpd/esi-security') {
      state.esiSecurityBySite = state.esiSecurityBySite || {}
      const cur = state.esiSecurityBySite[siteId] || {
        enabled: false,
        esi_enable: false,
        require_response_header: true,
        include_allow_prefix: '/esi/',
      }
      if (method === 'PUT') {
        state.esiSecurityBySite[siteId] = {
          enabled: Boolean(body.enabled),
          esi_enable: Boolean(body.esi_enable),
          require_response_header: Boolean(body.require_response_header),
          include_allow_prefix: body.include_allow_prefix || '',
        }
      }
      const cfg = state.esiSecurityBySite[siteId] || cur
      const rendered = cfg.enabled
        ? `# BEGIN LLStack ESISecurity\nEsiEnable ${cfg.esi_enable ? 'On' : 'Off'}\nEsiRequireResponseHeader ${cfg.require_response_header ? 'On' : 'Off'}\nEsiIncludeAllowPrefix ${cfg.include_allow_prefix || 'Off'}\n# END LLStack ESISecurity`
        : ''
      return jsonResp({ config: cfg, rendered_block: rendered })
    }
    if (sub === '/litehttpd/ai-policy') {
      state.aiPolicyBySite = state.aiPolicyBySite || {}
      const cur = state.aiPolicyBySite[siteId] || {
        enabled: true,
        search_action: 'allow',
        ai_train_action: 'deny',
        ai_input_action: 'allow',
        signal_header: true,
        license_url: '',
        verified_bot: false,
        nonce_replay: false,
        max_window: 300,
        verify_mode: 'spoof-deny',
        sig_policy: 'strict',
      }
      if (method === 'PUT') {
        state.aiPolicyBySite[siteId] = { ...cur, ...body }
      }
      const cfg = state.aiPolicyBySite[siteId] || cur
      const rendered = cfg.enabled
        ? `# BEGIN LLStack AIPolicy\nAIPolicy search=${cfg.search_action} ai-train=${cfg.ai_train_action} ai-input=${cfg.ai_input_action}\nAIPolicySignal ${cfg.signal_header ? 'On' : 'Off'}\nAIPolicyVerify ${cfg.verify_mode}\nVerifiedBotSigPolicy ${cfg.sig_policy}\n# END LLStack AIPolicy`
        : ''
      return jsonResp({ config: cfg, rendered_block: rendered })
    }
    if (sub === '/litehttpd/modsec-bridge') {
      state.modsecBridgeBySite = state.modsecBridgeBySite || {}
      if (method === 'PUT') {
        state.modsecBridgeBySite[siteId] = { mode: body.mode || 'inherit' }
      }
      const bridge = state.modsecBridgeBySite[siteId] || { mode: 'inherit' }
      return jsonResp({ bridge, native: { module_installed: true, module_path: '/usr/local/lsws/modules/mod_security.so', crs_installed: true, crs_path: '/etc/litehttpd/crs', module_configured: true } })
    }
    if (sub === '/litehttpd/policy/verify' && method === 'POST') {
      return jsonResp({ ok: true, signed: true, verified: true, exit_code: 0, key_version: 'v3' })
    }
    if (sub.startsWith('/litehttpd/policy/') && method === 'POST') {
      return jsonResp({ ok: true, signed: true, verified: true, exit_code: 0, key_version: 'v3' })
    }

    // WordPress Toolkit
    if (sub === '/wordpress/install' && method === 'POST') {
      if (!state.wpInstances.some((i) => i.site_id === siteId)) {
        state.wpInstances.push({ site_id: siteId, domain: site.name, wp_version: '6.8.1', redis_cache_configured: true })
      }
      return jsonResp({ ok: true, wp_version: '6.8.1', admin_url: `https://${site.name}/wp-admin/`, username: body.admin_user || 'admin' })
    }
    if (sub === '/wordpress/scan' && method === 'POST') return jsonResp(state.wpScan)
    if (sub === '/wordpress/security-scan' && method === 'POST') {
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
    if ((sub === '/wordpress/harden' || sub === '/wordpress/redis-cache' || sub === '/wordpress/plugins') && method === 'POST') {
      return jsonResp({ ok: true })
    }
    if (sub === '/wordpress/auto-update') {
      return jsonResp({ core: 'minor', plugins: true, themes: true, smart_update_check: true, ...body })
    }
    if (sub === '/wordpress/options') {
      return jsonResp({ blogname: 'Acme Commerce Demo', siteurl: `https://${site.name}`, blog_public: '1', ...body })
    }
    if (sub.startsWith('/wordpress/plugins/') && method === 'PATCH') {
      const slug = decodeURIComponent(sub.slice('/wordpress/plugins/'.length))
      const pl = state.wpScan.plugins.find((p) => p.slug === slug)
      if (pl) pl.status = body.action === 'deactivate' ? 'inactive' : 'active'
      return jsonResp({ ok: true })
    }
    if (sub.startsWith('/wordpress/themes/') && method === 'PATCH') {
      return jsonResp({ ok: true })
    }

    // Backups & Rehearsals (exact Backups.vue contract)
    if (sub === '/backups' && method === 'GET') return jsonResp(state.backups[siteId] || [])
    if (sub === '/backups/rehearsals' && method === 'GET') return jsonResp({ rehearsals: state.rehearsals[siteId] || [] })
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
    if (sub.match(/^\/backups\/\d+\/restore$/) && method === 'POST') {
      return jsonResp({ ok: true, files_restored: true, dbs_restored: [`${siteId}_wp`], duration_ms: 1420 })
    }
    if (sub === '/backup-schedule') {
      state.backupScheduleBySite[siteId] = state.backupScheduleBySite[siteId] || { enabled: '1', time: '04:00', frequency: 'daily', kind: 'full' }
      if (method === 'POST' || method === 'PUT') {
        state.backupScheduleBySite[siteId] = { ...state.backupScheduleBySite[siteId], ...body }
      }
      return jsonResp(state.backupScheduleBySite[siteId])
    }

    // Terminal Ticket (returns clear Sandbox explanation so WebSocket never dials undefined)
    if (sub === '/terminal/ticket' && method === 'POST') {
      return jsonResp({ error: 'Interactive PTY shell is disabled in static browser-only Demo mode.' }, 400)
    }

    // Git / Node.js / Staging / CDN / Cloudflare per-site
    if (sub === '/git') return jsonResp({ configured: true, repo_url: 'https://github.com/acme-demo/shop-theme.git', branch: 'main', auto_deploy: true, webhook_url: `https://panel.acme-demo.test/api/v1/webhooks/git/${siteId}` })
    if (sub === '/git/history') return jsonResp([{ id: 1, commit: 'a8f41c2', branch: 'main', status: 'success', duration_ms: 4210, created_at: nowIso(-180) }])
    if (sub === '/git/deploy' && method === 'POST') return jsonResp({ ok: true, commit: 'a8f41c2' })
    if (sub === '/nodejs') return jsonResp([{ id: 'web-next', name: 'Next.js Storefront', entry: 'server.js', port: 3101, node_version: '22.14.0', status: 'running', memory_mb: 128 }])
    if (sub.startsWith('/nodejs/') && (method === 'POST' || method === 'DELETE')) return jsonResp({ ok: true })
    if (sub === '/staging') return jsonResp([{ id: 'stg-1', domain: 'staging.acme-demo.test', created_at: nowIso(-360), status: 'ready' }])
    if (sub.startsWith('/staging') && (method === 'POST' || method === 'DELETE')) return jsonResp({ ok: true })
    if (sub === '/cdn/stats') return jsonResp({ hit_ratio: 94.8, total_requests: 128400, cache_hits: 121723, origin_saved_gb: 48.2 })
    if (sub === '/cdn/rules') return jsonResp([{ id: 1, pattern: '/wp-admin/*', action: 'bypass' }, { id: 2, pattern: '/assets/*', action: 'cache_30d' }])
    if ((sub === '/cdn/purge' || sub === '/cdn/cf-purge') && method === 'POST') return jsonResp({ purged: 24 })
    if (sub === '/cloudflare') {
      if (method === 'POST' || method === 'PUT') {
        state.cloudflareBySite[siteId] = { connected: Boolean(body.zone_id), zone_id: body.zone_id || '', domain: site.name }
      }
      return jsonResp(state.cloudflareBySite[siteId] || { connected: false, zone_id: '', domain: site.name })
    }
    if (sub === '/cloudflare/dns' || sub === '/cloudflare/firewall') return jsonResp([])
    if (sub === '/cloudflare/settings') return jsonResp({ ssl: 'full', always_use_https: 'on', min_tls_version: '1.2' })
    if (sub === '/cloudflare/analytics') return jsonResp({ requests: 0, bandwidth: 0, threats: 0 })

    return jsonResp({ error: `demo endpoint not implemented: ${method} /sites/${siteId}${sub}` }, 404)
  }

  // Global Admin endpoints
  if (rawPath === '/databases/engines' && method === 'GET') {
    return jsonResp([
      { id: 'mariadb', name: 'MariaDB', installed: true, reachable: true, recommended_version: '12.3 LTS' },
      { id: 'postgresql', name: 'PostgreSQL', installed: true, reachable: true, recommended_version: '19' },
      { id: 'mysql', name: 'MySQL', installed: false, reachable: false, recommended_version: '8.4 LTS' },
      { id: 'percona', name: 'Percona Server', installed: false, reachable: false, recommended_version: '8.4' },
    ])
  }

  if (rawPath === '/wordpress/instances' && method === 'GET') return jsonResp(state.wpInstances)
  if (rawPath === '/wordpress/vulnerabilities/status' || rawPath === '/wordpress/vulnerabilities/sync') {
    return jsonResp({ source: 'Wordfence Intelligence v2', count: 21840, last_updated: nowIso(-60) })
  }

  if (rawPath === '/backups/signing-key' && method === 'GET') return jsonResp(state.signingKey)
  if (rawPath === '/backups/signing-key/rotate' && method === 'POST') {
    const nextNum = state.signingKey.keys.length + 2
    state.signingKey.keys.forEach((k) => { k.active = false })
    state.signingKey.active_version = `v${nextNum}`
    state.signingKey.keys.unshift({ version: `v${nextNum}`, fingerprint: `ed25519:${Math.random().toString(16).slice(2, 6)}:demo:91ab`, active: true, created_at: nowIso() })
    return jsonResp(state.signingKey)
  }
  if (rawPath === '/backups/s3/test' && method === 'POST') return jsonResp({ ok: true, latency_ms: 42 })

  if (rawPath === '/mcp/status' && method === 'GET') return jsonResp(state.mcp)
  if (rawPath === '/mcp/config' && method === 'PUT') {
    state.mcp.enabled = Boolean(body.enabled)
    state.mcp.allow_write = Boolean(body.allow_write)
    return jsonResp(state.mcp)
  }
  if (rawPath === '/mcp/proposals' && method === 'GET') return jsonResp(state.mcpProposals)

  if (rawPath === '/advisor' && method === 'GET') return jsonResp(state.advisor)
  if (rawPath === '/advisor/fix' && method === 'POST') return jsonResp({ ok: true })

  if (rawPath === '/server/metrics' && method === 'GET') {
    return jsonResp({ cpu_percent: 6.4, ram_used_mb: 1454, ram_total_mb: 4096, ram_percent: 35.5, disk_used_gb: 18.6, disk_total_gb: 80.0, disk_percent: 23.3, uptime_sec: 1249200 })
  }
  if (rawPath === '/server/services' && method === 'GET') return jsonResp(state.services)
  if (rawPath === '/server/action' && method === 'POST') return jsonResp({ ok: true })
  if (rawPath === '/server/firewall') {
    if (method === 'POST') {
      state.firewallRules.push({ port: Number(body.port), proto: body.proto || 'tcp', comment: body.comment || 'custom' })
    } else if (method === 'DELETE') {
      state.firewallRules = state.firewallRules.filter((r) => r.port !== Number(body.port))
    }
    return jsonResp({ rules: state.firewallRules })
  }
  if ((rawPath === '/server/ssh-port' || rawPath === '/server/panel-port') && method === 'POST') {
    return jsonResp({ ok: true })
  }
  if (rawPath === '/upgrade/status' && method === 'GET') return jsonResp({ current_version: '2.0.0', channel: 'stable', selinux_policy_version: '2.0.0-1.el10', last_checked_at: nowIso(-30) })
  if (rawPath === '/upgrade/check') return jsonResp({ current_version: '2.0.0', latest_version: '2.0.0', up_to_date: true })

  if (rawPath === '/audit/verify' && method === 'GET') {
    return jsonResp({
      valid: true,
      total_entries: 1248,
      chained_entries: 1248,
      head_hash: '9f2a4c7d8e1b0a3f5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f81e2',
      broken_at_id: 0,
      detail: '',
    })
  }
  if (rawPath === '/audit/checkpoint' && method === 'POST') {
    const nextId = (state.auditCheckpoints[0]?.id || 18) + 1
    const cp = {
      id: nextId,
      anchor_id: 1248,
      chain_head: '9f2a4c7d8e1b0a3f5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f81e2',
      chained_entries: 1248,
      total_entries: 1248,
      key_version: 'v3',
      destination: body.destination || 'local',
      status: body.destination && body.destination !== 'local' ? 'pushed' : 'local_only',
      created_at: nowIso(),
    }
    state.auditCheckpoints.unshift(cp)
    return jsonResp({ ok: true, id: nextId, checkpoint: cp })
  }
  if (rawPath === '/audit/logs' && method === 'GET') {
    return jsonResp([
      { id: 1248, timestamp: nowIso(-12), user: 'admin', action: 'backup.rehearse', target: 'shop', entry_hash: 'a1b2c3d4e5f678901234567890abcdef', result: 'ok' },
      { id: 1247, timestamp: nowIso(-48), user: 'mcp:claude-code', action: 'site.php.switch', target: 'api', entry_hash: 'b2c3d4e5f678901234567890abcdef12', result: 'ok' },
      { id: 1246, timestamp: nowIso(-115), user: 'admin', action: 'litehttpd.policy.sign', target: 'shop', entry_hash: 'c3d4e5f678901234567890abcdef1234', result: 'ok' },
      { id: 1245, timestamp: nowIso(-140), user: 'admin', action: 'auth.login', target: 'altcha_pow_tier0', entry_hash: 'd4e5f678901234567890abcdef123456', result: 'ok' },
    ])
  }
  if (rawPath === '/audit/checkpoints' && method === 'GET') {
    return jsonResp({ checkpoints: state.auditCheckpoints })
  }
  if (rawPath === '/jobs' && method === 'GET') {
    return jsonResp([
      { id: 'job_914', kind: 'backup.rehearse.l2', target: 'shop', status: 'succeeded', started_at: nowIso(-12), updated_at: nowIso(-12), created_at: nowIso(-12), error: '' },
      { id: 'job_913', kind: 'litehttpd.audit', target: 'shop', status: 'succeeded', started_at: nowIso(-45), updated_at: nowIso(-45), created_at: nowIso(-45), error: '' },
      { id: 'job_912', kind: 'ssl.renew.check', target: 'api', status: 'succeeded', started_at: nowIso(-240), updated_at: nowIso(-240), created_at: nowIso(-240), error: '' },
    ])
  }

  // Drift (exact Drift.vue contract: GET /drift returns array, POST /drift/scan returns { found })
  if (rawPath === '/drift' && method === 'GET') return jsonResp(state.driftEvents)
  if (rawPath === '/drift/scan' && method === 'POST') return jsonResp({ found: state.driftEvents.length })
  if (rawPath === '/drift/repair' && method === 'POST') {
    state.driftEvents = state.driftEvents.filter((e) => e.site_id !== body.site_id)
    return jsonResp({ ok: true })
  }
  if (rawPath === '/drift/auto-repair' && method === 'POST') {
    state.driftAutoRepair = Boolean(body.enabled)
    return jsonResp({ ok: true, enabled: state.driftAutoRepair })
  }

  if (rawPath === '/plans') {
    if (method === 'POST') {
      const p = { id: Date.now(), ...body }
      state.plans.push(p)
      return jsonResp(p, 201)
    }
    if (method === 'GET') return jsonResp(state.plans)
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
    if (method === 'GET') return jsonResp(state.users)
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
      return jsonResp(u)
    }
    return jsonResp({ error: 'user not found' }, 404)
  }

  // Optimizer (exact Optimizer.vue contract: { profile, recommendations }, { snapshots }, { target_path })
  if (rawPath === '/optimizer/recommend' && method === 'GET') {
    const tier = urlObj.searchParams.get('tier') || '2c4g'
    return jsonResp({
      profile: { cpu_cores: 4, ram_mb: 4096, recommended_tier: '2c4g', selected_tier: tier === 'auto' ? '2c4g' : tier },
      recommendations: [
        { service: 'litehttpd', tier: tier === 'auto' ? '2c4g' : tier, target_path: '/usr/local/lsws/conf/httpd_config.conf', params: { maxConnections: 4000, lsphpMaxConns: 35 } },
        { service: 'mariadb', tier: tier === 'auto' ? '2c4g' : tier, target_path: '/etc/my.cnf.d/llstack.cnf', params: { innodb_buffer_pool_size: '1024M', max_connections: 150 } },
        { service: 'php', tier: tier === 'auto' ? '2c4g' : tier, target_path: '/etc/opt/remi/php84/php.d/99-llstack.ini', params: { 'opcache.memory_consumption': 192, 'opcache.jit': 'tracing' } },
        { service: 'valkey', tier: tier === 'auto' ? '2c4g' : tier, target_path: '/etc/valkey/llstack.conf', params: { maxmemory: '256mb', maxmemory_policy: 'allkeys-lru' } },
      ],
    })
  }
  if (rawPath === '/optimizer/snapshots' && method === 'GET') return jsonResp({ snapshots: state.optimizerSnapshots })
  if (rawPath === '/optimizer/apply' && method === 'POST') {
    const snap = { id: `snap_${Date.now()}`, service: body.service || 'litehttpd', tier: body.tier || '2c4g', created_at: nowIso() }
    state.optimizerSnapshots.unshift(snap)
    return jsonResp({ ok: true, target_path: `/etc/llstack/tuned-${snap.service}.conf`, snapshot_id: snap.id })
  }

  // M5 Feature Flags & Terminal (exact Terminal.vue + LiteHttpdAdvancedSecurity.vue contract)
  if (rawPath === '/features/m5') {
    if (method === 'PUT') {
      if (body.litehttpd_advanced !== undefined) state.m5Flags.litehttpd_advanced = Boolean(body.litehttpd_advanced)
      if (body.web_terminal !== undefined) state.m5Flags.web_terminal = Boolean(body.web_terminal)
      if (body.web_terminal_private_network !== undefined) state.m5Flags.web_terminal_private_network = Boolean(body.web_terminal_private_network)
    }
    return jsonResp({
      ...state.m5Flags,
      web_terminal_active_sessions: 0,
      experimental_badges: {
        modsec_native_crs: 'experimental',
        litehttpd_advanced: 'opt-in',
        web_terminal: 'opt-in-default-off',
      },
    })
  }
  if (rawPath === '/terminal/sessions' && method === 'GET') return jsonResp({ sessions: [] })

  // Alerts
  if (rawPath === '/alerts/channels') {
    if (method === 'POST') {
      const ch = { id: Date.now(), name: body.name || 'Webhook', kind: body.kind || 'webhook', enabled: true, config: body.config || {} }
      state.alertsChannels.push(ch)
      return jsonResp(ch, 201)
    }
    if (method === 'GET') return jsonResp(state.alertsChannels)
  }
  if (rawPath.match(/^\/alerts\/channels\/\d+\/test$/) && method === 'POST') return jsonResp({ ok: true })
  if (rawPath.match(/^\/alerts\/channels\/\d+$/) && method === 'DELETE') {
    const id = Number(rawPath.split('/').pop())
    state.alertsChannels = state.alertsChannels.filter((c) => c.id !== id)
    return jsonResp({ ok: true })
  }
  if (rawPath === '/alerts/deliveries' && method === 'GET') return jsonResp(state.alertsDeliveries)
  if (rawPath === '/alerts/mail-dns' && method === 'GET') {
    return jsonResp({ spf: 'v=spf1 mx ~all', dkim_present: true, dmarc: 'v=DMARC1; p=quarantine;' })
  }

  if (rawPath === '/cloudflare/account') {
    if (method === 'POST') {
      state.cloudflareAccount = body.disconnect ? { email: '', api_token: '', connected: false } : { email: body.email || '', api_token: body.api_token || '', connected: Boolean(body.api_token) }
    }
    return jsonResp(state.cloudflareAccount)
  }
  if (rawPath === '/cloudflare/verify' && method === 'POST') return jsonResp({ ok: true, status: 'active' })
  if (rawPath === '/cloudflare/zones' && method === 'GET') return jsonResp([])

  // Panel Domain (exact Settings.vue contract: { config, emergency_loopback })
  if (rawPath === '/panel-domain') {
    if (method === 'PUT') {
      state.panelDomain = { ...state.panelDomain, ...body, status: body.domain ? 'active' : 'unbound' }
    } else if (method === 'DELETE') {
      state.panelDomain = { domain: '', https_enabled: false, hsts_enabled: false, acme_email: '', status: 'unbound' }
    }
    return jsonResp({ config: state.panelDomain, emergency_loopback: 'http://127.0.0.1:8080' })
  }
  if (rawPath === '/panel-domain/precheck' && method === 'POST') {
    return jsonResp({ ok: true, resolved: true, ips: ['203.0.113.42'], domain: body.domain || state.panelDomain.domain })
  }

  if (rawPath === '/settings' || rawPath === '/settings/s3') {
    if (method === 'PUT' || method === 'POST') state.settings = { ...state.settings, ...body }
    return jsonResp(state.settings)
  }
  if (rawPath === '/ssl/acme-account/rotate' && method === 'POST') return jsonResp({ ok: true })
  if (rawPath === '/litehttpd/capabilities') {
    return jsonResp({
      ols_version: 'LiteHTTPD 3.4.1 (OpenLiteSpeed 1.8.4)',
      cli_version: '3.4.1',
      worker_identity: {
        master_user: 'nobody',
        worker_user: 'lswrkr',
        worker_group: 'nogroup',
        worker_vault: false,
      },
      shm_status: 'ok',
      shm_feature_flags: 31,
      shm_features: ['cl6', 'cl7', 'cl8', 'cl9', 'cl10'],
      zstd_configured: true,
      pqc_symbol_present: true,
      rtreport_available: true,
      rtreport_status: 'ok',
      litehttpd_admin_conflict: 'none',
      features: {
        cl6: true,
        cl7: true,
        cl8: true,
        cl9: true,
        cl10: true,
        policy_epoch_bump: true,
        worker_vault: false,
        ols_audit: true,
        explain_auth_file: true,
        explain_headers: true,
        explain_bot_bundle: true,
        firewalld_whitelist: true,
        edge_jwt_key_sync: true,
        global_mod_config: true,
      },
    })
  }
  if (rawPath === '/litehttpd/ols-audit' && method === 'POST') {
    return jsonResp({
      ols_config: '/usr/local/lsws/conf/httpd_config.conf',
      wp_sites: body.wp_site_ids || [],
      exit_code: 2,
      report: {
        findings: [
          {
            rule_id: 'LHT-OLS-002',
            severity: 'warn',
            file: '/usr/local/lsws/conf/httpd_config.conf',
            line: 48,
            message: 'HTAccessStatCacheTTL is not explicitly set; default 500ms applies.',
            remediation: 'Set HTAccessStatCacheTTL 1000 in Global Module Config for busy multi-tenant hosts.',
          },
          {
            rule_id: 'LHT-OLS-005',
            severity: 'info',
            file: '/usr/local/lsws/conf/httpd_config.conf',
            line: 112,
            message: 'ModSecurity 3.0.18 default SecResponseBodyLimit is 512 KiB with Reject action.',
            remediation: 'Review large JSON/HTML endpoints and tune SecResponseBodyLimit natively if needed.',
          },
          {
            rule_id: 'LHT-WP-001',
            severity: 'ok',
            file: '/home/shop/public_html/.htaccess',
            line: 1,
            message: 'WordPress dynamic protection preset (wp-dynamic) exempts wp-cron.php and WooCommerce webhooks.',
            remediation: 'No action required.',
          },
        ],
      },
    })
  }
  if (rawPath === '/litehttpd/global-config') {
    if (!state.globalModConfig) {
      state.globalModConfig = {
        sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
        config: {
          enabled: '1',
          stat_cache_ttl_ms: '1000',
          policy_sign_mode: 'verify',
          bot_challenge: 'on',
          bot_challenge_mode: 'on-demand',
          bot_challenge_provider: 'altcha',
          bot_challenge_difficulty: '16',
          bot_challenge_ttl: '3600',
          bot_challenge_preset: 'wp-dynamic',
          altcha: 'on',
          altcha_max_number: '100000',
          ai_policy: 'search=allow ai-train=deny ai-input=allow',
          ai_policy_signal: 'on',
          verified_bot: 'on',
          verified_bot_sig_policy: 'strict',
        },
      }
    }
    if (method === 'PUT') {
      if (body.expected_sha256 !== state.globalModConfig.sha256) {
        return jsonResp({ error: 'conflict detected (sha256 mismatch)' }, 409)
      }
      const directiveToField = {
        HTAccessStatCacheTTL: 'stat_cache_ttl_ms',
        HTACCESS_STAT_CACHE_TTL_MS: 'stat_cache_ttl_ms',
        PolicySignMode: 'policy_sign_mode',
        LITEHTTPD_POLICY_SIGNING: 'policy_sign_mode',
        BotChallenge: 'bot_challenge',
        BotChallengeMode: 'bot_challenge_mode',
        BotChallengeProvider: 'bot_challenge_provider',
        BotChallengeDifficulty: 'bot_challenge_difficulty',
        BotChallengeTTL: 'bot_challenge_ttl',
        BotChallengeAction: 'bot_challenge_action',
        BotChallengeEscalate: 'bot_challenge_escalate',
        BotChallengePreset: 'bot_challenge_preset',
        ALTCHA: 'altcha',
        ALTCHAMaxNumber: 'altcha_max_number',
        ALTCHAInvisible: 'altcha_invisible',
        RateLimit: 'rate_limit',
        BruteForceProtection: 'brute_force_protection',
        BruteForceAllowedAttempts: 'brute_force_allowed_attempts',
        BruteForceWindow: 'brute_force_window',
        BruteForceAction: 'brute_force_action',
        AIPolicy: 'ai_policy',
        AIPolicySignal: 'ai_policy_signal',
        AIPolicyVerify: 'ai_policy_verify',
        VerifiedBot: 'verified_bot',
        VerifiedBotSigPolicy: 'verified_bot_sig_policy',
      }
      const nextCfg = { ...state.globalModConfig.config, ...(body.config || {}) }
      if (Array.isArray(body.config?.clear_keys)) {
        for (const k of body.config.clear_keys) {
          delete nextCfg[k]
          const field = directiveToField[k]
          if (field) delete nextCfg[field]
        }
      }
      delete nextCfg.clear_keys
      const prevSha = state.globalModConfig.sha256
      const newSha = sha256Hex(JSON.stringify(nextCfg) + Date.now())
      state.globalModConfig = { sha256: newSha, config: nextCfg }
      return jsonResp({
        path: '/usr/local/lsws/conf/httpd_config.conf',
        sha256: newSha,
        prev_sha: prevSha,
        reloaded: body.reload !== false,
        config: nextCfg,
        litehttpd_admin_conflict: 'none',
      })
    }
    return jsonResp({
      path: '/usr/local/lsws/conf/httpd_config.conf',
      sha256: state.globalModConfig.sha256,
      config: state.globalModConfig.config,
      litehttpd_admin_conflict: 'none',
    })
  }
  if (rawPath === '/litehttpd/telemetry') {
    return jsonResp({
      rtreport_available: true,
      rtreport_status: 'ok',
      rtreport: {
        available: true,
        status: 'ok',
        worker_files: 2,
        version: 'LiteHTTPD 3.4.1',
        uptime: '14d 06:42:18',
        bps_in: 412800,
        bps_out: 3145728,
        ssl_bps_in: 398100,
        ssl_bps_out: 3080192,
        max_conn: 4000,
        max_ssl_conn: 4000,
        plain_conn: 14,
        idle_conn: 120,
        ssl_conn: 186,
        global_req_rate: {
          req_processing: 18,
          req_per_sec: 342.6,
          tot_reqs: 18429104,
          pub_cache_hits_per_sec: 268.4,
          total_pub_cache_hits: 14210099,
          private_cache_hits_per_sec: 24.1,
          total_private_cache_hits: 1120400,
        },
        ext_apps: [
          { type: 'LSAPI', vhost: 'shop.acme-demo.test', name: 'lsphp85-shop', pool_size: 8, emax_conn: 20, inuse_conn: 6, idle_conn: 2, waitq_depth: 2, req_per_sec: 48.2, tot_reqs: 912340 },
          { type: 'PROXY', vhost: 'api.acme-demo.test', name: 'ai_chat_lb', pool_size: 4, emax_conn: 16, inuse_conn: 2, idle_conn: 2, waitq_depth: 0, req_per_sec: 19.5, tot_reqs: 241800 },
        ],
      },
      shm_available: true,
      shm_status: 'ok',
      shm: {
        available: true,
        has_cl9: true,
        policy_epoch: 17,
        dir_plan_hits_total: 4819203,
        stat_cache_hits_total: 9231400,
        stat_cache_neg_hits_total: 41205,
        has_cl10: true,
        edge_auth_pass_total: 612480,
        edge_auth_deny_total: 1842,
        edge_auth_ratelimit_total: 94,
      },
    })
  }
  if (rawPath === '/litehttpd/confconv/preview' && method === 'POST') {
    return jsonResp({ passed: true, tool: 'litehttpd-confconv', listeners_conf: '# listeners preview\n', vhosts_conf: '# vhosts preview\n', vhosts: [] })
  }
  if (rawPath.startsWith('/litehttpd/policy/status')) {
    return jsonResp({ cli_available: true, cli_path: '/usr/bin/litehttpd-policy', priv_key_exists: true, priv_key_mode: '0600', active_kids: ['prod-2026'] })
  }
  if (rawPath.startsWith('/litehttpd/policy/') && method === 'POST') return jsonResp({ ok: true })
  if (rawPath === '/litehttpd/firewalld/status') {
    const src = urlObj.searchParams.get('source') || ''
    return jsonResp({
      state: 'ok',
      available: true,
      status: { running: true, filter_source: src || 'all', active_bans: 2, sources: ['manual', 'bot-challenge', 'brute-force', 'rate-limit', 'ai-policy', 'waf', 'worker'] },
    })
  }
  if (rawPath === '/litehttpd/firewalld/metrics') {
    return jsonResp({ state: 'ok', available: true, metrics: { active_bans: 2, total_blocked_24h: 142, whitelist_hits_24h: 3910 } })
  }
  if (rawPath === '/litehttpd/firewalld/whitelist') {
    state.fwWhitelistDynamic = state.fwWhitelistDynamic || [{ target: '10.8.0.0/24', note: 'WireGuard VPN' }]
    return jsonResp({
      state: 'ok',
      available: true,
      whitelist: {
        static: ['192.168.0.0/16', '203.0.113.10'],
        dynamic: state.fwWhitelistDynamic,
      },
    })
  }
  if (rawPath === '/litehttpd/firewalld/allow' && method === 'POST') {
    state.fwWhitelistDynamic = state.fwWhitelistDynamic || [{ target: '10.8.0.0/24', note: 'WireGuard VPN' }]
    if (!state.fwWhitelistDynamic.some((e) => e.target === body.target)) {
      state.fwWhitelistDynamic.push({ target: body.target, note: body.note || '' })
    }
    return jsonResp({ ok: true })
  }
  if (rawPath === '/litehttpd/firewalld/unallow' && method === 'POST') {
    state.fwWhitelistDynamic = (state.fwWhitelistDynamic || []).filter((e) => e.target !== body.target)
    return jsonResp({ ok: true })
  }
  if (rawPath.startsWith('/litehttpd/firewalld/') && method === 'POST') return jsonResp({ ok: true })
  if (rawPath === '/litehttpd/modsec/native') return jsonResp({ module_installed: true, module_path: '/usr/local/lsws/modules/mod_security.so', crs_installed: true, crs_path: '/etc/litehttpd/crs', module_configured: true, version: '3.0.18', owasp_crs: '4.11.0' })
  if (rawPath === '/litehttpd/verified-bots') return jsonResp({ valid: true, bots_count: 18, cidrs_count: 64, active_keys_count: 6, mode: 'strict', updated_at: nowIso(-720) })
  if (rawPath === '/litehttpd/verified-bots/update' && method === 'POST') return jsonResp({ valid: true, bots_count: 18, cidrs_count: 64, active_keys_count: 6, mode: 'strict' })

  return jsonResp({ error: `demo endpoint not implemented: ${method} ${rawPath}` }, 404)
}
