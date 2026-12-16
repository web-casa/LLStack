# LLStack Panel v2.0 Documentation

Official Astro + Starlight documentation site for **LLStack Panel v2.0** (Go 1.27 + Vue 3 + Vite 8 + LiteHTTPD on EL9/EL10).

## Local Development

```bash
cd docs
npm install
npm run dev       # http://localhost:4321
npm run build     # build static site to ./dist/
```

## Key Technical Specs Documented

- **Runtime**: Single-binary Go 1.27 daemon (`llstack`) + privilege-separated Unix-socket helper (`llstack-priv`, `os.Root` + `setuid www-<site>`) + embedded Vue 3 / Vite 8 SPA.
- **Target OS**: Enterprise Linux 9 & 10 (Rocky Linux, AlmaLinux, RHEL, CentOS Stream) with SELinux Enforcing (`llstack.te` policy) and `firewalld`.
- **Web Server**: LiteHTTPD (`openlitespeed-litehttpd`) with native `.htaccess` audit/explain/policy-sign, 5D BotChallenge, and LSCache.
- **Auth & Security**: HttpOnly cookie sessions + constant-time CSRF (`X-CSRF-Token`), Argon2id passwords, TOTP 2FA, Personal Access Tokens (PAT), hash-chained signed audit logs, and standalone pure-Go SFTP (`:2222`).
- **Backups**: XChaCha20-Poly1305 AEAD encrypted + Ed25519 signed backups with sandbox restore rehearsal (RPO/RTO) and verified live restore.
