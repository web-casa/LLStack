# Site Lifecycle & Hosting Operations

## Creating and Configuring a Site
1. Call `list_sites` to inspect existing sites and check domain availability.
2. Call `create_site` -> review `summary` -> call `confirm_action`.
3. For Laravel/Symfony apps, call `update_site_hosting` with `doc_root_rel: "public"` -> confirm.
4. Call `ssl_dns_precheck` before issuing ACME certificates to ensure DNS resolves cleanly.

## Safe Maintenance Windows
- Use `update_site_hosting` with `maintenance_mode: true` — LLStack automatically exempts `/.well-known/acme-challenge/` so TLS renewals keep working during maintenance.
- After maintenance, call `purge_lscache` if content changed, then set `maintenance_mode: false`.
