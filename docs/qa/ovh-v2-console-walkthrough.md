# LLStack Panel v2 — OVH-PVE 多机真实性测试、全量 34 路由控制台走查与双语配图验收报告

- **测试基线**：`v2` 分支（初始 CI 构建基线 `f590520` / GitHub Actions Run `49905150383`，经走查与逐图审计修复 15 项真实缺陷及排版体验优化后双机热部署与全仓库回归复验通过）
- **目标版本**：`LLStack 2.0.0-alpha.0` + `LiteHTTPD (LiteSpeed/1.9.5 Open)` + `litehttpd-audit 2.12.2`
- **测试基础设施**：OVH 裸金属 Proxmox VE 9.3.1（`ns5020718`，`zfs-data` 池，仅操作白名单 VMID `601–603` 及只读模板 `690–691`，零触碰存量生产 VM/CT）
- **安全红线**：全程 **SELinux `Enforcing`**、零放宽 SSRF/RBAC/沙箱边界、所有测试机最终 `ausearch --input-logs -m avc` 均为 **`0` 条拒绝**
- **本地证据归档**：`~/.cache/qa-verify/llstack-ovh-20261217/`（`0700`，含 JUnit XML、JSON 走查明细、2× 原始 PNG 与双语并排审查页 `gallery.html`）

---

## 一、诚实覆盖率总览（严守 QA-Verify 判定口径）

| 评估维度 | 计划项 | 已执行 | 通过 (`PASS`) | 失败 (`FAIL`) | 外部阻塞 (`BLOCKED`) | 覆盖率 / 通过率 |
|---|---:|---:|---:|---:|---:|---|
| 控制台路由（34 具体 + 1 通配） | 35 | 35 | **35** | 0 | 0 | **100% 执行 / 100% 通过**（EN + ZH + zh-TW） |
| 控制台深度交互与 RBAC 边界 | 18 | 18 | **18** | 0 | 0 | **100% 执行 / 100% 通过** |
| 复杂 10 插件 WordPress 电商全栈（VM 601） | 12 | 12 | **12** | 0 | 0 | **100% 执行 / 100% 通过** |
| 异机 L3 灾备 + v1 迁移 + Pebble ACME + Chaos（VM 603） | 6 | 6 | **6** | 0 | 0 | **100% 执行 / 100% 通过** |
| Rocky Linux 9.9 EL9 矩阵 + M5 安全 + 30 项 `.htaccess` 差分（VM 602） | 26 | 26 | **26** | 0 | 0 | **100% 执行 / 100% 通过** |
| 外部公网联动项（公网 Alert Webhook/SMTP、Cloudflare 真实 Zone API、公网 Let's Encrypt DNS） | 3 | 0 | 0 | 0 | **3** | 诚实标记 `BLOCKED`（内网 SSRF 拦截与本地 Mailpit/Pebble 均已实测 `PASS`） |
| 双语文档高清 WebP 配图（`zh` + `en`） | 45 组 (90 张) | 45 组 | **45 组** | 0 | 0 | **90/90 通过**（总计 `5.30 MiB`，单张最大 `99.1 KiB`，28 篇文档已嵌入并构建通过） |

---

## 二、OVH-PVE 多机拓扑与收尾资源状态

采用分波次（Wave 1 → Wave 2）编排与动态内存准入检查（`MemAvailable >= req*1.25 + 6144 MiB`），全程宿主机可用内存均保持在 `44 GiB+`：

| VMID | 名称 | 操作系统 / 内核 | 规格 | 内网 IP | 核心角色与实测结论 | 最终状态（按策略 `4A`） |
|---:|---|---|---|---|---|---|
| **690** | `llstack-tmpl-alma10` | AlmaLinux 10.3 GenericCloud | 模板 | — | EL10 只读 Cloud-Init 模板（ZFS） | 保留（Template） |
| **691** | `llstack-tmpl-rocky9` | Rocky Linux 9.9 GenericCloud | 模板 | — | EL9 只读 Cloud-Init 模板（ZFS） | 保留（Template） |
| **601** | `llstack-ovh-el10-wp` | AlmaLinux 10.3 (`Enforcing`) | 4C / 4 GiB / 30G | `10.20.0.161` | 复杂 10 插件 WordPress 电商站、PHP 8.5/PostgreSQL API、Node.js 22 站点、35 路由全量走查、45 组双语截图 | 已关机，保留 `@rpm-ok` 与 `@seeded-clean` 快照 |
| **603** | `llstack-ovh-dr-infra` | AlmaLinux 10.3 (`Enforcing`) | 2C / 3 GiB / 30G | `10.20.0.163` | VersityGW v1.12.0 TLS SigV4 S3 + Mailpit SMTP + 异机 L3 灾难恢复 + v1→v2 迁移 + Pebble ACME HTTPS + Chaos 故障注入 | 已关机，释放 3 GiB 内存 |
| **602** | `llstack-ovh-el9-matrix` | Rocky Linux 9.9 (`Enforcing`) | 2C / 3 GiB / 30G | `10.20.0.162` | EL9 RPM 生命周期、25 项系统/M5 安全验收 + 30 项 Apache 2.4 vs LiteHTTPD `.htaccess` 差分测试 | 已关机，释放 3 GiB 内存 |

---

## 三、复杂真实 WordPress 电商站点与跨机 L3 灾难恢复实测记录

### 1. 复杂 WordPress 电商载荷（`shop.acme-demo.test`，VM 601）

- **基础环境**：REMI PHP `8.4`（主测试）+ PHP `8.5.13`（兼容波切换验证通过后回切 8.4）、MariaDB `shop_wp`（自定义前缀 `acme_`）、每站点独立 Valkey/Redis Unix Socket（PhpRedis `6.3.0`，`Status: Connected`）、MultiPHP INI（`memory_limit=512M` / `max_input_vars=5000` / `upload_max_filesize=64M`）、OPcache Reset 实测通过。
- **核心与主题**：WordPress `7.2` 一键沙箱安装（2.1s），安装官方 **Astra**（激活）与 **Blocksy**（完成切换验证并切回 Astra）。
- **10 款 WordPress.org 官方插件**：
  1. `woocommerce 11.3.2`（启用 HPOS 高性能订单表，12 个真实商品、3 个分类、关闭 Coming Soon、实单 `#32` 金额 `$598.00`，备注标记 `OVH-L3-DR-ORDER-2026`）
  2. `elementor 4.4.3`（首页页面构建与 CSS 资产生成）
  3. `litespeed-cache 7.9.5`（命中每站点独立 `lscache/`、`X-LiteSpeed-Cache: hit`、面板 `cdn/purge` 实测清理 `163,477 bytes`）
  4. `redis-cache 3.1.1`（`object-cache.php` 桥接至隔离 Unix Socket）
  5. `wordpress-seo 29.1`（Yoast SEO，`/sitemap_index.xml` HTTP 200 有效 XML）
  6. `wpforms-lite 2.0.5.3`
  7. `wp-mail-smtp 4.11.0`（实测通过 VM 603 Mailpit `:1025` 成功投递真实 SMTP 邮件）
  8. `advanced-custom-fields 6.8.13.1`
  9. `regenerate-thumbnails 3.1.6`（3 张 1200×900 PNG 媒体各成功生成 7 张缩略图）
  10. `query-monitor 4.2.0`（验证后为清洁截图停用）
- **Playwright 四上下文真实浏览器验证（`phase2b-browser-wp.json`）**：
  - Guest A：首页 + 商品页命中 `X-LiteSpeed-Cache: hit` (`PASS`)
  - Shopper B：真实加购 `Edge Router X1 10GbE`、`/cart/` 与 `/checkout/` 返回未缓存 `bypass` 订单汇总 (`PASS`)
  - Guest C：独立隐身上下文访问 `/cart/` 为空购物车，证明**零 LSCache / Cookie 跨用户泄露** (`PASS`)
  - Admin D：登录 `/wp-admin/` 并确认 7+ 核心重量级插件均处于活跃状态 (`PASS`)
  - *诚实备注*：首轮 WP-CLI 生成的 `wp-content/uploads/elementor/css/post-*.css` 因 CLI 进程默认 `umask` 权限导致 `nobody` 读取出现 2 次 `403`，记录为真实运维注意事项（面板内 PHP 请求与文件管理器写入不受影响）。
- **PHP 8.5 兼容波 & `hardened` 安全档案**：在 9 插件启用状态下切换至 `PHP 8.5.13`，首页、商品页、Yoast Sitemap、WP REST 均返回 HTTP 200；启用 `hardened` 安全档案（收紧 `open_basedir` 移除 `/tmp`）商品页仍 HTTP 200，随后恢复 `balanced`。
- **同机多栈共存验证**：`api.acme-demo.test`（PHP 8.5 + PostgreSQL `api_analytics`）与 `app.acme-demo.test`（Node.js 22 独立端口 `29100`）均经 LiteHTTPD 代理返回真实 JSON HTTP 200；Staging 克隆站 `staging.acme-demo.test` 独立隔离并验证无法越权访问生产站 Valkey Socket。

### 2. 加密备份、L1/L2 演练与跨机 L3 灾难恢复（VM 601 → S3 → VM 603）

| 阶段 | 指标 / 验证项 | 实测结果 |
|---|---|---|
| 全量加密备份 + TLS S3 上传 | `shop-full-20261217T020659.487394269Z.apbk`（XChaCha20-Poly1305 + Ed25519 `v1`） | **`7.45 s`**，加密归档 **`205.8 MB`**（明文 29,770 文件 / 497.4 MB），上传至 VM 603 VersityGW v1.12.0（严格 TLS SigV4） |
| L1 完整性演练 (`L1_integrity`) | Ed25519 验签 + AEAD 解密 + TAR/SQL 流扫描 | **`PASS`**，`2,322 ms`（验证 29,770 文件 / 497.4 MB，RPO 349s） |
| L2 沙箱解压演练 (`L2_extract`) | `os.OpenRoot` 隔离解压校验 | **`PASS`**，`5,321 ms`（解压 29,770 文件 / 497.1 MB） |
| L3 负向安全校验（3 项 Fail-Closed） | 1 字节密文篡改 / 错误 32B Master Key / 错误 Ed25519 公钥 | **3/3 `PASS`**（`llstack-ctl dr-restore` 全部在写盘前严格拒收） |
| **L3 异机完整恢复 (`VM 601 → VM 603`)** | `llstack-ctl dr-restore` 恢复 29,774 文件（497.1 MB）+ MariaDB `shop_wp` | **`PASS`**，引擎耗时 **`9,650 ms`**（`verify=3,636ms` / `files=5,301ms` / `db=712ms`） |
| 异机业务复活验证（VM 603） | MariaDB HPOS 订单留存 + 独立 HTTP 访问 | 订单 `#32` (`wc-processing`, `$598.00`, `OVH-L3-DR-ORDER-2026`) 完整存活；`/` (140 KB)、`/product/edge-router-x1/` (162 KB)、`/sitemap_index.xml`、`/wp-json/wp/v2/posts` 全部 **HTTP 200**，双机 **0 AVC** |

---

## 四、全量 34+1 路由控制台走查明细（EN + ZH + zh-TW）

以下 35 项路由在修复所有发现 Bug 后，经 Playwright 自动化全量复检均达成：**0 JS `pageerror`、0 `console.error`、0 HTTP `5xx`、0 意外 `4xx`、0 横向溢出（`1440×900`）、0 未翻译 i18n 键、0 土耳其语残留**：

| # | 路由 | 组件 | 角色门禁 | 走查要点与子标签 | 最终判定 | 对应双语截图 ID |
|---:|---|---|---|---|---|---|
| 1 | `/login` | `Login.vue` | Public | 未登录访问 `/` 自动重定向、登录表单与语言切换 | `PASS` | `01-login` |
| 2 | `/` | `Dashboard.vue` | Auth | `/api/v1/health` 200 全绿、4 站点卡片、Fluent 工作台、KPI 栏、深浅主题 | `PASS` | `02-dashboard`, `02-dashboard-dark` |
| 3 | `/whm` | `WhmDirectory.vue` | Admin | WHM 宿主机运维目录 24 入口；非管理员 `sarah` 重定向 `/` 且导航隐藏 | `PASS` | `03-whm-directory` |
| 4 | `/sites` | `Sites.vue` | Auth | PHP 8.4/8.5 + Node.js 22 多站点列表与新建入口 | `PASS` | `04-sites` |
| 5 | `/files` | `FileManager.vue` | Auth | `os.Root` 目录浏览、PUT/GET/DELETE 读写、`../../etc` 403、`chmod 4755` 400 | `PASS` | `13-file-manager` |
| 6 | `/databases` | `Databases.vue` | Auth | MariaDB + PostgreSQL 引擎卡片、只读 `SELECT` 查出 HPOS 订单、`DROP TABLE` 400 拦截 | `PASS` | `14-databases` |
| 7 | `/ssl` | `SSL.vue` | Auth | 证书列表与强制 HTTPS；Pebble 本地 ACME HTTP-01 签发/续期在 VM 603 实测 `PASS` | `PASS` | `15-ssl` |
| 8 | `/sftp` | `SFTP.vue` | Auth | 独立纯 Go SFTP (`:2222`) 账号 `shop_deploy` 列表与 Chroot 边界 | `PASS` | `16-sftp` |
| 9 | `/cron` | `Cron.vue` | Auth | systemd timer 计划任务列表（已移除标题原始 Emoji） | `PASS` | `17-cron` |
| 10 | `/security` | `Security.vue` | Auth | `balanced`/`hardened` 站点安全档案切换与 SELinux Enforcing 状态 | `PASS` | `18-security-profiles` |
| 11 | `/litehttpd` | `LiteHttpd.vue` | Auth (3 管理员 Tab) | 全部 6 个 Tab（Audit/Explain/BotChallenge/Confconv/AdvancedSecurity/Integrity）实测；非管理员仅见 3 Tab | `PASS` | `19`~`22-litehttpd-*`, `19-litehttpd-audit-dark` |
| 12 | `/wordpress` | `WordPress.vue` | Auth | 扫描 `shop` 展示 WP 7.2 + 全部 4 子 Tab（Security/Extensions 18 项/Policy/Options） | `PASS` | `23-wordpress-overview`, `24-wordpress-extensions`, `23-...-dark` |
| 13 | `/optimizer` | `Optimizer.vue` | Admin | 5 服务 6 档位性能配置建议渲染正常 | `PASS` | `25-optimizer` |
| 14 | `/terminal` | `Terminal.vue` | Admin | 默认禁用安全守卫展示；直接请求 `/terminal/ticket` 返回 `403` | `PASS` | `26-terminal` |
| 15 | `/logs` | `Logs.vue` | Auth | 访问/错误/面板日志查看与实时流 | `PASS` | `27-logs` |
| 16 | `/backups` | `Backups.vue` | Auth | Ed25519 `v1` 密钥环、S3/R2 205.8 MB 备份历史、L1/L2 演练 RPO/RTO 表格 | `PASS` | `28-backups` |
| 17 | `/cloudflare` | `Cloudflare.vue` | Auth | 全量英/简中/繁中 i18n 重构完成（零土耳其语）；公网真实 Zone API 标记 `BLOCKED` | `PASS` | `29-cloudflare` |
| 18 | `/drift` | `Drift.vue` | Admin | 扫描 + `noquota` 兼容修复 + 复扫 `found: 0` | `PASS` | `30-drift` |
| 19 | `/audit` | `AuditJobs.vue` | Admin | 全部 3 Tab（Logs/Checkpoints/Jobs）+ `/audit/verify` 248/248 有效 | `PASS` | `31-audit-jobs` |
| 20 | `/advisor` | `Advisor.vue` | Admin | 10 项安全与健康巡检评估项展示 | `PASS` | `32-advisor`, `32-advisor-dark` |
| 21 | `/plans` | `Plans.vue` | Admin | 套餐列表；删除已绑定给 `sarah` 的 `Pro Commerce` 返回 `409 Conflict` | `PASS` | `33-plans` |
| 22 | `/alerts` | `Alerts.vue` | Admin | 内网 Webhook `10.20.0.163` 创建 `400` 拦截、内网 SMTP 发送 `502` SSRF 拦截；公网发送 `BLOCKED` | `PASS` | `34-alerts` |
| 23 | `/mcp-hub` | `MCPHub.vue` | Admin | Claude Code/Codex/Cursor 配置、`skill.tar.gz`（3,642B 有效 gzip）、PAT 作用域隔离（`mcp:read` 17 工具 / `mcp:write` 26 工具 / 禁访 REST 403） | `PASS` | `35-mcp-hub`, `35-mcp-hub-dark` |
| 24 | `/migrate` | `MigrateV1.vue` | Admin | Web 迁移向导界面渲染正常；真实 v1 SQLite 迁移/回滚在 VM 603 实测 `PASS` | `PASS` | `36-migrate-v1` |
| 25 | `/settings` | `Settings.vue` | Auth | Panel HTTPS 域名配置、S3 存储、PAT 令牌、RPM 升级中心 | `PASS` | `37-settings` |
| 26 | `/server/dashboard` | `ServerDashboard.vue` | Admin | CPU/内存/磁盘遥测、核心服务与 `firewalld` 状态 | `PASS` | `38-server-dashboard` |
| 27 | `/sites/:id/dashboard` | `SiteDashboard.vue` | Auth | 站点工作台、MultiPHP 准确回显已装版本、XFS 配额与子域名 | `PASS` | `05-site-dashboard`, `05-site-dashboard-dark` |
| 28 | `/sites/:id/hosting` | `SiteHosting.vue` | Auth | 全部 5 Tab（Domains/Redirects/Access/Proxy/PHP INI & Extensions） | `PASS` | `06-site-hosting-domains`, `07-site-hosting-php` |
| 29 | `/sites/:id/git` | `GitDeploy.vue` | Auth | 修复 `vue-i18n` `@` 崩溃后界面与表单渲染完全正常 | `PASS` | `08-site-git-deploy` |
| 30 | `/sites/:id/nodejs` | `Nodejs.vue` | Auth | Node.js 22 托管应用（`app`，端口 `29100`）状态与控制 | `PASS` | `09-site-nodejs` |
| 31 | `/sites/:id/staging` | `Staging.vue` | Auth | `staging.acme-demo.test` 预发布克隆状态与同步操作 | `PASS` | `10-site-staging` |
| 32 | `/sites/:id/cloudflare` | `Cloudflare.vue` | Auth | 站点级 Cloudflare 绑定表单（全量中英 i18n） | `PASS` | `12-site-cloudflare` |
| 33 | `/users` | `Users.vue` | Admin | `admin` + `sarah`（绑定 `Pro Commerce` 套餐）多租户列表 | `PASS` | `39-users` |
| 34 | `/sites/:id/cdn` | `CDN.vue` | Auth | 源站 LSCache 实时清理与历史记录 | `PASS` | `11-site-cdn-lscache` |
| 35 | `/:pathMatch(.*)*` | Redirect | Auth | 访问 `/non-existent-route-qa-404` 正确重定向至 `/` | `PASS` | — |

- **全局 Shell & 非管理员 RBAC 验证**：`Ctrl+K` Command Palette (`PASS`)、SiteSwitcher 菜单 (`PASS`)、Light/Dark 主题持久化 (`PASS`)；`sarah` 访问全部 12 个管理员路由均被重定向至 `/`、全部 5 个管理员 API 与 5 个非本人站点 API（`/sites/shop/{files,databases,backups,ssl,sftp}`）均严格返回 `403 Forbidden` (`PASS`)。

---

## 五、本次真实测试发现并已修复的缺陷台账（15 项产品 Bug + 排版断句专项优化）

所有问题均来自真实 OVH EL9/EL10 VM、复杂业务走查及 90 张双语高清截图逐图目视审计，已全部修复、补充单测/CI 守卫并在实机复验通过：

| 编号 | 级别 | 现象与根因 | 修复位置与验证结果 |
|---|---|---|---|
| **BUG-01** | P1 | 全新 EL9/EL10 安装后未自动为 `llstack` 创建 MariaDB `unix_socket` 管理授权，导致首次创建站点 DB 报错 | `packaging/llstack.spec` `%post` 自动幂等授权 + `cmd/llstack/ctl.go` `doctor` 新增 `mariadb_grant` 巡检与修复指引 + 双语安装文档补充；双机 `doctor` 13/13 OK |
| **BUG-02** | P1 | `php.opcache_reset` 拼接 systemd 单元名漏 `@`（`llstack-lsphp-%s.service`），导致 OPcache 重置始终报 unit not found | `internal/priv/m6_3_ops.go` 改为 `llstack-lsphp@%s.service`；VM 601 实测重置通过 |
| **BUG-03** | P2 | `llstack-selinux` 先于 `llstack` 解包时 `[ -e "$p" ] && restorecon || echo WARNING` 产生误报警；部分后端错误含残留土耳其语 | `packaging/llstack.spec` 改用 `if [ -e "$p" ]`；清理 `internal/backup/{streamcipher,s3,backup}.go`、`internal/db/service.go`、`internal/ols/pipeline.go`、`internal/drift/{diff,repair}.go` 为规范英文 |
| **BUG-04** | P0/P1 | 官方 `litespeed-cache` 插件生成的 `CacheKeyModify` `.htaccess` 指令触发严格审计阻断，导致所有 vhost 变更（域名/PHP/重定向等）被回滚 | `internal/ols/pipeline.go` + `cmd/llstack/main.go` 引入 `SetAdvisoryAuditor`，第三方不支持指令降级为结构化告警而非砖化 vhost 协调；VM 601 实测通过 |
| **BUG-05** | P1 | vhost 未声明每站点独立 `module cache { storagePath .../lscache }`，导致缓存写入全局目录且面板 `lscache.purge` 清理 0 字节 | `internal/ols/{render.go,templates/vhconf.conf.tmpl}` + `internal/priv/{ops.go,m6_ops.go}` 独立每站点 `lscache/` 并保留 `.cacheman.shm/.lock`；实测成功清理 `163,477 bytes` |
| **BUG-06** | P1 | `/api/v1/health` 探测 `http://127.0.0.1:7080` 跟随 `301` 跳转至无 IP SAN 的自签 `https://127.0.0.1:7080`，导致所有真实服务器首页与 WHM 持续 `503` | `internal/health/checker.go` 配置 `CheckRedirect: ErrUseLastResponse`（零放宽 TLS 校验）+ 新增 `checker_test.go`；VM 601/602 均恢复 `200 overall:true` |
| **BUG-07** | P1 | `locales/{en,zh,zh-TW}.json` 中 `repo_url_placeholder` 与 `ssh_updated` 含未转义 `@`，触发 `vue-i18n` `SyntaxError: 10`，导致 `/sites/:id/git` 白屏崩溃 | 全部转义为 `{'@'}` 并在 `scripts/i18n-check.mjs` 增加永久 CI `[UNESCAPED_AT]` 门禁；`/sites/shop/git` 恢复正常 |
| **BUG-08** | P2 | `Cloudflare.vue` 仍含大量上游硬编码土耳其语文案（`Cloudflare Yönetimi` 等） | 完整重构 `web/src/views/Cloudflare.vue` 与三语 locale 文件（`1422` 键严格对齐）；EN/ZH 实测 0 土耳其语 |
| **BUG-10** | P1 | `drift.Repair` 在云镜像默认 `noquota` XFS 根分区上因 `quota.set` 报错直接中止，无法继续修复 `ols.vhost` | `internal/drift/repair.go` 对齐 `site.create` 的 `noquota` best-effort 语义 + 新增 `TestRepairBestEffortNoQuota` 单测 |
| **BUG-11** | P1 | LiteHTTPD 初始化 `lscache/` 时设置 SGID（`2770`），`llstack-priv.service` 启用了 `RestrictSUIDSGID=yes`，导致二次 `site.prepare`/`drift.Repair` 执行 `chmod 0750 lscache` 报 `EPERM` | `internal/priv/ops.go` 保留 `mkdirMode 0750` + `chown` 并移除二次 `chmod`；`staging` Drift 修复与全站复扫 `found: 0` 通过 |
| **BUG-12** | P2 | `SiteDashboard.vue` 未按已安装 PHP 过滤且未通过 `php_version_id` 映射，导致 `PHP 8.4` 站点错误显示未安装的 `PHP 8.6`；`Cron.vue` 标题含原始 Emoji | 修复 `web/src/views/SiteDashboard.vue` 版本解析与已安装过滤，清理 `Cron.vue` 标题；双语截图复验准确 |
| **BUG-13** | P2 | 审计日志表格（`AuditJobs.vue`）读取 `created_at`/`actor`，而后端 `store.AuditLog` JSON 字段为 `timestamp`/`user`，导致每行时间与操作人全显示 `-` | 兼容映射 `l.timestamp` / `l.user` 并加入检索字段与防换行样式；双语截图复验完整展示时间戳与 `admin` |
| **BUG-14** | P1 | `php.extensions`（`internal/priv/m6_3_ops.go`）直接调用 `lsphp -m`，而 LiteSpeed SAPI 不支持 `-m` 参数，导致将 `Usage: php` 帮助文本渲染为扩展胶囊 | 优先调用同版本 REMI CLI `php -m`（无 CLI 时降级 `lsphp -q` stdin `get_loaded_extensions()`），去重排序并新增 `TestParsePHPExtensionsOutput`；VM 601 实测准确返回 58 个扩展、0 SELinux AVC |
| **BUG-15** | P1 | Pinia `workspace.loadSites()` 在并发冷加载时对后续调用直接返回空数组 `[]`，导致 `<SiteSwitcher>` 与站点级页面（`Security`/`FileManager`/`SSL`/`SFTP`/`Cron`）同时挂载时站点页停留在未选站点空状态 | 共享 `inflightLoadSites` Promise 实现并发请求去重（并在 `reset()` 清理），新增 `useSiteContext.spec.js` 并发冷加载单测；实机冷加载全部自动定位至 `shop` |
| **BUG-16** | P2 | 文件管理器（`FileManager.vue`）第 4 列实际渲染文件修改时间 `ModTime`，但表头误复用 `files.perms`（「权限 / Perms」） | 新增三语 `files.modified`（「修改时间 / Modified」）并对齐表格列头与等宽不换行样式 |

- **中英文排版断句与截断体验专项优化**：逐图复查全部 90 张双语截图后，同步修复了 `Login.vue`（中文主标题孤字 `平/面` 与 `服务/器面板` 断词、`text-wrap: balance/pretty`）、`SiteDashboard.vue`（工具卡描述单行 `P...`/`rehea...` 截断改为 2 行优雅截断）、`Optimizer.vue`（6 档位卡片由窄 6 列改为 `3 × 2` 响应式网格消除孤词）、`Terminal.vue`（安全横幅断行与 `PrivateNetwork=yes` 不换行）、`LiteHttpdAdvancedSecurity.vue`（去除 `verified-bots.conf:` 重复前缀与粘连）、`SiteHosting.vue`（修复主域名行 `<td>` Flex 导致的底边框错位）、`Cron.vue` / `Security.vue`（`word-break: break-all` 替换为 `overflow-wrap: anywhere`）、以及 `Drift.vue` / `Cloudflare.vue` / `LiteHttpd.vue` 的单行省略号与悬停 `:title` 完整提示，并在 VM 601 上重拍更新全部 15 组（30 张）受影响双语高清截图。

*(注：序号跳过 `BUG-09` 系走查中曾怀疑的跨租户 `/api/v1/sites/shop` 返回 200，经核查该路径未注册路由而落入 SPA HTML，实际 5 个站点业务接口 `/files` `/databases` `/backups` `/ssl` `/sftp` 对非本人用户 `sarah` 均严格返回 `403 Forbidden`，确认无越权漏洞。)*

---

## 六、EL9（Rocky Linux 9.9）与故障注入专项验证摘要

- **VM 603（AlmaLinux 10.3 `Enforcing`）**：
  - `tests/lifecycle/test_02_v1_migration.py`（v1 SQLite + AES-GCM → v2 XChaCha20 复加密 + 回滚）：**`PASSED`**
  - `tests/lifecycle/test_04_pebble_acme_https.py`（本地 Pebble v2.7.0 `PEBBLE_VA_ALWAYS_VALID=0` 真实 HTTP-01 + 双 CA 隔离 + 加密账户密钥跨重启复用 + `:443` SNI + 续期 Serial 轮换）：**`PASSED`**
  - `tests/chaos/test_01_vm_chaos.py`（`SIGKILL llstack-priv` 唤醒、畸形配置回滚、firewalld 重启、cgroup 噪声邻居压测）：**`PASSED`**
- **VM 602（Rocky Linux 9.9 `Enforcing`）**：
  - `tests/acceptance/`（25 项 RPM 生命周期、篡改签名拒收、SELinux 域隔离、Unix Socket `SO_PEERCRED`、独立 SFTP、Web Terminal 沙箱与 Kill-Switch、防锁死防火墙、备份恢复、审计链）：**`25/25 PASSED`**
  - `tests/differential/test_01_htaccess_differential.py`（30 项 Apache 2.4 vs LiteHTTPD `.htaccess` 差分测试）：**`PASSED`**
  - 汇总：**`26/26 PASSED`（234.44s，0 SELinux AVC）**

---

## 七、双语文档截图资产清单

- **生成脚本**：[capture-docs-screenshots.mjs](../../web/tests/e2e/capture-docs-screenshots.mjs)
- **资产目录**：`docs/src/assets/screenshots/{zh,en}/*.webp`（45 组 = **90 张高清 WebP**，1440×900@2x 采集后 Lanczos 缩放至 1920×1200 q84，总大小 **`5.30 MiB`**，单张峰值 **`99.1 KiB`**）
- **索引元数据**：[manifest.json](../src/assets/screenshots/manifest.json)
- **已嵌入文档**：全部 14 篇中文指南（`docs/src/content/docs/guide/*.mdx`）与 14 篇英文指南（`docs/src/content/docs/en/guide/*.mdx`）共 **28 篇 Starlight 文档**，且 `cd docs && npm run build` 完整通过（47 页 + 81 张 Astro 优化图，0 错误）。
