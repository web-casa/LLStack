# LLStack v2 · M6-2 ～ M7 完整架构、安全边界与测试方案（Rev 2.0 · 三方交叉评审修订版）

> **版本基线**：`v2` 分支 commit `41205f9`（已完成 M1–M5 及 M6-1 A03 Vercel Cloud TopNav 控制台、顶栏面包屑网站切换器、12 枚微软 Fluent 透明图标、双视角与三语）。
> **评审修订记录（Rev 2.0）**：已完成 **Pi (`deepseek-v4.1-flash`) + ZCode (`GLM-5.4`) + 独立只读安全架构审计子代理** 三方交叉评审，全部 P0/P1 真实冲突与安全边界加固均已内化为本方案的硬性工程约束。
> **安全红线**：`CGO_ENABLED=0` 纯 Go 静态二进制、`AGPL-3.0-or-later` 合规、EL9/EL10 SELinux `Enforcing` 零 AVC、`llstack-priv` `SO_PEERCRED` + `os.Root` 白名单（同步维护 `ops_test.go:TestRegistryAllowlist`）。

---

## 一、三方评审吸收的 10 条核心架构硬约束（开发期逐条强制验收）

1. **SQLite 迁移零冲突与存量零破坏**：
   - `sessions` 表已有 `ip` 与 `user_agent`（`0001_init.sql:29-37`），`0033` 仅增 `last_seen_at TEXT NOT NULL DEFAULT ''`；
   - `sites.doc_root_rel` 必须 `DEFAULT ''`（空串代表既有 `/srv/llstack/sites/<id>/home`），绝不可设为 `public_html` 导致存量全站 404；
   - 复用已有 `users.status`（`'active' | 'disabled'`）与 `sites.feature_flags.tls_redirect`，绝不引入双事实源列；
   - `0034` 为 `backup_rehearsals` 补齐 `tier`、`verify_ms`、`extract_ms` 列。
2. **OLS 探活兼容 & Drift 单源对齐 & ACME 优先放行**：
   - `ols.ProbeSpec` 扩展支持 `AllowMaintenance503` / `SkipUpstream502`，避免 503 维护模式、挂起或未启动反代触发 `Pipeline.Apply` 死锁回滚；
   - `drift.Scanner` 统一改用 `ols.BuildDesiredVhostFromStore`，防止 `auto_repair` 抹除 M6-3 新增站点配置；
   - 503 维护规则与目录密码保护（`/`）必须在 LiteHTTPD 规则优先级上显式放行 `/.well-known/acme-challenge/`；
   - `.htpasswd` 落盘至独立 `/srv/llstack/sites/<id>/auth/.htpasswd`（目录 `0750 root:<workerGroup>`，文件 `0640`），用户名严限 `^[a-zA-Z0-9._-]{1,64}$`。
3. **通用本地反代与模板注入防线**：
   - 反代 `upstream_addr` 仅限 Admin 或经严格归属校验的 loopback 端口；动态排除当前面板监听端口、OLS WebAdmin `7080`、SFTP 端口（默认 `2222`）、SSH 端口、DB/Cache/Exporter 端口，并严禁指向不属于本站的 `29000..29999` 租户 Node.js 端口；
   - `extra_headers_json`、重定向目标、错误页路径、`path_prefix` 强制走 RFC 7230 token 白名单与控制字符拒绝（禁 `\r`/`\n`/`}`/`<<<END_rules`/`javascript:`），杜绝 LiteHTTPD 模板注入。
4. **出站 Webhook / SMTP Dial-Time SSRF 防线**：
   - 抽离并复用 `internal/audit/checkpoint.go` 的 Dial-time SSRF 校验器（`netip.Addr.Unmap()` 归一化，拒绝回环、私网、`0.0.0.0/8`、`100.64.0.0/10`、`169.254.0.0/16`、组播、NAT64，固定校验后 IP 拨号，禁止 HTTP 3xx 自动重定向）。
5. **数据库导出/导入隔离**：
   - 导出/导入复用面板侧 `internal/db/dump.go` 流式通道与最小权限单库临时凭据（不塞进 30s 短超时 `llstack-priv` JSON RPC）；
   - PostgreSQL 导入拒绝反斜杠元命令（`\!`、`\copy ... FROM PROGRAM`、`\i`、`\connect` 等）以彻底防 `psql` RCE；MariaDB 导入启用 `--batch --local-infile=0` 并过滤危险 `USE` / `DEFINER`；
   - `diagnostics` 严格按当前站点归属库名/用户名过滤活动会话，全局共享慢查询日志仅限 Admin 查看。
6. **MultiPHP INI 写前校验与安全指令保留**：
   - `PUT /sites/{id}/php/ini` 仅修改白名单指令，必须完整保留安全 profile 注入的 `open_basedir`、`disable_functions`、`expose_php = Off`；采用“备份原文件 → 写入 → `php.verify_ini` → 失败自动回滚”原子事务。
7. **Service Plans 与资源配额严格 RBAC**：
   - `PUT /api/v1/sites/{id}/limits` 改为仅严格 Admin（或在租户套餐上限内强制封顶校验）；`POST /sites` 与 `POST /sites/{id}/databases` 强制校验用户 `plan` 的 `max_sites` / `max_dbs`；禁用用户立即吊销全部 `sessions`、`pat_tokens` 与未消费 `mcp_proposals`。
8. **v1 迁移 Web UI 零密钥落盘 & 防覆盖生产库**：
   - `TargetDBPath` 永远由服务端从配置注入（拒绝请求传入）；
   - 源库路径仅允许上传隔离目录 `/var/lib/llstack/migrate-uploads/<uuid>.db`（校验 `SQLite format 3\x00` 魔数、大小上限、拒绝符号链接与生产库/密钥路径）；Web UI 显式禁用磁盘自动探测 `.llstack_jwt_secret`；
   - `jwt_secret` 仅以 `[]byte` 存于进程内一次性内存槽（消费后清零，**绝不写入 `jobs.payload` 或审计日志**）；`plan_hash` 绑定不可变只读快照 SHA-256 与选项摘要。
9. **面板自身 HTTPS、防锁死与安全响应头**：
   - `Server.Handler()` 统一加装安全响应头（`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`）；修正 `parseTrustedProxies` 非法条目告警日志；
   - 面板 vhost 使用 `panel.vhost_apply` / `panel.vhost_remove`（两段式命名），必须覆盖 `X-Forwarded-For`/`X-Forwarded-Proto: https` 并保留原始 `Host`（兼容 Web Terminal `sameOriginHost`），域名与站点 `domains` 表双向互斥，支持“先 HTTP-01 挑战 → 签发证书 → 切 HTTPS → 可选 HSTS”两步流程，且面板域名证书纳入 Advisor 与告警；
   - `llstack` 永保持 `127.0.0.1:8080` 本地回环应急入口；同时修补 Git Webhook 缺失 deliveryID 时以 `sha256(body)` 去重。
10. **原生 MCP Server（Streamable HTTP）零绕过四重隔离**：
    - `0035` 为 `pat_tokens` 增加 `scopes TEXT NOT NULL DEFAULT 'api:full'`（MCP 专用 PAT 显式签发 `mcp:read` 或 `mcp:read,mcp:write`，**严禁任何 PAT 调 `POST /api/v1/auth/pat` 自我续签，`mcp:*` PAT 严禁调 Web Terminal 及非授权 REST 写接口**）；
    - 显式注册 `GET/POST/DELETE /mcp` 与 `GET /mcp/tools`（先于 SPA catch-all，关闭态统一返回 `404 JSON` 绝不返回 200 HTML）；
    - 专用 `authenticatePATOnly` 拒绝 Cookie Session（免疫 CSRF）、校验 `u.Status == "active"` 与 `!u.MustChangePassword`、校验 `Origin` 防 DNS Rebinding、注入 `ctxUser` + `ctxPATID` + `ctxPATScopes`；
    - 完整支持 MCP `2025-03-26` Streamable HTTP（`Mcp-Session-Id` 绑定 `(user_id, pat_id)`、`notifications/*` 返回 `202 Accepted`、拒绝 JSON-RPC batch、body 大小限流）；
    - 两阶段 **Propose-then-Confirm**：`mcp_proposals` 采用整数 `expires_at_unix`、`crypto/rand` 128-bit+ token、每 PAT 提案限速、原子消费 SQL 绑定全量谓词 `WHERE token=? AND user_id=? AND pat_id=? AND tool=? AND args_sha256=? AND state='pending' AND expires_at_unix > ?`，仅使用表内持久化参数执行并在执行前**重新校验当前权限与站点归属**，全程落 Ed25519 审计链！

---

## 二、四个开发阶段（连续交付，每阶段完备测试后推进下一阶段）

- **M6-2**：12 个站点页面全面打通 A03 顶栏网站切换器（`useSiteContext`）+ 已有 10+ 后端 API 前端化（MultiPHP/配额/SSL 续签与 ACME 轮换/WP 实例与选项/回收站清空/软链接）+ 独立 `/audit` 审计链与任务中心 + 实装 `lscache.purge` + 新增 `/api/v1/upgrade/status` & `/api/v1/upgrade/check`（正确处理 `dnf` 退出码 `100`、`--setopt=plugins=0` 与并发锁）+ `ServerDashboard.vue` 完整三语化与 GPG RPM 升级面板 + 全局安全响应头 + Git Webhook 空 deliveryID 去重加固。
- **M6-3**：迁移 `0032` & `0033` + 站点治理（域名别名/301·302 重定向/Document Root/503 维护/挂起恢复）+ 目录密码保护（独立 `auth/`）/自定义错误页/单站 IP 规则 + `ols.Pipeline` 探活兼容与 `drift` 单源统一 + MultiPHP INI 表单（保安全指令）/扩展/OPcache + DB 导出/导入（防 PG RCE）/诊断/远程主机白名单 + 通用本地反代（Admin + 动态端口排除 + 模板注入校验）+ 文件 `chmod`/流式下载/搜索 + 站点克隆 + 活跃会话列表与踢下线 + SSL DNS 预检/强制 HTTPS + SFTP 公钥与连接信息 + Cron 模板 + Git 部署历史。
- **M6-4**：迁移 `0034` + **LLStack Advisor 0–100**（`internal/advisor` + `/advisor` + 顶栏实时评分 + 一键安全修复）+ **Service Plans**（`/plans` + 升级 `Users.vue` 角色/禁用/改密/套餐绑定 + 限额封顶校验）+ **告警中心与轻量 SMTP 中继**（Dial-time SSRF 防护 + Webhook/Telegram/SMTP + SPF/DKIM/DMARC 诊断 + `/alerts`）+ **备份 L2 真实解压校验**。
- **M7**：迁移 `0035` + **M7-a 面板自身域名与自动 HTTPS**（`panel.vhost_apply/remove` + DNS/可达性预检 + 防锁死）+ **M7-b v1 迁移向导 Web UI**（`/migrate` + 上传魔数校验 + 进程内内存 secret 槽 + `plan_hash` 绑定快照）+ **M7-c 原生 MCP Server（`internal/mcp`）+ 嵌入 `skills/llstack/` 标准技能包 + `/mcp-hub` 集成中心 + `llstack-ctl mcp` CLI**。

---

## 三、全维度多层测试验证矩阵（T1–T8）

- **T1 Go 单元 + Race**：全部新旧包 `CGO_ENABLED=0 go vet ./...` + `go test -race -count=1 ./...` + 更新 `internal/priv/ops_test.go:TestRegistryAllowlist`。
- **T2 专项安全负面测试 + Fuzz**：
  - MCP Cookie 拒绝 401、关闭态 `GET /mcp` 与 `/mcp/tools` 返回 404 JSON、`MustChangePassword` 拦截 403、恶意 `Origin` 拦截 403、通知返回 202、跨用户/跨 PAT/10 并发 `proposal_token` 重放原子拦截、`mcp:read` PAT 尝试调 REST 写端点或 `POST /api/v1/auth/pat` 返回 403；
  - Webhook Dial-time DNS Rebinding 模拟、3xx 重定向拦截、IPv4-mapped `::ffff:127.0.0.1`/CGNAT `100.64.0.1`/`0.0.0.0` 拒绝；
  - 通用反代动态排除面板端口/`7080`/`2222`/`29001` 与普通租户越权拒绝、`extra_headers` CRLF/模板注入拒绝；
  - PG `psql` 反斜杠元命令拦截、MariaDB 危险导入拦截、慢查询租户隔离；
  - v1 迁移伪造魔数/生产库路径拒绝/`jobs.payload` 与审计日志零 `jwt_secret` 残留/篡改快照后 `plan_hash` 拒绝；
  - `chmod` 特殊位拦截、Document Root 穿越拦截、503/目录密码下 `/.well-known/acme-challenge/` 放行、安全响应头断言。
- **T3 RBAC 与跨租户对拍**：REST 与 MCP 对同一资源返回一致 403/404，套餐上限拦截建站/建库与提额。
- **T4 Failpoint 故障注入**：站点克隆中途失败回滚、备份 L2 校验、面板域名配置回滚。
- **T5 前端门禁**：`npm run i18n:check`（三语 0 缺键）、Vitest 全绿、Vite 8 构建 0 错、`npm audit --audit-level=high` 0 高危。
- **T6 Playwright 浏览器 E2E**：12 页顶栏网站切换器联动、所有新页面渲染、Light/Dark、中/英/繁中、0 console/5xx/横向溢出、安全响应头校验。
- **T7 真实 PVE EL10 实机验收**：在 `VM 511`（及按需 `bendi-pve` 开启 `CT 110 mihomo-gw` 代理加速的干净 EL10 VM）执行全栈端到端实机验证（含真实建站、别名/503/目录密码 `401→200`、loopback 反代 `200`、LSCache 清理、备份 L2、v1 模拟库 Dry-Run/Apply、MCP Streamable HTTP 全链路 `curl` 实测 + Ed25519 审计链校验 + **SELinux Enforcing 0 AVC**）。
- **T8 三方交叉代码评审与修复**：全阶段开发测试通过后，再次并发执行 **Pi + ZCode +（若配额恢复）Codex / 独立安全审计** 交叉 Code Review，逐条核实并修复所有 P0/P1/P2 真实缺陷并复跑全套测试。
