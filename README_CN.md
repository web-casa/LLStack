<div align="center">
  <img src="logo/logo.svg" alt="LLStack" width="96" />
  <h1>LLStack 面板 v2</h1>
  <p><strong>面向 EL9 / EL10、基于 LiteHTTPD 的纯 Go + Vue 3 安全优先开源服务器管理面板</strong></p>
  <p>Apache 级 <code>.htaccess</code> 兼容 · LiteSpeed 级性能 · 原生 SELinux Enforcing 加固</p>
  <p>
    <a href="https://llstack.com">官网 &amp; 文档</a> ·
    <a href="https://demo.llstack.com">在线 Demo</a> ·
    <a href="docs/M5_SECURITY_THREAT_MODELS.md">安全威胁模型</a> ·
    <a href="https://github.com/web-casa/LLStack/tree/v1">v1 归档分支</a> ·
    <a href="README.md">English</a> ·
    <a href="README_TW.md">繁體中文</a>
  </p>
</div>

---

> **分支说明**：`v2` 为当前主要开发与更新分支（Go 1.27 + Vue 3 + Vite 8，AGPL-3.0-or-later，EL9/EL10 原生 RPM）。早期 Python/Flask 架构的 v1 归档代码保存在 [`v1`](https://github.com/web-casa/LLStack/tree/v1) 分支。

## 支持平台

- **操作系统**：Enterprise Linux 9 与 10 — AlmaLinux、Rocky Linux、RHEL、CentOS Stream（`el9` / `el10`）
- **处理器架构**：`x86_64`（`amd64`）与 `aarch64`（`arm64`）
- **安全基线**：SELinux **Enforcing**（内置 `llstack-selinux` 策略模块）+ `firewalld` + systemd cgroup v2 资源切片

## 快速开始

### 通过 GPG 签名 RPM 安装

```bash
sudo dnf install -y llstack llstack-selinux
sudo systemctl enable --now llstack-priv llstack
```

首次启动会自动初始化 `/etc/llstack/llstack.yaml`（`0640 root:llstack`）、`/var/lib/llstack/llstack.db`（纯 Go SQLite WAL 模式）、加密主密钥与独立 Ed25519 备份签名密钥环、独立 SFTP Ed25519 主机密钥，以及一次性初始管理员凭据 `/var/lib/llstack/.initial-admin-credentials`（`0600`）。

使用浏览器打开 `http://<服务器IP>:8080`（生产环境建议前置 HTTPS 反代并在配置中设置 `listen.trusted_proxies`），登录后请立即修改初始密码并开启 TOTP 双因素认证。

### 运行健康与审计自检

```bash
sudo -u llstack llstack-ctl doctor
sudo -u llstack llstack-ctl audit-verify
```

### 从源码构建（Go 1.27 + Node 24）

```bash
make web          # 构建 Vue 3 + Vite 8 前端至 internal/webui/dist（通过 go:embed 内嵌）
make build        # 编译 CGO_ENABLED=0 静态二进制：bin/llstack 与 bin/llstack-priv
make test         # 运行纯 Go 单元测试
```

## 系统架构

```text
浏览器 / CLI / SFTP 客户端
  ├── :8080   → llstack（Go 1.27 非特权主进程，内嵌 Vue 3 SPA + /api/v1）
  │               └── /run/llstack/priv.sock（0660 root:llstack，SO_PEERCRED 校验）
  │                     └── llstack-priv（最小特权 root 辅助进程，os.Root + setuid www-<site>）
  ├── :2222   → 内置独立纯 Go SFTP 服务（Argon2id + SSH 公钥，不修改宿主机 sshd）
  └── :80/443 → LiteHTTPD（openlitespeed-litehttpd + lsphp + 5D BotChallenge）
```

- **后端**：纯 Go（`CGO_ENABLED=0`）静态二进制（`llstack`、`llstack-priv`），`modernc.org/sqlite`（WAL 模式），持久化任务队列，零 `sudo` shell 脚本。
- **前端**：Vue 3 + Pinia + Vue Router + Vite 8（支持 简体中文 / 繁體中文 / English 三语），直接内嵌到 `llstack` 单二进制中，服务器无需安装 Node.js。
- **打包发布**：原生 RPM（`llstack` + `llstack-selinux`）、GPG 签名 DNF 仓库元数据，以及支持自动回滚的原子升级（`llstack-ctl upgrade`）。

## 核心功能

| 模块 | 说明 |
|------|------|
| **LiteHTTPD 引擎** | Apache `.htaccess` 兼容（80+ 指令）、`litehttpd-audit` 审计、`litehttpd-explain` 规则解释、Ed25519 策略签名、5D BotChallenge、AI 爬虫策略、Apache 一键转换（`litehttpd-confconv`） |
| **多版本 PHP（LSAPI）** | REMI 仓库 PHP 8.0–8.5（默认推荐 8.5，8.0 标记 EOL），通过按站点隔离的 `llstack-lsphp@.service` systemd 切片运行 `php-litespeed` SAPI |
| **数据库与缓存** | MariaDB（默认推荐 12.3 LTS）、MySQL（8.0 / 8.4 / 9.7 / 26.10）、Percona、PostgreSQL（16–19，默认推荐 18），只读 SQL 浏览器，按站点隔离的 Valkey / Redis 实例 |
| **WordPress 与调优器** | 一键安装、插件/主题管理、免密 SSO、Wordfence CVE 漏洞扫描、Staging 克隆与推送、五服务配置调优器（LiteHTTPD / PHP / MariaDB / PostgreSQL / Valkey-Redis） |
| **加密签名备份（`APBK2`）** | XChaCha20-Poly1305 AEAD 加密 + 独立 Ed25519 签名密钥环、流式上传 S3 / Cloudflare R2、非破坏性沙箱恢复演练（RPO/RTO）、可验证的真实数据恢复 |
| **独立 SFTP 与文件管理** | 内置纯 Go SFTP 服务（`:2222`）永不改动宿主机 `sshd_config.d`；`os.Root` 防穿越文件管理器；沙箱化 Web 终端（`xterm.js` + systemd transient unit） |
| **安全与多租户隔离** | 特权分离 IPC（`llstack` ↔ `llstack-priv`）、按站点独立 `www-<site>` UID、SELinux Enforcing 策略、XFS/ext4 磁盘配额、firewalld 规则、RBAC、TOTP 2FA、SHA-256 防篡改哈希链审计日志与签名检查点 |
| **迁移与运维** | `llstack-ctl migrate-v1`（`inspect` / `dry-run` / `apply`）支持从 LLStack v1 迁移、Let's Encrypt 证书自动续期、Cloudflare DNS/CDN、systemd 切片 Cron 与 Node.js 应用、配置漂移检测 |

## 文档与工具

- 完整文档：**[llstack.com](https://llstack.com)**
- 安全威胁模型与验证矩阵：[docs/M5_SECURITY_THREAT_MODELS.md](docs/M5_SECURITY_THREAT_MODELS.md)
- 命令行工具（`llstack-ctl`）：`doctor`、`audit-verify`、`db-backup`、`db-restore`、`db-check`、`site-create`、`site-list`、`upgrade`、`migrate-v1`、`policy-unlock`

## 相关项目与致谢

- [LiteHTTPD](https://litehttpd.com) — 高度兼容 Apache `.htaccess` 的轻量化 Web Server（作为独立系统服务协同运行）
- [WebCasa](https://web.casa) — AI Native 开源服务器控制面板
- 上游致谢与第三方许可证声明（包含衍生自 MIT 协议 [AuraPanel](https://github.com/mkoyazilim/aurapanel) 的部分模块）：详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## 许可证

GNU Affero General Public License v3.0 or later（**AGPL-3.0-or-later**）— 详见 [LICENSE](LICENSE)。
