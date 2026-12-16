<div align="center">
  <img src="logo/logo.svg" alt="LLStack" width="96" />
  <h1>LLStack 面板 v2</h1>
  <p><strong>面向 EL9 / EL10、基於 LiteHTTPD 的純 Go + Vue 3 安全優先開源伺服器管理面板</strong></p>
  <p>Apache 等級 <code>.htaccess</code> 相容 · LiteSpeed 等級效能 · 原生 SELinux Enforcing 加固</p>
  <p>
    <a href="https://llstack.com">官網 &amp; 文件</a> ·
    <a href="https://demo.llstack.com">線上 Demo</a> ·
    <a href="docs/M5_SECURITY_THREAT_MODELS.md">安全威脅模型</a> ·
    <a href="https://github.com/web-casa/LLStack/tree/v1">v1 封存分支</a> ·
    <a href="README.md">English</a> ·
    <a href="README_CN.md">简体中文</a>
  </p>
</div>

---

> **分支說明**：`v2` 為目前主要開發與更新分支（Go 1.27 + Vue 3 + Vite 8，AGPL-3.0-or-later，EL9/EL10 原生 RPM）。早期 Python/Flask 架構的 v1 封存程式碼保留於 [`v1`](https://github.com/web-casa/LLStack/tree/v1) 分支。

## 支援平台

- **作業系統**：Enterprise Linux 9 與 10 — AlmaLinux、Rocky Linux、RHEL、CentOS Stream（`el9` / `el10`）
- **處理器架構**：`x86_64`（`amd64`）與 `aarch64`（`arm64`）
- **安全基線**：SELinux **Enforcing**（內建 `llstack-selinux` 策略模組）+ `firewalld` + systemd cgroup v2 資源切片

## 快速開始

### 透過 GPG 簽章 RPM 安裝

```bash
sudo dnf install -y llstack llstack-selinux
sudo systemctl enable --now llstack-priv llstack
```

首次啟動將自動初始化 `/etc/llstack/llstack.yaml`（`0640 root:llstack`）、`/var/lib/llstack/llstack.db`（純 Go SQLite WAL 模式）、加密主金鑰與獨立 Ed25519 備份簽章金鑰環、獨立 SFTP Ed25519 主機金鑰，以及一次性初始管理員憑證 `/var/lib/llstack/.initial-admin-credentials`（`0600`）。

使用瀏覽器開啟 `http://<伺服器IP>:8080`（正式環境建議前置 HTTPS 反向代理並於設定中配置 `listen.trusted_proxies`），登入後請立即變更初始密碼並啟用 TOTP 雙因素驗證。

### 執行健康與稽核自檢

```bash
sudo -u llstack llstack-ctl doctor
sudo -u llstack llstack-ctl audit-verify
```

### 從原始碼建置（Go 1.27 + Node 24）

```bash
make web          # 建置 Vue 3 + Vite 8 前端至 internal/webui/dist（透過 go:embed 內嵌）
make build        # 編譯 CGO_ENABLED=0 靜態二進位檔：bin/llstack 與 bin/llstack-priv
make test         # 執行純 Go 單元測試
```

## 系統架構

```text
瀏覽器 / CLI / SFTP 客戶端
  ├── :8080   → llstack（Go 1.27 非特權主行程，內嵌 Vue 3 SPA + /api/v1）
  │               └── /run/llstack/priv.sock（0660 root:llstack，SO_PEERCRED 驗證）
  │                     └── llstack-priv（最小特權 root 輔助行程，os.Root + setuid www-<site>）
  ├── :2222   → 內建獨立純 Go SFTP 服務（Argon2id + SSH 公鑰，不修改宿主機 sshd）
  └── :80/443 → LiteHTTPD（openlitespeed-litehttpd + lsphp + 5D BotChallenge）
```

- **後端**：純 Go（`CGO_ENABLED=0`）靜態二進位檔（`llstack`、`llstack-priv`），`modernc.org/sqlite`（WAL 模式），持久化工作佇列，零 `sudo` shell 指令稿。
- **前端**：Vue 3 + Pinia + Vue Router + Vite 8（支援 繁體中文 / 简体中文 / English 三語），直接內嵌至 `llstack` 單一二進位檔，伺服器無需安裝 Node.js。
- **打包發布**：原生 RPM（`llstack` + `llstack-selinux`）、GPG 簽章 DNF 套件庫中繼資料，以及支援自動回滾的原子升級（`llstack-ctl upgrade`）。

## 核心功能

| 模組 | 說明 |
|------|------|
| **LiteHTTPD 引擎** | Apache `.htaccess` 相容（80+ 指令）、`litehttpd-audit` 稽核、`litehttpd-explain` 規則解析、Ed25519 策略簽章、5D BotChallenge、AI 爬蟲策略、Apache 一鍵轉換（`litehttpd-confconv`） |
| **多版本 PHP（LSAPI）** | REMI 套件庫 PHP 8.0–8.5（預設推薦 8.5，8.0 標記 EOL），透過按網站隔離的 `llstack-lsphp@.service` systemd 切片執行 `php-litespeed` SAPI |
| **資料庫與快取** | MariaDB（預設推薦 12.3 LTS）、MySQL（8.0 / 8.4 / 9.7 / 26.10）、Percona、PostgreSQL（16–19，預設推薦 18），唯讀 SQL 瀏覽器，按網站隔離的 Valkey / Redis 實例 |
| **WordPress 與最佳化工具** | 一鍵安裝、外掛/佈景主題管理、免密碼 SSO、Wordfence CVE 漏洞掃描、Staging 複製與推送、五服務設定調優器（LiteHTTPD / PHP / MariaDB / PostgreSQL / Valkey-Redis） |
| **加密簽章備份（`APBK2`）** | XChaCha20-Poly1305 AEAD 加密 + 獨立 Ed25519 簽章金鑰環、串流上傳 S3 / Cloudflare R2、非破壞性沙箱還原演練（RPO/RTO）、可驗證的真實資料還原 |
| **獨立 SFTP 與檔案管理** | 內建純 Go SFTP 服務（`:2222`）永不改動宿主機 `sshd_config.d`；`os.Root` 防穿越檔案管理員；沙箱化 Web 終端機（`xterm.js` + systemd transient unit） |
| **安全與多租戶隔離** | 特權分離 IPC（`llstack` ↔ `llstack-priv`）、按網站獨立 `www-<site>` UID、SELinux Enforcing 策略、XFS/ext4 磁碟配額、firewalld 規則、RBAC、TOTP 2FA、SHA-256 防竄改雜湊鏈稽核日誌與簽章檢查點 |
| **遷移與維運** | `llstack-ctl migrate-v1`（`inspect` / `dry-run` / `apply`）支援從 LLStack v1 遷移、Let's Encrypt 憑證自動續期、Cloudflare DNS/CDN、systemd 切片 Cron 與 Node.js 應用、組態漂移偵測 |

## 文件與工具

- 完整文件：**[llstack.com](https://llstack.com)**
- 安全威脅模型與驗證矩陣：[docs/M5_SECURITY_THREAT_MODELS.md](docs/M5_SECURITY_THREAT_MODELS.md)
- 命令列工具（`llstack-ctl`）：`doctor`、`audit-verify`、`db-backup`、`db-restore`、`db-check`、`site-create`、`site-list`、`upgrade`、`migrate-v1`、`policy-unlock`

## 相關專案與致謝

- [LiteHTTPD](https://litehttpd.com) — 高度相容 Apache `.htaccess` 的輕量化 Web Server（作為獨立系統服務協同運行）
- [WebCasa](https://web.casa) — AI Native 開源伺服器控制面板
- 上游致謝與第三方授權聲明（包含衍生自 MIT 授權 [AuraPanel](https://github.com/mkoyazilim/aurapanel) 的部分模組）：詳見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## 授權條款

GNU Affero General Public License v3.0 or later（**AGPL-3.0-or-later**）— 詳見 [LICENSE](LICENSE)。
