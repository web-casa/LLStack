# Third-Party Notices & Upstream Attribution

LLStack Panel v2.0 is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)).

Portions of LLStack Panel v2.0 are derived from open-source third-party projects whose original copyright notices and licenses are preserved below.

---

## 1. AuraPanel (`mkoyazilim/aurapanel`)

- **Upstream Repository**: https://github.com/mkoyazilim/aurapanel
- **Imported Commit**: `7fbce8b4d156a9741a3eda39882f068cdf10639d` (2026-08-19)
- **License**: MIT License
- **Usage**: Core Go backend architecture (`internal/priv`, `internal/ols`, `internal/drift`, `internal/fm`, `internal/backup`, `internal/store`, `internal/api`, etc.) and Vue 3 SPA base, substantially modified and extended for EL9/EL10 and LiteHTTPD.

### Original License Text

```text
MIT License

Copyright (c) 2026 mko yazilim

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. Independent System Integrations (Separate Works)

- **LiteHTTPD** (`https://github.com/web-casa/litehttpd`, GNU GPLv3+): Invoked solely as an independent system service and external CLI toolset (`openlitespeed-litehttpd`, `litehttpd-audit`, `litehttpd-explain`, `litehttpd-policy`, `litehttpd-confconv`, `litehttpd-firewalld`, `litehttpd-update-verified-bots`). No GPLv3 LiteHTTPD source code is compiled or linked into the LLStack binary.

---

## 3. Core Go & Frontend Dependencies

Full machine-readable dependency and license inventory is maintained via `go.mod` / `web/package.json` and generated SBOMs per release. Major components and their copyright/license terms include:

- `modernc.org/sqlite` (The Sqlite Authors) — BSD-3-Clause
- `github.com/go-sql-driver/mysql` (The Go-MySQL-Driver Authors) — MPL-2.0
- `github.com/jackc/pgx/v5` (Jack Christensen; with `pgpassfile`, `pgservicefile`, `puddle/v2`) — MIT
- `github.com/redis/go-redis/v9` (The go-redis Authors; with `cespare/xxhash/v2`) — BSD-2-Clause / MIT
- `github.com/pkg/sftp` (The pkg/sftp Authors) — BSD-2-Clause
- `github.com/kr/fs` (Keith Rarick) — BSD-3-Clause
- `github.com/shirou/gopsutil/v4` (WAKAYAMA Shirou) — BSD-3-Clause
- `github.com/pquerna/otp` (Paul Querna; with `github.com/boombuler/barcode`, MIT) — Apache-2.0 / MIT
- `github.com/coder/websocket` (Coder Technologies Inc.) — ISC
- `github.com/creack/pty` (Guillaume J. Charmes) — MIT
- `filippo.io/edwards25519` (The Go Authors / Filippo Valsorda) — BSD-3-Clause
- `golang.org/x/{crypto,sync,sys,text}` (The Go Authors) — BSD-3-Clause
- `gopkg.in/yaml.v3` (Canonical Ltd. / Kirill Simonov) — MIT / Apache-2.0
- `vue`, `pinia`, `vue-router`, `vue-i18n`, `vite`, `monaco-editor`, `chart.js`, `vue-chartjs`, `@xterm/xterm`, `@xterm/addon-fit` — MIT
- `dompurify` (cure53, transitive via `monaco-editor`) — Apache-2.0 / MPL-2.0
