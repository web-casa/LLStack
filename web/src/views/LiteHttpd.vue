<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1 style="margin: 0">{{ $t('litehttpd.title') }}</h1>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.subtitle') }}</p>
        </div>
        <div
          class="site-picker"
          v-if="activeTab !== 'integrity' && activeTab !== 'confconv' && activeTab !== 'global_config' && activeTab !== 'telemetry'"
        >
          <label style="margin: 0 0 4px">{{ $t('litehttpd.select_site') }}</label>
          <select v-model="selectedSite" style="min-width: 240px">
            <option value="" disabled>{{ $t('litehttpd.select_site_placeholder') }}</option>
            <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }} ({{ s.id }})</option>
          </select>
        </div>
      </div>

      <!-- Coexistence Warning Banner (non-blocking) -->
      <div
        v-if="hasAdminConflict"
        class="alert warn"
        style="display: flex; flex-direction: column; gap: 4px"
      >
        <strong>{{ $t('litehttpd.admin_conflict_title', { state: capabilities.litehttpd_admin_conflict }) }}</strong>
        <span>{{ $t('litehttpd.admin_conflict_desc') }}</span>
      </div>

      <!-- Compact Runtime Capability Badges Strip -->
      <div v-if="capabilitiesLoading || capabilities" class="card cap-strip">
        <span v-if="capabilitiesLoading && !capabilities" class="muted text-sm">{{ $t('litehttpd.cap_loading') }}</span>
        <template v-else-if="capabilities">
          <span class="badge mono" :class="capabilities.ols_version ? 'ok' : ''">
            {{ $t('litehttpd.cap_ols_ver') }}: {{ capabilities.ols_version || '-' }}
          </span>
          <span class="badge mono" :class="capabilities.cli_version ? 'ok' : ''">
            {{ $t('litehttpd.cap_cli_ver') }}: {{ capabilities.cli_version || '-' }}
          </span>
          <span class="badge mono" :class="capabilities.worker_identity?.worker_user ? 'ok' : ''">
            {{ $t('litehttpd.cap_worker') }}: {{ workerLabel }}
          </span>
          <span
            v-if="capabilities.worker_identity?.worker_vault"
            class="badge warn mono"
          >
            {{ $t('litehttpd.cap_worker_vault') }}
          </span>
          <span
            class="badge mono"
            :class="capHasCL9 ? 'ok' : 'warn'"
          >
            {{ $t('litehttpd.cap_shm') }} CL9: {{ capHasCL9 ? 'ON' : 'OFF' }}
          </span>
          <span
            class="badge mono"
            :class="capHasCL10 ? 'ok' : 'warn'"
          >
            {{ $t('litehttpd.cap_shm') }} CL10: {{ capHasCL10 ? 'ON' : 'OFF' }}
          </span>
          <span
            class="badge mono"
            :class="capabilities.pqc_symbol_present ? 'ok' : 'warn'"
          >
            {{ $t('litehttpd.cap_pqc') }}: {{ capabilities.pqc_symbol_present ? $t('litehttpd.cap_pqc_yes') : $t('litehttpd.cap_pqc_no') }}
          </span>
          <span
            class="badge mono"
            :class="capabilities.rtreport_available ? 'ok' : 'warn'"
          >
            {{ $t('litehttpd.cap_rtreport') }}: {{ capabilities.rtreport_available ? $t('litehttpd.cap_available') : $t('litehttpd.cap_unavailable') }}
          </span>
          <div class="spacer"></div>
          <button type="button" class="btn btn-sm" :disabled="capabilitiesLoading" @click="loadCapabilities">
            {{ $t('common.refresh') }}
          </button>
        </template>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="tabs">
        <button class="tab-btn" :class="{ active: activeTab === 'audit' }" @click="switchTab('audit')">
          {{ $t('litehttpd.tab_audit') }}
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'explain' }" @click="switchTab('explain')">
          {{ $t('litehttpd.tab_explain') }}
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'bot_challenge' }" @click="switchTab('bot_challenge')">
          {{ $t('litehttpd.tab_bot_challenge') }}
        </button>
        <button v-if="isAdmin" class="tab-btn" :class="{ active: activeTab === 'global_config' }" @click="switchTab('global_config')">
          {{ $t('litehttpd.tab_global_config') }}
        </button>
        <button v-if="isAdmin" class="tab-btn" :class="{ active: activeTab === 'telemetry' }" @click="switchTab('telemetry')">
          {{ $t('litehttpd.tab_telemetry') }}
        </button>
        <button v-if="isAdmin" class="tab-btn" :class="{ active: activeTab === 'confconv' }" @click="switchTab('confconv')">
          {{ $t('litehttpd.tab_confconv') }}
        </button>
        <button v-if="isAdmin" class="tab-btn" :class="{ active: activeTab === 'advanced_security' }" @click="switchTab('advanced_security')">
          {{ $t('litehttpd.tab_advanced_security') }}
        </button>
        <button v-if="isAdmin" class="tab-btn" :class="{ active: activeTab === 'integrity' }" @click="switchTab('integrity')">
          {{ $t('litehttpd.tab_integrity') }}
        </button>
      </div>

      <!-- Empty state when site-scoped tab (except audit when admin can still run OLS audit) has no site selected -->
      <div
        v-if="(activeTab === 'explain' || activeTab === 'bot_challenge') && !selectedSite"
        class="card empty-box"
      >
        <p class="muted">{{ $t('litehttpd.no_site_selected') }}</p>
      </div>

      <!-- TAB: M5-1 / v3.4.1 Advanced Security & AI Policy Center -->
      <section v-else-if="activeTab === 'advanced_security'">
        <LiteHttpdAdvancedSecurity :site-id="selectedSite" :capabilities="capabilities" />
      </section>

      <!-- TAB 1: .htaccess Audit + Server OLS & WP Static Audit (Admin) -->
      <section v-else-if="activeTab === 'audit'">
        <div v-if="!selectedSite" class="card empty-box">
          <p class="muted">{{ $t('litehttpd.no_site_selected') }}</p>
        </div>
        <template v-else>
          <div class="card">
            <div class="row" style="align-items: center">
              <div>
                <h2 style="margin: 0">{{ $t('litehttpd.audit_heading') }}</h2>
                <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.audit_desc') }}</p>
              </div>
              <div class="spacer"></div>
              <label class="inline-check">
                <input type="checkbox" v-model="auditStrict" style="width: auto" />
                <span>{{ $t('litehttpd.audit_strict') }}</span>
              </label>
              <button class="btn primary" :disabled="auditBusy" @click="runAudit">
                {{ auditBusy ? $t('litehttpd.running') : $t('litehttpd.run_audit') }}
              </button>
            </div>
          </div>

          <div v-if="auditResult" class="card">
            <div class="row" style="align-items: center; margin-bottom: 14px">
              <h2 style="margin: 0">{{ $t('litehttpd.audit_result') }}</h2>
              <span class="badge" :class="auditResult.passed ? 'ok' : 'err'">
                {{ auditResult.passed ? $t('litehttpd.status_passed') : $t('litehttpd.status_failed') }}
              </span>
              <span v-if="auditResult.job_id" class="muted mono" style="font-size: 12px">
                {{ auditResult.job_id }}
              </span>
            </div>

            <div v-if="auditSummary" class="kpi-grid">
              <div class="kpi">
                <div class="kpi-label">{{ $t('litehttpd.metric_files') }}</div>
                <div class="kpi-val">{{ auditSummary.files_scanned ?? 0 }}</div>
              </div>
              <div class="kpi">
                <div class="kpi-label">{{ $t('litehttpd.metric_supported') }}</div>
                <div class="kpi-val kpi-ok">{{ auditSummary.supported ?? 0 }}</div>
              </div>
              <div class="kpi">
                <div class="kpi-label">{{ $t('litehttpd.metric_partial') }}</div>
                <div class="kpi-val kpi-warn">{{ auditSummary.partial ?? 0 }}</div>
              </div>
              <div class="kpi">
                <div class="kpi-label">{{ $t('litehttpd.metric_unsupported') }}</div>
                <div class="kpi-val kpi-err">{{ auditSummary.unsupported ?? 0 }}</div>
              </div>
            </div>

            <div v-if="auditFindings.length" class="table-wrap" style="margin-top: 16px">
              <table>
                <thead>
                  <tr>
                    <th>{{ $t('litehttpd.col_file') }}</th>
                    <th>{{ $t('litehttpd.col_line') }}</th>
                    <th>{{ $t('litehttpd.col_severity') }}</th>
                    <th>{{ $t('litehttpd.col_message') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(f, i) in auditFindings" :key="i">
                    <td class="mono">{{ f.file }}</td>
                    <td class="mono">{{ f.line || '-' }}</td>
                    <td>
                      <span class="badge" :class="f.level === 'error' || f.status === 'unsupported' ? 'err' : 'warn'">
                        {{ f.level || f.status || 'info' }}
                      </span>
                    </td>
                    <td>{{ f.message || f.directive || JSON.stringify(f) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p v-else class="muted" style="margin: 12px 0 0">{{ $t('litehttpd.audit_clean') }}</p>

            <details style="margin-top: 14px">
              <summary class="muted" style="cursor: pointer; font-size: 12px">{{ $t('litehttpd.raw_json') }}</summary>
              <pre class="code-box mono">{{ formatJSON(auditResult.report ?? auditResult.raw) }}</pre>
            </details>
          </div>
        </template>

        <!-- Admin: Server OLS & WordPress Static Configuration Audit -->
        <div v-if="isAdmin" class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.ols_audit_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.ols_audit_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <button
              class="btn primary"
              :disabled="olsAuditBusy || olsAuditExplicitlyUnsupported"
              @click="runOLSAudit"
            >
              {{ olsAuditBusy ? $t('litehttpd.running') : $t('litehttpd.ols_audit_run') }}
            </button>
          </div>

          <div v-if="olsAuditExplicitlyUnsupported" class="alert warn" style="margin-bottom: 12px">
            {{ $t('litehttpd.ols_audit_unsupported') }}
          </div>

          <div v-if="sites.length" style="margin-bottom: 12px">
            <label style="margin: 0 0 6px">{{ $t('litehttpd.ols_audit_wp_sites') }}</label>
            <div class="chip-grid">
              <label v-for="s in sites" :key="s.id" class="inline-check site-chip">
                <input
                  type="checkbox"
                  :value="s.id"
                  v-model="olsAuditWPSites"
                  style="width: auto"
                />
                <span class="mono">{{ s.name }} ({{ s.id }})</span>
              </label>
            </div>
            <p v-if="!olsAuditWPSites.length" class="muted text-sm" style="margin: 6px 0 0">
              {{ $t('litehttpd.ols_audit_wp_none') }}
            </p>
          </div>

          <template v-if="olsAuditResult">
            <div class="row" style="align-items: center; margin: 12px 0 10px">
              <h3 style="margin: 0">{{ $t('litehttpd.ols_audit_result') }}</h3>
              <span class="badge" :class="olsAuditResult.exit_code === 0 ? 'ok' : 'warn'">
                exit={{ olsAuditResult.exit_code }}
              </span>
              <span v-if="olsAuditResult.ols_config" class="muted mono text-sm">{{ olsAuditResult.ols_config }}</span>
            </div>

            <div v-if="olsAuditFindings.length" class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{{ $t('litehttpd.ols_audit_col_rule') }}</th>
                    <th>{{ $t('litehttpd.col_severity') }}</th>
                    <th>{{ $t('litehttpd.col_file') }} / {{ $t('litehttpd.col_line') }}</th>
                    <th>{{ $t('litehttpd.col_message') }}</th>
                    <th>{{ $t('litehttpd.ols_audit_col_remediation') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(f, i) in olsAuditFindings" :key="i">
                    <td class="mono"><strong>{{ f.rule_id }}</strong></td>
                    <td>
                      <span class="badge" :class="severityClass(f.severity)">
                        {{ f.severity }}
                      </span>
                    </td>
                    <td class="mono" style="font-size: 12px">
                      {{ f.file || '-' }}<span v-if="f.line">:{{ f.line }}</span>
                    </td>
                    <td>{{ f.message }}</td>
                    <td class="muted" style="font-size: 12.5px">{{ f.remediation || '-' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p v-else class="muted" style="margin: 8px 0 0">{{ $t('litehttpd.ols_audit_clean') }}</p>

            <details style="margin-top: 12px">
              <summary class="muted" style="cursor: pointer; font-size: 12px">{{ $t('litehttpd.raw_json') }}</summary>
              <pre class="code-box mono">{{ formatJSON(olsAuditResult.report ?? olsAuditResult.raw) }}</pre>
            </details>
          </template>
        </div>
      </section>

      <!-- TAB 2: Request Policy Explain -->
      <section v-else-if="activeTab === 'explain'">
        <div class="card">
          <h2>{{ $t('litehttpd.explain_heading') }}</h2>
          <p class="muted" style="margin: 0 0 14px; font-size: 13px">{{ $t('litehttpd.explain_desc') }}</p>

          <div class="form-grid">
            <div>
              <label>{{ $t('litehttpd.field_method') }}</label>
              <select v-model="explainForm.method">
                <option v-for="m in httpMethods" :key="m" :value="m">{{ m }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.field_uri') }}</label>
              <input v-model="explainForm.uri" placeholder="/wp-login.php" />
            </div>
            <div>
              <label>{{ $t('litehttpd.field_host') }}</label>
              <input v-model="explainForm.host" placeholder="example.com" />
            </div>
            <div>
              <label>{{ $t('litehttpd.field_ip') }}</label>
              <input v-model="explainForm.ip" placeholder="203.0.113.10" />
            </div>
            <div style="grid-column: span 2">
              <label>{{ $t('litehttpd.field_ua') }}</label>
              <input v-model="explainForm.ua" placeholder="Mozilla/5.0 ..." />
            </div>
            <div>
              <label>{{ $t('litehttpd.field_sim_http_fails') }}</label>
              <input type="number" min="0" max="10000" v-model.number="explainForm.sim_http_fails" />
            </div>
            <div>
              <label>{{ $t('litehttpd.field_sim_challenge_fails') }}</label>
              <input type="number" min="0" max="1000" v-model.number="explainForm.sim_challenge_fails" />
            </div>
            <div style="grid-column: 1 / -1">
              <label>{{ $t('litehttpd.field_auth_header') }}</label>
              <div class="row" style="align-items: center; gap: 8px; flex-wrap: nowrap">
                <input
                  v-model="explainForm.auth_header"
                  :type="showAuthHeader ? 'text' : 'password'"
                  autocomplete="off"
                  class="mono"
                  placeholder="Bearer ..."
                  style="flex: 1"
                />
                <button type="button" class="btn btn-sm" @click="showAuthHeader = !showAuthHeader">
                  {{ showAuthHeader ? $t('litehttpd.field_auth_header_hide') : $t('litehttpd.field_auth_header_show') }}
                </button>
              </div>
              <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('litehttpd.field_auth_header_hint') }}</p>
            </div>
            <div style="grid-column: 1 / -1">
              <label>{{ $t('litehttpd.field_custom_headers') }}</label>
              <textarea
                v-model="explainHeadersText"
                rows="3"
                class="mono"
                placeholder="Accept: application/json&#10;X-Custom-Debug: 1"
              ></textarea>
              <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('litehttpd.field_custom_headers_hint') }}</p>
            </div>
          </div>

          <div class="row" style="margin-top: 14px; align-items: center">
            <label class="inline-check">
              <input type="checkbox" v-model="explainForm.https" style="width: auto" />
              <span>{{ $t('litehttpd.field_https') }}</span>
            </label>
            <label class="inline-check">
              <input type="checkbox" v-model="explainForm.sim_pow_cleared" style="width: auto" />
              <span>{{ $t('litehttpd.field_sim_pow_cleared') }}</span>
            </label>
            <label class="inline-check">
              <input type="checkbox" v-model="explainForm.use_bot_bundle" style="width: auto" />
              <span>{{ $t('litehttpd.field_use_bot_bundle') }}</span>
            </label>
            <div class="spacer"></div>
            <button class="btn primary" :disabled="explainBusy" @click="runExplain">
              {{ explainBusy ? $t('litehttpd.running') : $t('litehttpd.run_explain') }}
            </button>
          </div>
        </div>

        <!-- Apache 2.4 Parity Annotations Highlight -->
        <div v-if="explainParityItems.length" class="card parity-card">
          <h2 style="margin: 0 0 4px">{{ $t('litehttpd.explain_parity_heading') }}</h2>
          <p class="muted text-sm" style="margin: 0 0 10px">{{ $t('litehttpd.explain_parity_desc') }}</p>
          <div class="parity-list">
            <div v-for="(item, idx) in explainParityItems" :key="idx" class="parity-item">
              <div class="row" style="align-items: center; gap: 8px">
                <span class="badge warn mono">{{ item.tag }}</span>
                <strong v-if="item.title">{{ item.title }}</strong>
              </div>
              <p style="margin: 4px 0 0; font-size: 13px">{{ item.detail }}</p>
            </div>
          </div>
        </div>

        <div v-if="explainResult" class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <h2 style="margin: 0">{{ $t('litehttpd.explain_result') }}</h2>
            <span class="badge" :class="explainResult.exit_code === 0 ? 'ok' : 'warn'">
              exit={{ explainResult.exit_code ?? 0 }}
            </span>
          </div>
          <pre class="code-box mono">{{ formatJSON(explainResult.result ?? explainResult.raw ?? explainResult) }}</pre>
        </div>
      </section>

      <!-- TAB 3: 5D BotChallenge & ALTCHA v1 -->
      <section v-else-if="activeTab === 'bot_challenge'">
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 12px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.bc_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.bc_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <label class="inline-check">
              <input type="checkbox" v-model="bc.enabled" style="width: auto" />
              <strong>{{ $t('litehttpd.bc_enabled') }}</strong>
            </label>
          </div>

          <div class="form-grid">
            <div>
              <label>{{ $t('litehttpd.bc_mode') }}</label>
              <select v-model="bc.mode">
                <option value="on-demand">on-demand</option>
                <option value="always">always</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_provider') }}</label>
              <select v-model="bc.provider">
                <option value="altcha">ALTCHA v1 (altcha)</option>
                <option value="builtin">Built-in PoW (builtin)</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_difficulty') }}</label>
              <input type="number" min="8" max="24" v-model.number="bc.difficulty" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_ttl') }}</label>
              <input type="number" min="60" max="604800" v-model.number="bc.ttl" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_preset') }}</label>
              <select v-model="bc.preset">
                <option value="">{{ $t('litehttpd.bc_preset_none') }}</option>
                <option value="wp-login">wp-login</option>
                <option value="ai-bots">ai-bots</option>
                <option value="wp-dynamic">{{ $t('litehttpd.bc_preset_wp_dynamic') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_action') }}</label>
              <select v-model="bc.action">
                <option value="challenge">challenge</option>
                <option value="deny">deny</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_fail_limit') }}</label>
              <input type="number" min="0" max="10000" v-model.number="bc.fail_limit" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_fail_window') }}</label>
              <input type="number" min="10" max="3600" v-model.number="bc.fail_window" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_conn_limit') }}</label>
              <input type="number" min="0" max="10000" v-model.number="bc.conn_limit" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_max_tries') }}</label>
              <input type="number" min="1" max="50" v-model.number="bc.max_tries" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_block_ttl') }}</label>
              <input type="number" min="10" max="86400" v-model.number="bc.block_ttl" />
            </div>
            <div>
              <label>{{ $t('litehttpd.bc_escalate') }}</label>
              <select v-model="bc.escalate">
                <option value="none">none</option>
                <option value="firewall">firewall</option>
              </select>
            </div>
            <div style="grid-column: span 2">
              <label>{{ $t('litehttpd.bc_exempt_ua') }}</label>
              <input v-model="bc.exempt_ua" placeholder="Googlebot|Bingbot" />
            </div>
          </div>

          <div class="row" style="margin-top: 14px; align-items: center">
            <label class="inline-check">
              <input type="checkbox" v-model="bc.debug_header" style="width: auto" />
              <span>{{ $t('litehttpd.bc_debug_header') }}</span>
            </label>
            <div class="spacer"></div>
            <button class="btn primary" :disabled="bcSaving || bcLoading || !bcLoaded" @click="saveBotChallenge">
              {{ bcSaving ? $t('litehttpd.saving') : $t('litehttpd.bc_save') }}
            </button>
          </div>
        </div>

        <div class="card">
          <h2>{{ $t('litehttpd.bc_preview_heading') }}</h2>
          <pre class="code-box mono">{{ bcPreview || $t('litehttpd.bc_preview_disabled') }}</pre>
        </div>
      </section>

      <!-- TAB: Global Module Config (Admin, v3.1+, CAS expected_sha256) -->
      <section v-else-if="activeTab === 'global_config' && isAdmin">
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.gc_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.gc_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <button type="button" class="btn btn-sm" :disabled="gcLoading" @click="loadGlobalConfig">
              {{ $t('common.refresh') }}
            </button>
          </div>

          <div v-if="showGlobalConfigVersionHint" class="alert warn" style="margin-bottom: 12px">
            {{ $t('litehttpd.gc_v31_hint', { version: capabilities?.ols_version || 'unknown' }) }}
          </div>
          <div v-if="gcConflict409" class="alert error" style="margin-bottom: 12px">
            {{ $t('litehttpd.gc_conflict_409') }}
          </div>
          <div v-if="gcAdminConflictState" class="alert warn" style="margin-bottom: 12px">
            {{ $t('litehttpd.gc_conflict_note', { state: gcAdminConflictState }) }}
          </div>

          <div class="kv-strip" v-if="gcPath || gcSha256">
            <span class="badge mono">{{ $t('litehttpd.gc_path') }}: {{ gcPath || '-' }}</span>
            <span class="badge mono">{{ $t('litehttpd.gc_sha') }}: {{ shortHash(gcSha256) }}</span>
          </div>

          <p class="muted text-sm" style="margin: 8px 0 12px">{{ $t('litehttpd.gc_clear_hint') }}</p>

          <h3>{{ $t('litehttpd.gc_section_core') }}</h3>
          <div class="form-grid" style="margin-bottom: 16px">
            <div>
              <label>{{ $t('litehttpd.gc_ls_enabled') }}</label>
              <select v-model="gcForm.enabled">
                <option value="0">{{ $t('litehttpd.gc_enabled_off') }}</option>
                <option value="1">{{ $t('litehttpd.gc_enabled_on') }}</option>
              </select>
            </div>
            <div>
              <label>{{ $t('litehttpd.gc_stat_cache_ttl') }}</label>
              <input v-model="gcForm.stat_cache_ttl_ms" class="mono" placeholder="0..5000" />
            </div>
            <div>
              <label>{{ $t('litehttpd.gc_policy_sign_mode') }}</label>
              <select v-model="gcForm.policy_sign_mode">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="off">off</option>
                <option value="verify">verify</option>
                <option value="warn">warn</option>
                <option value="enforce">enforce</option>
                <option value="enforce-root">enforce-root</option>
              </select>
            </div>
          </div>

          <h3>{{ $t('litehttpd.gc_section_bc') }}</h3>
          <div class="form-grid" style="margin-bottom: 16px">
            <div>
              <label>BotChallenge</label>
              <select v-model="gcForm.bot_challenge">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
            <div>
              <label>BotChallengeMode</label>
              <select v-model="gcForm.bot_challenge_mode">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on-demand">on-demand</option>
                <option value="always">always</option>
              </select>
            </div>
            <div>
              <label>BotChallengeProvider</label>
              <select v-model="gcForm.bot_challenge_provider">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="altcha">altcha</option>
                <option value="builtin">builtin</option>
              </select>
            </div>
            <div>
              <label>BotChallengeDifficulty</label>
              <input v-model="gcForm.bot_challenge_difficulty" class="mono" placeholder="8..24" />
            </div>
            <div>
              <label>BotChallengeTTL</label>
              <input v-model="gcForm.bot_challenge_ttl" class="mono" placeholder="60..604800" />
            </div>
            <div>
              <label>BotChallengeAction</label>
              <select v-model="gcForm.bot_challenge_action">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="challenge">challenge</option>
                <option value="deny">deny</option>
              </select>
            </div>
            <div>
              <label>BotChallengeEscalate</label>
              <select v-model="gcForm.bot_challenge_escalate">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="none">none</option>
                <option value="firewall">firewall</option>
              </select>
            </div>
            <div>
              <label>BotChallengePreset</label>
              <select v-model="gcForm.bot_challenge_preset">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="wp-login">wp-login</option>
                <option value="ai-bots">ai-bots</option>
                <option value="wp-dynamic">wp-dynamic</option>
              </select>
            </div>
          </div>

          <h3>{{ $t('litehttpd.gc_section_altcha') }}</h3>
          <div class="form-grid" style="margin-bottom: 16px">
            <div>
              <label>ALTCHA</label>
              <select v-model="gcForm.altcha">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
            <div>
              <label>ALTCHAMaxNumber</label>
              <input v-model="gcForm.altcha_max_number" class="mono" placeholder="100000" />
            </div>
            <div>
              <label>ALTCHAInvisible</label>
              <select v-model="gcForm.altcha_invisible">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
          </div>

          <h3>{{ $t('litehttpd.gc_section_rate') }}</h3>
          <div class="form-grid" style="margin-bottom: 16px">
            <div>
              <label>RateLimit</label>
              <input v-model="gcForm.rate_limit" class="mono" placeholder="120/1m burst=20 action=challenge" />
            </div>
            <div>
              <label>BruteForceProtection</label>
              <select v-model="gcForm.brute_force_protection">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
            <div>
              <label>BruteForceAllowedAttempts</label>
              <input v-model="gcForm.brute_force_allowed_attempts" class="mono" placeholder="5" />
            </div>
            <div>
              <label>BruteForceWindow</label>
              <input v-model="gcForm.brute_force_window" class="mono" placeholder="300" />
            </div>
            <div>
              <label>BruteForceAction</label>
              <select v-model="gcForm.brute_force_action">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="deny">deny</option>
                <option value="challenge">challenge</option>
                <option value="ban">ban</option>
              </select>
            </div>
          </div>

          <h3>{{ $t('litehttpd.gc_section_ai') }}</h3>
          <div class="form-grid" style="margin-bottom: 16px">
            <div>
              <label>AIPolicy</label>
              <input v-model="gcForm.ai_policy" class="mono" placeholder="search=allow ai-train=deny ai-input=allow" />
            </div>
            <div>
              <label>AIPolicySignal</label>
              <select v-model="gcForm.ai_policy_signal">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
            <div>
              <label>AIPolicyVerify</label>
              <select v-model="gcForm.ai_policy_verify">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="off">off</option>
                <option value="spoof-deny">spoof-deny</option>
                <option value="spoof-challenge">spoof-challenge</option>
                <option value="require-verified">require-verified</option>
              </select>
            </div>
            <div>
              <label>VerifiedBot</label>
              <select v-model="gcForm.verified_bot">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="on">on</option>
                <option value="off">off</option>
              </select>
            </div>
            <div>
              <label>VerifiedBotSigPolicy</label>
              <select v-model="gcForm.verified_bot_sig_policy">
                <option value="">{{ $t('litehttpd.gc_inherit') }}</option>
                <option value="strict">strict</option>
                <option value="compat">compat</option>
              </select>
            </div>
          </div>

          <div class="row" style="align-items: center; margin-top: 12px">
            <label class="inline-check">
              <input type="checkbox" v-model="gcReload" style="width: auto" />
              <span>{{ $t('litehttpd.gc_reload_label') }}</span>
            </label>
            <div class="spacer"></div>
            <button type="button" class="btn primary" :disabled="gcSaving || gcLoading || !gcSha256" @click="saveGlobalConfig">
              {{ gcSaving ? $t('litehttpd.saving') : $t('litehttpd.gc_save') }}
            </button>
          </div>
        </div>
      </section>

      <!-- TAB: Live Telemetry (.rtreport + SHM CL9/CL10, Admin Only) -->
      <section v-else-if="activeTab === 'telemetry' && isAdmin">
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 12px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.tel_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.tel_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <label class="inline-check">
              <input type="checkbox" v-model="telAutoRefresh" style="width: auto" />
              <span>{{ $t('litehttpd.tel_auto_refresh') }}</span>
            </label>
            <button type="button" class="btn primary btn-sm" :disabled="telLoading" @click="loadTelemetry">
              {{ telLoading ? $t('litehttpd.running') : $t('common.refresh') }}
            </button>
          </div>

          <template v-if="telemetry">
            <h3>{{ $t('litehttpd.tel_rt_heading') }}</h3>
            <div v-if="!telemetry.rtreport_available" class="alert warn" style="margin-bottom: 12px">
              {{ $t('litehttpd.tel_rt_unavailable', { status: telemetry.rtreport_status || 'unavailable' }) }}
              <span v-if="telemetry.rtreport_error" class="mono"> — {{ telemetry.rtreport_error }}</span>
            </div>
            <template v-else-if="rtReport">
              <div class="kv-strip" style="margin-bottom: 12px">
                <span v-if="rtReport.version" class="badge mono">{{ rtReport.version }}</span>
                <span v-if="rtReport.uptime" class="badge mono">{{ $t('litehttpd.tel_uptime') }}: {{ rtReport.uptime }}</span>
                <span class="badge mono">{{ $t('litehttpd.tel_worker_files') }}: {{ rtReport.worker_files ?? 0 }}</span>
                <span class="badge mono">{{ $t('litehttpd.tel_shm_status') }}: {{ telemetry.shm_status || '-' }}</span>
              </div>

              <div class="kpi-grid">
                <div class="kpi">
                  <div class="kpi-label">{{ $t('litehttpd.tel_rps') }}</div>
                  <div class="kpi-val tabular">{{ formatNum(rtReport.global_req_rate?.req_per_sec, 1) }}</div>
                  <div class="muted text-sm mono">req={{ rtReport.global_req_rate?.req_processing ?? 0 }} / tot={{ rtReport.global_req_rate?.tot_reqs ?? 0 }}</div>
                </div>
                <div class="kpi">
                  <div class="kpi-label">{{ $t('litehttpd.tel_pub_cache_hit') }}</div>
                  <div class="kpi-val kpi-ok tabular">{{ pubCacheHitPct }}</div>
                  <div class="muted text-sm mono">{{ $t('litehttpd.tel_hits_per_sec', { rate: formatNum(rtReport.global_req_rate?.pub_cache_hits_per_sec, 1) }) }}</div>
                </div>
                <div class="kpi">
                  <div class="kpi-label">{{ $t('litehttpd.tel_priv_cache_hit') }}</div>
                  <div class="kpi-val tabular">{{ privCacheHitPct }}</div>
                  <div class="muted text-sm mono">{{ $t('litehttpd.tel_hits_per_sec', { rate: formatNum(rtReport.global_req_rate?.private_cache_hits_per_sec, 1) }) }}</div>
                </div>
                <div class="kpi">
                  <div class="kpi-label">{{ $t('litehttpd.tel_active_conn') }}</div>
                  <div class="kpi-val tabular">{{ rtReport.plain_conn ?? 0 }} / {{ rtReport.ssl_conn ?? 0 }}</div>
                  <div class="muted text-sm mono">max={{ rtReport.max_conn ?? 0 }} idle={{ rtReport.idle_conn ?? 0 }}</div>
                </div>
                <div class="kpi">
                  <div class="kpi-label">{{ $t('litehttpd.tel_bandwidth') }}</div>
                  <div class="kpi-val tabular" style="font-size: 16px">{{ formatBps(rtReport.bps_in) }} / {{ formatBps(rtReport.bps_out) }}</div>
                  <div class="muted text-sm mono">SSL: {{ formatBps(rtReport.ssl_bps_in) }} / {{ formatBps(rtReport.ssl_bps_out) }}</div>
                </div>
              </div>

              <div style="margin-top: 16px">
                <div class="row" style="align-items: center; margin-bottom: 8px">
                  <h3 style="margin: 0">{{ $t('litehttpd.tel_extapp_heading') }}</h3>
                  <span v-if="extAppWaitQCount > 0" class="badge err">
                    {{ $t('litehttpd.tel_waitq_warn', { count: extAppWaitQCount }) }}
                  </span>
                </div>
                <div v-if="(rtReport.ext_apps || []).length" class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>{{ $t('litehttpd.tel_col_type') }}</th>
                        <th>{{ $t('litehttpd.tel_col_vhost') }}</th>
                        <th>{{ $t('litehttpd.tel_col_name') }}</th>
                        <th>{{ $t('litehttpd.tel_col_pool') }}</th>
                        <th>{{ $t('litehttpd.tel_col_inuse') }}</th>
                        <th>{{ $t('litehttpd.tel_col_idle') }}</th>
                        <th>{{ $t('litehttpd.tel_col_waitq') }}</th>
                        <th>{{ $t('litehttpd.tel_col_rps') }}</th>
                        <th>{{ $t('litehttpd.tel_col_total') }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="(app, i) in rtReport.ext_apps"
                        :key="i"
                        :class="{ 'waitq-row': Number(app.waitq_depth) > 0 }"
                      >
                        <td class="mono">{{ app.type }}</td>
                        <td class="mono">{{ app.vhost || '-' }}</td>
                        <td class="mono"><strong>{{ app.name }}</strong></td>
                        <td class="mono">{{ app.pool_size ?? 0 }} / {{ app.emax_conn ?? 0 }}</td>
                        <td class="mono">{{ app.inuse_conn ?? 0 }}</td>
                        <td class="mono">{{ app.idle_conn ?? 0 }}</td>
                        <td>
                          <span class="badge mono" :class="Number(app.waitq_depth) > 0 ? 'err' : 'ok'">
                            {{ app.waitq_depth ?? 0 }}
                          </span>
                        </td>
                        <td class="mono">{{ formatNum(app.req_per_sec, 1) }}</td>
                        <td class="mono">{{ app.tot_reqs ?? 0 }}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <p v-else class="muted text-sm">{{ $t('litehttpd.tel_extapp_empty') }}</p>
              </div>
            </template>
          </template>
        </div>

        <!-- SHM CL9 Card -->
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <h2 style="margin: 0">{{ $t('litehttpd.tel_cl9_heading') }}</h2>
            <span class="badge mono" :class="shmHasCL9 ? 'ok' : 'warn'">
              {{ shmHasCL9 ? 'CL9 ACTIVE' : 'DEGRADED' }}
            </span>
          </div>
          <div v-if="!shmHasCL9" class="alert warn" style="margin: 0">
            {{ $t('litehttpd.tel_cl9_degraded') }}
          </div>
          <div v-else class="kpi-grid">
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_policy_epoch') }}</div>
              <div class="kpi-val tabular">{{ telemetry.shm.policy_epoch }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_dir_plan_hits') }}</div>
              <div class="kpi-val kpi-ok tabular">{{ telemetry.shm.dir_plan_hits_total }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_stat_cache_hits') }}</div>
              <div class="kpi-val kpi-ok tabular">{{ telemetry.shm.stat_cache_hits_total }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_stat_cache_neg_hits') }}</div>
              <div class="kpi-val tabular">{{ telemetry.shm.stat_cache_neg_hits_total }}</div>
            </div>
          </div>
        </div>

        <!-- SHM CL10 Card -->
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <h2 style="margin: 0">{{ $t('litehttpd.tel_cl10_heading') }}</h2>
            <span class="badge mono" :class="shmHasCL10 ? 'ok' : 'warn'">
              {{ shmHasCL10 ? 'CL10 ACTIVE' : 'DEGRADED' }}
            </span>
          </div>
          <div v-if="!shmHasCL10" class="alert warn" style="margin: 0">
            {{ $t('litehttpd.tel_cl10_degraded') }}
          </div>
          <div v-else class="kpi-grid">
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_edge_auth_pass') }}</div>
              <div class="kpi-val kpi-ok tabular">{{ telemetry.shm.edge_auth_pass_total }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_edge_auth_deny') }}</div>
              <div class="kpi-val kpi-err tabular">{{ telemetry.shm.edge_auth_deny_total }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label mono">{{ $t('litehttpd.tel_edge_auth_ratelimit') }}</div>
              <div class="kpi-val kpi-warn tabular">{{ telemetry.shm.edge_auth_ratelimit_total }}</div>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB 4: Apache Migration Wizard (litehttpd-confconv sandbox, Admin Only) -->
      <section v-else-if="activeTab === 'confconv' && isAdmin">
        <div class="card">
          <h2 style="margin: 0">{{ $t('litehttpd.confconv_heading') }}</h2>
          <p class="muted" style="margin: 4px 0 14px; font-size: 13px">{{ $t('litehttpd.confconv_desc') }}</p>

          <label>{{ $t('litehttpd.confconv_input_label') }}</label>
          <textarea
            v-model="confconvForm.apache_conf"
            rows="10"
            class="mono"
            style="width: 100%; font-size: 12px"
            placeholder="<VirtualHost *:80>&#10;  ServerName example.com&#10;  DocumentRoot /var/www/html&#10;</VirtualHost>"
          ></textarea>

          <div class="row" style="margin-top: 12px; align-items: flex-end; gap: 12px">
            <div style="flex: 1; max-width: 320px">
              <label>{{ $t('litehttpd.confconv_portmap_label') }}</label>
              <input v-model="confconvForm.portmap" placeholder="80:8080,443:8443" class="mono" />
            </div>
            <div class="spacer"></div>
            <button class="btn primary" :disabled="confconvBusy || !confconvForm.apache_conf.trim()" @click="runConfConv">
              {{ confconvBusy ? $t('litehttpd.running') : $t('litehttpd.confconv_run_btn') }}
            </button>
          </div>
        </div>

        <div v-if="confconvResult" class="card">
          <div class="row" style="align-items: center; margin-bottom: 12px">
            <h2 style="margin: 0">{{ $t('litehttpd.confconv_result_heading') }}</h2>
            <span class="badge" :class="confconvResult.passed ? 'ok' : 'err'">
              {{ confconvResult.passed ? $t('litehttpd.status_passed') : $t('litehttpd.status_failed') }}
            </span>
            <span class="muted mono" style="font-size: 12px">{{ confconvResult.tool }}</span>
          </div>

          <div v-if="confconvResult.stderr" class="alert warn" style="margin-bottom: 12px">
            <pre class="mono" style="margin: 0; white-space: pre-wrap; font-size: 12px">{{ confconvResult.stderr }}</pre>
          </div>

          <div v-if="confconvResult.listeners_conf" style="margin-bottom: 14px">
            <h3 style="margin: 0 0 6px; font-size: 13px">listeners.conf</h3>
            <pre class="code-box mono">{{ confconvResult.listeners_conf }}</pre>
          </div>
          <div v-if="confconvResult.vhosts_conf" style="margin-bottom: 14px">
            <h3 style="margin: 0 0 6px; font-size: 13px">vhosts.conf</h3>
            <pre class="code-box mono">{{ confconvResult.vhosts_conf }}</pre>
          </div>
          <div v-for="vh in confconvResult.vhosts || []" :key="vh.name" style="margin-bottom: 14px">
            <h3 style="margin: 0 0 6px; font-size: 13px">vhosts/{{ vh.name }}/vhconf.conf</h3>
            <pre class="code-box mono">{{ vh.vhconf }}</pre>
          </div>
        </div>
      </section>

      <!-- TAB 5: Tamper-Evident Audit Chain, External Signed Checkpoints & Durable Jobs (Admin Only) -->
      <section v-else-if="activeTab === 'integrity' && isAdmin">
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 12px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.audit_chain_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.audit_chain_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <button class="btn primary" :disabled="integrityBusy" @click="loadIntegrity">
              {{ integrityBusy ? $t('litehttpd.running') : $t('litehttpd.verify_chain_btn') }}
            </button>
          </div>

          <div v-if="chainReport" class="kpi-grid">
            <div class="kpi">
              <div class="kpi-label">{{ $t('litehttpd.chain_status') }}</div>
              <div class="kpi-val" :class="chainReport.valid ? 'kpi-ok' : 'kpi-err'">
                {{ chainReport.valid ? $t('litehttpd.chain_valid') : $t('litehttpd.chain_broken') }}
              </div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('litehttpd.chain_total') }}</div>
              <div class="kpi-val">{{ chainReport.total_entries }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('litehttpd.chain_chained') }}</div>
              <div class="kpi-val">{{ chainReport.chained_entries }}</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">{{ $t('litehttpd.chain_head') }}</div>
              <div class="mono" style="font-size: 11px; word-break: break-all">{{ chainReport.head_hash }}</div>
            </div>
          </div>
          <div v-if="chainReport && !chainReport.valid" class="alert error" style="margin-top: 12px">
            {{ chainReport.detail }} (id={{ chainReport.broken_at_id }})
          </div>
        </div>

        <!-- External Signed Audit Chain Checkpoints -->
        <div class="card">
          <div class="row" style="align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 10px">
            <div>
              <h2 style="margin: 0">{{ $t('litehttpd.checkpoints_heading') }}</h2>
              <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.checkpoints_desc') }}</p>
            </div>
            <div class="spacer"></div>
            <select v-model="cpDest" style="width: 140px">
              <option value="local">{{ $t('litehttpd.cp_dest_local') }}</option>
              <option value="s3">{{ $t('litehttpd.cp_dest_s3') }}</option>
              <option value="webhook">{{ $t('litehttpd.cp_dest_webhook') }}</option>
            </select>
            <input
              v-if="cpDest === 'webhook'"
              v-model="cpWebhook"
              placeholder="https://audit.example.com/hook"
              style="width: 260px"
            />
            <button class="btn primary" :disabled="cpBusy" @click="createCheckpoint">
              {{ cpBusy ? $t('litehttpd.running') : $t('litehttpd.cp_create_btn') }}
            </button>
          </div>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>{{ $t('litehttpd.chain_head') }}</th>
                <th>{{ $t('litehttpd.col_entries') }}</th>
                <th>{{ $t('litehttpd.col_key_ver') }}</th>
                <th>{{ $t('litehttpd.col_dest') }}</th>
                <th>{{ $t('litehttpd.col_status') }}</th>
                <th>{{ $t('litehttpd.col_time') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="cp in checkpoints" :key="cp.id">
                <td class="mono">#{{ cp.id }}</td>
                <td class="mono">{{ shortHash(cp.chain_head) }}</td>
                <td class="mono">{{ cp.chained_entries }}/{{ cp.total_entries }}</td>
                <td class="mono">{{ cp.key_version }}</td>
                <td class="mono">{{ cp.destination }}</td>
                <td><span class="badge" :class="(cp.status === 'pushed' || cp.status === 'local_only') ? 'ok' : 'err'">{{ cp.status }}</span></td>
                <td class="mono muted">{{ formatTime(cp.created_at) }}</td>
              </tr>
              <tr v-if="!checkpoints.length">
                <td colspan="7" class="muted">{{ $t('litehttpd.cp_empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <h2>{{ $t('litehttpd.jobs_heading') }}</h2>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>{{ $t('litehttpd.col_kind') }}</th>
                <th>{{ $t('litehttpd.col_target') }}</th>
                <th>{{ $t('litehttpd.col_status') }}</th>
                <th>{{ $t('litehttpd.col_started') }}</th>
                <th>{{ $t('litehttpd.col_error') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="j in jobsList" :key="j.id">
                <td class="mono">{{ j.id }}</td>
                <td class="mono">{{ j.kind }}</td>
                <td class="mono">{{ j.target }}</td>
                <td>
                  <span class="badge" :class="jobBadge(j.status)">{{ j.status }}</span>
                </td>
                <td class="mono muted">{{ formatTime(j.started_at || j.created_at) }}</td>
                <td class="muted" style="max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap" :title="j.error || ''">{{ j.error || '-' }}</td>
              </tr>
              <tr v-if="!jobsList.length">
                <td colspan="6" class="muted">{{ $t('litehttpd.jobs_empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <h2>{{ $t('litehttpd.audit_logs_heading') }}</h2>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>{{ $t('litehttpd.col_time') }}</th>
                <th>{{ $t('litehttpd.col_user') }}</th>
                <th>{{ $t('litehttpd.col_action') }}</th>
                <th>{{ $t('litehttpd.col_target') }}</th>
                <th>{{ $t('litehttpd.col_hash') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="a in auditLogs" :key="a.id">
                <td class="mono">{{ a.id }}</td>
                <td class="mono muted">{{ formatTime(a.timestamp) }}</td>
                <td>{{ a.user || '-' }}</td>
                <td class="mono">{{ a.action }}</td>
                <td class="mono">{{ a.target }}</td>
                <td class="mono muted">{{ shortHash(a.entry_hash) }}</td>
              </tr>
              <tr v-if="!auditLogs.length">
                <td colspan="6" class="muted">{{ $t('litehttpd.audit_logs_empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </Layout>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import LiteHttpdAdvancedSecurity from '../components/LiteHttpdAdvancedSecurity.vue'
import { api } from '../api'
import { useAuth } from '../stores/auth'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin')

const { sites, siteId: selectedSite, init: initSiteContext } = useSiteContext(() => onSiteChange())
const activeTab = ref('audit')
const error = ref('')
const notice = ref('')

// Capabilities state
const capabilities = ref(null)
const capabilitiesLoading = ref(false)
const capabilitiesLoaded = ref(false)

const hasAdminConflict = computed(() => {
  const st = capabilities.value?.litehttpd_admin_conflict
  return st === 'active' || st === 'enabled'
})
const workerLabel = computed(() => {
  const id = capabilities.value?.worker_identity
  if (!id) return '-'
  return `${id.worker_user || '-'}:${id.worker_group || '-'}`
})
const capHasCL9 = computed(() => {
  const c = capabilities.value
  return Boolean(c?.features?.cl9 || (Array.isArray(c?.shm_features) && c.shm_features.includes('cl9')))
})
const capHasCL10 = computed(() => {
  const c = capabilities.value
  return Boolean(c?.features?.cl10 || (Array.isArray(c?.shm_features) && c.shm_features.includes('cl10')))
})
const olsAuditExplicitlyUnsupported = computed(
  () => capabilitiesLoaded.value && capabilities.value?.features?.ols_audit === false
)

// Audit state
const auditStrict = ref(true)
const auditBusy = ref(false)
const auditResult = ref(null)
let auditSeq = 0

// OLS & WP Audit state
const olsAuditBusy = ref(false)
const olsAuditResult = ref(null)
const olsAuditWPSites = ref([])

// Explain state
const httpMethods = ['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']
const SENSITIVE_EXPLAIN_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'signature',
  'signature-input',
  'x-litehttpd-edgeauth',
])
const explainBusy = ref(false)
const explainResult = ref(null)
let explainSeq = 0
const showAuthHeader = ref(false)
const explainHeadersText = ref('')
const explainForm = reactive({
  uri: '/',
  method: 'GET',
  host: '',
  ip: '203.0.113.10',
  ua: 'Mozilla/5.0',
  https: true,
  sim_http_fails: 0,
  sim_challenge_fails: 0,
  sim_pow_cleared: false,
  auth_header: '',
  use_bot_bundle: false,
})

function defaultBotChallenge() {
  return {
    enabled: false,
    mode: 'on-demand',
    provider: 'altcha',
    difficulty: 16,
    ttl: 3600,
    preset: '',
    fail_limit: 0,
    fail_window: 300,
    conn_limit: 0,
    max_tries: 5,
    block_ttl: 600,
    action: 'challenge',
    escalate: 'none',
    debug_header: false,
    exempt_ua: '',
  }
}

// BotChallenge state
const bcSaving = ref(false)
const bcLoading = ref(false)
const bcLoaded = ref(false)
const bcServerBlock = ref('')
const bcDirty = ref(false)
let bcReqSeq = 0
const bc = reactive(defaultBotChallenge())
watch(
  bc,
  () => {
    if (bcLoaded.value && !bcLoading.value) bcDirty.value = true
  },
  { deep: true }
)

// Global module config (v3.1+, CAS) state
const GLOBAL_FIELD_DIRECTIVES = {
  stat_cache_ttl_ms: ['HTAccessStatCacheTTL', 'HTACCESS_STAT_CACHE_TTL_MS'],
  policy_sign_mode: ['PolicySignMode', 'LITEHTTPD_POLICY_SIGNING'],
  bot_challenge: ['BotChallenge'],
  bot_challenge_mode: ['BotChallengeMode'],
  bot_challenge_provider: ['BotChallengeProvider'],
  bot_challenge_difficulty: ['BotChallengeDifficulty'],
  bot_challenge_ttl: ['BotChallengeTTL'],
  bot_challenge_action: ['BotChallengeAction'],
  bot_challenge_escalate: ['BotChallengeEscalate'],
  bot_challenge_preset: ['BotChallengePreset'],
  altcha: ['ALTCHA'],
  altcha_max_number: ['ALTCHAMaxNumber'],
  altcha_invisible: ['ALTCHAInvisible'],
  rate_limit: ['RateLimit'],
  brute_force_protection: ['BruteForceProtection'],
  brute_force_allowed_attempts: ['BruteForceAllowedAttempts'],
  brute_force_window: ['BruteForceWindow'],
  brute_force_action: ['BruteForceAction'],
  ai_policy: ['AIPolicy'],
  ai_policy_signal: ['AIPolicySignal'],
  ai_policy_verify: ['AIPolicyVerify'],
  verified_bot: ['VerifiedBot'],
  verified_bot_sig_policy: ['VerifiedBotSigPolicy'],
}
function defaultGlobalConfigForm() {
  return {
    enabled: '0',
    stat_cache_ttl_ms: '',
    policy_sign_mode: '',
    bot_challenge: '',
    bot_challenge_mode: '',
    bot_challenge_provider: '',
    bot_challenge_difficulty: '',
    bot_challenge_ttl: '',
    bot_challenge_action: '',
    bot_challenge_escalate: '',
    bot_challenge_preset: '',
    altcha: '',
    altcha_max_number: '',
    altcha_invisible: '',
    rate_limit: '',
    brute_force_protection: '',
    brute_force_allowed_attempts: '',
    brute_force_window: '',
    brute_force_action: '',
    ai_policy: '',
    ai_policy_signal: '',
    ai_policy_verify: '',
    verified_bot: '',
    verified_bot_sig_policy: '',
  }
}
const gcLoading = ref(false)
const gcSaving = ref(false)
const gcPath = ref('')
const gcSha256 = ref('')
const gcReload = ref(true)
const gcConflict409 = ref(false)
const gcAdminConflict = ref('')
const gcInitialSnapshot = ref(defaultGlobalConfigForm())
const gcForm = reactive(defaultGlobalConfigForm())

const gcAdminConflictState = computed(() => {
  const st = gcAdminConflict.value
  return st === 'active' || st === 'enabled' ? st : ''
})

function parseSemverTuple(ver) {
  const m = String(ver || '').match(/(\d+)\.(\d+)(?:\.(\d+))?/)
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3] || 0)]
}

const showGlobalConfigVersionHint = computed(() => {
  if (!capabilitiesLoaded.value) return false
  if (capabilities.value?.features?.global_mod_config === false) return true
  const v = parseSemverTuple(capabilities.value?.ols_version)
  if (v && (v[0] < 3 || (v[0] === 3 && v[1] < 1))) return true
  return false
})

// Live Telemetry state
const telLoading = ref(false)
const telAutoRefresh = ref(false)
const telemetry = ref(null)
let telTimer = null

const rtReport = computed(() => telemetry.value?.rtreport || null)
const shmHasCL9 = computed(() => Boolean(telemetry.value?.shm_available && telemetry.value?.shm?.has_cl9))
const shmHasCL10 = computed(() => Boolean(telemetry.value?.shm_available && telemetry.value?.shm?.has_cl10))

const pubCacheHitPct = computed(() => {
  const g = rtReport.value?.global_req_rate
  if (!g) return '-'
  const denom = Number(g.req_per_sec) > 0 ? Number(g.req_per_sec) : Number(g.tot_reqs)
  const numer = Number(g.req_per_sec) > 0 ? Number(g.pub_cache_hits_per_sec) : Number(g.total_pub_cache_hits)
  if (!denom || denom <= 0) return '0.0%'
  return `${Math.min(100, (numer / denom) * 100).toFixed(1)}%`
})
const privCacheHitPct = computed(() => {
  const g = rtReport.value?.global_req_rate
  if (!g) return '-'
  const denom = Number(g.req_per_sec) > 0 ? Number(g.req_per_sec) : Number(g.tot_reqs)
  const numer = Number(g.req_per_sec) > 0 ? Number(g.private_cache_hits_per_sec) : Number(g.total_private_cache_hits)
  if (!denom || denom <= 0) return '0.0%'
  return `${Math.min(100, (numer / denom) * 100).toFixed(1)}%`
})
const extAppWaitQCount = computed(() => {
  const apps = rtReport.value?.ext_apps
  if (!Array.isArray(apps)) return 0
  return apps.filter((a) => Number(a.waitq_depth) > 0).length
})

watch(telAutoRefresh, (on) => {
  stopTelemetryTimer()
  if (on && activeTab.value === 'telemetry') {
    telTimer = setInterval(() => {
      if (activeTab.value === 'telemetry' && !telLoading.value) {
        loadTelemetry()
      }
    }, 5000)
  }
})

function stopTelemetryTimer() {
  if (telTimer) {
    clearInterval(telTimer)
    telTimer = null
  }
}

// Apache Migration (confconv) state
const confconvBusy = ref(false)
const confconvResult = ref(null)
const confconvForm = reactive({
  apache_conf: '',
  portmap: '',
})

// Integrity (admin) state
const integrityBusy = ref(false)
const chainReport = ref(null)
const jobsList = ref([])
const auditLogs = ref([])
const checkpoints = ref([])
const cpDest = ref('local')
const cpWebhook = ref('')
const cpBusy = ref(false)

const auditSummary = computed(() => auditResult.value?.report?.summary || null)
const auditFindings = computed(() => {
  const files = auditResult.value?.report?.files
  if (!Array.isArray(files)) return []
  const out = []
  for (const f of files) {
    if (Array.isArray(f.findings)) {
      for (const item of f.findings) {
        out.push({ file: f.path, ...item })
      }
    }
  }
  return out
})

const olsAuditFindings = computed(() => {
  const rep = olsAuditResult.value?.report
  if (!rep || typeof rep !== 'object') return []
  const collected = []
  const pushArr = (arr, fallbackScope) => {
    if (!Array.isArray(arr)) return
    for (const item of arr) {
      if (!item || typeof item !== 'object') continue
      collected.push({
        rule_id: item.rule_id || item.id || item.code || fallbackScope || 'LHT-AUDIT',
        severity: item.severity || item.level || item.status || 'warn',
        file: item.file || item.path || item.source || '',
        line: item.line || item.line_number || 0,
        message: item.message || item.description || item.title || item.directive || JSON.stringify(item),
        remediation: item.remediation || item.fix || item.recommendation || item.suggestion || '',
      })
    }
  }
  pushArr(rep.findings, 'LHT-OLS')
  pushArr(rep.ols_findings, 'LHT-OLS')
  pushArr(rep.wp_findings, 'LHT-WP')
  pushArr(rep.issues, 'LHT-OLS')
  pushArr(rep.checks, 'LHT-OLS')
  return collected
})

const explainParityItems = computed(() => {
  const res = explainResult.value
  if (!res) return []
  const source = res.parity_annotations ?? res.apache_parity ?? res.result?.parity_annotations ?? res.result?.apache_parity
  if (!source) return []
  if (Array.isArray(source)) {
    return source.map((entry, idx) => {
      if (typeof entry === 'string') {
        return { tag: `PARITY-${idx + 1}`, title: '', detail: entry }
      }
      return {
        tag: entry.code || entry.rule_id || entry.directive || entry.type || `PARITY-${idx + 1}`,
        title: entry.title || entry.summary || '',
        detail: entry.message || entry.detail || entry.note || entry.difference || JSON.stringify(entry),
      }
    })
  }
  if (typeof source === 'object') {
    return Object.entries(source).map(([k, v]) => ({
      tag: k,
      title: '',
      detail: typeof v === 'string' ? v : JSON.stringify(v),
    }))
  }
  return []
})

const bcPreview = computed(() => {
  if (!bcDirty.value && bcServerBlock.value) return bcServerBlock.value
  if (!bc.enabled) return ''
  const lines = [
    '# BEGIN LLStack BotChallenge',
    'BotChallenge On',
    `BotChallengeMode ${bc.mode || 'on-demand'}`,
    `BotChallengeProvider ${bc.provider || 'altcha'}`,
    `BotChallengeDifficulty ${bc.difficulty || 16}`,
    `BotChallengeTTL ${bc.ttl || 3600}`,
  ]
  if (bc.preset) lines.push(`BotChallengePreset ${bc.preset}`)
  if (bc.fail_limit > 0) {
    lines.push(`BotChallengeFailLimit ${bc.fail_limit}`)
    lines.push(`BotChallengeFailWindow ${bc.fail_window || 300}`)
  }
  if (bc.conn_limit > 0) lines.push(`BotChallengeConnLimit ${bc.conn_limit}`)
  lines.push(`BotChallengeMaxTries ${bc.max_tries || 5}`)
  lines.push(`BotChallengeBlockTTL ${bc.block_ttl || 600}`)
  lines.push(`BotChallengeAction ${bc.action || 'challenge'}`)
  lines.push(`BotChallengeEscalate ${bc.escalate || 'none'}`)
  if (bc.debug_header) lines.push('BotChallengeDebugHeader On')
  if (bc.exempt_ua && bc.exempt_ua.trim()) lines.push(`BotChallengeExempt "${bc.exempt_ua.trim()}"`)
  lines.push('# END LLStack BotChallenge')
  return lines.join('\n')
})

function severityClass(sev) {
  const s = String(sev || '').toLowerCase()
  if (s === 'error' || s === 'critical' || s === 'high' || s === 'fail' || s === 'unsupported') return 'err'
  if (s === 'ok' || s === 'pass' || s === 'passed') return 'ok'
  if (s === 'info') return 'info'
  return 'warn'
}

function formatNum(val, digits = 0) {
  const n = Number(val)
  if (!Number.isFinite(n)) return '0'
  return n.toFixed(digits)
}

function formatBps(bytesPerSec) {
  const n = Number(bytesPerSec) || 0
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB/s`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB/s`
  return `${Math.round(n)} B/s`
}

function formatJSON(val) {
  if (val === undefined || val === null) return ''
  if (typeof val === 'string') {
    try {
      return JSON.stringify(JSON.parse(val), null, 2)
    } catch {
      return val
    }
  }
  return JSON.stringify(val, null, 2)
}

function formatTime(ts) {
  if (!ts) return '-'
  return ts.replace('T', ' ').slice(0, 19)
}

function shortHash(h) {
  if (!h) return '-'
  return h.length > 16 ? `${h.slice(0, 16)}…` : h
}

function jobBadge(status) {
  if (status === 'succeeded') return 'ok'
  if (status === 'failed' || status === 'interrupted') return 'err'
  return 'warn'
}

function clearBanners() {
  error.value = ''
  notice.value = ''
}

function switchTab(tab) {
  clearBanners()
  const adminOnly = ['integrity', 'confconv', 'global_config', 'telemetry', 'advanced_security']
  if (adminOnly.includes(tab) && !isAdmin.value) {
    activeTab.value = 'audit'
    return
  }
  if (tab !== 'telemetry') {
    stopTelemetryTimer()
    telAutoRefresh.value = false
  }
  activeTab.value = tab
  if (tab === 'bot_challenge' && selectedSite.value) {
    loadBotChallenge()
  } else if (tab === 'global_config' && isAdmin.value) {
    loadGlobalConfig()
  } else if (tab === 'telemetry' && isAdmin.value) {
    loadTelemetry()
  } else if (tab === 'integrity' && isAdmin.value) {
    loadIntegrity()
  }
}

async function loadCapabilities() {
  if (!isAdmin.value) return
  capabilitiesLoading.value = true
  try {
    const res = await api.get('/litehttpd/capabilities')
    capabilities.value = res
    capabilitiesLoaded.value = true
  } catch {
    // Non-fatal: keep page usable if probe endpoint is unavailable or restricted
  } finally {
    capabilitiesLoading.value = false
  }
}

async function fetchSites() {
  try {
    await initSiteContext()
  } catch (e) {
    error.value = e.message
  }
}

async function onSiteChange() {
  ++auditSeq
  ++explainSeq
  clearBanners()
  auditResult.value = null
  auditBusy.value = false
  explainResult.value = null
  explainBusy.value = false
  explainForm.auth_header = ''
  explainHeadersText.value = ''
  showAuthHeader.value = false
  explainForm.uri = '/'
  Object.assign(bc, defaultBotChallenge())
  bcServerBlock.value = ''
  bcLoaded.value = false
  bcDirty.value = false
  bcSaving.value = false
  const found = sites.value.find((s) => s.id === selectedSite.value)
  if (found) explainForm.host = found.name
  await loadBotChallenge()
}

async function runAudit() {
  if (!selectedSite.value) return
  clearBanners()
  const seq = ++auditSeq
  auditBusy.value = true
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/litehttpd/audit`, {
      strict: auditStrict.value,
    })
    if (seq !== auditSeq || selectedSite.value !== target) return
    auditResult.value = res
  } catch (e) {
    if (seq === auditSeq && selectedSite.value === target) error.value = e.message
  } finally {
    if (seq === auditSeq) auditBusy.value = false
  }
}

async function runOLSAudit() {
  if (!isAdmin.value) return
  clearBanners()
  olsAuditBusy.value = true
  try {
    const payload = olsAuditWPSites.value.length ? { wp_site_ids: [...olsAuditWPSites.value] } : {}
    olsAuditResult.value = await api.post('/litehttpd/ols-audit', payload)
  } catch (e) {
    error.value = e.message
  } finally {
    olsAuditBusy.value = false
  }
}

function parseExplainHeaders() {
  const rawLines = explainHeadersText.value.split(/\r?\n/)
  const out = []
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i].trim()
    if (!line) continue
    const idx = line.indexOf(':')
    if (idx <= 0) {
      throw new Error(t('litehttpd.field_custom_headers_invalid', { line: i + 1 }))
    }
    const name = line.slice(0, idx).trim()
    const lower = name.toLowerCase()
    if (SENSITIVE_EXPLAIN_HEADERS.has(lower) || lower.startsWith('x-litehttpd-edgeauth-')) {
      throw new Error(t('litehttpd.field_custom_headers_sensitive', { name }))
    }
    out.push(`${name}: ${line.slice(idx + 1).trim()}`)
  }
  return out
}

async function runExplain() {
  if (!selectedSite.value) return
  clearBanners()
  let parsedHeaders = []
  try {
    parsedHeaders = parseExplainHeaders()
  } catch (e) {
    error.value = e.message
    return
  }
  const seq = ++explainSeq
  explainBusy.value = true
  const target = selectedSite.value
  try {
    const payload = {
      uri: explainForm.uri,
      method: explainForm.method,
      host: explainForm.host,
      ip: explainForm.ip,
      ua: explainForm.ua,
      https: explainForm.https,
      sim_http_fails: explainForm.sim_http_fails,
      sim_challenge_fails: explainForm.sim_challenge_fails,
      sim_pow_cleared: explainForm.sim_pow_cleared,
    }
    if (explainForm.auth_header.trim()) payload.auth_header = explainForm.auth_header.trim()
    if (parsedHeaders.length) payload.headers = parsedHeaders
    if (explainForm.use_bot_bundle) payload.use_bot_bundle = true
    const res = await api.post(`/sites/${target}/litehttpd/explain`, payload)
    if (seq !== explainSeq || selectedSite.value !== target) return
    explainResult.value = res
  } catch (e) {
    if (seq === explainSeq && selectedSite.value === target) error.value = e.message
  } finally {
    if (seq === explainSeq) explainBusy.value = false
  }
}

async function loadBotChallenge() {
  if (!selectedSite.value) return
  const seq = ++bcReqSeq
  const targetSite = selectedSite.value
  bcLoading.value = true
  bcLoaded.value = false
  bcDirty.value = false
  bcServerBlock.value = ''
  Object.assign(bc, defaultBotChallenge())
  try {
    const data = await api.get(`/sites/${targetSite}/litehttpd/bot-challenge`)
    if (seq !== bcReqSeq || selectedSite.value !== targetSite) return
    if (data?.config) {
      Object.assign(bc, defaultBotChallenge(), data.config)
    }
    bcServerBlock.value = data?.rendered_block || ''
    bcLoaded.value = true
  } catch (e) {
    if (seq !== bcReqSeq) return
    Object.assign(bc, defaultBotChallenge())
    bcServerBlock.value = ''
    bcLoaded.value = false
    error.value = e.message
  } finally {
    if (seq === bcReqSeq) bcLoading.value = false
  }
}

async function saveBotChallenge() {
  if (!selectedSite.value || bcLoading.value || !bcLoaded.value) return
  clearBanners()
  if (bc.exempt_ua && /["\\\r\n\t]/.test(bc.exempt_ua)) {
    error.value = 'exempt_ua cannot contain quotes, backslashes, or control characters'
    return
  }
  bcSaving.value = true
  const targetSite = selectedSite.value
  try {
    const res = await api.put(`/sites/${targetSite}/litehttpd/bot-challenge`, { ...bc })
    if (selectedSite.value !== targetSite) return
    if (res?.config) Object.assign(bc, defaultBotChallenge(), res.config)
    bcServerBlock.value = res?.rendered_block || ''
    await nextTick()
    bcDirty.value = false
    notice.value = t('litehttpd.bc_saved')
  } catch (e) {
    if (selectedSite.value === targetSite) error.value = e.message
  } finally {
    if (selectedSite.value === targetSite) bcSaving.value = false
  }
}

function applyGlobalConfigResponse(res) {
  gcPath.value = res?.path || ''
  gcSha256.value = res?.sha256 || ''
  if (res?.litehttpd_admin_conflict !== undefined) {
    gcAdminConflict.value = res.litehttpd_admin_conflict || ''
  }
  const merged = defaultGlobalConfigForm()
  const cfg = res?.config || {}
  for (const k of Object.keys(merged)) {
    if (cfg[k] !== undefined && cfg[k] !== null) {
      merged[k] = String(cfg[k])
    }
  }
  if (!merged.enabled) merged.enabled = '0'
  Object.assign(gcForm, merged)
  gcInitialSnapshot.value = { ...merged }
}

async function loadGlobalConfig(opts = {}) {
  if (!isAdmin.value) return
  clearBanners()
  if (!opts?.preserveConflict) gcConflict409.value = false
  gcLoading.value = true
  try {
    const res = await api.get('/litehttpd/global-config')
    applyGlobalConfigResponse(res)
  } catch (e) {
    error.value = e.message
  } finally {
    gcLoading.value = false
  }
}

async function saveGlobalConfig() {
  if (!isAdmin.value || !gcSha256.value) return
  clearBanners()
  gcConflict409.value = false
  gcSaving.value = true
  try {
    const configPayload = { enabled: gcForm.enabled === '1' ? '1' : '0' }
    const clearKeys = []
    for (const [field, directives] of Object.entries(GLOBAL_FIELD_DIRECTIVES)) {
      const cur = String(gcForm[field] ?? '').trim()
      const prev = String(gcInitialSnapshot.value[field] ?? '').trim()
      if (cur !== '') {
        configPayload[field] = cur
      } else if (prev !== '') {
        clearKeys.push(...directives)
      }
    }
    if (clearKeys.length) configPayload.clear_keys = clearKeys
    const res = await api.put('/litehttpd/global-config', {
      expected_sha256: gcSha256.value,
      reload: gcReload.value,
      config: configPayload,
    })
    applyGlobalConfigResponse(res)
    notice.value = res?.reloaded
      ? `${t('litehttpd.gc_saved')} ${t('litehttpd.gc_reloaded')}`
      : t('litehttpd.gc_saved')
  } catch (e) {
    if (e.status === 409 || /conflict/i.test(e.message || '')) {
      await loadGlobalConfig({ preserveConflict: true })
      gcConflict409.value = true
    } else {
      error.value = e.message
    }
  } finally {
    gcSaving.value = false
  }
}

async function loadTelemetry() {
  if (!isAdmin.value) return
  telLoading.value = true
  try {
    telemetry.value = await api.get('/litehttpd/telemetry')
  } catch (e) {
    error.value = e.message
  } finally {
    telLoading.value = false
  }
}

async function runConfConv() {
  if (!confconvForm.apache_conf.trim()) return
  clearBanners()
  confconvBusy.value = true
  try {
    confconvResult.value = await api.post('/litehttpd/confconv/preview', {
      apache_conf: confconvForm.apache_conf,
      portmap: confconvForm.portmap.trim(),
    })
  } catch (e) {
    error.value = e.message
  } finally {
    confconvBusy.value = false
  }
}

async function createCheckpoint() {
  if (!isAdmin.value) return
  clearBanners()
  cpBusy.value = true
  try {
    await api.post('/audit/checkpoint', {
      destination: cpDest.value,
      webhook_url: cpDest.value === 'webhook' ? cpWebhook.value.trim() : '',
    })
    await loadIntegrity({ preserveNotice: true })
    notice.value = t('litehttpd.cp_created')
  } catch (e) {
    error.value = e.message
  } finally {
    cpBusy.value = false
  }
}

async function loadIntegrity(opts = {}) {
  if (!isAdmin.value) return
  if (opts?.preserveNotice) {
    error.value = ''
  } else {
    clearBanners()
  }
  integrityBusy.value = true
  try {
    const [repRes, jobsRes, logsRes, cpRes] = await Promise.allSettled([
      api.get('/audit/verify'),
      api.get('/jobs?limit=30'),
      api.get('/audit/logs?limit=20'),
      api.get('/audit/checkpoints'),
    ])
    const errs = []
    if (repRes.status === 'fulfilled') {
      chainReport.value = repRes.value
    } else {
      errs.push(repRes.reason?.message || 'audit verify failed')
    }
    if (jobsRes.status === 'fulfilled') {
      jobsList.value = Array.isArray(jobsRes.value) ? jobsRes.value : []
    } else {
      errs.push(jobsRes.reason?.message || 'jobs load failed')
    }
    if (logsRes.status === 'fulfilled') {
      auditLogs.value = Array.isArray(logsRes.value) ? logsRes.value : []
    } else {
      errs.push(logsRes.reason?.message || 'audit logs load failed')
    }
    if (cpRes.status === 'fulfilled') {
      checkpoints.value = Array.isArray(cpRes.value?.checkpoints) ? cpRes.value.checkpoints : []
    } else {
      errs.push(cpRes.reason?.message || 'checkpoints load failed')
    }
    if (errs.length) {
      error.value = errs.join('; ')
    }
  } finally {
    integrityBusy.value = false
  }
}

onMounted(async () => {
  await Promise.all([loadCapabilities(), fetchSites()])
})

onBeforeUnmount(() => {
  stopTelemetryTimer()
})
</script>

<style scoped>
.page-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}
.cap-strip {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 10px 14px;
  margin-bottom: 14px;
}
.kv-strip {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.chip-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.site-chip {
  border: 1px solid var(--border);
  border-radius: var(--radius-xs);
  padding: 4px 9px;
  background: var(--surface-2);
  font-size: 12px;
}
.parity-card {
  border-color: var(--warn-border);
  background: var(--warn-soft);
}
.parity-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.parity-item {
  border: 1px solid var(--warn-border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  background: var(--surface);
}
.waitq-row {
  background: var(--danger-soft);
}
.tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 16px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border);
  padding-bottom: 10px;
}
.tab-btn {
  padding: 7px 13px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--muted);
  cursor: pointer;
  font-size: 12.5px;
  font-weight: 500;
  transition: all var(--t-fast) var(--ease-swiss);
}
.tab-btn:hover {
  color: var(--ink);
  background: var(--surface-hover);
}
.tab-btn.active {
  background: var(--primary);
  border-color: var(--primary);
  color: var(--primary-fg);
  font-weight: 600;
}
.empty-box {
  text-align: center;
  padding: 40px 20px;
}
.inline-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  color: var(--text);
  font-size: 13px;
  cursor: pointer;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 12px;
}
.kpi {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 12px 14px;
  background: var(--surface-2);
}
.kpi-label {
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 4px;
}
.kpi-val {
  font-size: 20px;
  font-weight: 700;
}
.kpi-ok { color: var(--ok); }
.kpi-warn { color: var(--warn); }
.kpi-err { color: var(--danger); }
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.code-box {
  background: #0f172a;
  color: #e2e8f0;
  padding: 14px;
  border-radius: 8px;
  overflow-x: auto;
  margin: 8px 0 0;
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
}
</style>
