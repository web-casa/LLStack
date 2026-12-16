<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1 style="margin: 0">{{ $t('litehttpd.title') }}</h1>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('litehttpd.subtitle') }}</p>
        </div>
        <div class="site-picker" v-if="activeTab !== 'integrity' && activeTab !== 'confconv'">
          <label style="margin: 0 0 4px">{{ $t('litehttpd.select_site') }}</label>
          <select v-model="selectedSite" @change="onSiteChange" style="min-width: 240px">
            <option value="" disabled>{{ $t('litehttpd.select_site_placeholder') }}</option>
            <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }} ({{ s.id }})</option>
          </select>
        </div>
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

      <!-- Empty state when site-scoped tab has no site selected -->
      <div v-if="activeTab !== 'integrity' && activeTab !== 'confconv' && activeTab !== 'advanced_security' && !selectedSite" class="card empty-box">
        <p class="muted">{{ $t('litehttpd.no_site_selected') }}</p>
      </div>

      <!-- TAB: M5-1 Advanced Security & AI Policy Center -->
      <section v-else-if="activeTab === 'advanced_security'">
        <LiteHttpdAdvancedSecurity :site-id="selectedSite" />
      </section>

      <!-- TAB 1: .htaccess Audit -->
      <section v-else-if="activeTab === 'audit'">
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

          <div v-if="auditFindings.length" style="margin-top: 16px">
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
            <div class="spacer"></div>
            <button class="btn primary" :disabled="explainBusy" @click="runExplain">
              {{ explainBusy ? $t('litehttpd.running') : $t('litehttpd.run_explain') }}
            </button>
          </div>
        </div>

        <div v-if="explainResult" class="card">
          <div class="row" style="align-items: center; margin-bottom: 10px">
            <h2 style="margin: 0">{{ $t('litehttpd.explain_result') }}</h2>
            <span class="badge" :class="explainResult.exit_code === 0 ? 'ok' : 'warn'">
              exit={{ explainResult.exit_code }}
            </span>
          </div>
          <pre class="code-box mono">{{ formatJSON(explainResult.result ?? explainResult.raw) }}</pre>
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
                <td class="muted" style="max-width: 260px; overflow: hidden; text-overflow: ellipsis">{{ j.error || '-' }}</td>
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
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import LiteHttpdAdvancedSecurity from '../components/LiteHttpdAdvancedSecurity.vue'
import { api } from '../api'
import { useAuth } from '../stores/auth'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin')

const sites = ref([])
const selectedSite = ref('')
const activeTab = ref('audit')
const error = ref('')
const notice = ref('')

// Audit state
const auditStrict = ref(true)
const auditBusy = ref(false)
const auditResult = ref(null)

// Explain state
const httpMethods = ['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']
const explainBusy = ref(false)
const explainResult = ref(null)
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
  if ((tab === 'integrity' || tab === 'confconv') && !isAdmin.value) {
    activeTab.value = 'audit'
    return
  }
  activeTab.value = tab
  if (tab === 'bot_challenge' && selectedSite.value) {
    loadBotChallenge()
  } else if (tab === 'integrity' && isAdmin.value) {
    loadIntegrity()
  }
}

async function fetchSites() {
  try {
    const list = await api('/sites')
    sites.value = Array.isArray(list) ? list : []
    if (sites.value.length > 0) {
      selectedSite.value = sites.value[0].id
      explainForm.host = sites.value[0].name
      await loadBotChallenge()
    }
  } catch (e) {
    error.value = e.message
  }
}

async function onSiteChange() {
  clearBanners()
  auditResult.value = null
  explainResult.value = null
  Object.assign(bc, defaultBotChallenge())
  bcServerBlock.value = ''
  bcLoaded.value = false
  bcDirty.value = false
  const found = sites.value.find((s) => s.id === selectedSite.value)
  if (found) explainForm.host = found.name
  await loadBotChallenge()
}

async function runAudit() {
  if (!selectedSite.value) return
  clearBanners()
  auditBusy.value = true
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/litehttpd/audit`, {
      strict: auditStrict.value,
    })
    if (selectedSite.value !== target) return
    auditResult.value = res
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) auditBusy.value = false
  }
}

async function runExplain() {
  if (!selectedSite.value) return
  clearBanners()
  explainBusy.value = true
  const target = selectedSite.value
  try {
    const res = await api.post(`/sites/${target}/litehttpd/explain`, {
      ...explainForm,
    })
    if (selectedSite.value !== target) return
    explainResult.value = res
  } catch (e) {
    if (selectedSite.value === target) error.value = e.message
  } finally {
    if (selectedSite.value === target) explainBusy.value = false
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
    error.value = e.message
  } finally {
    bcSaving.value = false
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
    notice.value = t('litehttpd.cp_created')
    await loadIntegrity()
  } catch (e) {
    error.value = e.message
  } finally {
    cpBusy.value = false
  }
}

async function loadIntegrity() {
  if (!isAdmin.value) return
  clearBanners()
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

onMounted(fetchSites)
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
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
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
