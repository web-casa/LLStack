<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <h1>{{ $t('server.title') }}</h1>
      </div>

      <div v-if="loadError" class="alert error" style="margin-bottom: 16px">{{ loadError }}</div>
      <div v-if="loading" class="muted">{{ $t('common.loading') }}</div>
      <div v-else class="dashboard-grid">
        <!-- Sol kolon: Metrikler + Firewall -->
        <div style="flex: 2; display: flex; flex-direction: column; gap: 16px;">

          <!-- Kaynak Metrikleri -->
          <div class="card" v-if="metrics">
            <h2>{{ $t('server.metrics') }}</h2>
            <div class="metrics-row">
              <div class="metric-box">
                <div class="metric-title">{{ $t('dashboard.cpu_usage') }}</div>
                <div class="metric-value tabular">{{ metrics.cpu_percent.toFixed(1) }}%</div>
                <div class="progress-bar"><div class="fill" :style="{width: metrics.cpu_percent + '%', background: metrics.cpu_percent > 85 ? 'var(--danger)' : metrics.cpu_percent > 60 ? 'var(--warn)' : 'var(--primary)'}"></div></div>
              </div>
              <div class="metric-box">
                <div class="metric-title">{{ $t('dashboard.ram_usage') }} ({{ metrics.ram_used_mb }}MB / {{ metrics.ram_total_mb }}MB)</div>
                <div class="metric-value tabular">{{ metrics.ram_percent.toFixed(1) }}%</div>
                <div class="progress-bar"><div class="fill" :style="{width: metrics.ram_percent + '%', background: metrics.ram_percent > 90 ? 'var(--danger)' : metrics.ram_percent > 70 ? 'var(--warn)' : 'var(--primary)'}"></div></div>
              </div>
              <div class="metric-box">
                <div class="metric-title">Disk ({{ metrics.disk_used_gb }}GB / {{ metrics.disk_total_gb }}GB)</div>
                <div class="metric-value tabular">{{ metrics.disk_percent.toFixed(1) }}%</div>
                <div class="progress-bar"><div class="fill" :style="{width: metrics.disk_percent + '%', background: metrics.disk_percent > 90 ? 'var(--danger)' : 'var(--primary)'}"></div></div>
              </div>
            </div>
            <div class="muted text-sm" style="margin-top: 16px;">{{ $t('server.uptime') }}: {{ formatUptime(metrics.uptime_sec) }}</div>
          </div>

          <!-- Güvenlik Duvarı -->
          <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <h2 style="margin: 0;">{{ $t('server.firewall_title') }}</h2>
              <button class="btn btn-sm" @click="showAddRule = true">{{ $t('server.fw_add_btn') }}</button>
            </div>

            <div v-if="fwLoading" class="muted text-sm" style="margin-top: 12px;">{{ $t('server.fw_loading') }}</div>
            <div v-else>
              <!-- Açık Port Listesi -->
              <table class="fw-table" style="margin-top: 16px;">
                <thead>
                  <tr>
                    <th>{{ $t('server.fw_port') }}</th>
                    <th>{{ $t('server.fw_proto') }}</th>
                    <th>{{ $t('server.fw_desc') }}</th>
                    <th>{{ $t('server.fw_action') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="!fwRules.length">
                    <td colspan="4" class="muted text-sm" style="text-align:center; padding: 12px;">{{ $t('server.fw_no_rules') }}</td>
                  </tr>
                  <tr v-for="rule in fwRules" :key="rule.port + rule.proto">
                    <td><strong>{{ rule.port }}</strong></td>
                    <td><span class="badge ok">{{ rule.proto }}</span></td>
                    <td class="muted text-sm">{{ rule.comment || (rule.port === 22 ? 'SSH' : rule.port === 80 ? 'HTTP' : rule.port === 443 ? 'HTTPS' : '—') }}</td>
                    <td>
                      <button
                        v-if="![22, 80, 443].includes(rule.port)"
                        class="btn btn-sm btn-danger"
                        @click="deleteRule(rule)"
                        :disabled="fwBusy"
                      >{{ $t('server.fw_close_btn') }}</button>
                      <span v-else class="muted text-sm">{{ $t('server.fw_protected') }}</span>
                    </td>
                  </tr>
                </tbody>
              </table>

              <!-- Port Ekle Formu -->
              <div v-if="showAddRule" class="add-rule-form">
                <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: flex-end;">
                  <div>
                    <label class="form-label">{{ $t('server.fw_port_label') }}</label>
                    <input v-model.number="newPort" type="number" class="input" min="1" max="65535" placeholder="8080" style="width: 100px;" />
                  </div>
                  <div>
                    <label class="form-label">{{ $t('server.fw_proto_label') }}</label>
                    <select v-model="newProto" class="input">
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                  </div>
                  <div style="flex: 1;">
                    <label class="form-label">{{ $t('server.fw_comment_label') }}</label>
                    <input v-model="newComment" type="text" class="input" maxlength="64" placeholder="e.g. node-app" />
                  </div>
                  <button class="btn" @click="addRule" :disabled="fwBusy || !newPort">{{ fwBusy ? $t('server.fw_adding') : $t('server.fw_add') }}</button>
                  <button class="btn btn-secondary" @click="showAddRule = false">{{ $t('server.fw_cancel') }}</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Change SSH Port -->
          <div class="card">
            <h2>{{ $t('server.ssh_title') }}</h2>
            <div class="alert warn text-sm" style="margin-bottom: 16px;">
              <strong>{{ $t('server.warning_prefix') }}</strong> {{ $t('server.ssh_warn') }}
              <div style="margin-top: 6px; opacity: 0.9;">{{ $t('server.deadman_note') }}</div>
            </div>
            <div style="display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap;">
              <div>
                <label class="form-label">{{ $t('server.ssh_old_port') }}</label>
                <input v-model.number="sshOldPort" type="number" class="input" style="width: 100px;" />
              </div>
              <div>
                <label class="form-label">{{ $t('server.ssh_new_port') }}</label>
                <input v-model.number="sshNewPort" type="number" class="input" min="1" max="65535" placeholder="2244" style="width: 100px;" />
              </div>
              <button class="btn btn-danger" @click="changeSSHPort" :disabled="sshBusy || !sshNewPort">
                {{ sshBusy ? $t('server.ssh_changing') : $t('server.ssh_change_btn') }}
              </button>
            </div>
            <div v-if="sshMsg" class="text-sm" :class="sshOk ? 'text-success' : 'text-error'" style="margin-top: 8px;">{{ sshMsg }}</div>
          </div>

          <!-- Change Panel Port -->
          <div class="card">
            <h2>{{ $t('server.panel_title') }}</h2>
            <div class="alert info text-sm" style="margin-bottom: 16px;">
              {{ $t('server.panel_info') }}
            </div>
            <div style="display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap;">
              <div>
                <label class="form-label">{{ $t('server.panel_new_port') }}</label>
                <input v-model.number="panelNewPort" type="number" class="input" min="1" max="65535" placeholder="9090" style="width: 100px;" />
              </div>
              <button class="btn btn-danger" @click="changePanelPort" :disabled="panelBusy || !panelNewPort">
                {{ panelBusy ? $t('server.panel_changing') : $t('server.panel_change_btn') }}
              </button>
            </div>
            <div v-if="panelMsg" class="text-sm" :class="panelOk ? 'text-success' : 'text-error'" style="margin-top: 8px;">{{ panelMsg }}</div>
          </div>

        </div>

        <!-- Sağ kolon: Servisler -->
        <div style="flex: 1; display: flex; flex-direction: column; gap: 16px;">
          <div class="card">
            <h2>{{ $t('server.services') }}</h2>
            <div class="service-list">
              <div class="service-item" v-for="(status, name) in services" :key="name">
                <span class="mono" style="font-weight: 500;">{{ name }}</span>
                <div style="display: flex; gap: 8px; align-items: center;">
                  <span class="badge" :class="status === 'active' ? 'ok' : 'err'">{{ status }}</span>
                  <button v-if="name === 'fail2ban'" class="btn btn-sm" @click="toggleFail2ban(status)">
                    {{ status === 'active' ? $t('server.disable') : $t('server.enable') }}
                  </button>
                  <button class="btn btn-sm" @click="restartService(name)" :title="$t('server.restart')">{{ $t('server.restart') }}</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Server Info -->
          <div class="card">
            <h2>{{ $t('server.server_info') }}</h2>
            <div class="info-row"><span class="muted text-sm">Host</span><strong>{{ currentHost }}</strong></div>
            <div class="info-row"><span class="muted text-sm">SSH Port</span><strong>{{ sshOldPort }}</strong></div>
            <div class="info-row"><span class="muted text-sm">Panel Port</span><strong>{{ currentPort }}</strong></div>
            <div class="info-row"><span class="muted text-sm">Firewall</span><strong>firewalld (nftables)</strong></div>
          </div>

          <!-- Signed RPM Upgrade Center (M6-2) -->
          <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
              <h2 style="margin: 0;">{{ $t('server.upgrade_title') }}</h2>
              <button class="btn btn-sm" :disabled="upgradeChecking" @click="checkUpgrade">
                {{ upgradeChecking ? $t('common.loading') : $t('server.upgrade_check_btn') }}
              </button>
            </div>
            <div v-if="upgradeStatus" class="text-sm">
              <div class="info-row">
                <span class="muted">{{ $t('server.upgrade_current') }}</span>
                <strong class="mono">{{ upgradeStatus.version || 'v2' }}</strong>
              </div>
              <div class="info-row">
                <span class="muted">{{ $t('server.upgrade_state') }}</span>
                <span class="badge" :class="upgradeStatus.needs_recovery ? 'err' : 'ok'">
                  {{ upgradeStatus.state || 'idle' }}
                </span>
              </div>
              <div v-if="upgradeStatus.needs_recovery" class="alert error text-sm" style="margin-top: 10px;">
                {{ $t('server.upgrade_recovery_warn') }}
              </div>
              <div v-if="upgradeCheck" class="alert text-sm" :class="upgradeCheck.update_available ? 'warn' : 'ok'" style="margin-top: 10px;">
                <template v-if="upgradeCheck.update_available">
                  {{ $t('server.upgrade_available', { ver: upgradeCheck.available_version }) }}
                </template>
                <template v-else-if="upgradeCheck.supported === false">
                  {{ upgradeCheck.reason || $t('server.upgrade_unsupported') }}
                </template>
                <template v-else>
                  {{ $t('server.upgrade_up_to_date') }}
                </template>
              </div>
              <div style="margin-top: 10px;">
                <div class="muted" style="font-size: 11px; margin-bottom: 4px;">{{ $t('server.upgrade_cli_hint') }}</div>
                <code class="mono" style="display: block; padding: 8px 10px; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm); font-size: 11.5px;">
                  {{ upgradeStatus.cli_command || 'sudo llstack-ctl upgrade --from-repo' }}
                </code>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { ref, onMounted, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()

const loading  = ref(true)
const loadError = ref('')
const metrics  = ref(null)
const services = ref(null)
const upgradeStatus = ref(null)
const upgradeCheck = ref(null)
const upgradeChecking = ref(false)
const currentHost = window.location.hostname
const currentPort = window.location.port || (window.location.protocol === 'https:' ? '443' : '80')
let timer      = null

// Firewall
const fwRules    = ref([])
const fwLoading  = ref(true)
const fwBusy     = ref(false)
const showAddRule = ref(false)
const newPort    = ref(null)
const newProto   = ref('tcp')
const newComment = ref('')

// SSH port
const sshOldPort = ref(22)
const sshNewPort = ref(null)
const sshBusy    = ref(false)
const sshMsg     = ref('')
const sshOk      = ref(false)

// Panel port
const panelNewPort = ref(null)
const panelBusy    = ref(false)
const panelMsg     = ref('')
const panelOk      = ref(false)

function formatUptime(seconds) {
  const d = Math.floor(seconds / (3600 * 24))
  const h = Math.floor(seconds % (3600 * 24) / 3600)
  return `${d}d ${h}h`
}

async function loadData() {
  try {
    loadError.value = ''
    metrics.value  = await api('/server/metrics')
    services.value = await api('/server/services')
  } catch (err) {
    loadError.value = err?.message || String(err)
    console.error(err)
  } finally {
    loading.value = false
  }
}

async function loadFirewall() {
  fwLoading.value = true
  try {
    const data = await api('/server/firewall')
    fwRules.value = data.rules || []
  } catch (err) {
    console.error(err)
  } finally {
    fwLoading.value = false
  }
}

async function addRule() {
  if (!newPort.value || newPort.value < 1 || newPort.value > 65535) {
    alert(t('server.err_invalid_port'))
    return
  }
  fwBusy.value = true
  try {
    await api('/server/firewall', {
      method: 'POST',
      body: { port: newPort.value, proto: newProto.value, comment: newComment.value }
    })
    showAddRule.value = false
    newPort.value    = null
    newComment.value = ''
    await loadFirewall()
  } catch (e) {
    alert(t('server.err_prefix') + e.message)
  } finally {
    fwBusy.value = false
  }
}

async function deleteRule(rule) {
  if (!confirm(t('server.confirm_close_port', { proto: rule.proto.toUpperCase(), port: rule.port }))) return
  fwBusy.value = true
  try {
    await api('/server/firewall', {
      method: 'DELETE',
      body: { port: rule.port, proto: rule.proto }
    })
    await loadFirewall()
  } catch (e) {
    alert(t('server.err_prefix') + e.message)
  } finally {
    fwBusy.value = false
  }
}

async function restartService(name) {
  if (!confirm(t('server.confirm_restart_svc', { name }))) return
  try {
    await api('/server/action', { method: 'POST', body: { action: 'restart', target: name } })
    await loadData()
  } catch (e) { alert(t('server.err_prefix') + e.message) }
}

async function toggleFail2ban(currentStatus) {
  const action = currentStatus === 'active' ? 'stop' : 'start'
  try {
    await api('/server/action', { method: 'POST', body: { action, target: 'fail2ban' } })
    await loadData()
  } catch (e) { alert(t('server.err_prefix') + e.message) }
}

async function changeSSHPort() {
  if (!sshNewPort.value) return
  if (!confirm(t('server.confirm_ssh_port', { old: sshOldPort.value, next: sshNewPort.value }))) return
  sshBusy.value = true
  sshMsg.value  = ''
  try {
    await api('/server/ssh-port', {
      method: 'PUT',
      body: { new_port: sshNewPort.value, old_port: sshOldPort.value }
    })
    sshOk.value  = true
    sshMsg.value = t('server.ssh_updated', { port: sshNewPort.value, host: currentHost })
    sshOldPort.value = sshNewPort.value
    sshNewPort.value = null
    await loadFirewall()
  } catch (e) {
    sshOk.value  = false
    sshMsg.value = t('server.err_prefix') + e.message
  } finally {
    sshBusy.value = false
  }
}

async function changePanelPort() {
  if (!panelNewPort.value) return
  if (!confirm(t('server.confirm_panel_port', { port: panelNewPort.value, proto: window.location.protocol, host: currentHost }))) return
  panelBusy.value = true
  panelMsg.value  = ''
  try {
    await api('/server/panel-port', {
      method: 'PUT',
      body: { new_port: panelNewPort.value }
    })
    panelOk.value  = true
    panelMsg.value = t('server.panel_updated', { port: panelNewPort.value, proto: window.location.protocol, host: currentHost })
    panelNewPort.value = null
  } catch (e) {
    panelOk.value  = false
    panelMsg.value = t('server.err_prefix') + e.message
  } finally {
    panelBusy.value = false
  }
}

async function loadUpgradeStatus() {
  try {
    upgradeStatus.value = await api('/upgrade/status')
  } catch {
    // non-fatal
  }
}

async function checkUpgrade() {
  upgradeChecking.value = true
  try {
    upgradeCheck.value = await api('/upgrade/check')
  } catch (e) {
    upgradeCheck.value = { supported: false, reason: e.message }
  } finally {
    upgradeChecking.value = false
  }
}

onMounted(() => {
  loadData()
  loadFirewall()
  loadUpgradeStatus()
  timer = setInterval(loadData, 5000)
})

onUnmounted(() => {
  clearInterval(timer)
})
</script>

<style scoped>
.dashboard-grid { display: flex; gap: 24px; align-items: flex-start; }
@media (max-width: 900px) { .dashboard-grid { flex-direction: column; } }
.metrics-row { display: flex; gap: 16px; margin-top: 16px; }
@media (max-width: 700px) { .metrics-row { flex-direction: column; } }
.metric-box { background: var(--surface-2); border: 1px solid var(--border); padding: 16px; border-radius: var(--radius-sm); flex: 1; }
.metric-title { font-family: var(--font-mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 8px; }
.metric-value { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 12px; }
.progress-bar { width: 100%; height: 4px; background: var(--surface-subtle); border-radius: 2px; overflow: hidden; }
.progress-bar .fill { height: 100%; transition: width 0.3s ease, background 0.3s ease; }
.service-list { display: flex; flex-direction: column; gap: 2px; margin-top: 12px; }
.service-item { display: flex; justify-content: space-between; align-items: center; padding: 9px 0; border-bottom: 1px solid var(--border); }
.service-item:last-child { border-bottom: none; }
.fw-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.fw-table th { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.fw-table td { padding: 9px 10px; border-bottom: 1px solid var(--border); }
.fw-table tr:last-child td { border-bottom: none; }
.add-rule-form { margin-top: 16px; padding: 16px; background: var(--surface-2); border-radius: var(--radius-sm); border: 1px solid var(--border); }
.info-row { display: flex; justify-content: space-between; padding: 9px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
.info-row:last-child { border-bottom: none; }
.form-label { display: block; font-size: 11.5px; color: var(--muted); margin: 0 0 4px; }
.btn-danger { color: var(--danger); border-color: var(--danger-border); background: transparent; }
.btn-danger:hover:not(:disabled) { background: var(--danger-soft); border-color: var(--danger); }
.btn-secondary { background: transparent; border: 1px solid var(--border); }
.text-success { color: var(--ok); }
.text-error { color: var(--danger); }
</style>
