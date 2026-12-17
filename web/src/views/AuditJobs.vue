<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('audit_jobs.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('audit_jobs.subtitle') }}</p>
        </div>
        <div class="row" style="gap: 8px">
          <button type="button" class="btn" :disabled="verifying" @click="verifyChain">
            {{ verifying ? $t('common.loading') : $t('audit_jobs.verify_btn') }}
          </button>
          <button type="button" class="btn primary" :disabled="anchoring" @click="createCheckpoint">
            {{ anchoring ? $t('common.loading') : $t('audit_jobs.checkpoint_btn') }}
          </button>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Ed25519 Audit Chain Integrity Strip -->
      <div class="card" v-if="verifyReport">
        <div class="row" style="justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;">
          <div class="row" style="align-items: center; gap: 10px">
            <span class="badge" :class="(verifyReport.valid ?? verifyReport.ok) ? 'ok' : 'err'">
              {{ (verifyReport.valid ?? verifyReport.ok) ? $t('audit_jobs.chain_valid') : $t('audit_jobs.chain_broken') }}
            </span>
            <span class="mono text-sm">
              {{ $t('audit_jobs.entries_checked', { n: verifyReport.total_entries ?? verifyReport.checked ?? 0 }) }}
            </span>
            <span v-if="!(verifyReport.valid ?? verifyReport.ok) && verifyReport.broken_at_id" class="mono text-sm" style="color: var(--err)">
              #{{ verifyReport.broken_at_id }}
            </span>
          </div>
          <span v-if="verifyReport.head_hash || verifyReport.last_hash" class="mono muted text-sm">
            HEAD: {{ String(verifyReport.head_hash || verifyReport.last_hash).slice(0, 20) }}…
          </span>
        </div>
        <div v-if="!(verifyReport.valid ?? verifyReport.ok) && verifyReport.detail" class="text-sm mono" style="margin-top: 8px; color: var(--err)">
          {{ verifyReport.detail }}
        </div>
      </div>

      <!-- Sub-tabs: Audit Logs / Checkpoints / Durable Jobs -->
      <div class="audit-tabs">
        <button type="button" class="tab-btn" :class="{ active: tab === 'logs' }" @click="tab = 'logs'">
          {{ $t('audit_jobs.tab_logs') }} ({{ logs.length }})
        </button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'checkpoints' }" @click="tab = 'checkpoints'">
          {{ $t('audit_jobs.tab_checkpoints') }} ({{ checkpoints.length }})
        </button>
        <button type="button" class="tab-btn" :class="{ active: tab === 'jobs' }" @click="tab = 'jobs'">
          {{ $t('audit_jobs.tab_jobs') }} ({{ jobs.length }})
        </button>
      </div>

      <!-- Tab 1: Audit Logs -->
      <div v-if="tab === 'logs'" class="card">
        <div class="row" style="justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 10px;">
          <input
            v-model="logQuery"
            type="text"
            :placeholder="$t('audit_jobs.search_placeholder')"
            style="max-width: 340px"
          />
          <button type="button" class="btn btn-sm" @click="loadAll">{{ $t('common.refresh') }}</button>
        </div>
        <div style="overflow-x: auto">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{{ $t('audit_jobs.col_time') }}</th>
                <th>{{ $t('audit_jobs.col_actor') }}</th>
                <th>{{ $t('audit_jobs.col_action') }}</th>
                <th>{{ $t('audit_jobs.col_target') }}</th>
                <th>{{ $t('audit_jobs.col_result') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="l in filteredLogs" :key="l.id || l.seq">
                <td class="mono text-sm muted">{{ l.id ?? l.seq }}</td>
                <td class="mono text-sm muted" style="white-space: nowrap">{{ formatTs(l.timestamp || l.created_at || l.ts) }}</td>
                <td class="mono text-sm">{{ l.user || l.actor || '-' }}</td>
                <td class="mono text-sm"><strong>{{ l.action }}</strong></td>
                <td class="mono text-sm">{{ l.target || '-' }}</td>
                <td>
                  <span class="badge" :class="auditResultBadge(l.result)">
                    {{ l.result || 'ok' }}
                  </span>
                </td>
              </tr>
              <tr v-if="!filteredLogs.length">
                <td colspan="6" class="muted" style="text-align: center; padding: 18px">{{ $t('audit_jobs.empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Tab 2: Signed Checkpoints -->
      <div v-if="tab === 'checkpoints'" class="card">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>{{ $t('audit_jobs.col_time') }}</th>
              <th>{{ $t('audit_jobs.col_seq') }}</th>
              <th>{{ $t('audit_jobs.col_hash') }}</th>
              <th>{{ $t('audit_jobs.col_status') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="cp in checkpoints" :key="cp.id">
              <td class="mono text-sm muted">{{ cp.id }}</td>
              <td class="mono text-sm muted">{{ formatTs(cp.created_at) }}</td>
              <td class="mono text-sm">{{ cp.anchor_id ?? cp.last_seq ?? cp.seq ?? '-' }}</td>
              <td class="mono text-sm">{{ (cp.chain_head || cp.root_hash || cp.hash) ? `${String(cp.chain_head || cp.root_hash || cp.hash).slice(0, 24)}…` : '-' }}</td>
              <td>
                <span class="badge" :class="checkpointBadge(cp)" :title="cp.error_message || ''">
                  {{ cp.verified === false ? 'invalid' : (cp.status || 'signed') }}
                </span>
              </td>
            </tr>
            <tr v-if="!checkpoints.length">
              <td colspan="5" class="muted" style="text-align: center; padding: 18px">{{ $t('audit_jobs.no_checkpoints') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Tab 3: Durable Jobs Queue -->
      <div v-if="tab === 'jobs'" class="card">
        <div style="overflow-x: auto">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>{{ $t('audit_jobs.col_kind') }}</th>
                <th>{{ $t('audit_jobs.col_status') }}</th>
                <th>{{ $t('audit_jobs.col_time') }}</th>
                <th>{{ $t('audit_jobs.col_error') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="j in jobs" :key="j.id">
                <td class="mono text-sm">{{ String(j.id).slice(0, 12) }}</td>
                <td class="mono text-sm"><strong>{{ j.kind }}</strong></td>
                <td>
                  <span class="badge" :class="jobBadge(j.status)">{{ j.status }}</span>
                </td>
                <td class="mono text-sm muted">{{ formatTs(j.updated_at || j.created_at) }}</td>
                <td class="text-sm muted">{{ j.error || '—' }}</td>
              </tr>
              <tr v-if="!jobs.length">
                <td colspan="5" class="muted" style="text-align: center; padding: 18px">{{ $t('audit_jobs.no_jobs') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()

const tab = ref('logs')
const logQuery = ref('')
const verifyReport = ref(null)
const logs = ref([])
const checkpoints = ref([])
const jobs = ref([])
const verifying = ref(false)
const anchoring = ref(false)
const error = ref('')
const notice = ref('')

const filteredLogs = computed(() => {
  const q = logQuery.value.trim().toLowerCase()
  if (!q) return logs.value
  return logs.value.filter((l) =>
    [l.user, l.actor, l.action, l.target, l.result, l.extra, l.detail].filter(Boolean).join(' ').toLowerCase().includes(q),
  )
})

function auditResultBadge(result) {
  if (!result || result === 'ok' || result === 'success') return 'ok'
  if (['failed', 'denied', 'error', 'rejected'].includes(String(result).toLowerCase())) return 'err'
  return 'warn'
}

function checkpointBadge(cp) {
  if (cp.verified === false || cp.status === 'failed' || cp.status === 'error') return 'err'
  if (cp.status && cp.status !== 'signed' && cp.status !== 'ok' && cp.status !== 'anchored') return 'warn'
  return 'ok'
}

function formatTs(ts) {
  if (!ts) return '-'
  return String(ts).replace('T', ' ').slice(0, 19)
}

function jobBadge(status) {
  if (status === 'succeeded' || status === 'done' || status === 'completed') return 'ok'
  if (status === 'failed' || status === 'dead') return 'err'
  return 'warn'
}

async function verifyChain() {
  verifying.value = true
  error.value = ''
  try {
    verifyReport.value = await api('/audit/verify')
  } catch (e) {
    error.value = e.message
  } finally {
    verifying.value = false
  }
}

async function createCheckpoint() {
  anchoring.value = true
  error.value = ''
  notice.value = ''
  try {
    await api('/audit/checkpoint', { method: 'POST', body: {} })
    notice.value = t('audit_jobs.checkpoint_created')
    await loadAll()
  } catch (e) {
    error.value = e.message
  } finally {
    anchoring.value = false
  }
}

async function loadAll() {
  error.value = ''
  const [v, l, c, j] = await Promise.all([
    api('/audit/verify').catch(() => null),
    api('/audit/logs?limit=150').catch(() => []),
    api('/audit/checkpoints?limit=30').catch(() => []),
    api('/jobs?limit=80').catch(() => []),
  ])
  verifyReport.value = v
  logs.value = Array.isArray(l) ? l : (l?.logs || [])
  checkpoints.value = Array.isArray(c) ? c : (c?.checkpoints || [])
  jobs.value = Array.isArray(j) ? j : (j?.jobs || [])
}

onMounted(loadAll)
</script>

<style scoped>
.audit-tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 14px;
  flex-wrap: wrap;
}
.tab-btn {
  padding: 7px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--muted);
  font-size: 13px;
  font-weight: 550;
  cursor: pointer;
}
.tab-btn.active {
  background: var(--primary);
  color: var(--primary-fg);
  border-color: var(--primary);
}
</style>
