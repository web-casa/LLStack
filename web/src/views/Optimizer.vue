<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1 style="margin: 0">{{ $t('optimizer.title') }}</h1>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('optimizer.subtitle') }}</p>
        </div>
        <button class="btn" :disabled="loading" @click="loadAll">
          {{ loading ? $t('optimizer.loading') : $t('optimizer.refresh') }}
        </button>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Hardware Profile + 6-Tier Selector -->
      <div class="card" v-if="profile">
        <div class="kpi-grid" style="margin-bottom: 16px">
          <div class="kpi">
            <div class="kpi-label">{{ $t('optimizer.cpu_cores') }}</div>
            <div class="kpi-val">{{ profile.cpu_cores }} vCPU</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">{{ $t('optimizer.total_ram') }}</div>
            <div class="kpi-val">{{ (profile.total_ram_gb || 0).toFixed(1) }} GB</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">{{ $t('optimizer.avail_ram') }}</div>
            <div class="kpi-val">{{ profile.available_ram_mb }} MB</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">{{ $t('optimizer.recommended_tier') }}</div>
            <div class="kpi-val kpi-ok">{{ profile.recommended_tier }}</div>
          </div>
        </div>

        <label>{{ $t('optimizer.select_tier') }}</label>
        <div class="tier-grid">
          <button
            v-for="tier in profile.tiers || []"
            :key="tier.id"
            class="tier-card"
            :class="{ active: selectedTier === tier.id }"
            :disabled="loading || applying"
            @click="selectTier(tier.id)"
          >
            <div class="tier-title">
              <strong>{{ tier.label }}</strong>
              <span v-if="tier.id === profile.recommended_tier" class="badge ok">{{ $t('optimizer.auto_badge') }}</span>
            </div>
            <div class="muted" style="font-size: 12px; margin-top: 4px">{{ tier.description }}</div>
          </button>
        </div>
      </div>

      <!-- 5-Service Tabs -->
      <div class="tabs" v-if="recommendations.length">
        <button
          v-for="rec in recommendations"
          :key="rec.service"
          class="tab-btn"
          :class="{ active: activeService === rec.service }"
          @click="activeService = rec.service"
        >
          {{ serviceLabel(rec.service) }}
          <span v-if="rec.changed" class="dot-changed" title="Pending diff"></span>
        </button>
      </div>

      <!-- Selected Service Detail + Diff + Apply -->
      <div class="card" v-if="currentRec">
        <div class="row" style="align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 10px">
          <div>
            <h2 style="margin: 0">{{ serviceLabel(currentRec.service) }} · {{ currentRec.tier }}</h2>
            <div class="muted mono" style="font-size: 12px; margin-top: 2px">{{ currentRec.target_path }}</div>
            <div v-if="currentRec.apply_note" class="muted" style="font-size: 12px; margin-top: 2px">{{ currentRec.apply_note }}</div>
          </div>
          <div class="spacer"></div>
          <label class="inline-check">
            <input type="checkbox" v-model="reloadOnApply" style="width: auto" />
            <span>{{ $t('optimizer.reload_service') }}</span>
          </label>
          <button class="btn primary" :disabled="applying" @click="applyService(currentRec.service)">
            {{ applying ? $t('optimizer.applying') : $t('optimizer.btn_apply') }}
          </button>
        </div>

        <div class="split-grid">
          <div>
            <h3 style="margin: 0 0 8px; font-size: 14px">{{ $t('optimizer.params_heading') }}</h3>
            <table>
              <thead>
                <tr>
                  <th>{{ $t('optimizer.col_directive') }}</th>
                  <th>{{ $t('optimizer.col_value') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="p in currentRec.parameters || []" :key="p.key">
                  <td class="mono">{{ p.key }}</td>
                  <td class="mono"><strong>{{ p.value }}</strong></td>
                </tr>
              </tbody>
            </table>
          </div>

          <div>
            <h3 style="margin: 0 0 8px; font-size: 14px">{{ $t('optimizer.diff_heading') }}</h3>
            <pre v-if="currentRec.diff" class="code-box mono"><span
              v-for="(line, i) in currentRec.diff.split('\n')"
              :key="i"
              :class="diffLineClass(line)"
            >{{ line }}
</span></pre>
            <div v-else class="alert ok" style="margin-top: 8px">{{ $t('optimizer.already_synced') }}</div>
          </div>
        </div>
      </div>

      <!-- Snapshots & One-Click Rollback -->
      <div class="card">
        <h2>{{ $t('optimizer.snapshots_heading') }}</h2>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>{{ $t('optimizer.col_service') }}</th>
              <th>{{ $t('optimizer.col_tier') }}</th>
              <th>{{ $t('optimizer.col_path') }}</th>
              <th>{{ $t('optimizer.col_status') }}</th>
              <th>{{ $t('optimizer.col_time') }}</th>
              <th>{{ $t('optimizer.col_action') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in snapshots" :key="s.id">
              <td class="mono">#{{ s.id }}</td>
              <td class="mono">{{ s.service }}</td>
              <td>{{ s.tier }}</td>
              <td class="mono" style="font-size: 12px">{{ s.target_path }}</td>
              <td>
                <span class="badge" :class="snapBadge(s.status)">{{ s.status }}</span>
              </td>
              <td class="mono muted">{{ formatTime(s.created_at) }}</td>
              <td>
                <button
                  v-if="s.status === 'applied'"
                  class="btn btn-sm"
                  :disabled="applying"
                  @click="rollback(s.id)"
                >
                  {{ $t('optimizer.btn_rollback') }}
                </button>
                <span v-else class="muted">-</span>
              </td>
            </tr>
            <tr v-if="!snapshots.length">
              <td colspan="7" class="muted">{{ $t('optimizer.snapshots_empty') }}</td>
            </tr>
          </tbody>
        </table>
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

const loading = ref(false)
const applying = ref(false)
const error = ref('')
const notice = ref('')
const profile = ref(null)
const selectedTier = ref('auto')
const recommendations = ref([])
const activeService = ref('php')
const reloadOnApply = ref(false)
const snapshots = ref([])
let recReqSeq = 0

const currentRec = computed(() => recommendations.value.find((r) => r.service === activeService.value) || recommendations.value[0] || null)

function serviceLabel(svc) {
  const labels = {
    php: 'PHP (REMI)',
    mariadb: 'MariaDB',
    postgresql: 'PostgreSQL',
    redis: 'Valkey / Redis',
    litehttpd: 'LiteHTTPD',
  }
  return labels[svc] || svc
}

function formatTime(ts) {
  if (!ts) return '-'
  return ts.replace('T', ' ').slice(0, 19)
}

function snapBadge(status) {
  if (status === 'applied') return 'ok'
  if (status === 'rolled_back') return 'warn'
  return 'err'
}

function diffLineClass(line) {
  if (line.startsWith('+') && !line.startsWith('+++')) return 'diff-add'
  if (line.startsWith('-') && !line.startsWith('---')) return 'diff-del'
  if (line.startsWith('@@')) return 'diff-hunk'
  return ''
}

async function selectTier(tierId) {
  selectedTier.value = tierId
  await loadRecommendations()
}

async function loadRecommendations() {
  error.value = ''
  loading.value = true
  const seq = ++recReqSeq
  const reqTier = selectedTier.value
  try {
    const data = await api.get(`/optimizer/recommend?tier=${encodeURIComponent(reqTier)}`)
    if (seq !== recReqSeq) return
    profile.value = data.profile
    if (reqTier === 'auto' && data.profile?.recommended_tier) {
      selectedTier.value = data.profile.recommended_tier
    }
    recommendations.value = Array.isArray(data.recommendations) ? data.recommendations : []
  } catch (e) {
    if (seq === recReqSeq) error.value = e.message
  } finally {
    if (seq === recReqSeq) loading.value = false
  }
}

async function loadSnapshots() {
  try {
    const data = await api.get('/optimizer/snapshots')
    snapshots.value = Array.isArray(data?.snapshots) ? data.snapshots : []
  } catch (e) {
    error.value = e.message
  }
}

async function loadAll() {
  await Promise.all([loadRecommendations(), loadSnapshots()])
}

async function applyService(service) {
  const tierToApply = currentRec.value?.tier || selectedTier.value
  if (loading.value || tierToApply !== selectedTier.value) return
  if (!confirm(t('optimizer.confirm_apply', { service, tier: tierToApply }))) return
  error.value = ''
  notice.value = ''
  applying.value = true
  try {
    const res = await api.post('/optimizer/apply', {
      service,
      tier: selectedTier.value,
      reload: reloadOnApply.value,
    })
    notice.value = t('optimizer.applied_notice', { service, path: res.target_path })
    await loadAll()
  } catch (e) {
    error.value = e.message
    await loadSnapshots()
  } finally {
    applying.value = false
  }
}

async function rollback(snapId) {
  if (!confirm(t('optimizer.confirm_rollback', { id: snapId }))) return
  error.value = ''
  notice.value = ''
  applying.value = true
  try {
    await api.post(`/optimizer/rollback/${snapId}`, { reload: reloadOnApply.value })
    notice.value = t('optimizer.rolled_back_notice', { id: snapId })
    await loadAll()
  } catch (e) {
    error.value = e.message
  } finally {
    applying.value = false
  }
}

onMounted(loadAll)
</script>

<style scoped>
.page-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.kpi { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 12px 14px; background: var(--surface-2); }
.kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.kpi-val { font-size: 18px; font-weight: 700; }
.kpi-ok { color: var(--ok); }
.tier-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin-top: 8px; }
@media (max-width: 960px) { .tier-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 600px) { .tier-grid { grid-template-columns: 1fr; } }
.tier-card { text-align: left; padding: 12px 14px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface); color: var(--ink); cursor: pointer; transition: all 0.15s ease; text-wrap: pretty; }
.tier-card:hover { border-color: var(--border-strong); background: var(--surface-hover); }
.tier-card.active { border-color: var(--ink); background: var(--surface-subtle); box-shadow: inset 0 0 0 1px var(--ink); }
.tier-title { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 13px; }
.tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
.tab-btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface); color: var(--muted); cursor: pointer; font-size: 12.5px; font-weight: 500; }
.tab-btn.active { background: var(--primary); border-color: var(--primary); color: var(--primary-fg); font-weight: 600; }
.dot-changed { width: 7px; height: 7px; border-radius: 50%; background: var(--warn); display: inline-block; }
.split-grid { display: grid; grid-template-columns: 1fr 1.2fr; gap: 16px; }
@media (max-width: 900px) { .split-grid { grid-template-columns: 1fr; } }
.inline-check { display: inline-flex; align-items: center; gap: 6px; margin: 0; font-size: 13px; cursor: pointer; }
.code-box { background: #0c0c0f; border: 1px solid var(--border); color: #e4e4e7; padding: 14px; border-radius: var(--radius-sm); overflow-x: auto; margin: 0; font-size: 12px; line-height: 1.5; white-space: pre-wrap; }
.diff-add { color: #86efac; }
.diff-del { color: #fca5a5; }
.diff-hunk { color: #93c5fd; }
</style>
