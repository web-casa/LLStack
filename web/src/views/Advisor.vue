<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('advisor.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('advisor.subtitle') }}</p>
        </div>
        <button type="button" class="btn primary" :disabled="loading" @click="loadReport">
          {{ loading ? $t('common.loading') : $t('advisor.rescan_btn') }}
        </button>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div v-if="report" class="card score-banner">
        <div class="score-left">
          <div class="score-num mono tabular" :class="gradeClass(report.score)">
            {{ report.score }}<span class="score-max">/{{ report.max_score }}</span>
          </div>
          <div>
            <div style="display: flex; align-items: center; gap: 8px">
              <strong>{{ $t('advisor.grade_label') }}: {{ report.grade }}</strong>
              <span class="badge ok">{{ report.passed_count }} {{ $t('advisor.passed') }}</span>
              <span v-if="report.warn_count" class="badge warn">{{ report.warn_count }} {{ $t('advisor.warnings') }}</span>
              <span v-if="report.fail_count" class="badge err">{{ report.fail_count }} {{ $t('advisor.critical') }}</span>
            </div>
            <div class="muted text-sm" style="margin-top: 4px">
              {{ $t('advisor.generated_at') }}: <span class="mono">{{ (report.generated_at || '').replace('T', ' ').slice(0, 19) }}</span>
            </div>
          </div>
        </div>
        <div class="score-bar-wrap">
          <div class="score-bar">
            <div class="score-fill" :class="gradeClass(report.score)" :style="{ width: report.score + '%' }"></div>
          </div>
        </div>
      </div>

      <div v-if="report" class="card">
        <table>
          <thead>
            <tr>
              <th>{{ $t('advisor.col_check') }}</th>
              <th>{{ $t('advisor.col_category') }}</th>
              <th>{{ $t('advisor.col_status') }}</th>
              <th>{{ $t('advisor.col_score') }}</th>
              <th>{{ $t('advisor.col_detail') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in report.checks" :key="c.id">
              <td><strong>{{ c.title }}</strong></td>
              <td><span class="badge mono">{{ c.category }}</span></td>
              <td>
                <span class="badge" :class="c.status === 'pass' ? 'ok' : (c.status === 'fail' ? 'err' : 'warn')">
                  {{ c.status }}
                </span>
              </td>
              <td class="mono">{{ c.earned }} / {{ c.weight }}</td>
              <td class="muted text-sm">{{ c.detail }}</td>
              <td style="text-align: right; white-space: nowrap">
                <button
                  v-if="c.fix_action"
                  type="button"
                  class="btn btn-sm primary"
                  :disabled="fixing"
                  @click="runFix(c.fix_action)"
                >
                  {{ $t('advisor.fix_btn') }}
                </button>
                <router-link v-else-if="c.action_route && c.status !== 'pass'" :to="c.action_route" class="btn btn-sm">
                  {{ $t('advisor.open_btn') }} →
                </router-link>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const report = ref(null)
const loading = ref(false)
const fixing = ref(false)
const error = ref('')
const notice = ref('')

function gradeClass(score) {
  if (score >= 85) return 'is-ok'
  if (score >= 60) return 'is-warn'
  return 'is-err'
}

async function loadReport() {
  loading.value = true
  error.value = ''
  try {
    report.value = await api('/advisor')
  } catch (e) {
    error.value = e.message
  } finally {
    loading.value = false
  }
}

async function runFix(action) {
  fixing.value = true
  error.value = ''
  notice.value = ''
  try {
    await api('/advisor/fix', { method: 'POST', body: { action } })
    notice.value = t('advisor.fix_applied')
    await loadReport()
  } catch (e) {
    error.value = e.message
  } finally {
    fixing.value = false
  }
}

onMounted(loadReport)
</script>

<style scoped>
.score-banner { display: flex; flex-direction: column; gap: 14px; }
.score-left { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
.score-num { font-size: 38px; font-weight: 800; letter-spacing: -0.03em; line-height: 1; }
.score-max { font-size: 16px; font-weight: 500; color: var(--muted); }
.is-ok { color: var(--ok); }
.is-warn { color: var(--warn); }
.is-err { color: var(--danger); }
.score-bar-wrap { width: 100%; }
.score-bar { width: 100%; height: 6px; background: var(--surface-subtle); border-radius: 999px; overflow: hidden; }
.score-fill { height: 100%; transition: width 0.35s ease; }
.score-fill.is-ok { background: var(--ok); }
.score-fill.is-warn { background: var(--warn); }
.score-fill.is-err { background: var(--danger); }
</style>
