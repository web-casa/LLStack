<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('migrate.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('migrate.subtitle') }}</p>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Step 1: Upload v1 SQLite DB -->
      <div class="card">
        <h2>1. {{ $t('migrate.step1_title') }}</h2>
        <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('migrate.step1_desc') }}</p>
        <div class="row" style="gap: 10px; align-items: center; flex-wrap: wrap">
          <input type="file" accept=".db,.sqlite,.sqlite3" @change="uploadV1DB" :disabled="busy" />
          <span v-if="uploadMeta" class="badge ok mono">
            {{ uploadMeta.upload_id }} · {{ (uploadMeta.size / 1024).toFixed(1) }} KB · SHA256 {{ uploadMeta.sha256.slice(0, 12) }}…
          </span>
        </div>
      </div>

      <!-- Step 2: Dry-Run Preflight -->
      <div class="card" v-if="uploadMeta">
        <h2>2. {{ $t('migrate.step2_title') }}</h2>
        <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('migrate.step2_desc') }}</p>
        <div class="form-grid" style="margin-bottom: 12px">
          <div>
            <label>{{ $t('migrate.jwt_secret_label') }}</label>
            <input v-model="jwtSecret" type="password" :placeholder="$t('migrate.jwt_secret_placeholder')" />
          </div>
          <div style="display: flex; align-items: flex-end">
            <label class="inline-check"><input type="checkbox" v-model="skipConflicts" /> {{ $t('migrate.skip_conflicts') }}</label>
          </div>
        </div>
        <button type="button" class="btn primary" :disabled="busy" @click="runDryRun">
          {{ busy ? $t('common.loading') : $t('migrate.dryrun_btn') }}
        </button>

        <div v-if="dryRun" style="margin-top: 16px; border-top: 1px solid var(--border); padding-top: 14px">
          <div class="row" style="gap: 10px; flex-wrap: wrap; margin-bottom: 10px">
            <span class="badge" :class="dryRun.report?.ready ? 'ok' : 'warn'">
              {{ dryRun.report?.ready ? $t('migrate.ready_badge') : $t('migrate.conflicts_badge') }}
            </span>
            <span class="badge mono">Sites: {{ dryRun.report?.counts?.sites ?? 0 }}</span>
            <span class="badge mono">Users: {{ dryRun.report?.counts?.users ?? 0 }}</span>
            <span class="badge mono">DBs: {{ dryRun.report?.counts?.databases ?? 0 }}</span>
            <span class="badge mono">Plan Hash: {{ String(dryRun.plan_hash).slice(0, 16) }}…</span>
          </div>
          <div v-if="dryRun.report?.conflicts?.length" class="alert warn text-sm">
            <div v-for="(c, i) in dryRun.report.conflicts" :key="i">
              <strong>[{{ c.scope }}]</strong> {{ c.item }} — {{ c.reason }}
            </div>
          </div>
        </div>
      </div>

      <!-- Step 3: Atomic Apply -->
      <div class="card" v-if="dryRun">
        <h2>3. {{ $t('migrate.step3_title') }}</h2>
        <p class="muted text-sm" style="margin: 0 0 12px">{{ $t('migrate.step3_desc') }}</p>
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <input v-model="confirmText" type="text" class="mono" placeholder="APPLY-MIGRATE-V1" style="max-width: 240px" />
          <button type="button" class="btn danger" :disabled="busy || confirmText !== 'APPLY-MIGRATE-V1'" @click="applyMigration">
            {{ $t('migrate.apply_btn') }}
          </button>
        </div>
        <div v-if="applyReport" class="alert ok text-sm" style="margin-top: 12px">
          {{ $t('migrate.applied_ok') }} — <span class="mono">{{ JSON.stringify(applyReport.imported_counts) }}</span>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const busy = ref(false)
const error = ref('')
const notice = ref('')

const uploadMeta = ref(null)
const jwtSecret = ref('')
const skipConflicts = ref(true)
const dryRun = ref(null)
const confirmText = ref('')
const applyReport = ref(null)

async function uploadV1DB(e) {
  const file = e.target.files?.[0]
  e.target.value = ''
  if (!file) return
  busy.value = true
  error.value = ''
  notice.value = ''
  dryRun.value = null
  applyReport.value = null
  try {
    const csrf = document.cookie.match(/(?:^|;\s*)llstack_csrf=([^;]+)/)?.[1] || ''
    const resp = await fetch('/api/v1/migrate-v1/upload', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': decodeURIComponent(csrf) },
      body: file,
    })
    const out = await resp.json().catch(() => ({}))
    if (!resp.ok) throw new Error(out.error || `HTTP ${resp.status}`)
    uploadMeta.value = out
    notice.value = t('migrate.uploaded_ok')
  } catch (err) {
    error.value = err.message
  } finally {
    busy.value = false
  }
}

async function runDryRun() {
  if (!uploadMeta.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    dryRun.value = await api('/migrate-v1/dry-run', {
      method: 'POST',
      body: {
        upload_id: uploadMeta.value.upload_id,
        jwt_secret: jwtSecret.value,
        skip_conflicts: skipConflicts.value,
      },
    })
    jwtSecret.value = '' // clear from browser memory immediately
    notice.value = t('migrate.dryrun_ok')
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function applyMigration() {
  if (!dryRun.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const res = await api('/migrate-v1/apply', {
      method: 'POST',
      body: {
        plan_id: dryRun.value.plan_id,
        plan_hash: dryRun.value.plan_hash,
        confirm: confirmText.value,
      },
    })
    applyReport.value = res?.report || res
    confirmText.value = ''
    notice.value = t('migrate.applied_ok')
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
</style>
