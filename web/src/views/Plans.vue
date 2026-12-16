<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('plans.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0">{{ $t('plans.subtitle') }}</p>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <div class="card">
        <h2>{{ $t('plans.create_title') }}</h2>
        <div class="plan-grid">
          <div><label>{{ $t('plans.name') }}</label><input v-model="form.name" placeholder="Business" /></div>
          <div><label>{{ $t('plans.disk_mb') }}</label><input v-model.number="form.disk_mb" type="number" min="100" /></div>
          <div><label>{{ $t('plans.memory_mb') }}</label><input v-model.number="form.memory_mb" type="number" min="128" /></div>
          <div><label>{{ $t('plans.cpu_pct') }}</label><input v-model.number="form.cpu_quota_pct" type="number" min="10" /></div>
          <div><label>{{ $t('plans.pids_max') }}</label><input v-model.number="form.pids_max" type="number" min="16" /></div>
          <div><label>{{ $t('plans.max_sites') }}</label><input v-model.number="form.max_sites" type="number" min="1" /></div>
          <div><label>{{ $t('plans.max_dbs') }}</label><input v-model.number="form.max_dbs" type="number" min="0" /></div>
        </div>
        <div class="row" style="gap: 16px; margin-top: 12px; align-items: center; flex-wrap: wrap">
          <label class="inline-check"><input type="checkbox" v-model="form.allow_ssh_sftp" /> {{ $t('plans.allow_sftp') }}</label>
          <label class="inline-check"><input type="checkbox" v-model="form.allow_nodejs" /> {{ $t('plans.allow_nodejs') }}</label>
          <div class="spacer"></div>
          <button type="button" class="btn primary" :disabled="busy || !form.name" @click="createPlan">+ {{ $t('plans.create_btn') }}</button>
        </div>
      </div>

      <div class="card">
        <table>
          <thead>
            <tr>
              <th>{{ $t('plans.name') }}</th>
              <th>{{ $t('plans.disk_mb') }}</th>
              <th>{{ $t('plans.memory_mb') }}</th>
              <th>CPU</th>
              <th>PIDs</th>
              <th>{{ $t('plans.max_sites') }}</th>
              <th>{{ $t('plans.max_dbs') }}</th>
              <th>Node.js</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in plans" :key="p.id">
              <td><strong>{{ p.name }}</strong></td>
              <td class="mono">{{ p.disk_mb }} MB</td>
              <td class="mono">{{ p.memory_mb }} MB</td>
              <td class="mono">{{ p.cpu_quota_pct }}%</td>
              <td class="mono">{{ p.pids_max }}</td>
              <td class="mono">{{ p.max_sites }}</td>
              <td class="mono">{{ p.max_dbs }}</td>
              <td><span class="badge" :class="p.allow_nodejs ? 'ok' : ''">{{ p.allow_nodejs ? 'ON' : 'OFF' }}</span></td>
              <td style="text-align: right">
                <button type="button" class="btn btn-sm danger" @click="removePlan(p.id)">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!plans.length"><td colspan="9" class="muted">—</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const { t } = useI18n()
const plans = ref([])
const busy = ref(false)
const error = ref('')
const notice = ref('')
const form = reactive({
  name: '', disk_mb: 10240, memory_mb: 2048, cpu_quota_pct: 200,
  pids_max: 256, max_sites: 10, max_dbs: 20, allow_ssh_sftp: true, allow_nodejs: true,
})

async function loadPlans() {
  try {
    plans.value = await api('/plans') || []
  } catch (e) {
    error.value = e.message
  }
}

async function createPlan() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api('/plans', { method: 'POST', body: { ...form } })
    form.name = ''
    notice.value = t('plans.created')
    await loadPlans()
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function removePlan(id) {
  if (!confirm(t('plans.delete_confirm'))) return
  try {
    await api(`/plans/${id}`, { method: 'DELETE' })
    await loadPlans()
  } catch (e) {
    error.value = e.message
  }
}

onMounted(loadPlans)
</script>

<style scoped>
.plan-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
</style>
