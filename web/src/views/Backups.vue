<template>
  <Layout>
    <div class="page">
      <h1>{{ $t('menu.backups') }}</h1>
      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Ed25519 Backup Signing Keyring (Admin Only) -->
      <div class="card" v-if="isAdmin && signingKey">
        <div class="row" style="align-items: center; flex-wrap: wrap; gap: 10px">
          <div>
            <h2 style="margin: 0">{{ $t('backups.signing_heading') }}</h2>
            <p class="muted" style="margin: 4px 0 0; font-size: 13px">
              {{ $t('backups.signing_desc') }} ·
              <strong>{{ signingKey.active_version }}</strong>
              <span v-if="activeKeyInfo" class="mono"> ({{ activeKeyInfo.fingerprint }})</span>
            </p>
          </div>
          <div class="spacer"></div>
          <button class="btn" :disabled="rotatingKey" @click="rotateSigningKey">
            {{ rotatingKey ? $t('backups.rotating_key') : $t('backups.rotate_key_btn') }}
          </button>
        </div>
        <details style="margin-top: 10px" v-if="signingKey.keys?.length">
          <summary class="muted" style="cursor: pointer; font-size: 12px">
            {{ $t('backups.public_keys_count', { count: signingKey.keys.length }) }}
          </summary>
          <table style="margin-top: 8px">
            <thead>
              <tr>
                <th>{{ $t('backups.key_version') }}</th>
                <th>{{ $t('backups.key_fingerprint') }}</th>
                <th>{{ $t('backups.status') }}</th>
                <th>{{ $t('backups.date') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="k in signingKey.keys" :key="k.version">
                <td class="mono">{{ k.version }}</td>
                <td class="mono">{{ k.fingerprint }}</td>
                <td>
                  <span class="badge" :class="k.active ? 'ok' : 'warn'">
                    {{ k.active ? $t('backups.key_active') : $t('backups.key_retired') }}
                  </span>
                </td>
                <td class="mono muted">{{ formatTime(k.created_at) }}</td>
              </tr>
            </tbody>
          </table>
        </details>
      </div>

      <!-- Instant Backup Bar -->
      <div class="card">
        <div class="row">
          <div style="flex: 1">
            <label>{{ $t('backups.site') }}</label>
            <select v-model="siteId" @change="load">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <div style="flex: 1">
            <label>{{ $t('backups.kind') }}</label>
            <select v-model="kind">
              <option value="files">{{ $t('backups.kind_files') }}</option>
              <option value="full">{{ $t('backups.kind_full') }}</option>
              <option value="db">{{ $t('backups.kind_db') }}</option>
            </select>
          </div>
          <div style="flex: 1">
            <label>{{ $t('backups.destination') }}</label>
            <select v-model="storage">
              <option value="local">{{ $t('backups.local_storage') }}</option>
              <option value="s3">{{ $t('backups.s3_cloudflare_r2') }}</option>
            </select>
          </div>
          <button class="btn primary" style="margin-top: 18px" :disabled="busy" @click="run">
            {{ busy ? $t('backups.taking') : $t('backups.take_backup') }}
          </button>
        </div>
      </div>

      <!-- Backup History + One-Click Restore Rehearsal -->
      <div class="card">
        <h2>{{ $t('backups.history') }}</h2>
        <table>
          <thead>
            <tr>
              <th>{{ $t('backups.name') }}</th>
              <th>{{ $t('backups.kind') }}</th>
              <th>{{ $t('backups.storage_col') }}</th>
              <th>{{ $t('backups.status') }}</th>
              <th>{{ $t('backups.date') }}</th>
              <th>{{ $t('backups.actions_col') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="b in backups" :key="b.id">
              <td class="mono">{{ b.location }}</td>
              <td>{{ b.kind }}</td>
              <td>
                <span class="badge" :class="b.storage === 's3' ? 'badge-primary' : 'badge-secondary'">
                  {{ b.storage === 's3' ? $t('backups.s3_r2_badge') : $t('backups.local_badge') }}
                </span>
              </td>
              <td><span class="badge" :class="b.status === 'success' ? 'ok' : 'err'">{{ b.status }}</span></td>
              <td class="muted">{{ formatTime(b.created_at) }}</td>
              <td style="white-space: nowrap; display: flex; gap: 6px; align-items: center;">
                <template v-if="b.status === 'success'">
                  <button
                    class="btn btn-sm"
                    :disabled="rehearsingId === b.id || restoringId === b.id"
                    @click="rehearse(b.id, 'L1')"
                  >
                    {{ rehearsingId === b.id ? $t('backups.rehearsing') : $t('backups.rehearse_btn') }}
                  </button>
                  <button
                    class="btn btn-sm"
                    :disabled="rehearsingId === b.id || restoringId === b.id"
                    @click="rehearse(b.id, 'L2')"
                  >
                    {{ $t('backups.rehearse_l2_btn') }}
                  </button>
                  <button
                    class="btn btn-sm danger"
                    :disabled="restoringId === b.id || rehearsingId === b.id"
                    @click="restoreBackup(b.id)"
                  >
                    {{ restoringId === b.id ? 'Restoring…' : 'Restore' }}
                  </button>
                </template>
                <span v-else class="muted">-</span>
              </td>
            </tr>
            <tr v-if="!backups.length"><td colspan="6" class="muted">{{ $t('backups.empty') }}</td></tr>
          </tbody>
        </table>
      </div>

      <!-- Automated Sandbox Restore Rehearsal Evidence (RPO / RTO) -->
      <div class="card" v-if="siteId">
        <h2>{{ $t('backups.rehearsals_heading') }}</h2>
        <p class="muted" style="margin: 0 0 12px; font-size: 13px">{{ $t('backups.rehearsals_desc') }}</p>
        <table>
          <thead>
            <tr>
              <th>{{ $t('backups.name') }}</th>
              <th>{{ $t('backups.status') }}</th>
              <th>Ed25519</th>
              <th>AEAD</th>
              <th>{{ $t('backups.col_archive') }}</th>
              <th>{{ $t('backups.col_files') }}</th>
              <th>RPO</th>
              <th>RTO</th>
              <th>{{ $t('backups.date') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rehearsals" :key="r.id">
              <td class="mono" style="font-size: 12px">
                {{ r.backup_location }}
                <span class="badge mono" style="margin-left: 4px">{{ r.tier || 'L1' }}</span>
              </td>
              <td>
                <span class="badge" :class="r.status === 'passed' ? 'ok' : 'err'">{{ r.status }}</span>
              </td>
              <td>
                <span class="badge" :class="r.signature_valid ? 'ok' : 'err'">
                  {{ r.signature_valid ? (r.key_version || 'OK') : 'FAIL' }}
                </span>
              </td>
              <td><span class="badge" :class="r.decrypt_valid ? 'ok' : 'err'">{{ r.decrypt_valid ? 'OK' : 'FAIL' }}</span></td>
              <td><span class="badge" :class="r.archive_valid ? 'ok' : 'err'">{{ r.archive_valid ? 'OK' : 'FAIL' }}</span></td>
              <td class="mono">{{ r.files_verified }} ({{ formatBytes(r.bytes_verified) }})</td>
              <td class="mono">{{ r.rpo_seconds }}s</td>
              <td class="mono">{{ r.rto_ms }}ms</td>
              <td class="mono muted">{{ formatTime(r.created_at) }}</td>
            </tr>
            <tr v-if="!rehearsals.length">
              <td colspan="9" class="muted">{{ $t('backups.rehearsals_empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Per-Site Automatic Backup Schedule -->
      <div class="card" v-if="siteId">
        <h2>{{ $t('backups.tab_schedule') }}</h2>
        <p class="muted text-sm" style="margin-bottom: 12px">{{ $t('backups.schedule_desc') }}</p>

        <div style="margin-bottom: 12px">
          <label style="margin: 0; display: flex; align-items: center; gap: 8px; cursor: pointer">
            <input type="checkbox" v-model="siteSchedule.enabled" style="width: auto" />
            <strong>{{ $t('backups.schedule_enable') }}</strong>
          </label>
        </div>

        <template v-if="siteSchedule.enabled">
          <div class="row" style="gap: 12px; margin-top: 10px">
            <div style="flex: 1">
              <label>{{ $t('backups.time_label') }}</label>
              <input type="time" v-model="siteSchedule.time" />
            </div>
            <div style="flex: 1">
              <label>{{ $t('backups.freq_label') }}</label>
              <select v-model="siteSchedule.frequency">
                <option value="daily">{{ $t('backups.freq_daily') }}</option>
                <option value="monday">{{ $t('backups.freq_monday') }}</option>
                <option value="tuesday">{{ $t('backups.freq_tuesday') }}</option>
                <option value="wednesday">{{ $t('backups.freq_wednesday') }}</option>
                <option value="thursday">{{ $t('backups.freq_thursday') }}</option>
                <option value="friday">{{ $t('backups.freq_friday') }}</option>
                <option value="saturday">{{ $t('backups.freq_saturday') }}</option>
                <option value="sunday">{{ $t('backups.freq_sunday') }}</option>
              </select>
            </div>
            <div style="flex: 1">
              <label>{{ $t('backups.kind') }}</label>
              <select v-model="siteSchedule.kind">
                <option value="full">{{ $t('backups.kind_full') }}</option>
                <option value="files">{{ $t('backups.kind_files') }}</option>
                <option value="db">{{ $t('backups.kind_db') }}</option>
              </select>
            </div>
          </div>
        </template>

        <div style="margin-top: 14px">
          <button class="btn primary" @click="saveSiteSchedule">{{ $t('backups.save_schedule') }}</button>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useI18n } from 'vue-i18n'
import { useAuth } from '../stores/auth'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin')

const { sites, siteId, init: initSiteContext } = useSiteContext(() => load())
const kind = ref('files')
const storage = ref('local')
const backups = ref([])
const rehearsals = ref([])
const signingKey = ref(null)
const rotatingKey = ref(false)
const rehearsingId = ref(null)
const restoringId = ref(null)
const error = ref('')
const notice = ref('')
const busy = ref(false)
let loadSeq = 0

const activeKeyInfo = computed(() => signingKey.value?.keys?.find((k) => k.active) || null)

function formatTime(ts) {
  if (!ts) return '-'
  return ts.replace('T', ' ').slice(0, 19)
}

function formatBytes(n) {
  if (!n || n <= 0) return '0 B'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

async function loadSigningKey() {
  if (!isAdmin.value) return
  try {
    signingKey.value = await api.get('/backups/signing-key')
  } catch {
    // non-fatal
  }
}

async function rotateSigningKey() {
  if (!confirm(t('backups.confirm_rotate_key'))) return
  error.value = ''
  notice.value = ''
  rotatingKey.value = true
  try {
    signingKey.value = await api.post('/backups/signing-key/rotate', {})
    notice.value = t('backups.key_rotated_notice', { version: signingKey.value.active_version })
  } catch (e) {
    error.value = e.message
  } finally {
    rotatingKey.value = false
  }
}

async function load() {
  if (!siteId.value) return
  const seq = ++loadSeq
  const target = siteId.value
  backups.value = []
  rehearsals.value = []
  error.value = ''
  try {
    const [bks, reh] = await Promise.all([
      api(`/sites/${target}/backups`),
      api(`/sites/${target}/backups/rehearsals`).catch(() => ({ rehearsals: [] })),
    ])
    if (seq !== loadSeq || siteId.value !== target) return
    backups.value = Array.isArray(bks) ? bks : []
    rehearsals.value = Array.isArray(reh?.rehearsals) ? reh.rehearsals : []
    await loadSiteSchedule(target, seq)
  } catch (e) {
    if (seq === loadSeq) error.value = e.message
  }
}

async function run() {
  if (!siteId.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const out = await api(`/sites/${siteId.value}/backups/run`, {
      method: 'POST',
      body: { kind: kind.value, storage: storage.value },
    })
    notice.value = t('backups.success', { name: out.name })
    await load()
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

async function restoreBackup(backupId) {
  if (!siteId.value) return
  const target = siteId.value
  const expectedToken = `RESTORE-BACKUP-${backupId}`
  const typed = prompt(`This will verify Ed25519 + AEAD integrity and then overwrite live site files / databases.\n\nType ${expectedToken} to confirm:`)
  if (typed !== expectedToken) return
  restoringId.value = backupId
  error.value = ''
  notice.value = ''
  try {
    const res = await api.post(`/sites/${target}/backups/${backupId}/restore`, { confirm: typed })
    if (siteId.value !== target) return
    notice.value = `Backup #${backupId} restored (files=${res.files_restored ? 'yes' : 'no'}, dbs=${(res.dbs_restored || []).length}, ${res.duration_ms}ms).`
    await load()
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    restoringId.value = null
  }
}

async function rehearse(backupId, tier = 'L1') {
  if (!siteId.value) return
  const target = siteId.value
  rehearsingId.value = backupId
  error.value = ''
  notice.value = ''
  try {
    const rep = await api.post(`/sites/${target}/backups/${backupId}/rehearse`, { tier })
    if (siteId.value !== target) return
    if (rep.status === 'passed') {
      notice.value = t('backups.rehearsal_passed', { files: rep.files_verified, rto: rep.rto_ms })
    } else {
      error.value = t('backups.rehearsal_failed', { reason: rep.error_message || 'verification failed' })
    }
    await load()
  } catch (e) {
    if (siteId.value === target) error.value = e.message
  } finally {
    rehearsingId.value = null
  }
}

const siteSchedule = ref({ enabled: false, time: '02:00', frequency: 'daily', kind: 'full' })

async function loadSiteSchedule(target = siteId.value, seq = loadSeq) {
  if (!target) return
  try {
    const s = await api(`/sites/${target}/backup-schedule`)
    if (seq !== loadSeq || siteId.value !== target) return
    siteSchedule.value = {
      enabled: s.enabled === '1',
      time: s.time || '02:00',
      frequency: s.frequency || 'daily',
      kind: s.kind || 'full',
    }
  } catch (e) {
    console.error('Site schedule read error', e)
  }
}

async function saveSiteSchedule() {
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/backup-schedule`, {
      method: 'POST',
      body: {
        enabled: siteSchedule.value.enabled ? '1' : '0',
        time: siteSchedule.value.time,
        frequency: siteSchedule.value.frequency,
        kind: siteSchedule.value.kind,
      },
    })
    notice.value = t('backups.schedule_saved')
  } catch (e) {
    error.value = e.message
  }
}

onMounted(async () => {
  await loadSigningKey()
  try {
    await initSiteContext()
  } catch (e) {
    error.value = e.message
  }
})
</script>
