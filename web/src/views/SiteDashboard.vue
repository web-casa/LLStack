<template>
  <Layout>
    <div class="page" v-if="site">
      <div class="page-head">
        <div>
          <h1 style="display: flex; align-items: center; gap: 10px;">
            <span class="badge" :class="site.status === 'active' ? 'ok' : 'warn'">{{ site.status }}</span>
            {{ site.name }}
          </h1>
          <p class="muted text-sm" style="margin: 6px 0 0 0;">
            {{ $t('sites.user_label') }}: <strong class="mono">{{ site.linux_user }}</strong>
            · {{ $t('sites.runtime_label') }}:
            <strong class="mono">{{ site.app_type === 'nodejs' ? 'Node.js' : 'PHP LSAPI' }}</strong>
            · <span class="mono">{{ site.home_dir }}</span>
          </p>
        </div>
        <div style="display: flex; gap: 8px;">
          <router-link :to="'/sites/' + site.id + '/staging'" class="btn">{{ $t('sites.dropdown_staging') }}</router-link>
          <button type="button" class="btn" @click="$router.push('/sites')">← {{ $t('sites.all_sites') }}</button>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>

      <div class="dashboard-grid">
        <!-- Left Column: Fluent Icon Site Workbench -->
        <div class="dashboard-tools">
          <router-link :to="'/sites/' + site.id + '/hosting'" class="tool-card">
            <FluentIcon name="domains" :size="32" :alt="$t('hosting.title')" />
            <div class="tool-meta">
              <h3>{{ $t('hosting.title') }}</h3>
              <p class="muted text-sm">{{ $t('hosting.card_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/files?site=' + site.id" class="tool-card">
            <FluentIcon name="files" :size="32" :alt="$t('menu.files')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.files') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_files_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/databases?site=' + site.id" class="tool-card">
            <FluentIcon name="database" :size="32" :alt="$t('menu.databases')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.databases') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_db_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/ssl?site=' + site.id" class="tool-card">
            <FluentIcon name="ssl" :size="32" :alt="$t('menu.ssl')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.ssl') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_ssl_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/wordpress?site=' + site.id" class="tool-card">
            <FluentIcon name="wordpress" :size="32" :alt="$t('menu.wordpress')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.wordpress') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_wp_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/litehttpd?site=' + site.id" class="tool-card">
            <FluentIcon name="litehttpd" :size="32" :alt="$t('menu.litehttpd')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.litehttpd') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_litehttpd_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/backups?site=' + site.id" class="tool-card">
            <FluentIcon name="backup" :size="32" :alt="$t('menu.backups')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.backups') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_backup_desc') }}</p>
            </div>
          </router-link>

          <router-link v-if="site.app_type === 'nodejs'" :to="'/sites/' + site.id + '/nodejs'" class="tool-card">
            <FluentIcon name="php" :size="32" :alt="$t('sites.dropdown_node')" />
            <div class="tool-meta">
              <h3>{{ $t('sites.dropdown_node') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_node_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/sites/' + site.id + '/git'" class="tool-card">
            <FluentIcon name="domains" :size="32" :alt="$t('sites.dropdown_git')" />
            <div class="tool-meta">
              <h3>{{ $t('sites.dropdown_git') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_git_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/logs?site=' + site.id" class="tool-card">
            <FluentIcon name="terminal" :size="32" :alt="$t('menu.logs')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.logs') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_logs_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/sites/' + site.id + '/cdn'" class="tool-card">
            <FluentIcon name="valkey" :size="32" :alt="$t('cdn.cdn_management')" />
            <div class="tool-meta">
              <h3>{{ $t('cdn.cdn_management') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_cdn_desc') }}</p>
            </div>
          </router-link>

          <router-link :to="'/cron?site=' + site.id" class="tool-card">
            <FluentIcon name="quota" :size="32" :alt="$t('menu.cron')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.cron') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_cron_desc') }}</p>
            </div>
          </router-link>
        </div>

        <!-- Right Column: MultiPHP, Resource Limits & Subdomains -->
        <div class="subdomains-col">
          <!-- MultiPHP Switcher & Verify INI -->
          <div class="card" v-if="site.app_type !== 'nodejs'">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
              <h3 style="margin: 0">{{ $t('site_dashboard.multiphp_title') }}</h3>
              <span class="badge ok mono">PHP {{ selectedPhp || site.php_version || '8.5' }}</span>
            </div>
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
              <select v-model="selectedPhp" style="flex: 1; min-width: 120px;">
                <option v-for="v in phpVersions" :key="v" :value="v">PHP {{ v }}</option>
              </select>
              <button type="button" class="btn primary btn-sm" :disabled="phpBusy || !selectedPhp" @click="switchPhp">
                {{ $t('site_dashboard.php_switch_btn') }}
              </button>
              <button type="button" class="btn btn-sm" :disabled="phpBusy" @click="verifyPhpIni">
                {{ $t('site_dashboard.php_verify_btn') }}
              </button>
            </div>
            <div v-if="phpNotice" class="alert ok text-sm" style="margin-top: 10px;">{{ phpNotice }}</div>
          </div>

          <!-- Resource Limits (cgroup v2 + XFS Quota) -->
          <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
              <h3 style="margin: 0">{{ $t('site_dashboard.limits_title') }}</h3>
              <span v-if="quotaInfo" class="badge mono">{{ quotaInfo.filesystem || 'XFS' }}</span>
            </div>
            <div class="limits-grid">
              <div>
                <label class="text-sm muted">{{ $t('site_dashboard.cpu_max') }}</label>
                <input v-model="limitsForm.cpu_max" type="text" class="mono" placeholder="100000" />
              </div>
              <div>
                <label class="text-sm muted">{{ $t('site_dashboard.memory_mb') }}</label>
                <input v-model.number="limitsForm.memory_mb" type="number" min="128" max="65536" />
              </div>
              <div>
                <label class="text-sm muted">{{ $t('site_dashboard.pids_max') }}</label>
                <input v-model.number="limitsForm.pids_max" type="number" min="16" max="4096" />
              </div>
              <div>
                <label class="text-sm muted">{{ $t('site_dashboard.disk_mb') }}</label>
                <input v-model.number="limitsForm.disk_mb" type="number" min="100" max="1048576" />
              </div>
            </div>
            <button type="button" class="btn primary btn-sm" style="margin-top: 12px;" :disabled="limitsBusy" @click="saveLimits">
              {{ limitsBusy ? $t('common.loading') : $t('site_dashboard.limits_save_btn') }}
            </button>
            <div v-if="limitsNotice" class="alert ok text-sm" style="margin-top: 10px;">{{ limitsNotice }}</div>
          </div>

          <div class="card">
            <h3>{{ $t('sites.subdomains_title') }}</h3>
            <p class="muted text-sm" style="margin-bottom: 12px;">{{ $t('sites.subdomains_desc') }}</p>

            <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 16px;">
              <input v-model="newSubdomain" type="text" placeholder="blog" style="flex: 1" />
              <div class="mono muted" style="white-space: nowrap;">.{{ site.name }}</div>
              <button type="button" class="btn primary" @click="createSubdomain" :disabled="busy">{{ $t('sites.add_subdomain') }}</button>
            </div>

            <div v-if="subdomains.length > 0">
              <div v-for="sub in subdomains" :key="sub.id" class="sub-row">
                <a :href="'https://' + sub.name" target="_blank" rel="noopener noreferrer" class="mono">{{ sub.name }}</a>
                <router-link :to="'/sites/' + sub.id + '/dashboard'" class="btn btn-sm">{{ $t('sites.manage') }} →</router-link>
              </div>
            </div>
            <div v-else class="muted text-sm" style="text-align: center; padding: 16px 0;">{{ $t('sites.subdomains_empty') }}</div>
          </div>
        </div>
      </div>
    </div>
    <div v-else class="page loading muted">{{ $t('common.loading') }}</div>
  </Layout>
</template>

<script setup>
import { computed, ref, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import FluentIcon from '../components/FluentIcon.vue'
import { useWorkspace } from '../stores/workspace'
import { useAuth } from '../stores/auth'
import { api } from '../api'

const { t } = useI18n()
const route = useRoute()
const workspace = useWorkspace()
const auth = useAuth()
const isAdmin = computed(() => auth.user?.role === 'admin' || auth.user?.role_id === 1)
const siteId = ref(route.params.id)

const site = ref(null)
const subdomains = ref([])
const newSubdomain = ref('')
const busy = ref(false)
const error = ref('')

// MultiPHP & Limits
const phpVersions = ref(['8.5', '8.4', '8.3', '8.2'])
const selectedPhp = ref('8.5')
const phpBusy = ref(false)
const phpNotice = ref('')
const quotaInfo = ref(null)
const limitsBusy = ref(false)
const limitsNotice = ref('')
const limitsForm = ref({ cpu_max: '100000', memory_mb: 1024, pids_max: 256, disk_mb: 5120 })

async function loadData() {
  error.value = ''
  phpNotice.value = ''
  limitsNotice.value = ''
  try {
    const [allSites, vs] = await Promise.all([
      api('/sites'),
      api('/php/versions').catch(() => null),
    ])
    let rawPhpList = []
    if (Array.isArray(vs) && vs.length) {
      rawPhpList = vs
      const installed = vs.filter((v) => typeof v === 'string' || v.installed !== false)
      const list = installed.length ? installed : vs
      phpVersions.value = list.map((v) => (typeof v === 'string' ? v : v.version || v.id)).filter(Boolean)
    }
    workspace.sites = Array.isArray(allSites) ? allSites : []
    workspace.loaded = true
    site.value = workspace.sites.find((s) => String(s.id) === String(siteId.value)) || null
    if (site.value) {
      workspace.selectSite(site.value.id)
      const matchedById = site.value.php_version_id
        ? rawPhpList.find((v) => typeof v === 'object' && v.id === site.value.php_version_id)?.version
        : null
      selectedPhp.value = site.value.php_version || matchedById || phpVersions.value[0] || '8.5'
      subdomains.value = workspace.sites.filter(
        (s) => String(s.id) !== String(siteId.value) && s.name.endsWith('.' + site.value.name),
      )
    }
    if (isAdmin.value) {
      quotaInfo.value = await api('/system/quota').catch(() => null)
    }
  } catch (err) {
    error.value = err?.message || 'Failed to load site'
  }
}

async function switchPhp() {
  if (!site.value || !selectedPhp.value) return
  phpBusy.value = true
  error.value = ''
  phpNotice.value = ''
  try {
    await api(`/sites/${site.value.id}/php/switch`, { method: 'POST', body: { version: selectedPhp.value } })
    phpNotice.value = t('site_dashboard.php_switched', { v: selectedPhp.value })
    await loadData()
  } catch (e) {
    error.value = e.message
  } finally {
    phpBusy.value = false
  }
}

async function verifyPhpIni() {
  if (!site.value) return
  phpBusy.value = true
  error.value = ''
  phpNotice.value = ''
  try {
    const res = await api(`/sites/${site.value.id}/php/verify-ini`, { method: 'POST', body: {} })
    phpNotice.value = res?.ok === false
      ? t('site_dashboard.php_ini_warn')
      : t('site_dashboard.php_ini_ok')
  } catch (e) {
    error.value = e.message
  } finally {
    phpBusy.value = false
  }
}

async function saveLimits() {
  if (!site.value) return
  limitsBusy.value = true
  error.value = ''
  limitsNotice.value = ''
  try {
    const memBytes = Math.max(128, Number(limitsForm.value.memory_mb) || 1024) * 1024 * 1024
    await api(`/sites/${site.value.id}/limits`, {
      method: 'PUT',
      body: {
        cpu_max: String(limitsForm.value.cpu_max || '100000'),
        memory_max: memBytes,
        memory_high: Math.floor(memBytes * 0.75),
        pids_max: Math.max(16, Number(limitsForm.value.pids_max) || 256),
        disk_mb: Math.max(100, Number(limitsForm.value.disk_mb) || 5120),
        inodes: 200000,
      },
    })
    limitsNotice.value = t('site_dashboard.limits_saved')
  } catch (e) {
    error.value = e.message
  } finally {
    limitsBusy.value = false
  }
}

async function createSubdomain() {
  if (!newSubdomain.value || !site.value) return
  busy.value = true
  error.value = ''
  try {
    const fullDomain = `${newSubdomain.value}.${site.value.name}`
    await api('/sites', {
      method: 'POST',
      body: {
        domain: fullDomain,
        app_type: 'php',
        php_version: '8.5',
        aliases: [],
        limits: {},
      },
    })
    newSubdomain.value = ''
    await loadData()
  } catch (e) {
    error.value = e?.message || 'Failed to create subdomain'
  } finally {
    busy.value = false
  }
}

watch(
  () => route.params.id,
  (newId) => {
    if (newId) {
      siteId.value = newId
      loadData()
    }
  },
)

onMounted(loadData)
</script>

<style scoped>
.dashboard-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.85fr) minmax(280px, 1fr);
  gap: 20px;
  align-items: start;
}

.dashboard-tools {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.tool-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 15px 16px;
  text-decoration: none !important;
  color: inherit;
  transition: border-color var(--t-fast) ease, background-color var(--t-fast) ease;
  display: flex;
  align-items: flex-start;
  gap: 13px;
}

.tool-card:hover {
  border-color: var(--ink);
  background: var(--surface-subtle);
}

.tool-meta {
  min-width: 0;
}

.tool-card h3 {
  margin: 0;
  font-size: 13.5px;
  font-weight: 640;
}

.tool-card p {
  margin: 3px 0 0;
  font-size: 11.8px;
  line-height: 1.45;
  color: var(--muted);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  text-wrap: pretty;
}

.subdomains-col {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.limits-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.sub-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 9px 0;
  border-bottom: 1px solid var(--border);
}

.sub-row:last-child {
  border-bottom: 0;
}

@media (max-width: 960px) {
  .dashboard-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 600px) {
  .dashboard-tools {
    grid-template-columns: 1fr;
  }
}
</style>
