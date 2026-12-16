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

          <router-link :to="'/cron?site=' + site.id" class="tool-card">
            <FluentIcon name="quota" :size="32" :alt="$t('menu.cron')" />
            <div class="tool-meta">
              <h3>{{ $t('menu.cron') }}</h3>
              <p class="muted text-sm">{{ $t('a03.tool_cron_desc') }}</p>
            </div>
          </router-link>
        </div>

        <!-- Right Column: Subdomains -->
        <div class="subdomains-col">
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
import { ref, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import FluentIcon from '../components/FluentIcon.vue'
import { useWorkspace } from '../stores/workspace'
import { api } from '../api'

const route = useRoute()
const workspace = useWorkspace()
const siteId = ref(route.params.id)

const site = ref(null)
const subdomains = ref([])
const newSubdomain = ref('')
const busy = ref(false)
const error = ref('')

async function loadData() {
  error.value = ''
  try {
    const allSites = await api('/sites')
    workspace.sites = Array.isArray(allSites) ? allSites : []
    workspace.loaded = true
    site.value = workspace.sites.find((s) => String(s.id) === String(siteId.value)) || null
    if (site.value) {
      workspace.selectSite(site.value.id)
      subdomains.value = workspace.sites.filter(
        (s) => String(s.id) !== String(siteId.value) && s.name.endsWith('.' + site.value.name),
      )
    }
  } catch (err) {
    error.value = err?.message || 'Failed to load site'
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
  align-items: center;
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
  margin: 2px 0 0;
  font-size: 11.8px;
  color: var(--muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.subdomains-col {
  display: flex;
  flex-direction: column;
  gap: 16px;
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
