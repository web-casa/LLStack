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
            {{ $t('sites.user_label') }}: <strong class="mono">{{ site.linux_user }}</strong> · {{ $t('sites.runtime_label') }}: <strong class="mono">{{ site.app_type === 'nodejs' ? 'Node.js' : 'PHP ' + (site.php_version_id || '8.5') }}</strong>
          </p>
        </div>
        <button class="btn" @click="$router.push('/sites')">← {{ $t('sites.all_sites') }}</button>
      </div>

      <div class="dashboard-grid">
        <!-- Left Column: Management Modules -->
        <div class="dashboard-tools">
          <router-link :to="'/files?site=' + site.id" class="tool-card">
            <span class="tool-code mono">01 · FS</span>
            <h3>{{ $t('menu.files') }}</h3>
            <p class="muted text-sm">{{ $t('dashboard.file_manager_desc') }}</p>
          </router-link>

          <router-link :to="'/databases?site=' + site.id" class="tool-card">
            <span class="tool-code mono">02 · DB</span>
            <h3>{{ $t('menu.databases') }}</h3>
            <p class="muted text-sm">MariaDB · MySQL · PostgreSQL</p>
          </router-link>

          <router-link :to="'/ssl?site=' + site.id" class="tool-card">
            <span class="tool-code mono">03 · TLS</span>
            <h3>{{ $t('menu.ssl') }}</h3>
            <p class="muted text-sm">Let's Encrypt / ACME</p>
          </router-link>

          <router-link v-if="site.app_type === 'nodejs'" :to="'/sites/' + site.id + '/nodejs'" class="tool-card">
            <span class="tool-code mono">04 · NODE</span>
            <h3>{{ $t('sites.dropdown_node') }}</h3>
            <p class="muted text-sm">Runtime & Proxy</p>
          </router-link>

          <router-link :to="'/logs?site=' + site.id" class="tool-card">
            <span class="tool-code mono">05 · LOGS</span>
            <h3>{{ $t('menu.logs') }}</h3>
            <p class="muted text-sm">Access & Error Streams</p>
          </router-link>

          <router-link :to="'/cron?site=' + site.id" class="tool-card">
            <span class="tool-code mono">06 · CRON</span>
            <h3>{{ $t('menu.cron') }}</h3>
            <p class="muted text-sm">Scheduled Tasks</p>
          </router-link>
        </div>

        <!-- Right Column: Subdomains -->
        <div style="flex: 1; display: flex; flex-direction: column; gap: 16px;">
          <div class="card">
            <h3>{{ $t('sites.subdomains_title') }}</h3>
            <p class="muted text-sm" style="margin-bottom: 12px;">{{ $t('sites.subdomains_desc') }}</p>

            <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 16px;">
              <input v-model="newSubdomain" type="text" placeholder="blog" style="flex: 1" />
              <div class="mono muted" style="white-space: nowrap;">.{{ site.name }}</div>
              <button class="btn primary" @click="createSubdomain" :disabled="busy">{{ $t('sites.add_subdomain') }}</button>
            </div>

            <div v-if="subdomains.length > 0">
              <div v-for="sub in subdomains" :key="sub.id" style="display: flex; justify-content: space-between; align-items: center; padding: 9px 0; border-bottom: 1px solid var(--border);">
                <a :href="'http://' + sub.name" target="_blank" class="mono">{{ sub.name }}</a>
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
import { useRoute, useRouter } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api } from '../api'

const route = useRoute()
const router = useRouter()
const siteId = ref(route.params.id)

const site = ref(null)
const subdomains = ref([])
const newSubdomain = ref('')
const busy = ref(false)

async function loadData() {
  try {
    const allSites = await api('/sites')
    site.value = allSites.find(s => s.id === siteId.value)
    
    if (site.value) {
      // Find subdomains (other sites ending with .sitename)
      subdomains.value = allSites.filter(s => s.id !== siteId.value && s.name.endsWith('.' + site.value.name))
    }
  } catch (err) {
    console.error(err)
  }
}

async function createSubdomain() {
  if (!newSubdomain.value || !site.value) return
  busy.value = true
  try {
    const fullDomain = `${newSubdomain.value}.${site.value.name}`
    await api('/sites', {
      method: 'POST',
      body: { 
        domain: fullDomain, 
        app_type: 'php', // Varsayılan PHP
        php_version: '8.3',
        aliases: [], 
        limits: {} 
      },
    })
    newSubdomain.value = ''
    await loadData()
  } catch (e) {
    alert('Hata: ' + e.message)
  } finally {
    busy.value = false
  }
}

watch(() => route.params.id, (newId) => {
  if (newId) {
    siteId.value = newId
    loadData()
  }
})

onMounted(loadData)
</script>

<style scoped>
.dashboard-grid {
  display: flex;
  gap: 24px;
  align-items: flex-start;
}
@media (max-width: 900px) {
  .dashboard-grid {
    flex-direction: column;
  }
}

.dashboard-tools {
  flex: 2;
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
  gap: 12px;
}

.tool-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  text-decoration: none;
  color: inherit;
  transition: border-color var(--t-fast) var(--ease-swiss), background-color var(--t-fast) var(--ease-swiss);
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
  gap: 6px;
}
.tool-card:hover {
  border-color: var(--ink);
  background: var(--surface-2);
  text-decoration: none;
}
.tool-code {
  font-size: 10.5px;
  letter-spacing: 0.06em;
  color: var(--muted);
}
.tool-card h3 {
  margin: 0;
  font-size: 14px;
}
.tool-card p {
  margin: 0;
}
.tool-card p {
  margin: 0;
  font-size: 12px;
  color: var(--muted);
}
</style>
