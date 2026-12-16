
<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('security.title') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0 0">{{ $t('security.subtitle') }}</p>
        </div>
      </div>

      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Site Selection Card -->
      <div class="card">
        <label style="margin: 0 0 6px 0; font-weight: 600">{{ $t('security.select_site_label') }}</label>
        <select v-model="selectedSite" @change="loadSecurity" style="width: 100%; max-width: 400px">
          <option value="" disabled>{{ $t('security.select_site') }}</option>
          <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }} ({{ s.id }})</option>
        </select>
      </div>

      <!-- Empty Selection State -->
      <div v-if="!selectedSite" class="card empty-state">
        <svg class="empty-glyph" viewBox="0 0 24 24" width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <path d="M12 2.5l7.5 3.2v5.8c0 5.1-3.2 8.8-7.5 10.5-4.3-1.7-7.5-5.4-7.5-10.5V5.7L12 2.5z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
        <p class="muted">{{ $t('security.select_site_prompt') }}</p>
      </div>

      <!-- Yükleniyor Durumu -->
      <div v-else-if="loading" class="card empty-state">
        <p class="muted">{{ $t('common.loading') }}</p>
      </div>

      <div v-else>
        <!-- WAF Toggle -->
        <div class="card" style="margin-bottom: 20px; display: flex; align-items: center; justify-content: space-between;">
          <div>
            <h3 style="margin: 0; font-size: 18px;">{{ $t('security.modsecurity_title') }}</h3>
            <p class="muted text-sm" style="margin: 4px 0 0 0;">{{ $t('security.modsecurity_description') }}</p>
          </div>
          <label class="switch">
            <input type="checkbox" v-model="wafEnabled" @change="toggleWAF" :disabled="saving">
            <span class="slider round"></span>
          </label>
        </div>

        <!-- Güvenlik Profilleri Izgarası -->
        <div class="security-grid">
        <div
          v-for="p in profiles"
          :key="p.id"
          class="card profile-card"
          :class="{ 'active-profile': currentProfile === p.id }"
        >
          <div class="profile-header">
            <div>
              <h3 style="margin: 0 0 4px 0; font-size: 16px; display: flex; align-items: center; gap: 8px">
                <span class="badge mono">{{ getProfileTag(p.id) }}</span>
                {{ p.label }}
              </h3>
              <p class="muted text-sm" style="margin: 0">{{ p.description }}</p>
            </div>
            <span v-if="currentProfile === p.id" class="badge ok">
              <span class="status-dot"></span>
              {{ $t('security.active_badge') }}
            </span>
          </div>

          <div class="profile-features">
            <h4 style="font-size: 13px; font-weight: 600; margin: 16px 0 8px 0; color: var(--muted)">
              {{ $t('security.rules_applied') }}:
            </h4>
            <ul class="rule-list">
              <li v-for="(rule, idx) in p.settings" :key="idx">
                <code class="rule-code mono">{{ rule }}</code>
              </li>
            </ul>
          </div>

          <div class="profile-action" style="margin-top: 20px">
            <button
              class="btn"
              :class="currentProfile === p.id ? '' : 'primary'"
              style="width: 100%"
              :disabled="currentProfile === p.id || saving"
              @click="applyProfile(p.id)"
            >
              {{ currentProfile === p.id ? $t('security.active_badge') : $t('security.apply_button') }}
            </button>
          </div>
        </div>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api } from '../api'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
const route = useRoute()
const sites = ref([])
const selectedSite = ref('')
const currentProfile = ref('minimal')
const profiles = ref([])
const wafEnabled = ref(false)
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const notice = ref('')

function getProfileTag(id) {
  if (id === 'hardened') return 'STRICT'
  if (id === 'balanced') return 'BALANCED'
  return 'BASE'
}

let loadSeq = 0

async function fetchSites() {
  try {
    sites.value = await api('/sites')
    if (sites.value.length > 0) {
      const qSite = typeof route.query.site === 'string' ? route.query.site : ''
      const matched = qSite && sites.value.find(s => s.id === qSite)
      selectedSite.value = matched ? matched.id : sites.value[0].id
      await loadSecurity()
    }
  } catch (err) {
    console.error(t('security.fetch_sites_error'), err)
  }
}

async function loadSecurity() {
  if (!selectedSite.value) return
  const seq = ++loadSeq
  const targetSite = selectedSite.value
  loading.value = true
  error.value = ''
  profiles.value = []
  try {
    const data = await api(`/sites/${targetSite}/security`)
    if (seq !== loadSeq || selectedSite.value !== targetSite) return
    currentProfile.value = data.profile
    profiles.value = data.profiles || []
    wafEnabled.value = !!data.waf_enabled
  } catch (err) {
    if (seq === loadSeq) error.value = err.message
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

async function applyProfile(profileID) {
  if (!confirm(t('security.apply_confirm'))) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    await api.post(`/sites/${selectedSite.value}/security`, {
      profile: profileID
    })
    currentProfile.value = profileID
    notice.value = t('security.apply_success')
  } catch (err) {
    error.value = err.message
  } finally {
    saving.value = false
  }
}

async function toggleWAF() {
  saving.value = true
  error.value = ''
  try {
    await api.post(`/sites/${selectedSite.value}/security/waf`, {
      enabled: wafEnabled.value
    })
    notice.value = t('security.waf_status_updated')
    setTimeout(() => { notice.value = '' }, 3000)
  } catch (err) {
    wafEnabled.value = !wafEnabled.value
    error.value = err.message
  } finally {
    saving.value = false
  }
}

onMounted(fetchSites)
</script>

<style scoped>
.empty-state {
  text-align: center;
  padding: 48px 20px;
}
.empty-glyph {
  color: var(--muted);
  margin-bottom: 10px;
}

.security-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 20px;
}

.profile-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  border: 2px solid var(--border, #e2e8f0);
  border-radius: 12px;
  transition: all 0.2s ease;
}

.profile-card.active-profile {
  border-color: var(--primary, #4f46e5);
  box-shadow: 0 0 0 1px var(--primary, #4f46e5);
  background: rgba(79, 70, 229, 0.02);
}

.profile-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
}

.rule-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rule-code {
  font-size: 11.5px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  padding: 3px 8px;
  border-radius: var(--radius-xs);
  display: inline-block;
  color: var(--ink-secondary);
  word-break: break-all;
}
</style>
