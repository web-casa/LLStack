
<template>
  <Layout>
    <div class="page">
      <div class="page-head">
        <div>
          <h1>{{ $t('menu.files') }}</h1>
          <p class="muted text-sm" style="margin: 4px 0 0 0">{{ $t('filemanager.modern_file_manager') }}</p>
        </div>
      </div>
      <div v-if="error" class="alert error">{{ error }}</div>
      <div v-if="notice" class="alert ok">{{ notice }}</div>

      <!-- Toolbar & Breadcrumb -->
      <div class="card" style="display: flex; flex-direction: column; gap: 16px;">
        <div class="row" style="align-items: flex-end;">
          <div style="flex: 0 0 200px;">
            <label style="display: block; margin-bottom: 6px; color: var(--muted); font-size: 13px;">{{ $t('files.site') }}</label>
            <select v-model="siteId" @change="loadDir" style="width: 100%; height: 38px;">
              <option v-for="s in sites" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          
          <!-- Breadcrumb -->
          <div class="breadcrumb" style="flex: 1; display: flex; align-items: center; padding: 0 14px; background: var(--surface-2); border-radius: var(--radius-sm); height: 36px; border: 1px solid var(--border); font-family: var(--font-mono); font-size: 12px;">
            <span class="clickable" @click="goToPath('')">/ {{ $t('filemanager.root') }}</span>
            <span v-for="(p, i) in pathParts" :key="i">
              <span style="margin: 0 6px; color: var(--muted);">/</span>
              <span class="clickable" @click="goToPath(pathParts.slice(0, i+1).join('/'))">{{ p }}</span>
            </span>
          </div>
        </div>

        <div class="row" style="border-top: 1px solid var(--border); padding-top: 14px; flex-wrap: wrap; gap: 8px;">
          <button class="btn" @click="promptMkdir">+ {{ $t('files.folder') }}</button>
          <button class="btn" @click="promptNewFile">+ {{ $t('filemanager.new_file') }}</button>
          <button class="btn" @click="promptSymlink">{{ $t('files.symlink_btn') }}</button>
          <button class="btn danger" @click="emptyTrash">{{ $t('files.empty_trash_btn') }}</button>
          <input v-model="searchQuery" type="text" :placeholder="$t('files.search_placeholder')" style="max-width: 210px; height: 34px" @keyup.enter="runSearch" />
          <button class="btn" @click="runSearch">{{ $t('files.search_btn') }}</button>
          <div class="spacer"></div>
          <button v-if="activeUploadId" class="btn danger" @click="abortUpload">{{ $t('files.abort_upload_btn') }}</button>
          <button class="btn primary" :disabled="Boolean(activeUploadId)" @click="uploadInput.click()">↑ {{ $t('files.upload') }}</button>
          <input ref="uploadInput" type="file" multiple style="display: none" @change="upload" />
        </div>
      </div>

      <!-- File List -->
      <div class="card" @dragover.prevent="dragOver = true" @dragleave.prevent="dragOver = false" @drop.prevent="handleDrop" :class="{'drag-active': dragOver}">
        <div v-if="dragOver" class="drag-overlay">{{ $t('filemanager.drop_files_to_upload') }}</div>

        <!-- Bulk Action Bar -->
        <div v-if="selected.length" style="padding: 10px 14px; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm); margin-bottom: 14px; display: flex; gap: 12px; align-items: center;">
          <span class="muted text-sm mono">{{ selected.length }} selected</span>
          <div class="spacer"></div>
          <button class="btn btn-sm danger" @click="bulkRemove">{{ $t('filemanager.delete') }}</button>
        </div>
        <table v-if="!loading" class="file-table">
          <thead>
            <tr>
              <th style="width: 40px; text-align: center;">
                <input type="checkbox" v-model="allSelected" />
              </th>
              <th style="width: 45%">{{ $t('files.name') }}</th>
              <th style="width: 15%">{{ $t('files.size') }}</th>
              <th style="width: 20%">{{ $t('files.modified') }}</th>
              <th style="width: 15%; text-align: right;">{{ $t('filemanager.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="path !== ''" class="file-row">
              <td></td>
              <td colspan="4" class="clickable mono" @click="goToPath(pathParts.slice(0, -1).join('/'))">../</td>
            </tr>
            <tr v-for="e in entries" :key="e.Path || e.path" class="file-row">
              <td style="text-align: center;">
                <input type="checkbox" :value="e.Path || e.path" v-model="selected" />
              </td>
              <td>
                <span v-if="e.IsDir" class="clickable" @click="enter(e)"><span class="badge mono" style="margin-right: 6px">DIR</span><strong>{{ e.Name || e.name }}</strong></span>
                <span v-else class="mono"><span class="badge" style="margin-right: 6px">{{ iconFor(e.Name || e.name) }}</span>{{ e.Name || e.name }}</span>
              </td>
              <td class="mono" style="white-space: nowrap;">{{ e.IsDir ? '—' : humanSize(e.Size ?? e.size) }}</td>
              <td class="muted mono" style="white-space: nowrap; font-size: 12px;">{{ new Date(e.ModTime || e.mod_time).toLocaleString() }}</td>
              <td style="text-align: right;">
                <div class="dropdown">
                  <button class="btn btn-sm">⋮</button>
                  <div class="dropdown-menu">
                    <a v-if="!e.IsDir" @click.prevent="openEditor(e.Path || e.path)">{{ $t('filemanager.edit') }}</a>
                    <a v-if="!e.IsDir" @click.prevent="downloadFile(e.Path || e.path)">{{ $t('files.download_btn') }}</a>
                    <a @click.prevent="promptChmod(e.Path || e.path)">{{ $t('files.chmod_btn') }}</a>
                    <a @click.prevent="promptRename(e.Path || e.path)">{{ $t('filemanager.rename') }}</a>
                    <a @click.prevent="promptCopy(e.Path || e.path)">{{ $t('filemanager.copy') }}</a>
                    <a @click.prevent="promptMove(e.Path || e.path)">{{ $t('filemanager.move') }}</a>
                    <a v-if="!e.IsDir && isArchive(e.Name || e.name)" @click.prevent="extract(e.Path || e.path)">{{ $t('filemanager.extract') }}</a>
                    <a v-if="e.IsDir" @click.prevent="archiveDir(e.Path || e.path)">{{ $t('filemanager.zip') }}</a>
                    <a class="text-danger" @click.prevent="remove(e.Path || e.path)">{{ $t('filemanager.delete') }}</a>
                  </div>
                </div>
              </td>
            </tr>
            <tr v-if="!entries.length && path === ''"><td colspan="5" class="muted">{{ $t('files.empty') }}</td></tr>
          </tbody>
        </table>
      </div>

      <!-- Fullscreen Editor Modal -->
      <div v-if="editing" class="editor-modal">
        <div class="editor-header">
          <h2 class="mono" style="margin: 0; font-size: 13px;">{{ editing }}</h2>
          <div class="spacer"></div>
          <button class="btn btn-sm" @click="closeEditor">{{ $t('files.cancel') }}</button>
          <button class="btn btn-sm primary" @click="save">{{ $t('files.save') }}</button>
        </div>
        <div ref="editorEl" class="editor-body"></div>
      </div>
    </div>
  </Layout>
</template>

<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref, computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import Layout from '../components/Layout.vue'
import { api, b64decode, b64encode } from '../api'
import { useI18n } from 'vue-i18n'
import { useTheme } from '../stores/theme'
import { useSiteContext } from '../composables/useSiteContext'

const { t } = useI18n()
const route = useRoute()
const theme = useTheme()
let monacoMod = null

watch(() => theme.isDark, (dark) => {
  if (monacoMod && editor) {
    monacoMod.editor.setTheme(dark ? 'vs-dark' : 'vs')
  }
})

const selected = ref([])

const allSelected = computed({
  get() {
    return entries.value.length > 0 && selected.value.length === entries.value.length
  },
  set(val) {
    if (val) selected.value = entries.value.map(e => e.Path || e.path)
    else selected.value = []
  }
})


const { sites, siteId, init: initSiteContext } = useSiteContext(() => {
  path.value = ''
  loadDir()
})
const path = ref('')
const entries = ref([])
const error = ref('')
const notice = ref('')
const loading = ref(false)
const dragOver = ref(false)
const uploadInput = ref(null)
const activeUploadId = ref('')
const searchQuery = ref('')
let uploadAborted = false

const editing = ref(null)
const editorEl = ref(null)
let editor = null
let fileHash = ''
let fileMtime = ''

const pathParts = computed(() => path.value ? path.value.split('/').filter(Boolean) : [])

function iconFor(name) {
  if (/\.(php|html|css|js|json|xml|yml|yaml|md|env|ini|conf|txt)$/i.test(name)) return 'CODE'
  if (/\.(png|jpe?g|gif|webp|svg)$/i.test(name)) return 'IMG'
  if (/\.(zip|tar|gz|rar)$/i.test(name)) return 'ARC'
  return 'FILE'
}

function isArchive(name) {
  return /\.(zip|tar\.gz)$/i.test(name)
}

function humanSize(n) {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
  return n.toFixed(1) + ' ' + units[i]
}

let dirSeq = 0

async function loadSites() {
  await initSiteContext()
}

async function loadDir() {
  if (!siteId.value) return
  const seq = ++dirSeq
  const targetSite = siteId.value
  selected.value = []
  error.value = ''
  notice.value = ''
  loading.value = true
  try {
    const out = await api(`/sites/${targetSite}/files?path=${encodeURIComponent(path.value)}`)
    if (seq !== dirSeq || siteId.value !== targetSite) return
    entries.value = out
  } catch (e) {
    if (seq === dirSeq) error.value = e.message
  } finally {
    if (seq === dirSeq) loading.value = false
  }
}

function enter(e) {
  path.value = e.Path || e.path
  loadDir()
}

function goToPath(p) {
  path.value = p
  loadDir()
}

function getRelPath(name) {
  return path.value ? path.value + '/' + name : name
}

async function promptMkdir() {
  const n = prompt(t('files.new_folder_prompt'))
  if (!n) return
  try {
    await api(`/sites/${siteId.value}/files/mkdir`, { method: 'POST', body: { path: getRelPath(n) } })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function promptNewFile() {
  const n = prompt(t('filemanager.enter_new_file_name'))
  if (!n) return
  try {
    const relPath = getRelPath(n)
    await api(`/sites/${siteId.value}/files/content?path=${encodeURIComponent(relPath)}`, {
      method: 'PUT',
      body: { content_b64: '', expected_hash: '', expected_mtime: '' }
    })
    await loadDir()
    openEditor(relPath)
  } catch (e) {
    error.value = e.message
  }
}

async function promptRename(oldPath) {
  const newName = prompt(t('filemanager.enter_new_name'), oldPath.split('/').pop())
  if (!newName) return
  const toPath = getRelPath(newName)
  try {
    await api(`/sites/${siteId.value}/files/rename`, { method: 'POST', body: { from: oldPath, to: toPath } })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function promptCopy(oldPath) {
  const newName = prompt(t('filemanager.copy_to'), oldPath + '-copy')
  if (!newName) return
  try {
    await api(`/sites/${siteId.value}/files/copy`, { method: 'POST', body: { from: oldPath, to: newName } })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function promptMove(oldPath) {
  const toPath = prompt(t('filemanager.move_to_path'), oldPath)
  if (!toPath || toPath === oldPath) return
  try {
    await api(`/sites/${siteId.value}/files/rename`, { method: 'POST', body: { from: oldPath, to: toPath } })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function extract(relPath) {
  if (!confirm(t('filemanager.extract_confirm', { name: relPath }))) return
  try {
    const format = relPath.endsWith('.tar.gz') ? 'tar.gz' : 'zip'
    await api(`/sites/${siteId.value}/archive`, { 
      method: 'POST', 
      body: { action: 'extract', format: format, target: `${relPath}|${path.value}` } 
    })
    notice.value = t('filemanager.extracted_successfully', { name: relPath })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function archiveDir(relPath) {
  try {
    await api(`/sites/${siteId.value}/archive`, { 
      method: 'POST', 
      body: { action: 'create', format: 'zip', target: relPath + '.zip', sources: [relPath] } 
    })
    notice.value = t('filemanager.zipped_successfully', { name: relPath })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function handleDrop(ev) {
  dragOver.value = false
  const files = ev.dataTransfer.files
  if (!files.length) return
  for(let i=0; i<files.length; i++) {
    await processUpload(files[i])
  }
  await loadDir()
}

async function upload(ev) {
  const files = ev.target.files
  if (!files.length) return
  for(let i=0; i<files.length; i++) {
    await processUpload(files[i])
  }
  await loadDir()
  uploadInput.value.value = ''
}

function bufToBase64(buf) {
  const bytes = new Uint8Array(buf)
  const parts = []
  const slice = 0x8000
  for (let off = 0; off < bytes.length; off += slice) {
    parts.push(String.fromCharCode.apply(null, bytes.subarray(off, off + slice)))
  }
  return btoa(parts.join(''))
}

async function sha256Hex(buf) {
  if (!window.crypto?.subtle) return ''
  const digest = await window.crypto.subtle.digest('SHA-256', buf)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

async function processUpload(file) {
  error.value = ''
  uploadAborted = false
  let uploadId = ''
  try {
    const init = await api('/upload/init', {
      method: 'POST',
      body: { site_id: siteId.value, dir: path.value, file_name: file.name, total_size: file.size },
    })
    uploadId = init.upload_id
    activeUploadId.value = uploadId
    const chunkSize = 4 * 1024 * 1024
    for (let i = 0; i < file.size; i += chunkSize) {
      if (uploadAborted) return
      const chunk = file.slice(i, i + chunkSize)
      const buf = await chunk.arrayBuffer()
      const hash = await sha256Hex(buf)
      if (uploadAborted) return
      await api('/upload/chunk', {
        method: 'POST',
        body: { upload_id: uploadId, index: i / chunkSize, data_b64: bufToBase64(buf), sha256: hash },
      })
    }
    if (uploadAborted) return
    await api('/upload/finalize', { method: 'POST', body: { upload_id: uploadId } })
    notice.value = t('filemanager.uploaded_successfully', { name: file.name })
  } catch (e) {
    if (!uploadAborted) error.value = e.message
  } finally {
    if (activeUploadId.value === uploadId) activeUploadId.value = ''
  }
}

async function abortUpload() {
  if (!activeUploadId.value) return
  uploadAborted = true
  const uid = activeUploadId.value
  activeUploadId.value = ''
  try {
    await api('/upload/abort', { method: 'POST', body: { upload_id: uid } })
    notice.value = t('files.upload_aborted')
  } catch (e) {
    error.value = e.message
  }
}

async function promptSymlink() {
  if (!siteId.value) return
  const target = prompt(t('files.symlink_target_prompt'))
  if (!target) return
  const linkName = prompt(t('files.symlink_link_prompt'))
  if (!linkName) return
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/files/symlink`, {
      method: 'POST',
      body: { target: target.trim(), link: getRelPath(linkName.trim()) },
    })
    notice.value = t('files.symlink_created')
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function emptyTrash() {
  if (!siteId.value || !confirm(t('files.empty_trash_confirm'))) return
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/trash/empty`, { method: 'POST', body: {} })
    notice.value = t('files.trash_emptied')
  } catch (e) {
    error.value = e.message
  }
}

async function runSearch() {
  if (!siteId.value) return
  if (!searchQuery.value.trim()) {
    await loadDir()
    return
  }
  loading.value = true
  error.value = ''
  try {
    entries.value = await api(`/sites/${siteId.value}/files/search?path=${encodeURIComponent(path.value)}&q=${encodeURIComponent(searchQuery.value.trim())}`)
  } catch (e) {
    error.value = e.message
  } finally {
    loading.value = false
  }
}

function downloadFile(relPath) {
  if (!siteId.value) return
  window.open(`/api/v1/sites/${siteId.value}/files/download?path=${encodeURIComponent(relPath)}`, '_blank')
}

async function promptChmod(relPath) {
  const mode = prompt(t('files.chmod_prompt'), '0644')
  if (!mode) return
  error.value = ''
  notice.value = ''
  try {
    await api(`/sites/${siteId.value}/files/chmod`, { method: 'POST', body: { path: relPath, mode: mode.trim() } })
    notice.value = t('files.chmod_ok', { mode: mode.trim() })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

function closeEditor() {
  if (editor) {
    editor.dispose()
    editor = null
  }
  editing.value = null
}

onBeforeUnmount(() => {
  if (editor) {
    editor.dispose()
    editor = null
  }
})

async function openEditor(relPath) {
  error.value = ''
  try {
    const out = await api(`/sites/${siteId.value}/files/content?path=${encodeURIComponent(relPath)}`)
    editing.value = relPath
    fileHash = out.sha256
    fileMtime = out.modified_at
    await nextTick()
    const { monaco, detectLanguage } = await import('../lib/monaco')
    monacoMod = monaco
    const lang = detectLanguage(relPath)
    if (!editor) {
      editor = monaco.editor.create(editorEl.value, {
        value: b64decode(out.content_b64),
        language: lang,
        theme: theme.isDark ? 'vs-dark' : 'vs',
        fontFamily: "'JetBrains Mono Variable', 'JetBrains Mono', ui-monospace, Menlo, monospace",
        fontSize: 13,
        automaticLayout: true,
        minimap: { enabled: false },
      })
    } else {
      editor.setValue(b64decode(out.content_b64))
      monaco.editor.setModelLanguage(editor.getModel(), lang)
      monaco.editor.setTheme(theme.isDark ? 'vs-dark' : 'vs')
    }
  } catch (e) {
    error.value = e.message
  }
}

async function save() {
  if (!editing.value || !editor) return
  error.value = ''
  try {
    await api(`/sites/${siteId.value}/files/content?path=${encodeURIComponent(editing.value)}`, {
      method: 'PUT',
      body: {
        content_b64: b64encode(editor.getValue()),
        expected_hash: fileHash,
        expected_mtime: fileMtime,
      },
    })
    const out = await api(`/sites/${siteId.value}/files/content?path=${encodeURIComponent(editing.value)}`)
    fileHash = out.sha256
    fileMtime = out.modified_at
    alert(t('files.saved'))
  } catch (e) {
    error.value = e.message
  }
}

async function remove(relPath) {
  if (!confirm(t('files.delete_confirm', { name: relPath }))) return
  try {
    await api(`/sites/${siteId.value}/files/delete`, { method: 'POST', body: { path: relPath } })
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

async function bulkRemove() {
  if (!selected.value.length) return
  if (!confirm(t('files.bulk_delete_confirm', { n: selected.value.length }))) return
  try {
    await api(`/sites/${siteId.value}/files/delete`, { method: 'POST', body: { paths: selected.value } })
    selected.value = []
    await loadDir()
  } catch (e) {
    error.value = e.message
  }
}

onMounted(loadSites)
</script>

<style scoped>
.clickable { cursor: pointer; color: var(--primary); font-weight: 500; }
.clickable:hover { text-decoration: underline; }
.align-center { align-items: center; }

/* File Table */
.file-table {
  width: 100%;
  border-collapse: collapse;
}
.file-table th {
  text-align: left;
  padding: 12px 16px;
  border-bottom: 2px solid var(--border);
  color: var(--muted);
  font-weight: 500;
  font-size: 13px;
}
.file-row {
  border-bottom: 1px solid var(--border);
  transition: background 0.2s;
}
.file-row:hover { background: rgba(0,0,0,0.02); }
.file-table td {
  padding: 12px 16px;
  font-size: 14px;
}
.clickable-row { cursor: pointer; transition: background 0.2s; }
.clickable-row:hover { background: var(--surface-subtle); }

/* Dropdown */
.dropdown { position: relative; display: inline-block; }
.dropdown-menu {
  display: none;
  position: absolute;
  right: 0;
  top: 100%;
  background: var(--surface);
  min-width: 160px;
  box-shadow: var(--shadow-overlay);
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  z-index: 10;
}
.dropdown:hover .dropdown-menu { display: block; }
.dropdown-menu a {
  display: block;
  padding: 8px 16px;
  text-decoration: none;
  color: var(--text);
  font-size: 13px;
  cursor: pointer;
}
.dropdown-menu a:hover { background: var(--surface-hover); }
.text-danger { color: var(--danger) !important; }

/* Drag & Drop */
.drag-active { border: 2px dashed var(--primary); position: relative; }
.drag-overlay {
  position: absolute; inset: 0; background: color-mix(in srgb, var(--surface) 88%, transparent);
  display: flex; align-items: center; justify-content: center;
  font-size: 16px; font-weight: 600; color: var(--ink); z-index: 5;
}

/* Modal Editor */
.editor-modal {
  position: fixed; inset: 0; background: var(--bg);
  z-index: 9999; display: flex; flex-direction: column;
}
.editor-header {
  padding: 12px 20px; background: var(--surface-2); color: var(--ink);
  border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px;
}
.editor-body { flex: 1; min-height: 0; }
</style>
