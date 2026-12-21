<template>
  <div class="m5-adv">
    <div v-if="error" class="alert error">{{ error }}</div>
    <div v-if="notice" class="alert ok">{{ notice }}</div>

    <!-- Opt-In Feature Flag Gate -->
    <div class="card flag-card">
      <div class="row" style="align-items: center; gap: 12px; flex-wrap: wrap">
        <div>
          <div style="display: flex; align-items: center; gap: 8px">
            <h2 style="margin: 0">{{ $t('m5.adv_title') }}</h2>
            <span class="badge" :class="featureEnabled ? 'ok' : 'warn'">
              {{ featureEnabled ? $t('m5.flag_enabled') : $t('m5.flag_disabled') }}
            </span>
          </div>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.adv_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn" :class="featureEnabled ? 'danger' : 'primary'" :disabled="toggling" @click="toggleFeature">
          {{ featureEnabled ? $t('m5.disable_feature') : $t('m5.enable_feature') }}
        </button>
      </div>
    </div>

    <!-- 1. ModSecurity 3.0.18: Separated .htaccess Bridge vs Native OLS CRS -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px">
        <h2 style="margin: 0">{{ $t('m5.modsec_title') }}</h2>
        <span class="badge warn">{{ $t('m5.experimental_badge') }}</span>
      </div>
      <div class="alert warn" style="margin-bottom: 12px; font-size: 12.5px">
        {{ $t('m5.modsec_limit_note') }}
      </div>
      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.modsec_bridge_title') }}</h3>
          <p class="muted" style="font-size: 12px">{{ $t('m5.modsec_bridge_note') }}</p>
          <div class="row" style="gap: 10px; align-items: center; margin-top: 10px">
            <select v-model="modsecMode" :disabled="!siteId || !featureEnabled || modsecBusy || siteLoading">
              <option value="inherit">{{ $t('m5.modsec_inherit') }}</option>
              <option value="on">SecRuleEngine On</option>
              <option value="off">SecRuleEngine Off</option>
            </select>
            <button class="btn primary" :disabled="!siteId || !featureEnabled || modsecBusy || siteLoading" @click="saveModSecBridge">
              {{ $t('common.save') }}
            </button>
          </div>
        </div>
        <div class="sub-box">
          <h3>{{ $t('m5.modsec_native_title') }}</h3>
          <p class="muted" style="font-size: 12px">{{ $t('m5.modsec_native_note') }}</p>
          <div v-if="modsecNative" class="kv-list">
            <div><span class="muted">mod_security.so:</span> <span class="mono">{{ modsecNative.module_installed ? modsecNative.module_path : $t('m5.not_installed') }}</span></div>
            <div><span class="muted">OWASP CRS:</span> <span class="mono">{{ modsecNative.crs_installed ? modsecNative.crs_path : $t('m5.not_installed') }}</span></div>
            <div><span class="muted">OLS Config:</span> <span class="badge" :class="modsecNative.module_configured ? 'ok' : 'warn'">{{ modsecNative.module_configured ? 'loaded' : 'inactive' }}</span></div>
          </div>
        </div>
      </div>
    </div>

    <!-- 2. Native Edge Auth (API Key + JWT, v3.4+) -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.edge_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.edge_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <label class="inline-check">
          <input type="checkbox" v-model="edgeAuth.enabled" :disabled="!featureEnabled || !siteId || siteLoading" style="width: auto" />
          <strong>{{ $t('m5.edge_enable') }}</strong>
        </label>
      </div>

      <div v-if="oneTimeApiKey" class="alert ok" style="margin-bottom: 12px">
        <div style="font-weight: 600; margin-bottom: 6px">{{ $t('m5.edge_key_once_title') }}</div>
        <div class="row" style="gap: 8px; align-items: center; flex-wrap: wrap">
          <code class="mono one-time-key">{{ oneTimeApiKey }}</code>
          <button type="button" class="btn btn-sm primary" @click="copyText(oneTimeApiKey)">{{ $t('m5.edge_copy_btn') }}</button>
          <button type="button" class="btn btn-sm" @click="oneTimeApiKey = ''">{{ $t('m5.edge_dismiss_btn') }}</button>
        </div>
      </div>

      <div class="row" style="gap: 10px; align-items: flex-end; flex-wrap: wrap; margin-bottom: 14px">
        <div style="min-width: 240px; flex: 1">
          <label style="margin: 0 0 4px">{{ $t('m5.edge_api_key_header') }}</label>
          <input
            v-model="edgeAuth.api_key_header"
            :placeholder="$t('m5.edge_api_key_header_ph')"
            :disabled="!featureEnabled || !siteId || siteLoading"
            class="mono"
          />
        </div>
        <button class="btn primary" :disabled="!featureEnabled || !siteId || edgeBusy || siteLoading" @click="saveEdgeAuth">
          {{ $t('m5.edge_save_btn') }}
        </button>
      </div>

      <!-- API Keys Sub-Box -->
      <div class="sub-box" style="margin-bottom: 12px">
        <h3>{{ $t('m5.edge_keys_title') }}</h3>
        <div class="row" style="gap: 8px; align-items: flex-end; flex-wrap: wrap; margin-bottom: 10px">
          <div style="min-width: 160px">
            <label style="margin: 0 0 4px">{{ $t('m5.edge_key_label') }}</label>
            <input v-model="newKeyForm.label" placeholder="partner-app" :disabled="!featureEnabled || !siteId" class="mono" />
          </div>
          <div style="width: 140px">
            <label style="margin: 0 0 4px">{{ $t('m5.edge_key_rate_count') }}</label>
            <input v-model.number="newKeyForm.rate_count" type="number" min="0" max="1000000" :disabled="!featureEnabled || !siteId" />
          </div>
          <div style="width: 120px">
            <label style="margin: 0 0 4px">{{ $t('m5.edge_key_rate_window') }}</label>
            <input v-model.number="newKeyForm.rate_window" type="number" min="0" max="86400" :disabled="!featureEnabled || !siteId || newKeyForm.rate_count <= 0" />
          </div>
          <button class="btn btn-sm primary" :disabled="!featureEnabled || !siteId || edgeBusy || siteLoading" @click="createEdgeApiKey">
            {{ $t('m5.edge_key_create_btn') }}
          </button>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ $t('m5.edge_col_id') }}</th>
                <th>{{ $t('m5.edge_col_label') }}</th>
                <th>{{ $t('m5.edge_col_sha') }}</th>
                <th>{{ $t('m5.edge_col_rate') }}</th>
                <th>{{ $t('m5.edge_col_created') }}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="k in edgeAuth.api_keys" :key="k.id">
                <td class="mono">{{ k.id }}</td>
                <td class="mono">{{ k.label || '-' }}</td>
                <td class="mono">{{ shortHash(k.sha256) }}</td>
                <td class="mono">{{ k.rate_count > 0 ? `${k.rate_count}/${k.rate_window}s` : '-' }}</td>
                <td class="mono muted">{{ formatTime(k.created_at) }}</td>
                <td style="text-align: right">
                  <button
                    class="btn btn-sm danger"
                    :disabled="!featureEnabled || !siteId || edgeBusy"
                    @click="deleteEdgeApiKey(k.id)"
                  >
                    {{ $t('common.delete') }}
                  </button>
                </td>
              </tr>
              <tr v-if="!edgeAuth.api_keys.length">
                <td colspan="6" class="muted">{{ $t('m5.edge_keys_empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- JWT Rules Sub-Box -->
      <div class="sub-box">
        <h3>{{ $t('m5.edge_jwt_title') }}</h3>
        <div v-if="workerVaultEnabled" class="alert warn" style="margin-bottom: 10px; font-size: 12.5px">
          {{ $t('m5.edge_jwt_vault_warn') }}
        </div>

        <div class="grid-3" style="margin-bottom: 10px">
          <div>
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_mode') }}</label>
            <select v-model="newJwtForm.mode" :disabled="!featureEnabled || !siteId">
              <option value="eddsa">{{ $t('m5.edge_jwt_eddsa') }}</option>
              <option value="hs256_file" :disabled="workerVaultEnabled">{{ $t('m5.edge_jwt_hs256') }}</option>
            </select>
          </div>
          <div v-if="newJwtForm.mode === 'eddsa'" style="grid-column: span 2">
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_pubkey') }}</label>
            <input v-model="newJwtForm.eddsa_pub_key" class="mono" placeholder="43-char base64url Ed25519 key" :disabled="!featureEnabled || !siteId" />
          </div>
          <template v-else>
            <div>
              <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_secret_id') }}</label>
              <input v-model="newJwtForm.hs256_secret_id" class="mono" placeholder="main" :disabled="!featureEnabled || !siteId || workerVaultEnabled" />
            </div>
            <div>
              <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_secret_val') }}</label>
              <input v-model="hs256SecretInput" type="password" autocomplete="off" class="mono" placeholder=">= 32 bytes" :disabled="!featureEnabled || !siteId || workerVaultEnabled" />
            </div>
          </template>
          <div>
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_issuer') }}</label>
            <input v-model="newJwtForm.issuer" class="mono" placeholder="https://auth.example.com" :disabled="!featureEnabled || !siteId" />
          </div>
          <div>
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_audience') }}</label>
            <input v-model="newJwtForm.audience" class="mono" placeholder="api.example.com" :disabled="!featureEnabled || !siteId" />
          </div>
          <div>
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_leeway') }}</label>
            <input v-model.number="newJwtForm.leeway" type="number" min="0" max="300" :disabled="!featureEnabled || !siteId" />
          </div>
          <div>
            <label style="margin: 0 0 4px">{{ $t('m5.edge_jwt_header') }}</label>
            <input v-model="newJwtForm.header" class="mono" placeholder="Authorization" :disabled="!featureEnabled || !siteId" />
          </div>
        </div>

        <div class="row" style="gap: 8px; flex-wrap: wrap; margin-bottom: 12px">
          <template v-if="newJwtForm.mode === 'hs256_file'">
            <button
              class="btn btn-sm"
              :disabled="!featureEnabled || !siteId || edgeBusy || workerVaultEnabled || !newJwtForm.hs256_secret_id || hs256SecretInput.length < 32"
              @click="uploadJwtSecret"
            >
              {{ $t('m5.edge_jwt_upload_secret') }}
            </button>
            <button
              class="btn btn-sm danger"
              :disabled="!featureEnabled || !siteId || edgeBusy || workerVaultEnabled || !newJwtForm.hs256_secret_id"
              @click="deleteJwtSecret(newJwtForm.hs256_secret_id)"
            >
              {{ $t('m5.edge_jwt_delete_secret') }}
            </button>
          </template>
          <button
            class="btn btn-sm primary"
            :disabled="!featureEnabled || !siteId || edgeBusy || siteLoading || (newJwtForm.mode === 'hs256_file' && workerVaultEnabled)"
            @click="addJwtRule"
          >
            {{ $t('m5.edge_jwt_add_btn') }}
          </button>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ $t('m5.edge_col_id') }}</th>
                <th>{{ $t('m5.edge_jwt_mode') }}</th>
                <th>Key / Secret</th>
                <th>iss / aud</th>
                <th>{{ $t('m5.edge_jwt_leeway') }}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(r, idx) in edgeAuth.jwt_rules" :key="r.id || idx">
                <td class="mono">{{ r.id || `#${idx + 1}` }}</td>
                <td><span class="badge" :class="r.mode === 'eddsa' ? 'ok' : 'warn'">{{ r.mode }}</span></td>
                <td class="mono" style="font-size: 11.5px; word-break: break-all">
                  {{ r.mode === 'eddsa' ? shortHash(r.eddsa_pub_key, 20) : (r.hs256_file_path || r.hs256_secret_id) }}
                </td>
                <td class="mono muted">{{ r.issuer || '-' }} / {{ r.audience || '-' }}</td>
                <td class="mono">{{ r.leeway || 0 }}s</td>
                <td style="text-align: right">
                  <button
                    class="btn btn-sm danger"
                    :disabled="!featureEnabled || !siteId || edgeBusy"
                    @click="removeJwtRule(idx)"
                  >
                    {{ $t('common.delete') }}
                  </button>
                </td>
              </tr>
              <tr v-if="!edgeAuth.jwt_rules.length">
                <td colspan="6" class="muted">{{ $t('m5.edge_jwt_empty') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <h3 style="margin: 12px 0 4px">{{ $t('m5.edge_preview_title') }}</h3>
      <pre class="code-box mono">{{ edgeRendered || $t('m5.edge_preview_empty') }}</pre>
    </div>

    <!-- 3. ESI Security Hardening (v3.4.1) -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.esi_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.esi_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <label class="inline-check">
          <input type="checkbox" v-model="esi.enabled" :disabled="!featureEnabled || !siteId || siteLoading" style="width: auto" />
          <strong>{{ $t('m5.esi_managed_enable') }}</strong>
        </label>
      </div>

      <div class="alert warn" style="margin-bottom: 12px; font-size: 12.5px">
        {{ $t('m5.esi_sendfile_note') }}
      </div>

      <div class="grid-3">
        <label class="inline-check">
          <input type="checkbox" v-model="esi.esi_enable" :disabled="!featureEnabled || !siteId || siteLoading" style="width: auto" />
          <span>{{ $t('m5.esi_enable') }}</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" v-model="esi.require_response_header" :disabled="!featureEnabled || !siteId || siteLoading" style="width: auto" />
          <span>{{ $t('m5.esi_require_header') }}</span>
        </label>
        <div>
          <label style="margin: 0 0 4px">{{ $t('m5.esi_include_prefix') }}</label>
          <input v-model="esi.include_allow_prefix" class="mono" placeholder="/esi/" :disabled="!featureEnabled || !siteId || siteLoading" />
        </div>
      </div>

      <div class="row" style="margin-top: 12px">
        <button class="btn primary" :disabled="!siteId || !featureEnabled || esiBusy || siteLoading" @click="saveEsiSecurity">
          {{ $t('m5.esi_save_btn') }}
        </button>
      </div>
      <h3 style="margin: 12px 0 4px">{{ $t('m5.esi_preview_title') }}</h3>
      <pre class="code-box mono">{{ esiRendered || $t('m5.esi_preview_empty') }}</pre>
    </div>

    <!-- 4. AIPolicy + VerifiedBot + AIPolicyVerify (with Fail-Closed 500 Preflight) -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.ai_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.ai_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn btn-sm" :disabled="botsBusy" @click="checkVerifiedBots">{{ $t('m5.check_bundle') }}</button>
        <button class="btn btn-sm primary" :disabled="!featureEnabled || botsBusy" @click="updateVerifiedBots">{{ $t('m5.sync_bundle') }}</button>
      </div>

      <div v-if="botsCheck" class="alert" :class="botsCheck.valid ? 'ok' : 'warn'" style="margin-bottom: 14px">
        <strong style="margin-right: 6px">verified-bots.conf:</strong>
        <span v-if="botsCheck.valid">
          OK (bots={{ botsCheck.bots_count }}, cidrs={{ botsCheck.cidrs_count }}, keys={{ botsCheck.active_keys_count }}, mode={{ botsCheck.mode }})
        </span>
        <span v-else>{{ String(botsCheck.reason || '').replace(/^verified-bots\.conf\s*:?\s*/i, '') }}</span>
      </div>

      <div v-if="aiCacheWarning" class="alert warn" style="margin-bottom: 14px">
        {{ aiCacheWarning }}
      </div>

      <div class="grid-3">
        <label class="inline-check">
          <input type="checkbox" v-model="ai.enabled" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>{{ $t('m5.ai_enable') }}</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" v-model="ai.signal_header" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>AIPolicySignal (Content-Signal)</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" v-model="ai.nonce_replay" :disabled="!featureEnabled || !siteId" style="width: auto" />
          <span>VerifiedBotNonceReplay</span>
        </label>
      </div>

      <div class="grid-3" style="margin-top: 12px">
        <div>
          <label>search</label>
          <select v-model="ai.search_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
        <div>
          <label>ai-train</label>
          <select v-model="ai.ai_train_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
        <div>
          <label>ai-input</label>
          <select v-model="ai.ai_input_action" :disabled="!featureEnabled || !siteId">
            <option value="allow">allow</option>
            <option value="deny">deny (403)</option>
            <option value="payment">payment (402)</option>
            <option value="challenge">challenge</option>
          </select>
        </div>
      </div>

      <div class="grid-3" style="margin-top: 12px">
        <div>
          <label>AIPolicyVerify</label>
          <select v-model="ai.verify_mode" :disabled="!featureEnabled || !siteId">
            <option value="off">Off</option>
            <option value="spoof-deny">spoof-deny</option>
            <option value="spoof-challenge">spoof-challenge</option>
            <option value="require-verified">require-verified</option>
          </select>
        </div>
        <div>
          <label>VerifiedBotSigPolicy</label>
          <select v-model="ai.sig_policy" :disabled="!featureEnabled || !siteId">
            <option value="strict">strict</option>
            <option value="compat">compat</option>
          </select>
        </div>
        <div>
          <label>AIPolicyLicense URL</label>
          <input v-model="ai.license_url" placeholder="/licenses/rsl.xml" :disabled="!featureEnabled || !siteId" />
        </div>
      </div>

      <div class="row" style="margin-top: 14px">
        <button class="btn primary" :disabled="!siteId || !featureEnabled || aiBusy || siteLoading" @click="saveAIPolicy">
          {{ $t('m5.save_ai_policy') }}
        </button>
      </div>
      <pre v-if="aiRendered" class="code-box">{{ aiRendered }}</pre>
    </div>

    <!-- 5. Ed25519 .htaccess Policy Integrity -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.policy_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.policy_lkg_note') }}</p>
        </div>
        <div class="spacer"></div>
        <button class="btn btn-sm" @click="loadPolicyStatus">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="policyStatus" class="kv-list" style="margin-bottom: 12px">
        <div><span class="muted">CLI:</span> <span class="mono">{{ policyStatus.cli_available ? policyStatus.cli_path : $t('m5.not_installed') }}</span></div>
        <div><span class="muted">Private Key:</span> <span class="badge" :class="policyStatus.priv_key_exists ? 'ok' : 'warn'">{{ policyStatus.priv_key_exists ? policyStatus.priv_key_mode : 'missing' }}</span></div>
        <div><span class="muted">Active Key IDs:</span> <span class="mono">{{ (policyStatus.active_kids || []).join(', ') || '-' }}</span></div>
        <div v-if="policyStatus.site_policy">
          <span class="muted">Site Version / Mode:</span>
          <span class="mono">v{{ policyStatus.site_policy.policy_version }} ({{ policyStatus.site_policy.mode }} / {{ policyStatus.site_policy.on_error }})</span>
        </div>
      </div>

      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.policy_keygen_title') }}</h3>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <input v-model="keygenKid" placeholder="prod-2026" style="max-width: 180px" :disabled="!featureEnabled" />
            <label class="inline-check">
              <input type="checkbox" v-model="keygenRotate" style="width: auto" :disabled="!featureEnabled" />
              <span>{{ $t('m5.policy_rotate') }}</span>
            </label>
            <button class="btn btn-sm primary" :disabled="!featureEnabled || policyBusy || !keygenKid" @click="runKeygen">
              {{ $t('m5.policy_keygen_btn') }}
            </button>
          </div>
          <div class="row" style="gap: 8px; margin-top: 10px">
            <input v-model="revokeKid" placeholder="old-kid" style="max-width: 180px" :disabled="!featureEnabled" />
            <button class="btn btn-sm danger" :disabled="!featureEnabled || policyBusy || !revokeKid" @click="runRevokeKey">
              {{ $t('m5.policy_revoke_btn') }}
            </button>
          </div>
        </div>

        <div class="sub-box">
          <h3>{{ $t('m5.policy_site_actions') }}</h3>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <select v-model="signForm.mode" :disabled="!featureEnabled || !siteId" style="max-width: 150px">
              <option value="verify">verify</option>
              <option value="enforce-root">enforce-root</option>
            </select>
            <select v-model="signForm.on_error" :disabled="!featureEnabled || !siteId" style="max-width: 170px">
              <option value="last-known-good">last-known-good</option>
              <option value="fail-closed">fail-closed</option>
            </select>
            <input v-model="signForm.expires" placeholder="+30d" style="max-width: 90px" :disabled="!featureEnabled || !siteId" />
            <label class="inline-check">
              <input type="checkbox" v-model="signForm.generate_manifest" style="width: auto" :disabled="!featureEnabled || !siteId" />
              <span>manifest</span>
            </label>
          </div>
          <div class="row" style="gap: 8px; margin-top: 10px; flex-wrap: wrap">
            <button class="btn btn-sm primary" :disabled="!featureEnabled || !siteId || policyBusy || siteLoading" @click="runSignSite">{{ $t('m5.policy_sign_btn') }}</button>
            <button class="btn btn-sm" :disabled="!siteId || policyBusy || siteLoading" @click="runVerifySite">{{ $t('m5.policy_verify_btn') }}</button>
            <button class="btn btn-sm danger" :disabled="!siteId || policyBusy || siteLoading" @click="runEmergencyUnlock">{{ $t('m5.policy_unlock_btn') }}</button>
          </div>
          <div v-if="verifyResult" class="muted mono" style="margin-top: 8px; font-size: 12px">
            verified={{ verifyResult.verified }} (exit={{ verifyResult.exit_code }}) {{ verifyResult.stderr || verifyResult.stdout }}
          </div>
        </div>
      </div>
    </div>

    <!-- 6. litehttpd-firewalld (7 sources + Dynamic Whitelist) & Restricted SHM Metrics -->
    <div class="card">
      <div class="row" style="align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px">
        <div>
          <h2 style="margin: 0">{{ $t('m5.fw_title') }}</h2>
          <p class="muted" style="margin: 4px 0 0; font-size: 13px">{{ $t('m5.fw_desc') }}</p>
        </div>
        <div class="spacer"></div>
        <select v-model="fwSourceFilter" style="width: 170px" @change="loadFirewalld">
          <option value="">{{ $t('m5.fw_source_all') }}</option>
          <option v-for="src in FIREWALLD_SOURCES" :key="src" :value="src">{{ src }}</option>
        </select>
        <button class="btn btn-sm" :disabled="fwBusy" @click="loadFirewalld">{{ $t('common.refresh') }}</button>
      </div>

      <div class="grid-2">
        <div class="sub-box">
          <h3>{{ $t('m5.fw_status_title') }}</h3>
          <div v-if="fwStatus">
            <span class="badge" :class="fwStatus.state === 'ok' ? 'ok' : 'warn'">{{ fwStatus.state }}</span>
            <p v-if="!fwStatus.available" class="muted" style="font-size: 12px; margin-top: 6px">{{ fwStatus.reason }}</p>
            <pre v-else class="code-box">{{ JSON.stringify(fwStatus.status, null, 2) }}</pre>
          </div>
        </div>
        <div class="sub-box">
          <h3>{{ $t('m5.fw_metrics_title') }}</h3>
          <div v-if="fwMetrics">
            <span class="badge" :class="fwMetrics.state === 'ok' ? 'ok' : 'warn'">{{ fwMetrics.state }}</span>
            <p v-if="!fwMetrics.available" class="muted" style="font-size: 12px; margin-top: 6px">{{ fwMetrics.reason }}</p>
            <pre v-else class="code-box">{{ JSON.stringify(fwMetrics.metrics, null, 2) }}</pre>
          </div>
        </div>
      </div>

      <div class="row" style="gap: 8px; margin-top: 12px; flex-wrap: wrap; align-items: center">
        <input v-model="banForm.target" placeholder="203.0.113.42 or /24" style="max-width: 210px" :disabled="!featureEnabled" />
        <input v-model.number="banForm.ttl" type="number" min="0" max="2592000" placeholder="TTL (s, 0=perm)" style="max-width: 130px" :disabled="!featureEnabled" />
        <select v-model="banForm.source" style="width: 155px" :disabled="!featureEnabled">
          <option v-for="src in FIREWALLD_SOURCES" :key="src" :value="src">{{ src }}</option>
        </select>
        <button class="btn btn-sm primary" :disabled="!featureEnabled || fwBusy || !banForm.target" @click="runBan">{{ $t('m5.fw_ban_btn') }}</button>
        <button class="btn btn-sm" :disabled="!featureEnabled || fwBusy || !banForm.target" @click="runUnban">{{ $t('m5.fw_unban_btn') }}</button>
        <div class="spacer"></div>
        <select v-model="fwFlushSource" style="width: 155px" :disabled="!featureEnabled">
          <option v-for="src in FIREWALLD_SOURCES" :key="src" :value="src">{{ src }}</option>
        </select>
        <button class="btn btn-sm danger" :disabled="!featureEnabled || fwBusy" @click="runFlushSource">{{ $t('m5.fw_flush_source_btn') }}</button>
        <button class="btn btn-sm danger" :disabled="!featureEnabled || fwBusy" @click="runFlushAll">{{ $t('m5.fw_flush_all_btn') }}</button>
      </div>

      <!-- Dynamic Whitelist (Allow / Unallow / Whitelist) -->
      <div class="sub-box" style="margin-top: 14px">
        <h3>{{ $t('m5.fw_whitelist_title') }}</h3>
        <p class="muted" style="margin: 0 0 10px; font-size: 12px">{{ $t('m5.fw_whitelist_desc') }}</p>

        <div class="row" style="gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px">
          <input
            v-model="allowForm.target"
            :placeholder="$t('m5.fw_allow_target')"
            class="mono"
            style="max-width: 220px"
            :disabled="!featureEnabled"
          />
          <input
            v-model="allowForm.note"
            :placeholder="$t('m5.fw_allow_note')"
            style="flex: 1; min-width: 180px"
            :disabled="!featureEnabled"
          />
          <label class="inline-check">
            <input type="checkbox" v-model="allowForm.force" :disabled="!featureEnabled" style="width: auto" />
            <span>{{ $t('m5.fw_allow_force') }}</span>
          </label>
          <button
            class="btn btn-sm primary"
            :disabled="!featureEnabled || fwBusy || !allowForm.target.trim()"
            @click="runAllow"
          >
            {{ $t('m5.fw_allow_btn') }}
          </button>
          <button
            class="btn btn-sm"
            :disabled="!featureEnabled || fwBusy || !allowForm.target.trim()"
            @click="runUnallow(allowForm.target.trim())"
          >
            {{ $t('m5.fw_unallow_btn') }}
          </button>
        </div>

        <div v-if="fwWhitelist">
          <div v-if="!fwWhitelist.available" class="muted text-sm">
            {{ fwWhitelist.reason || fwWhitelist.state }}
          </div>
          <template v-else>
            <div class="grid-2" style="margin-top: 8px">
              <div>
                <h4 style="margin: 0 0 6px; font-size: 12px" class="muted">{{ $t('m5.fw_whitelist_static') }}</h4>
                <div v-if="staticWhitelist.length" style="display: flex; flex-wrap: wrap; gap: 6px">
                  <span v-for="(entry, i) in staticWhitelist" :key="i" class="badge mono">{{ formatWhitelistEntry(entry) }}</span>
                </div>
                <span v-else class="muted text-sm">{{ $t('m5.fw_whitelist_empty') }}</span>
              </div>
              <div>
                <h4 style="margin: 0 0 6px; font-size: 12px" class="muted">{{ $t('m5.fw_whitelist_dynamic') }}</h4>
                <div v-if="dynamicWhitelist.length" class="table-wrap">
                  <table>
                    <tbody>
                      <tr v-for="(entry, i) in dynamicWhitelist" :key="i">
                        <td class="mono">{{ whitelistTarget(entry) }}</td>
                        <td class="muted">{{ whitelistNote(entry) }}</td>
                        <td style="text-align: right">
                          <button
                            class="btn btn-sm danger"
                            :disabled="!featureEnabled || fwBusy"
                            @click="runUnallow(whitelistTarget(entry))"
                          >
                            {{ $t('m5.fw_unallow_btn') }}
                          </button>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <span v-else class="muted text-sm">{{ $t('m5.fw_whitelist_empty') }}</span>
              </div>
            </div>
          </template>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'

const props = defineProps({
  siteId: { type: String, default: '' },
  capabilities: { type: Object, default: null },
})

const FIREWALLD_SOURCES = [
  'manual',
  'bot-challenge',
  'brute-force',
  'rate-limit',
  'ai-policy',
  'waf',
  'worker',
]

const { t } = useI18n()
const error = ref('')
const notice = ref('')

const featureEnabled = ref(false)
const toggling = ref(false)
const localCapabilities = ref(null)

const effectiveCaps = computed(() => props.capabilities || localCapabilities.value || null)
const workerVaultEnabled = computed(() => {
  const c = effectiveCaps.value
  if (!c) return false
  return Boolean(c.worker_identity?.worker_vault || c.features?.worker_vault || c.worker_vault)
})

const modsecMode = ref('inherit')
const modsecNative = ref(null)
const modsecBusy = ref(false)

// Edge Auth state
function defaultEdgeAuth() {
  return {
    enabled: false,
    api_key_header: '',
    api_keys: [],
    jwt_rules: [],
  }
}
const edgeAuth = reactive(defaultEdgeAuth())
const edgeAuthVersion = ref(null)
const edgeRendered = ref('')
const edgeBusy = ref(false)
const oneTimeApiKey = ref('')
function defaultNewKeyForm() {
  return { label: '', rate_count: 0, rate_window: 60 }
}
function defaultNewJwtForm() {
  return {
    mode: 'eddsa',
    eddsa_pub_key: '',
    hs256_secret_id: '',
    issuer: '',
    audience: '',
    leeway: 30,
    header: '',
  }
}
const newKeyForm = reactive(defaultNewKeyForm())
const newJwtForm = reactive(defaultNewJwtForm())
const hs256SecretInput = ref('')

// ESI Security state
function defaultEsiSecurity() {
  return {
    enabled: false,
    esi_enable: false,
    require_response_header: true,
    include_allow_prefix: '',
  }
}
const esi = reactive(defaultEsiSecurity())
const esiRendered = ref('')
const esiBusy = ref(false)

const botsCheck = ref(null)
const botsBusy = ref(false)

function defaultAIConfig() {
  return {
    enabled: false,
    search_action: 'allow',
    ai_train_action: 'deny',
    ai_input_action: 'allow',
    signal_header: true,
    license_url: '',
    verified_bot: false,
    nonce_replay: false,
    max_window: 300,
    sig_policy: 'strict',
    verify_mode: 'off',
  }
}

const aiBusy = ref(false)
const aiRendered = ref('')
const aiCacheWarning = ref('')
const ai = reactive(defaultAIConfig())
const siteLoading = ref(false)

const policyStatus = ref(null)
const policyBusy = ref(false)
const keygenKid = ref('prod-2026')
const keygenRotate = ref(false)
const revokeKid = ref('')
const verifyResult = ref(null)
const signForm = reactive({
  mode: 'verify',
  on_error: 'last-known-good',
  expires: '+30d',
  generate_manifest: true,
})

const fwStatus = ref(null)
const fwMetrics = ref(null)
const fwWhitelist = ref(null)
const fwBusy = ref(false)
const fwSourceFilter = ref('')
const fwFlushSource = ref('bot-challenge')
const banForm = reactive({ target: '', ttl: 3600, source: 'manual' })
const allowForm = reactive({ target: '', note: '', force: false })

const staticWhitelist = computed(() => {
  const wl = fwWhitelist.value?.whitelist
  if (!wl || typeof wl !== 'object') return []
  return Array.isArray(wl.static) ? wl.static : []
})
const dynamicWhitelist = computed(() => {
  const wl = fwWhitelist.value?.whitelist
  if (Array.isArray(wl)) return wl
  if (!wl || typeof wl !== 'object') return []
  if (Array.isArray(wl.dynamic)) return wl.dynamic
  if (Array.isArray(wl.entries)) return wl.entries
  return []
})

let loadSeq = 0
let policySeq = 0
let fwSeq = 0
let edgeActionSeq = 0

watch(workerVaultEnabled, (vaultOn) => {
  if (vaultOn && newJwtForm.mode === 'hs256_file') {
    newJwtForm.mode = 'eddsa'
  }
})

function clearBanners() {
  error.value = ''
  notice.value = ''
}

function shortHash(h, len = 16) {
  if (!h) return '-'
  return h.length > len ? `${h.slice(0, len)}…` : h
}

function formatTime(ts) {
  if (!ts) return '-'
  return String(ts).replace('T', ' ').slice(0, 19)
}

function formatWhitelistEntry(entry) {
  if (typeof entry === 'string') return entry
  if (!entry || typeof entry !== 'object') return String(entry)
  return entry.target || entry.cidr || entry.ip || JSON.stringify(entry)
}

function whitelistTarget(entry) {
  if (typeof entry === 'string') return entry
  return entry?.target || entry?.cidr || entry?.ip || ''
}

function whitelistNote(entry) {
  if (!entry || typeof entry !== 'object') return '-'
  return entry.note || entry.comment || '-'
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    notice.value = t('m5.edge_copied')
  } catch {
    error.value = t('m5.edge_copy_failed')
  }
}

async function loadFlags() {
  try {
    const res = await api.get('/features/m5')
    featureEnabled.value = Boolean(res?.litehttpd_advanced)
  } catch (e) {
    error.value = e.message
  }
}

async function toggleFeature() {
  clearBanners()
  toggling.value = true
  try {
    const res = await api.put('/features/m5', { litehttpd_advanced: !featureEnabled.value })
    featureEnabled.value = Boolean(res?.litehttpd_advanced)
    notice.value = featureEnabled.value ? t('m5.flag_enabled') : t('m5.flag_disabled')
  } catch (e) {
    error.value = e.message
  } finally {
    toggling.value = false
  }
}

function applyEdgeAuthState(res) {
  const cfg = res?.config || res || {}
  edgeAuth.enabled = Boolean(cfg.enabled)
  edgeAuth.api_key_header = cfg.api_key_header || ''
  edgeAuth.api_keys = Array.isArray(cfg.api_keys) ? cfg.api_keys : []
  edgeAuth.jwt_rules = Array.isArray(cfg.jwt_rules) ? cfg.jwt_rules : []
  edgeRendered.value = res?.rendered_block || ''
  if (res?.version !== undefined) {
    edgeAuthVersion.value = res.version
  } else if (cfg?.version !== undefined) {
    edgeAuthVersion.value = cfg.version
  }
}

async function loadSiteScoped(opts = {}) {
  const seq = ++loadSeq
  ++edgeActionSeq
  const target = props.siteId
  // Immediately clear stale site-scoped state and sensitive inputs to prevent cross-site carry-over.
  if (opts?.preserveError) {
    notice.value = ''
  } else {
    clearBanners()
  }
  modsecMode.value = 'inherit'
  Object.assign(ai, defaultAIConfig())
  aiRendered.value = ''
  aiCacheWarning.value = ''
  policyStatus.value = null
  verifyResult.value = null
  Object.assign(edgeAuth, defaultEdgeAuth())
  edgeAuthVersion.value = null
  edgeRendered.value = ''
  edgeBusy.value = false
  oneTimeApiKey.value = ''
  hs256SecretInput.value = ''
  Object.assign(newKeyForm, defaultNewKeyForm())
  Object.assign(newJwtForm, defaultNewJwtForm())
  Object.assign(esi, defaultEsiSecurity())
  esiRendered.value = ''
  if (!target) {
    siteLoading.value = false
    await loadPolicyStatus()
    return
  }
  siteLoading.value = true
  try {
    const [msRes, apRes, eaRes, esiRes] = await Promise.allSettled([
      api.get(`/sites/${target}/litehttpd/modsec-bridge`),
      api.get(`/sites/${target}/litehttpd/ai-policy`),
      api.get(`/sites/${target}/litehttpd/edge-auth`),
      api.get(`/sites/${target}/litehttpd/esi-security`),
    ])
    if (seq !== loadSeq || props.siteId !== target) return
    if (msRes.status === 'fulfilled') {
      modsecMode.value = msRes.value?.bridge?.mode || 'inherit'
      if (msRes.value?.native) modsecNative.value = msRes.value.native
    }
    if (apRes.status === 'fulfilled') {
      if (apRes.value?.config) Object.assign(ai, defaultAIConfig(), apRes.value.config)
      aiRendered.value = apRes.value?.rendered_block || ''
      aiCacheWarning.value = apRes.value?.cache_warning || ''
      if (apRes.value?.verified_bots_check) botsCheck.value = apRes.value.verified_bots_check
    }
    if (eaRes.status === 'fulfilled') {
      applyEdgeAuthState(eaRes.value)
    }
    if (esiRes.status === 'fulfilled') {
      if (esiRes.value?.config) Object.assign(esi, defaultEsiSecurity(), esiRes.value.config)
      esiRendered.value = esiRes.value?.rendered_block || ''
    }
    await loadPolicyStatus()
  } catch (e) {
    if (seq === loadSeq && props.siteId === target) error.value = e.message
  } finally {
    if (seq === loadSeq) siteLoading.value = false
  }
}

async function saveEdgeAuth() {
  if (!props.siteId || siteLoading.value) return 'stale'
  const target = props.siteId
  const seq = ++edgeActionSeq
  clearBanners()
  edgeBusy.value = true
  try {
    const payload = {
      enabled: edgeAuth.enabled,
      api_key_header: edgeAuth.api_key_header.trim(),
      api_keys: edgeAuth.api_keys,
      jwt_rules: edgeAuth.jwt_rules,
      expected_version: edgeAuthVersion.value || undefined,
    }
    const res = await api.put(`/sites/${target}/litehttpd/edge-auth`, payload)
    if (props.siteId !== target) return 'stale'
    applyEdgeAuthState(res)
    notice.value = t('m5.saved_ok')
    return 'ok'
  } catch (e) {
    if (props.siteId !== target) return 'stale'
    if (e.status === 409) {
      error.value = t('m5.edge_conflict_409')
      try {
        const latest = await api.get(`/sites/${target}/litehttpd/edge-auth`)
        if (props.siteId === target) {
          applyEdgeAuthState(latest)
          return 'conflict-refreshed'
        }
      } catch {
        // Keep the conflict message visible even if auto-refresh fails.
      }
      return 'conflict'
    }
    error.value = e.message
    return 'error'
  } finally {
    if (seq === edgeActionSeq) edgeBusy.value = false
  }
}

async function createEdgeApiKey() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  const seq = ++edgeActionSeq
  clearBanners()
  edgeBusy.value = true
  try {
    const res = await api.post(`/sites/${target}/litehttpd/edge-auth/keys`, {
      label: newKeyForm.label.trim(),
      rate_count: Number(newKeyForm.rate_count) || 0,
      rate_window: Number(newKeyForm.rate_count) > 0 ? Number(newKeyForm.rate_window) || 60 : 0,
    })
    if (props.siteId !== target) return
    if (res?.plaintext_key) oneTimeApiKey.value = res.plaintext_key
    newKeyForm.label = ''
    if (res?.config) {
      applyEdgeAuthState(res)
    } else {
      if (res?.version !== undefined) edgeAuthVersion.value = res.version
      const latest = await api.get(`/sites/${target}/litehttpd/edge-auth`)
      if (props.siteId === target) applyEdgeAuthState(latest)
    }
    notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    if (seq === edgeActionSeq) edgeBusy.value = false
  }
}

async function deleteEdgeApiKey(keyId) {
  if (!props.siteId) return
  const target = props.siteId
  const seq = ++edgeActionSeq
  clearBanners()
  edgeBusy.value = true
  try {
    const res = await api.delete(`/sites/${target}/litehttpd/edge-auth/keys/${encodeURIComponent(keyId)}`)
    if (props.siteId !== target) return
    if (res?.config) {
      applyEdgeAuthState(res)
    } else {
      edgeAuth.api_keys = edgeAuth.api_keys.filter((k) => k.id !== keyId)
      if (res?.rendered_block !== undefined) edgeRendered.value = res.rendered_block
      if (res?.version !== undefined) edgeAuthVersion.value = res.version
    }
    notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    if (seq === edgeActionSeq) edgeBusy.value = false
  }
}

async function uploadJwtSecret() {
  if (!props.siteId || workerVaultEnabled.value) return
  const target = props.siteId
  const seq = ++edgeActionSeq
  clearBanners()
  edgeBusy.value = true
  try {
    await api.post(`/sites/${target}/litehttpd/edge-auth/jwt-secrets`, {
      secret_id: newJwtForm.hs256_secret_id.trim(),
      secret: hs256SecretInput.value,
    })
    if (props.siteId !== target) return
    hs256SecretInput.value = ''
    notice.value = t('m5.edge_jwt_secret_synced')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    if (seq === edgeActionSeq) edgeBusy.value = false
  }
}

async function deleteJwtSecret(secretId) {
  if (!props.siteId || workerVaultEnabled.value || !secretId) return
  const target = props.siteId
  const seq = ++edgeActionSeq
  clearBanners()
  edgeBusy.value = true
  try {
    await api.delete(`/sites/${target}/litehttpd/edge-auth/jwt-secrets/${encodeURIComponent(secretId.trim())}`)
    if (props.siteId !== target) return
    notice.value = t('m5.edge_jwt_secret_deleted')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    if (seq === edgeActionSeq) edgeBusy.value = false
  }
}

async function addJwtRule() {
  if (!props.siteId || siteLoading.value) return
  const rule = {
    id: `jwt_${Date.now()}`,
    mode: newJwtForm.mode,
    leeway: Number(newJwtForm.leeway) || 0,
  }
  if (newJwtForm.mode === 'eddsa') {
    rule.eddsa_pub_key = newJwtForm.eddsa_pub_key.trim()
  } else {
    if (workerVaultEnabled.value) {
      error.value = t('m5.edge_jwt_vault_warn')
      return
    }
    rule.hs256_secret_id = newJwtForm.hs256_secret_id.trim()
  }
  if (newJwtForm.issuer.trim()) rule.issuer = newJwtForm.issuer.trim()
  if (newJwtForm.audience.trim()) rule.audience = newJwtForm.audience.trim()
  if (newJwtForm.header.trim()) rule.header = newJwtForm.header.trim()

  const prev = [...edgeAuth.jwt_rules]
  edgeAuth.jwt_rules = [...prev, rule]
  const outcome = await saveEdgeAuth()
  if (outcome === 'ok') {
    newJwtForm.eddsa_pub_key = ''
    newJwtForm.issuer = ''
    newJwtForm.audience = ''
    newJwtForm.header = ''
  } else if (outcome !== 'conflict-refreshed' && outcome !== 'stale') {
    edgeAuth.jwt_rules = prev
  }
}

async function removeJwtRule(idx) {
  const prev = [...edgeAuth.jwt_rules]
  edgeAuth.jwt_rules = prev.filter((_, i) => i !== idx)
  const outcome = await saveEdgeAuth()
  if (outcome !== 'ok' && outcome !== 'conflict-refreshed' && outcome !== 'stale') {
    edgeAuth.jwt_rules = prev
  }
}

async function saveEsiSecurity() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  esiBusy.value = true
  try {
    const res = await api.put(`/sites/${target}/litehttpd/esi-security`, { ...esi })
    if (props.siteId !== target) return
    if (res?.config) Object.assign(esi, defaultEsiSecurity(), res.config)
    esiRendered.value = res?.rendered_block || ''
    notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    esiBusy.value = false
  }
}

async function checkVerifiedBots() {
  clearBanners()
  botsBusy.value = true
  try {
    botsCheck.value = await api.get('/litehttpd/verified-bots')
  } catch (e) {
    error.value = e.message
  } finally {
    botsBusy.value = false
  }
}

async function updateVerifiedBots() {
  clearBanners()
  botsBusy.value = true
  try {
    botsCheck.value = await api.post('/litehttpd/verified-bots/update', {})
    notice.value = t('m5.bundle_synced')
  } catch (e) {
    error.value = e.message
  } finally {
    botsBusy.value = false
  }
}

async function saveModSecBridge() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  modsecBusy.value = true
  try {
    await api.put(`/sites/${target}/litehttpd/modsec-bridge`, { mode: modsecMode.value })
    if (props.siteId === target) notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    modsecBusy.value = false
  }
}

async function saveAIPolicy() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  aiBusy.value = true
  try {
    const res = await api.put(`/sites/${target}/litehttpd/ai-policy`, { ...ai })
    if (props.siteId !== target) return
    if (res?.config) Object.assign(ai, defaultAIConfig(), res.config)
    aiRendered.value = res?.rendered_block || ''
    aiCacheWarning.value = res?.cache_warning || ''
    notice.value = t('m5.saved_ok')
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    aiBusy.value = false
  }
}

async function loadPolicyStatus() {
  const seq = ++policySeq
  const target = props.siteId
  try {
    const q = target ? `?site=${encodeURIComponent(target)}` : ''
    const res = await api.get(`/litehttpd/policy/status${q}`)
    if (seq !== policySeq || props.siteId !== target) return
    policyStatus.value = res
  } catch (e) {
    if (seq === policySeq && props.siteId === target) error.value = e.message
  }
}

async function runKeygen() {
  clearBanners()
  policyBusy.value = true
  try {
    await api.post('/litehttpd/policy/keygen', { kid: keygenKid.value, rotate: keygenRotate.value })
    notice.value = t('m5.saved_ok')
    await loadPolicyStatus()
  } catch (e) {
    error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runRevokeKey() {
  clearBanners()
  policyBusy.value = true
  try {
    await api.post('/litehttpd/policy/revoke', { kid: revokeKid.value })
    revokeKid.value = ''
    notice.value = t('m5.saved_ok')
    await loadPolicyStatus()
  } catch (e) {
    error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runSignSite() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  policyBusy.value = true
  try {
    await api.post(`/sites/${target}/litehttpd/policy/sign`, { ...signForm })
    if (props.siteId === target) {
      notice.value = t('m5.saved_ok')
      await loadPolicyStatus()
    }
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runVerifySite() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  clearBanners()
  policyBusy.value = true
  try {
    const res = await api.post(`/sites/${target}/litehttpd/policy/verify`, {})
    if (props.siteId === target) verifyResult.value = res
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function runEmergencyUnlock() {
  if (!props.siteId || siteLoading.value) return
  const target = props.siteId
  const expected = `UNLOCK-POLICY-${target}`
  const typed = window.prompt(t('m5.unlock_prompt', { token: expected }))
  if (typed !== expected) return
  clearBanners()
  policyBusy.value = true
  try {
    await api.post(`/sites/${target}/litehttpd/policy/unlock`, { confirm: typed })
    if (props.siteId === target) {
      notice.value = t('m5.policy_unlocked')
      await loadPolicyStatus()
    }
  } catch (e) {
    if (props.siteId === target) error.value = e.message
  } finally {
    policyBusy.value = false
  }
}

async function loadFirewalld() {
  const seq = ++fwSeq
  fwBusy.value = true
  try {
    const q = fwSourceFilter.value ? `?source=${encodeURIComponent(fwSourceFilter.value)}` : ''
    const [st, mt, wl] = await Promise.allSettled([
      api.get(`/litehttpd/firewalld/status${q}`),
      api.get('/litehttpd/firewalld/metrics'),
      api.get('/litehttpd/firewalld/whitelist'),
    ])
    if (seq !== fwSeq) return
    if (st.status === 'fulfilled') fwStatus.value = st.value
    if (mt.status === 'fulfilled') fwMetrics.value = mt.value
    if (wl.status === 'fulfilled') fwWhitelist.value = wl.value
    if (st.status === 'rejected' && mt.status === 'rejected' && wl.status === 'rejected') {
      error.value = st.reason?.message || mt.reason?.message || wl.reason?.message || t('m5.fw_load_failed')
    }
  } catch (e) {
    if (seq === fwSeq) error.value = e.message
  } finally {
    if (seq === fwSeq) fwBusy.value = false
  }
}

async function runBan() {
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/ban', {
      target: banForm.target,
      ttl: Number(banForm.ttl) || 0,
      source: banForm.source || 'manual',
    })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runUnban() {
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/unban', { target: banForm.target })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runFlushSource() {
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/flush', { all: false, source: fwFlushSource.value })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runFlushAll() {
  const token = window.prompt(t('m5.flush_prompt'))
  if (token !== 'FLUSH-ALL-BANS') return
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/flush', { all: true, confirm: token })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runAllow() {
  const target = allowForm.target.trim()
  if (!target) return
  if (allowForm.force && !window.confirm(t('m5.fw_allow_force_confirm', { target }))) {
    return
  }
  clearBanners()
  fwBusy.value = true
  try {
    const payload = { target }
    if (allowForm.note.trim()) payload.note = allowForm.note.trim()
    if (allowForm.force) payload.force = true
    await api.post('/litehttpd/firewalld/allow', payload)
    allowForm.target = ''
    allowForm.note = ''
    allowForm.force = false
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

async function runUnallow(target) {
  if (!target) return
  clearBanners()
  fwBusy.value = true
  try {
    await api.post('/litehttpd/firewalld/unallow', { target })
    notice.value = t('m5.saved_ok')
    await loadFirewalld()
  } catch (e) {
    error.value = e.message
  } finally {
    fwBusy.value = false
  }
}

watch(() => props.siteId, () => {
  loadSiteScoped()
})

onMounted(async () => {
  const tasks = [loadFlags(), checkVerifiedBots(), loadFirewalld()]
  if (!props.capabilities) {
    tasks.push(
      api.get('/litehttpd/capabilities').then((c) => {
        localCapabilities.value = c
      }).catch(() => {})
    )
  }
  await Promise.all(tasks)
  try {
    modsecNative.value = await api.get('/litehttpd/modsec/native')
  } catch {
    // ignore if unavailable
  }
  await loadSiteScoped({ preserveError: true })
})
</script>

<style scoped>
.m5-adv { display: flex; flex-direction: column; gap: 16px; }
.flag-card { border-color: var(--warn-border); background: var(--warn-soft); }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.sub-box { padding: 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface-2); }
.sub-box h3 { margin: 0 0 8px; font-size: 13.5px; }
.kv-list { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
.one-time-key { padding: 4px 8px; border-radius: var(--radius-xs); background: var(--surface); border: 1px solid var(--ok-border); word-break: break-all; }
.code-box { margin-top: 10px; padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: #0c0c0f; color: #e4e4e7; font-size: 12px; overflow-x: auto; max-height: 220px; }
.inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; margin: 0; }
.row { display: flex; align-items: center; }
.spacer { flex: 1; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
