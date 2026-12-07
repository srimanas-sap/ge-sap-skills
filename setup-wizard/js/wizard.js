import { AUTONOMY_MODES, INDUSTRY_USE_CASES, INTEGRATION_OPTIONS } from './catalog_data.js';

const REDIRECT_URI = 'https://vertexaisearch.cloud.google.com/oauth-redirect';
const GSM_NAME_RE = /^[A-Za-z0-9_-]{1,255}$/;
const SECRET_LEAK_RE = new RegExp(
  '(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}|github_' + 'pat_|ghp_|AIza[0-9A-Za-z_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY)'
);

let serverCapabilities = { available: false, readonly_hosting: false };

function cloneUseCaseApis(uc) {
  return uc.apis.map((a) => ({
    ...a,
    selected: true,
    enabled_in_sap: false,
    verbs: [...(a.default_verbs || ['read'])]
  }));
}

function createInitialState() {
  const defaultUc = INDUSTRY_USE_CASES[0];
  return {
    step: 1,
    activePreviewTab: 'install_params',
    useCaseId: defaultUc.id,
    customUseCaseName: defaultUc.name,
    customIndustry: defaultUc.industry,
    sapEdition: 'SAP S/4HANA',
    apis: cloneUseCaseApis(defaultUc),
    allApisEnabled: false,
    autonomy: {
      mode: 'read_only',
      autonomous_max_amount: 5000,
      hitl_signing_secret_gsm_name: ''
    },
    integrationOption: 'nobtp',
    frontdoorPattern: 'adk_agent_engine',
    auth: {
      sap_base_url: 'https://sap-s4hana.internal:44300',
      sap_client: '100',
      sap_vhost: '',
      sap_ca_cert_file: 'sap_icm_cert.pem',
      sap_metadata_user: 'SAP_META_RO',
      sap_metadata_password_gsm_secret: 'sap-metadata-password',
      oauth_client_id: 'GE_SAP_OAUTH_CLIENT',
      oauth_client_secret_gsm_name: 'sap-oauth-client-secret',
      oauth_client_secret_gsm_version: 'latest',
      oauth_authorize_url: 'https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/authorize',
      oauth_token_url: 'https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/token',
      oauth_basic_auth_enabled: true,
      oauth_pkce_enabled: true,
      oauth_scopes_override: '',
      btp_dest_token_url: 'https://subdomain.authentication.us10.hana.ondemand.com/oauth/token',
      btp_dest_api_url: 'https://destination-configuration.cfapps.us10.hana.ondemand.com',
      btp_destination_name: 'S4HANA_PP',
      btp_dest_client_id: 'sb-destination-client',
      btp_dest_client_secret_gsm_name: 'sap-btp-dest-secret',
      scc_location_id: '',
      btp_mcp_server_urls: 'https://sap-mcp-gateway.cfapps.us10.hana.ondemand.com/mcp',
      joule_agent_card_url: 'https://joule.btp.customer.example.com/.well-known/agent.json'
    },
    gcp: {
      project_id: 'your-customer-gcp-project',
      region: 'us-central1',
      ge_location: 'global',
      ge_collection: 'default_collection',
      ge_assistant_id: 'default_assistant',
      gemini_enterprise_engine_id: 'your-gemini-enterprise-app-id',
      ge_authorization_id: 'sap-enterprise-oauth',
      cloud_run_service: 'sap-vehicle-recall-mcp',
      vpc_network: 'your-sap-vpc',
      vpc_subnet: '',
      max_concurrent_sap_calls: 10,
      odata_max_items: 50,
      staging_bucket: 'gs://your-customer-gcp-project-adk-staging',
      agent_engine_sa: 'agent-engine-sa@your-customer-gcp-project.iam.gserviceaccount.com',
      agent_model: 'gemini-3-flash-preview',
      agent_model_location: 'global',
      agent_display_name: 'SAP Vehicle Recall Specialist',
      sharing_scope: 'ALL_USERS',
      reasoning_engine_id: ''
    },
    metering: {
      bq_dataset: 'sap_mcp_governance',
      bq_location: 'US',
      sink_name: 'sap-byomcp-telemetry-sink',
      dashboard_display_name: 'SAP BYO-MCP Governance, Latency & Digital Access Cockpit'
    },
    lastRunResult: null,
    isRunningAction: false
  };
}

let state = createInitialState();

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), 2600);
}

function copyText(text, label = 'Copied to clipboard') {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(label));
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(label);
  }
}

function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(`Downloaded ${filename}`);
}

function getCurrentUseCase() {
  return INDUSTRY_USE_CASES.find((u) => u.id === state.useCaseId) || INDUSTRY_USE_CASES[0];
}

function getCurrentIntegration() {
  return INTEGRATION_OPTIONS.find((o) => o.id === state.integrationOption) || INTEGRATION_OPTIONS[0];
}

function getSelectedApis() {
  return state.apis.filter((a) => a.selected);
}

function getComputedScopes() {
  if (state.auth.oauth_scopes_override.trim()) {
    return state.auth.oauth_scopes_override
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (state.integrationOption === 'nobtp') {
    return getSelectedApis()
      .map((a) => a.oauth_scope)
      .filter(Boolean);
  }
  return [];
}

function buildInstallParams() {
  const uc = getCurrentUseCase();
  const selectedApis = getSelectedApis().map((a) => ({
    slug: a.slug,
    service_name: a.service_name,
    odata_path: a.odata_path,
    oauth_scope: a.oauth_scope,
    pfcg_objects: a.pfcg_objects || 'S_SERVICE, S_SCOPE',
    entities: a.entities || '',
    selected: true,
    enabled_in_sap: Boolean(a.enabled_in_sap),
    verbs: state.autonomy.mode === 'read_only' ? ['read'] : a.verbs
  }));

  return {
    schema_version: '1.0',
    use_case: {
      id: state.useCaseId,
      industry: state.customIndustry || uc.industry,
      name: state.customUseCaseName || uc.name,
      sap_edition: state.sapEdition,
      ecc_equivalent: uc.ecc_equivalent,
      customizing_notes: uc.customizing_notes,
      future_plugins: uc.future_plugins
    },
    apis: selectedApis,
    all_apis_enabled: Boolean(state.allApisEnabled),
    execution_mode: state.allApisEnabled ? 'live_ready' : 'offline_dryrun',
    autonomy: {
      mode: state.autonomy.mode,
      autonomous_max_amount: Number(state.autonomy.autonomous_max_amount || 5000),
      hitl_signing_secret_gsm_name: state.autonomy.hitl_signing_secret_gsm_name || ''
    },
    integration_option: state.integrationOption,
    auth: {
      ...state.auth,
      oauth_scopes: getComputedScopes(),
      redirect_uri: REDIRECT_URI
    },
    gcp: {
      ...state.gcp,
      frontdoor_pattern: state.integrationOption === 'joule_a2a' ? 'joule_a2a' : state.frontdoorPattern
    },
    metering: { ...state.metering }
  };
}

function buildFrontdoorPreview(params) {
  const opt = params.integration_option;
  const gcp = params.gcp;
  const auth = params.auth;
  const apis = params.apis;
  const pattern = opt === 'joule_a2a' ? 'joule_a2a' : gcp.frontdoor_pattern;

  let mcpUrl = `https://${gcp.cloud_run_service}-REPLACE.${gcp.region}.run.app`;
  let mcpPaths = apis.map((a) => `/mcp/${a.slug.replace(/[^a-zA-Z0-9_]/g, '_')}`);
  if (opt === 'sap_mcp_btp') {
    const urls = (auth.btp_mcp_server_urls || '').split(',').map((u) => u.trim()).filter(Boolean);
    if (urls.length) {
      mcpUrl = urls[0].split('/mcp')[0];
      mcpPaths = urls.map((u) => {
        const idx = u.indexOf('/mcp');
        return idx >= 0 ? u.slice(idx) : '/mcp';
      });
    }
  }

  return {
    integration_option: opt,
    project_id: gcp.project_id,
    region: gcp.region,
    ge_location: gcp.ge_location,
    ge_collection: gcp.ge_collection,
    ge_assistant_id: gcp.ge_assistant_id,
    gemini_enterprise_engine_id: gcp.gemini_enterprise_engine_id,
    frontdoor_pattern: pattern,
    ge_authorization_id: gcp.ge_authorization_id,
    oauth_client_id: auth.oauth_client_id,
    oauth_client_secret_gsm_name: auth.oauth_client_secret_gsm_name,
    oauth_client_secret_gsm_version: auth.oauth_client_secret_gsm_version,
    oauth_authorize_url: auth.oauth_authorize_url,
    oauth_token_url: auth.oauth_token_url,
    oauth_basic_auth_enabled: Boolean(auth.oauth_basic_auth_enabled),
    oauth_pkce_enabled: Boolean(auth.oauth_pkce_enabled),
    oauth_scopes: auth.oauth_scopes,
    mcp_cloud_run_url: mcpUrl,
    mcp_paths: mcpPaths.length ? mcpPaths : ['/mcp/odata'],
    reasoning_engine_id: gcp.reasoning_engine_id || '',
    agent_display_name: gcp.agent_display_name,
    joule_agent_card_url: auth.joule_agent_card_url,
    sharing_scope: gcp.sharing_scope,
    unstructured_datastore_ids: []
  };
}

function buildBasisHandoffPreview(params) {
  const opt = getCurrentIntegration();
  const rows = params.apis
    .map(
      (a) =>
        `| \`${a.slug}\` | \`${a.service_name}\` | \`${a.odata_path}\` | \`${a.oauth_scope}\` | ${a.verbs.join(', ')} | ${
          a.enabled_in_sap ? 'Confirmed Enabled' : 'Pending Basis'
        } |`
    )
    .join('\n');

  const notes = (params.use_case.customizing_notes || []).map((n) => `- ${n}`).join('\n');
  return `# SAP Basis & Security Prerequisite Handoff Checklist

**Business Use Case**: ${params.use_case.name}
**Industry**: ${params.use_case.industry}
**SAP Edition**: ${params.use_case.sap_edition} (Client \`${params.auth.sap_client || 'TBD'}\`)
**Integration Option**: ${opt.label}
**Autonomy Mode**: \`${params.autonomy.mode}\` ${
    params.autonomy.mode === 'autonomous_crud' ? `(Auto threshold <= $${params.autonomy.autonomous_max_amount})` : ''
  }
**API Enablement Confirmed**: ${params.all_apis_enabled ? 'YES (Live Deployment Ready)' : 'PENDING (Offline Dry-Run Ready)'}

## 1. Required SAP OData Services & Scopes
| Slug | Technical OData Service | OData Path | OAuth Scope | Verbs | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
${rows || '| *(Managed by SAP BTP / Joule)* | - | - | - | - | - |'}

## 2. OAuth 2.0 Callback & Secret Manager Targets
- **Allowed Redirect URI**: \`${REDIRECT_URI}\`
- **OAuth Client ID**: \`${params.auth.oauth_client_id}\`
- **OAuth Secret Manager Name**: \`${params.auth.oauth_client_secret_gsm_name}\` *(never share plaintext)*
- **Authorize URL**: \`${params.auth.oauth_authorize_url}\`
- **Token URL**: \`${params.auth.oauth_token_url}\`

## 3. Functional & Customizing Notes
${notes}
`;
}

function buildAntigravityPrompt(params) {
  const slug = params.use_case.id.replace(/[^a-zA-Z0-9_-]/g, '-');
  const folder = `${slug}-sandbox`;
  const modeLine = params.all_apis_enabled
    ? 'All SAP OData APIs are confirmed enabled in SAP. Proceed with local verification and guide me through executing deploy_commands.sh for live Cloud Run / Gemini Enterprise deployment.'
    : 'SAP Basis activation is still pending. Run this in Offline Dry-Run mode (scaffold, verify_odata_mcp_local.sh, and register_ge_frontdoor.py --dry-run only — do not run billable live gcloud deploys yet).';

  return `Read ${folder}/install_params.json generated by the GE <-> SAP Setup Studio and execute a parameter-driven installation using setup-wizard/apply_install_params.py and the workspace skills (integration_option="${params.integration_option}", autonomy_mode="${params.autonomy.mode}", project_id="${params.gcp.project_id}"). ${modeLine}`;
}

function detectSecurityWarnings(params) {
  const warnings = [];
  if (SECRET_LEAK_RE.test(JSON.stringify(params))) {
    warnings.push('Potential plaintext JWT, PAT, or private key detected! Replace with a Google Secret Manager secret name.');
  }
  const gsmChecks = [
    ['OAuth Client Secret GSM Name', params.auth.oauth_client_secret_gsm_name],
    ...(params.integration_option === 'nobtp' || params.integration_option === 'btp_pp'
      ? [['SAP Metadata Password GSM Name', params.auth.sap_metadata_password_gsm_secret]]
      : []),
    ...(params.integration_option === 'btp_pp'
      ? [['BTP Destination Secret GSM Name', params.auth.btp_dest_client_secret_gsm_name]]
      : [])
  ];
  for (const [label, val] of gsmChecks) {
    if (val && !GSM_NAME_RE.test(val)) {
      warnings.push(`${label} must be a Secret Manager secret name (letters, digits, hyphens, underscores only).`);
    }
  }
  return warnings;
}

function updateTopBarAndRail() {
  const execChip = document.getElementById('chip-exec-mode');
  const execLabel = document.getElementById('chip-exec-label');
  if (state.allApisEnabled) {
    execChip.className = 'status-chip live';
    execChip.querySelector('.material-symbols-outlined').textContent = 'rocket_launch';
    execLabel.textContent = 'Live Deploy Ready';
  } else {
    execChip.className = 'status-chip dryrun';
    execChip.querySelector('.material-symbols-outlined').textContent = 'science';
    execLabel.textContent = 'Offline Dry-Run';
  }

  document.getElementById('chip-autonomy-label').textContent = state.autonomy.mode;

  const opt = getCurrentIntegration();
  const selectedCount = getSelectedApis().length;
  const enabledCount = getSelectedApis().filter((a) => a.enabled_in_sap).length;

  const steps = [
    {
      num: 1,
      title: 'Use Case & SAP APIs',
      meta: `${selectedCount} API(s) · ${state.sapEdition}`,
      done: selectedCount > 0
    },
    {
      num: 2,
      title: 'API Activation & Autonomy',
      meta: `${enabledCount}/${selectedCount} enabled · ${state.autonomy.mode}`,
      done: state.allApisEnabled || state.step > 2
    },
    {
      num: 3,
      title: 'Integration Option',
      meta: opt.shortLabel,
      done: Boolean(state.integrationOption) && state.step > 3
    },
    {
      num: 4,
      title: 'Endpoints & GCP Params',
      meta: `${state.gcp.project_id || 'Set GCP project'}`,
      done: state.step > 4 && detectSecurityWarnings(buildInstallParams()).length === 0
    },
    {
      num: 5,
      title: 'Review, Scaffold & Validate',
      meta: state.lastRunResult?.validation?.overall_pass ? 'Local Checks Passed' : 'Generate & Test',
      done: Boolean(state.lastRunResult?.validation?.overall_pass)
    }
  ];

  const list = document.getElementById('step-nav-list');
  list.innerHTML = steps
    .map(
      (s) => `
      <li>
        <button type="button" class="step-nav-btn ${state.step === s.num ? 'active' : ''} ${
          s.done && state.step !== s.num ? 'done' : ''
        }" data-goto-step="${s.num}">
          <span class="step-badge">${
            s.done && state.step !== s.num
              ? '<span class="material-symbols-outlined" style="font-size:15px">check</span>'
              : s.num
          }</span>
          <span class="step-text">
            <span class="step-title">${esc(s.title)}</span>
            <span class="step-meta">${esc(s.meta)}</span>
          </span>
        </button>
      </li>`
    )
    .join('');

  list.querySelectorAll('[data-goto-step]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.step = Number(btn.dataset.gotoStep);
      render();
    });
  });
}

function renderStep1() {
  const uc = getCurrentUseCase();
  const cards = INDUSTRY_USE_CASES.map(
    (item) => `
      <button type="button" class="choice-card ${item.id === state.useCaseId ? 'selected' : ''}" data-select-uc="${item.id}">
        <div class="choice-card-top">
          <span class="pill-tag blue">${esc(item.industry)}</span>
          <span class="material-symbols-outlined" style="color:var(--md-sys-color-primary)">${esc(item.icon)}</span>
        </div>
        <div class="choice-card-title">${esc(item.name)}</div>
        <div class="choice-card-desc">${esc(item.summary)}</div>
      </button>`
  ).join('');

  const apiRows = state.apis
    .map(
      (a, idx) => `
      <tr>
        <td style="width:36px">
          <input type="checkbox" data-toggle-api="${idx}" ${a.selected ? 'checked' : ''} style="width:16px;height:16px;accent-color:var(--md-sys-color-primary);cursor:pointer">
        </td>
        <td><strong><code>${esc(a.slug)}</code></strong></td>
        <td><code>${esc(a.service_name)}</code><div class="field-hint">${esc(a.entities || '')}</div></td>
        <td><code>${esc(a.odata_path)}</code></td>
        <td><code>${esc(a.oauth_scope)}</code></td>
        <td>
          ${
            a.isCustom
              ? `<button type="button" class="btn btn-outlined btn-sm" data-remove-api="${idx}">Remove</button>`
              : `<span class="pill-tag">Catalog</span>`
          }
        </td>
      </tr>`
    )
    .join('');

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 1 of 5 · Skill 0 (sap-usecase-api-advisor)</div>
        <h2 class="hero-title">Define Your Business Use Case &amp; Recommended SAP APIs</h2>
        <p class="hero-desc">Choose an industry blueprint (or define a custom Z* SAP use case). We map it to exact SAP S/4HANA or ECC OData services and generate your SAP Basis Handoff Checklist immediately.</p>
      </div>
      <div class="segmented-group" role="group" aria-label="SAP Edition">
        <button type="button" class="segmented-btn ${state.sapEdition === 'SAP S/4HANA' ? 'active' : ''}" data-edition="SAP S/4HANA">SAP S/4HANA</button>
        <button type="button" class="segmented-btn ${state.sapEdition === 'SAP ECC 6.0' ? 'active' : ''}" data-edition="SAP ECC 6.0">SAP ECC 6.0</button>
      </div>
    </div>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">category</span>Industry Use-Case Blueprints</div>
        <span class="pill-tag green">SAP Core · Modular Plug-In Ready</span>
      </div>
      <div class="grid-2">${cards}</div>
      ${
        state.useCaseId === 'custom_sap_usecase'
          ? `<div class="grid-2" style="margin-top:4px">
               <div class="field"><label>Custom Use-Case Name</label><input type="text" id="input-custom-uc-name" value="${esc(state.customUseCaseName)}"></div>
               <div class="field"><label>Industry / Domain</label><input type="text" id="input-custom-uc-industry" value="${esc(state.customIndustry)}"></div>
             </div>`
          : ''
      }
      ${
        state.sapEdition === 'SAP ECC 6.0'
          ? `<div class="info-banner amber">
               <span class="material-symbols-outlined">info</span>
               <div><strong>SAP ECC 6.0 Guidance:</strong> ${esc(uc.ecc_equivalent)}</div>
             </div>`
          : ''
      }
    </section>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">api</span>Recommended SAP OData Services (${getSelectedApis().length} selected)</div>
        <button type="button" id="btn-download-handoff-step1" class="btn btn-tonal btn-sm">
          <span class="material-symbols-outlined" style="font-size:16px">description</span>Download SAP_BASIS_HANDOFF.md
        </button>
      </div>
      <div class="api-table-wrap">
        <table class="api-table">
          <thead>
            <tr><th>Use</th><th>Slug</th><th>SAP Technical Service</th><th>OData Path</th><th>OAuth Scope (ZAPI_*)</th><th>Origin</th></tr>
          </thead>
          <tbody>${apiRows}</tbody>
        </table>
      </div>

      <div class="grid-3" style="align-items:end;padding-top:6px;border-top:1px solid var(--md-sys-color-outline-variant)">
        <div class="field">
          <label>Add Custom SAP Service (Slug &amp; Name)</label>
          <input type="text" id="new-api-name" class="mono" placeholder="e.g. ZAPI_WARRANTY_SRV">
        </div>
        <div class="field">
          <label>OData Path (v2 or v4)</label>
          <input type="text" id="new-api-path" class="mono" placeholder="/sap/opu/odata/sap/ZAPI_WARRANTY_SRV/">
        </div>
        <div class="field">
          <label>OAuth Scope (S_SCOPE)</label>
          <div style="display:flex;gap:8px">
            <input type="text" id="new-api-scope" class="mono" placeholder="ZZAPI_WARRANTY_0001">
            <button type="button" id="btn-add-custom-api" class="btn btn-outlined btn-sm" style="white-space:nowrap">+ Add</button>
          </div>
        </div>
      </div>

      <div class="info-banner blue">
        <span class="material-symbols-outlined">extension</span>
        <div>
          <strong>Modular SAP Focus (Release 1):</strong> This setup configures the SAP ERP layer cleanly.
          Future non-SAP sources (${esc((uc.future_plugins || []).join(' · '))}) plug in later as peer ADK tools or Gemini Enterprise Data Stores without refactoring SAP.
        </div>
      </div>
    </section>

    <div class="stage-footer">
      <span class="field-hint">Need SAP Basis to activate these first? Download <code>SAP_BASIS_HANDOFF.md</code> above.</span>
      <button type="button" class="btn btn-primary" data-next-step="2">
        Next: Confirm API Activation &amp; Autonomy <span class="material-symbols-outlined">arrow_forward</span>
      </button>
    </div>
  `;
}

function renderStep2() {
  const selectedApis = getSelectedApis();
  const isCrud = state.autonomy.mode !== 'read_only';
  const allVerbs = ['read', 'create', 'update', 'call', 'delete'];

  const apiCheckRows = selectedApis
    .map((a) => {
      const idx = state.apis.indexOf(a);
      const verbChips = isCrud
        ? allVerbs
            .map(
              (v) => `
              <button type="button" class="verb-chip ${v === 'delete' ? 'danger' : ''} ${
                a.verbs.includes(v) ? 'active' : ''
              }" data-toggle-verb="${idx}:${v}" ${v === 'read' ? 'disabled' : ''}>${v}</button>`
            )
            .join('')
        : '<span class="pill-tag green">read only (ACTVT=03)</span>';

      return `
        <tr>
          <td style="width:44px">
            <input type="checkbox" data-toggle-enabled="${idx}" ${
        a.enabled_in_sap ? 'checked' : ''
      } style="width:18px;height:18px;accent-color:var(--md-ref-palette-green50);cursor:pointer">
          </td>
          <td><strong><code>${esc(a.service_name)}</code></strong><div class="field-hint">${esc(a.odata_path)}</div></td>
          <td><code>${esc(a.oauth_scope)}</code></td>
          <td><div class="verb-chips">${verbChips}</div></td>
          <td>
            <span class="pill-tag ${a.enabled_in_sap ? 'green' : 'amber'}">${
        a.enabled_in_sap ? 'Enabled in SAP' : 'Pending Basis'
      }</span>
          </td>
        </tr>`;
    })
    .join('');

  const autonomyCards = AUTONOMY_MODES.map(
    (m) => `
      <button type="button" class="choice-card ${state.autonomy.mode === m.id ? 'selected' : ''}" data-select-autonomy="${m.id}">
        <div class="choice-card-top">
          <span class="choice-card-title">${esc(m.title)}</span>
        </div>
        <span class="pill-tag ${m.pillClass}" style="width:fit-content">${esc(m.pill)}</span>
        <div class="choice-card-desc">${esc(m.desc)}</div>
      </button>`
  ).join('');

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 2 of 5 · SAP Basis Prerequisite Gate &amp; Autonomy Controls</div>
        <h2 class="hero-title">Confirm SAP API Activation &amp; Choose Agent Autonomy Mode</h2>
        <p class="hero-desc">Check off APIs that your SAP Basis team has already activated in <code>/n/IWFND/MAINT_SERVICE</code> (or leave unchecked to run a full Offline Dry-Run while Basis completes activation).</p>
      </div>
    </div>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">task_alt</span>SAP OData API Enablement Confirmation</div>
        <button type="button" id="btn-download-handoff-step2" class="btn btn-outlined btn-sm">
          <span class="material-symbols-outlined" style="font-size:16px">download</span>Basis Checklist
        </button>
      </div>

      <label class="checkbox-banner ${state.allApisEnabled ? 'checked' : ''}" for="chk-all-apis-enabled">
        <input type="checkbox" id="chk-all-apis-enabled" ${state.allApisEnabled ? 'checked' : ''}>
        <div>
          <strong style="font-size:14px">Yes — all selected SAP OData APIs are activated in SAP and assigned to OAuth scopes</strong>
          <div class="field-hint" style="margin-top:2px">
            Checked = <strong>Live Deployment Mode</strong> (generates live Cloud Run &amp; Gemini Enterprise scripts).
            Unchecked = <strong>Offline Dry-Run Mode</strong> (scaffolds &amp; runs local governance tests without live SAP).
          </div>
        </div>
      </label>

      <div class="api-table-wrap">
        <table class="api-table">
          <thead>
            <tr><th>Enabled</th><th>SAP OData Service</th><th>OAuth Scope</th><th>SoD CRUD Matrix</th><th>Basis Status</th></tr>
          </thead>
          <tbody>${apiCheckRows}</tbody>
        </table>
      </div>
    </section>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">shield_lock</span>Agent Autonomy &amp; Blast-Radius Policy (AUTONOMY_MODE)</div>
      </div>
      <div class="grid-3">${autonomyCards}</div>
      ${
        isCrud
          ? `<div class="grid-2" style="padding-top:6px">
               ${
                 state.autonomy.mode === 'autonomous_crud'
                   ? `<div class="field">
                        <label>Autonomous Policy Threshold (AUTONOMOUS_MAX_AMOUNT)</label>
                        <input type="number" id="input-max-amount" min="0" step="100" value="${esc(state.autonomy.autonomous_max_amount)}">
                        <span class="field-hint">Writes above this monetary amount escalate to HTTP 409 HITL confirmation.</span>
                      </div>`
                   : '<div></div>'
               }
               <div class="field">
                 <label>Optional HITL Signing Secret (Google Secret Manager Name)</label>
                 <input type="text" id="input-hitl-gsm" class="mono" placeholder="e.g. sap-hitl-hmac-secret (leave blank for single-instance ephemeral key)" value="${esc(state.autonomy.hitl_signing_secret_gsm_name)}">
                 <span class="field-hint">Recommended when Cloud Run scales to >1 instance in hitl_crud or autonomous_crud mode.</span>
               </div>
             </div>`
          : ''
      }
    </section>

    <div class="stage-footer">
      <button type="button" class="btn btn-outlined" data-prev-step="1"><span class="material-symbols-outlined">arrow_back</span>Back</button>
      <button type="button" class="btn btn-primary" data-next-step="3">Next: Select Integration Option <span class="material-symbols-outlined">arrow_forward</span></button>
    </div>
  `;
}

function renderStep3() {
  const opt = getCurrentIntegration();
  const optionsHtml = INTEGRATION_OPTIONS.map(
    (o) => `<option value="${o.id}" ${o.id === state.integrationOption ? 'selected' : ''}>${esc(o.label)}</option>`
  ).join('');

  const flowHtml = opt.flow
    .map(
      (node, i) =>
        `<span class="flow-node">${esc(node)}</span>${
          i < opt.flow.length - 1 ? '<span class="material-symbols-outlined flow-arrow">arrow_forward</span>' : ''
        }`
    )
    .join('');

  const cardsHtml = INTEGRATION_OPTIONS.map(
    (o) => `
      <button type="button" class="choice-card ${o.id === state.integrationOption ? 'selected' : ''}" data-select-integration="${o.id}">
        <div class="choice-card-top">
          <span class="choice-card-title">${esc(o.shortLabel)}</span>
          <span class="material-symbols-outlined" style="color:var(--md-sys-color-primary)">${esc(o.icon)}</span>
        </div>
        <span class="pill-tag blue" style="width:fit-content">${esc(o.badge)}</span>
        <div class="choice-card-desc">${esc(o.summary)}</div>
      </button>`
  ).join('');

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 3 of 5 · Integration Architecture Selection</div>
        <h2 class="hero-title">Choose Your SAP ↔ Gemini Enterprise Integration Option</h2>
        <p class="hero-desc">Select how Gemini Enterprise authenticates and reaches SAP. Step 4 dynamically displays only the exact endpoints and OAuth parameters required for your chosen path.</p>
      </div>
    </div>

    <section class="m3-card">
      <div class="grid-2" style="align-items:end">
        <div class="field">
          <label for="select-integration-option">Integration Option<span class="req-star">*</span></label>
          <select id="select-integration-option">${optionsHtml}</select>
        </div>
        <div class="field">
          <label for="select-frontdoor-pattern">Gemini Enterprise Front-Door Pattern</label>
          <select id="select-frontdoor-pattern" ${opt.id === 'joule_a2a' ? 'disabled' : ''}>
            ${
              opt.id === 'joule_a2a'
                ? '<option value="joule_a2a" selected>Pattern C: Federated SAP Joule Agent (Open A2A)</option>'
                : `<option value="adk_agent_engine" ${
                    state.frontdoorPattern === 'adk_agent_engine' ? 'selected' : ''
                  }>Pattern B: ADK Agent Engine Specialist (Recommended — Private IAM + Memory Bank)</option>
                   <option value="direct_custom_mcp" ${
                     state.frontdoorPattern === 'direct_custom_mcp' ? 'selected' : ''
                   }>Pattern A: Direct Custom MCP Connector</option>`
            }
          </select>
        </div>
      </div>

      <div>
        <div class="field-hint" style="margin-bottom:8px;font-weight:600">End-to-End Principal Propagation &amp; Runtime Flow:</div>
        <div class="arch-flow-strip">${flowHtml}</div>
      </div>

      <div class="grid-2">${cardsHtml}</div>
    </section>

    <div class="stage-footer">
      <button type="button" class="btn btn-outlined" data-prev-step="2"><span class="material-symbols-outlined">arrow_back</span>Back</button>
      <button type="button" class="btn btn-primary" data-next-step="4">Next: Configure Endpoints &amp; Parameters <span class="material-symbols-outlined">arrow_forward</span></button>
    </div>
  `;
}

function renderStep4() {
  const opt = getCurrentIntegration();
  const params = buildInstallParams();
  const warnings = detectSecurityWarnings(params);
  const scopesText = state.auth.oauth_scopes_override || getComputedScopes().join(', ');

  let sapAuthFields = '';
  if (opt.id === 'nobtp') {
    sapAuthFields = `
      <div class="grid-2">
        <div class="field">
          <label>SAP Base URL (ICM HTTPS)<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.sap_base_url" value="${esc(state.auth.sap_base_url)}" placeholder="https://10.x.x.x:44300">
          <span class="field-hint">Private SAP ICM endpoint reached over Direct VPC Egress / Interconnect.</span>
        </div>
        <div class="field">
          <label>SAP Client<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.sap_client" value="${esc(state.auth.sap_client)}" placeholder="100">
        </div>
        <div class="field">
          <label>SAP Virtual Host / Cert CN (SAP_VHOST)</label>
          <input type="text" class="mono" data-bind="auth.sap_vhost" value="${esc(state.auth.sap_vhost)}" placeholder="Optional TLS SNI hostname from /nSTRUST">
        </div>
        <div class="field">
          <label>Exported SAP ICM Certificate File</label>
          <input type="text" class="mono" data-bind="auth.sap_ca_cert_file" value="${esc(state.auth.sap_ca_cert_file)}" placeholder="sap_icm_cert.pem">
        </div>
        <div class="field">
          <label>Startup $metadata User (/nSU01)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.sap_metadata_user" value="${esc(state.auth.sap_metadata_user)}" placeholder="SAP_META_RO">
          <span class="field-hint">Schema-only user isolated to container startup; never used for user queries.</span>
        </div>
        <div class="field">
          <label>Startup $metadata Password (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.sap_metadata_password_gsm_secret" value="${esc(state.auth.sap_metadata_password_gsm_secret)}" placeholder="sap-metadata-password">
        </div>
        <div class="field">
          <label>SAP SOAUTH2 Client ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_id" value="${esc(state.auth.oauth_client_id)}">
        </div>
        <div class="field">
          <label>SOAUTH2 Client Secret (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_secret_gsm_name" value="${esc(state.auth.oauth_client_secret_gsm_name)}">
        </div>
        <div class="field">
          <label>SOAUTH2 Authorize Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_authorize_url" value="${esc(state.auth.oauth_authorize_url)}">
        </div>
        <div class="field">
          <label>SOAUTH2 Token Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_token_url" value="${esc(state.auth.oauth_token_url)}">
        </div>
      </div>`;
  } else if (opt.id === 'btp_pp') {
    sapAuthFields = `
      <div class="grid-2">
        <div class="field">
          <label>SAP Virtual Host URL (via Cloud Connector)<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.sap_base_url" value="${esc(state.auth.sap_base_url)}" placeholder="https://s4hana.virtual:44300">
        </div>
        <div class="field">
          <label>SAP Client<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.sap_client" value="${esc(state.auth.sap_client)}">
        </div>
        <div class="field">
          <label>BTP XSUAA Client ID (User Login)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_id" value="${esc(state.auth.oauth_client_id)}">
        </div>
        <div class="field">
          <label>XSUAA Client Secret (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_secret_gsm_name" value="${esc(state.auth.oauth_client_secret_gsm_name)}">
        </div>
        <div class="field">
          <label>XSUAA Authorize URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_authorize_url" value="${esc(state.auth.oauth_authorize_url)}">
        </div>
        <div class="field">
          <label>XSUAA Token URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_token_url" value="${esc(state.auth.oauth_token_url)}">
        </div>
        <div class="field">
          <label>BTP Destination Name (OAuth2SAMLBearerAssertion)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.btp_destination_name" value="${esc(state.auth.btp_destination_name)}">
        </div>
        <div class="field">
          <label>BTP Destination Service API URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.btp_dest_api_url" value="${esc(state.auth.btp_dest_api_url)}">
        </div>
        <div class="field">
          <label>BTP Destination Token URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.btp_dest_token_url" value="${esc(state.auth.btp_dest_token_url)}">
        </div>
        <div class="field">
          <label>BTP Destination Client ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.btp_dest_client_id" value="${esc(state.auth.btp_dest_client_id)}">
        </div>
        <div class="field">
          <label>BTP Destination Secret (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.btp_dest_client_secret_gsm_name" value="${esc(state.auth.btp_dest_client_secret_gsm_name)}">
        </div>
        <div class="field">
          <label>Startup $metadata Password (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.sap_metadata_password_gsm_secret" value="${esc(state.auth.sap_metadata_password_gsm_secret)}">
        </div>
      </div>`;
  } else if (opt.id === 'sap_mcp_btp') {
    sapAuthFields = `
      <div class="field">
        <label>Managed SAP BTP MCP Server URL(s) (Comma-Separated)<span class="req-star">*</span></label>
        <input type="text" class="mono" data-bind="auth.btp_mcp_server_urls" value="${esc(state.auth.btp_mcp_server_urls)}" placeholder="https://sap-mcp.cfapps.us10.hana.ondemand.com/mcp/sales,https://.../mcp/stock">
        <span class="field-hint">ADK skips Cloud Run IAM (SAP_MCP_SKIP_CLOUD_RUN_IAM=true) and sends delegated XSUAA/IAS Bearer tokens directly to SAP BTP.</span>
      </div>
      <div class="grid-2">
        <div class="field">
          <label>BTP XSUAA / SAP IAS Client ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_id" value="${esc(state.auth.oauth_client_id)}">
        </div>
        <div class="field">
          <label>OAuth Client Secret (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_secret_gsm_name" value="${esc(state.auth.oauth_client_secret_gsm_name)}">
        </div>
        <div class="field">
          <label>XSUAA / IAS Authorize Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_authorize_url" value="${esc(state.auth.oauth_authorize_url)}">
        </div>
        <div class="field">
          <label>XSUAA / IAS Token Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_token_url" value="${esc(state.auth.oauth_token_url)}">
        </div>
      </div>`;
  } else {
    sapAuthFields = `
      <div class="field">
        <label>SAP Joule Open A2A Agent Card URL (/.well-known/agent.json)<span class="req-star">*</span></label>
        <input type="url" class="mono" data-bind="auth.joule_agent_card_url" value="${esc(state.auth.joule_agent_card_url)}">
        <span class="field-hint">Validated live by register_ge_frontdoor.py before registering a2aAgentDefinition in Gemini Enterprise.</span>
      </div>
      <div class="grid-2">
        <div class="field">
          <label>SAP IAS / XSUAA Client ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_id" value="${esc(state.auth.oauth_client_id)}">
        </div>
        <div class="field">
          <label>OAuth Client Secret (GSM Secret Name)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_secret_gsm_name" value="${esc(state.auth.oauth_client_secret_gsm_name)}">
        </div>
        <div class="field">
          <label>IAS / XSUAA Authorize Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_authorize_url" value="${esc(state.auth.oauth_authorize_url)}">
        </div>
        <div class="field">
          <label>IAS / XSUAA Token Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_token_url" value="${esc(state.auth.oauth_token_url)}">
        </div>
      </div>`;
  }

  const gsmHelperCmd = `printf '%s' '<YOUR_SECRET>' | gcloud secrets create ${state.auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret'} --data-file=- --project=${state.gcp.project_id || '<PROJECT_ID>'}`;

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 4 of 5 · Dynamic Parameters (${esc(opt.shortLabel)})</div>
        <h2 class="hero-title">Configure Endpoints, OAuth Secret Names &amp; Google Cloud Targets</h2>
        <p class="hero-desc">Only parameters required for <strong>${esc(opt.label)}</strong> are shown below. Never enter plaintext passwords—provide Google Secret Manager secret names only.</p>
      </div>
    </div>

    ${
      warnings.length
        ? `<div class="info-banner error">
             <span class="material-symbols-outlined">gpp_bad</span>
             <div><strong>Security Guardrail Triggered:</strong><br>${warnings.map(esc).join('<br>')}</div>
           </div>`
        : ''
    }

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">vpn_key</span>SAP Endpoints &amp; OAuth 2.0 Authentication (${esc(opt.shortLabel)})</div>
        <span class="pill-tag green">Zero Plaintext Secrets</span>
      </div>

      <div class="copy-cmd-strip">
        <code>Allowlist Redirect URI in SAP / BTP / IAS: ${REDIRECT_URI}</code>
        <button type="button" class="btn btn-tonal btn-sm" id="btn-copy-redirect">Copy URI</button>
      </div>

      ${sapAuthFields}

      <div class="grid-2" style="padding-top:4px">
        <div class="field">
          <label>OAuth Scopes (Comma-Separated)</label>
          <input type="text" class="mono" data-bind="auth.oauth_scopes_override" value="${esc(scopesText)}" placeholder="${opt.id === 'nobtp' ? 'Auto-derived from Step 1 ZAPI_* scopes' : 'Optional custom XSUAA/IAS scopes'}">
        </div>
        <div class="field">
          <label>Discovery Engine OAuth Protocol Flags</label>
          <div style="display:flex;gap:16px;padding-top:8px;flex-wrap:wrap">
            <label style="display:inline-flex;align-items:center;gap:6px;font-weight:500;cursor:pointer">
              <input type="checkbox" data-bind-bool="auth.oauth_basic_auth_enabled" ${state.auth.oauth_basic_auth_enabled ? 'checked' : ''}>
              basicAuthenticationEnabled (Required by SAP)
            </label>
            <label style="display:inline-flex;align-items:center;gap:6px;font-weight:500;cursor:pointer">
              <input type="checkbox" data-bind-bool="auth.oauth_pkce_enabled" ${state.auth.oauth_pkce_enabled ? 'checked' : ''}>
              pkceVerificationEnabled (S256)
            </label>
          </div>
        </div>
      </div>

      <div class="copy-cmd-strip">
        <code>${esc(gsmHelperCmd)}</code>
        <button type="button" class="btn btn-tonal btn-sm" id="btn-copy-gsm-cmd">Copy gcloud</button>
      </div>
    </section>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">cloud</span>Google Cloud &amp; Gemini Enterprise Parameters</div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label>GCP Project ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.project_id" value="${esc(state.gcp.project_id)}">
        </div>
        <div class="field">
          <label>GCP Region<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.region" value="${esc(state.gcp.region)}">
        </div>
        <div class="field">
          <label>Gemini Enterprise Location</label>
          <select data-bind="gcp.ge_location">
            <option value="global" ${state.gcp.ge_location === 'global' ? 'selected' : ''}>global (discoveryengine.googleapis.com)</option>
            <option value="us" ${state.gcp.ge_location === 'us' ? 'selected' : ''}>us (us-discoveryengine.googleapis.com)</option>
            <option value="eu" ${state.gcp.ge_location === 'eu' ? 'selected' : ''}>eu (eu-discoveryengine.googleapis.com)</option>
          </select>
        </div>
        <div class="field">
          <label>Gemini Enterprise Engine (App) ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.gemini_enterprise_engine_id" value="${esc(state.gcp.gemini_enterprise_engine_id)}">
        </div>
        <div class="field">
          <label>Discovery Engine Authorization ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.ge_authorization_id" value="${esc(state.gcp.ge_authorization_id)}">
        </div>
        <div class="field">
          <label>Agent Display Name</label>
          <input type="text" data-bind="gcp.agent_display_name" value="${esc(state.gcp.agent_display_name)}">
        </div>
      </div>

      ${
        opt.usesCloudRun
          ? `<div style="border-top:1px solid var(--md-sys-color-outline-variant);padding-top:14px">
               <div class="field-hint" style="font-weight:700;margin-bottom:10px">Private Cloud Run BYO-MCP &amp; BigQuery Metering (Options 1 &amp; 2)</div>
               <div class="grid-3">
                 <div class="field">
                   <label>Cloud Run Service Name</label>
                   <input type="text" class="mono" data-bind="gcp.cloud_run_service" value="${esc(state.gcp.cloud_run_service)}">
                 </div>
                 ${
                   opt.id === 'nobtp'
                     ? `<div class="field">
                          <label>Direct VPC Network<span class="req-star">*</span></label>
                          <input type="text" class="mono" data-bind="gcp.vpc_network" value="${esc(state.gcp.vpc_network)}">
                        </div>
                        <div class="field">
                          <label>VPC Subnet (Optional)</label>
                          <input type="text" class="mono" data-bind="gcp.vpc_subnet" value="${esc(state.gcp.vpc_subnet)}" placeholder="Optional if non-default subnet">
                        </div>`
                     : ''
                 }
                 <div class="field">
                   <label>BigQuery Metering Dataset</label>
                   <input type="text" class="mono" data-bind="metering.bq_dataset" value="${esc(state.metering.bq_dataset)}">
                 </div>
                 <div class="field">
                   <label>Cloud Logging Sink Name</label>
                   <input type="text" class="mono" data-bind="metering.sink_name" value="${esc(state.metering.sink_name)}">
                 </div>
                 <div class="field">
                   <label>BigQuery Location</label>
                   <input type="text" class="mono" data-bind="metering.bq_location" value="${esc(state.metering.bq_location)}">
                 </div>
               </div>
             </div>`
          : ''
      }

      ${
        opt.usesAdk && state.frontdoorPattern === 'adk_agent_engine'
          ? `<div style="border-top:1px solid var(--md-sys-color-outline-variant);padding-top:14px">
               <div class="field-hint" style="font-weight:700;margin-bottom:10px">Vertex AI Agent Engine (ADK Specialist)</div>
               <div class="grid-3">
                 <div class="field">
                   <label>GCS Staging Bucket<span class="req-star">*</span></label>
                   <input type="text" class="mono" data-bind="gcp.staging_bucket" value="${esc(state.gcp.staging_bucket)}">
                 </div>
                 <div class="field">
                   <label>Agent Engine Service Account<span class="req-star">*</span></label>
                   <input type="text" class="mono" data-bind="gcp.agent_engine_sa" value="${esc(state.gcp.agent_engine_sa)}">
                 </div>
                 <div class="field">
                   <label>Gemini Model &amp; Endpoint</label>
                   <input type="text" class="mono" data-bind="gcp.agent_model" value="${esc(state.gcp.agent_model)}">
                 </div>
               </div>
             </div>`
          : ''
      }
    </section>

    <div class="stage-footer">
      <button type="button" class="btn btn-outlined" data-prev-step="3"><span class="material-symbols-outlined">arrow_back</span>Back</button>
      <button type="button" class="btn btn-primary" data-next-step="5" ${warnings.length ? 'disabled' : ''}>
        Next: Review, Scaffold &amp; Validate <span class="material-symbols-outlined">arrow_forward</span>
      </button>
    </div>
  `;
}

function renderStep5() {
  const params = buildInstallParams();
  const fdCfg = buildFrontdoorPreview(params);
  const handoffMd = buildBasisHandoffPreview(params);
  const agyPrompt = buildAntigravityPrompt(params);
  const opt = getCurrentIntegration();
  const warnings = detectSecurityWarnings(params);

  const tabContent = {
    install_params: JSON.stringify(params, null, 2),
    frontdoor_config: JSON.stringify(fdCfg, null, 2),
    basis_handoff: handoffMd,
    agy_prompt: agyPrompt
  }[state.activePreviewTab];

  let validationHtml = '';
  if (state.lastRunResult) {
    if (state.lastRunResult.error) {
      validationHtml = `<div class="info-banner error"><span class="material-symbols-outlined">error</span><div>${esc(state.lastRunResult.error)}</div></div>`;
    } else {
      const sc = state.lastRunResult.scaffold;
      const val = state.lastRunResult.validation;
      const cards = (val?.checks || [])
        .map(
          (c) => `
          <div class="val-card ${c.passed ? 'pass' : 'fail'}">
            <div class="val-head">
              <span>${esc(c.name)}</span>
              <span class="pill-tag ${c.passed ? 'green' : 'amber'}">${c.passed ? 'PASS' : 'FAIL'}</span>
            </div>
            <div class="val-detail">${esc(c.detail)}</div>
          </div>`
        )
        .join('');

      validationHtml = `
        <div class="info-banner ${val?.overall_pass ? 'green' : 'error'}">
          <span class="material-symbols-outlined">${val?.overall_pass ? 'verified' : 'warning'}</span>
          <div>
            <strong>${val?.overall_pass ? 'Scaffold & Local Validation Passed!' : 'Validation Detected Issues'}</strong><br>
            Generated <code>${esc(sc?.target_dir_rel || '')}/</code> (${(sc?.generated_files || []).length} files including <code>deploy_commands.sh</code>, <code>frontdoor_config.json</code>, and <code>VALIDATION_REPORT.md</code>).
          </div>
        </div>
        <div class="val-list">${cards}</div>`;
    }
  }

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 5 of 5 · Parameter-Driven Package &amp; Local Validation</div>
        <h2 class="hero-title">Review Configuration, Scaffold Sandbox &amp; Launch</h2>
        <p class="hero-desc">Everything below is generated purely from your parameters with zero hardcoded values. Click <strong>Scaffold &amp; Validate Locally</strong> to write the sandbox folder and verify all guardrails before running any billable cloud command.</p>
      </div>
    </div>

    <section class="m3-card">
      <div class="grid-3">
        <div class="choice-card" style="cursor:default">
          <span class="pill-tag blue" style="width:fit-content">Integration Path</span>
          <div class="choice-card-title">${esc(opt.shortLabel)}</div>
          <div class="choice-card-desc">Front Door: <code>${esc(fdCfg.frontdoor_pattern)}</code></div>
        </div>
        <div class="choice-card" style="cursor:default">
          <span class="pill-tag ${params.all_apis_enabled ? 'green' : 'amber'}" style="width:fit-content">${
    params.all_apis_enabled ? 'APIs Confirmed Enabled' : 'Basis Pending · Dry-Run'
  }</span>
          <div class="choice-card-title">${params.apis.length} SAP OData Service(s)</div>
          <div class="choice-card-desc">${esc(params.use_case.name)}</div>
        </div>
        <div class="choice-card" style="cursor:default">
          <span class="pill-tag purple" style="width:fit-content">Autonomy &amp; Governance</span>
          <div class="choice-card-title"><code>${esc(params.autonomy.mode)}</code></div>
          <div class="choice-card-desc">Project: <code>${esc(params.gcp.project_id)}</code> (${esc(params.gcp.region)})</div>
        </div>
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
        <button type="button" id="btn-scaffold-validate" class="btn btn-primary" ${
          state.isRunningAction || warnings.length || !serverCapabilities.available || serverCapabilities.readonly_hosting
            ? 'disabled'
            : ''
        }>
          <span class="material-symbols-outlined">play_circle</span>
          <span>${state.isRunningAction ? 'Scaffolding & Running Local Tests...' : 'Scaffold & Validate Locally'}</span>
        </button>
        <button type="button" id="btn-dl-params" class="btn btn-tonal">
          <span class="material-symbols-outlined">download</span>install_params.json
        </button>
        <button type="button" id="btn-dl-handoff" class="btn btn-outlined">
          <span class="material-symbols-outlined">description</span>SAP_BASIS_HANDOFF.md
        </button>
        <button type="button" id="btn-copy-agy-prompt" class="btn btn-outlined">
          <span class="material-symbols-outlined">content_copy</span>Copy Antigravity Prompt
        </button>
      </div>

      ${
        !serverCapabilities.available || serverCapabilities.readonly_hosting
          ? `<div class="info-banner blue">
               <span class="material-symbols-outlined">info</span>
               <div>Running in hosted/static download mode. Download <code>install_params.json</code> into your cloned <code>ge-sap-skills</code> repo and run <code>python3 setup-wizard/apply_install_params.py --params install_params.json</code> or paste the Antigravity prompt!</div>
             </div>`
          : ''
      }

      ${validationHtml}
    </section>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">code</span>Generated Artifacts Preview</div>
        <button type="button" id="btn-copy-active-tab" class="btn btn-outlined btn-sm">
          <span class="material-symbols-outlined" style="font-size:15px">content_copy</span>Copy Current Tab
        </button>
      </div>
      <div class="preview-tabs">
        <button type="button" class="preview-tab ${state.activePreviewTab === 'install_params' ? 'active' : ''}" data-preview-tab="install_params">install_params.json</button>
        <button type="button" class="preview-tab ${state.activePreviewTab === 'frontdoor_config' ? 'active' : ''}" data-preview-tab="frontdoor_config">frontdoor_config.json</button>
        <button type="button" class="preview-tab ${state.activePreviewTab === 'basis_handoff' ? 'active' : ''}" data-preview-tab="basis_handoff">SAP_BASIS_HANDOFF.md</button>
        <button type="button" class="preview-tab ${state.activePreviewTab === 'agy_prompt' ? 'active' : ''}" data-preview-tab="agy_prompt">Antigravity Prompt</button>
      </div>
      <pre class="code-preview" id="code-preview-box">${esc(tabContent)}</pre>
    </section>

    <div class="stage-footer">
      <button type="button" class="btn btn-outlined" data-prev-step="4"><span class="material-symbols-outlined">arrow_back</span>Back to Parameters</button>
      <span class="field-hint">Live cloud commands stay inside <code>deploy_commands.sh</code> until you explicitly run them.</span>
    </div>
  `;
}

function attachStageEvents() {
  const stage = document.getElementById('wizard-stage');

  stage.querySelectorAll('[data-next-step]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.step = Number(btn.dataset.nextStep);
      render();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  });
  stage.querySelectorAll('[data-prev-step]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.step = Number(btn.dataset.prevStep);
      render();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  });

  // Step 1 events
  stage.querySelectorAll('[data-edition]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.sapEdition = btn.dataset.edition;
      render();
    });
  });

  stage.querySelectorAll('[data-select-uc]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const uc = INDUSTRY_USE_CASES.find((u) => u.id === btn.dataset.selectUc);
      if (!uc) return;
      state.useCaseId = uc.id;
      state.customUseCaseName = uc.name;
      state.customIndustry = uc.industry;
      state.apis = cloneUseCaseApis(uc);
      state.allApisEnabled = false;
      const slug = uc.id.replace(/_/g, '-');
      state.gcp.cloud_run_service = `sap-${slug.slice(0, 32)}-mcp`;
      state.gcp.agent_display_name = `SAP ${uc.name.split('&')[0].trim()} Specialist`;
      state.auth.oauth_scopes_override = '';
      state.lastRunResult = null;
      render();
    });
  });

  const customName = document.getElementById('input-custom-uc-name');
  if (customName) customName.addEventListener('input', (e) => { state.customUseCaseName = e.target.value; });
  const customInd = document.getElementById('input-custom-uc-industry');
  if (customInd) customInd.addEventListener('input', (e) => { state.customIndustry = e.target.value; });

  stage.querySelectorAll('[data-toggle-api]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      state.apis[Number(chk.dataset.toggleApi)].selected = e.target.checked;
      state.allApisEnabled = getSelectedApis().length > 0 && getSelectedApis().every((a) => a.enabled_in_sap);
      render();
    });
  });

  stage.querySelectorAll('[data-remove-api]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.apis.splice(Number(btn.dataset.removeApi), 1);
      render();
    });
  });

  const btnAddApi = document.getElementById('btn-add-custom-api');
  if (btnAddApi) {
    btnAddApi.addEventListener('click', () => {
      const name = document.getElementById('new-api-name').value.trim();
      let path = document.getElementById('new-api-path').value.trim();
      const scope = document.getElementById('new-api-scope').value.trim();
      if (!name) return showToast('Enter a technical SAP service name first');
      if (!path) path = `/sap/opu/odata/sap/${name}/`;
      const slug = name.toLowerCase().replace(/^z?api_/, '').replace(/_srv.*$/, '').replace(/[^a-z0-9_]/g, '_') || 'custom_api';
      state.apis.push({
        slug,
        service_name: name,
        odata_path: path,
        oauth_scope: scope || `Z${name}_0001`,
        pfcg_objects: 'S_SERVICE, S_SCOPE',
        entities: 'Custom OData Service',
        selected: true,
        enabled_in_sap: false,
        verbs: ['read'],
        isCustom: true
      });
      state.allApisEnabled = false;
      showToast(`Added ${name}`);
      render();
    });
  }

  ['btn-download-handoff-step1', 'btn-download-handoff-step2', 'btn-dl-handoff'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('click', () => {
        downloadFile('SAP_BASIS_HANDOFF.md', buildBasisHandoffPreview(buildInstallParams()), 'text/markdown;charset=utf-8');
      });
    }
  });

  // Step 2 events
  const masterChk = document.getElementById('chk-all-apis-enabled');
  if (masterChk) {
    masterChk.addEventListener('change', (e) => {
      state.allApisEnabled = e.target.checked;
      state.apis.forEach((a) => {
        if (a.selected) a.enabled_in_sap = e.target.checked;
      });
      render();
    });
  }

  stage.querySelectorAll('[data-toggle-enabled]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      state.apis[Number(chk.dataset.toggleEnabled)].enabled_in_sap = e.target.checked;
      state.allApisEnabled = getSelectedApis().length > 0 && getSelectedApis().every((a) => a.enabled_in_sap);
      render();
    });
  });

  stage.querySelectorAll('[data-select-autonomy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.autonomy.mode = btn.dataset.selectAutonomy;
      render();
    });
  });

  stage.querySelectorAll('[data-toggle-verb]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [idxStr, verb] = btn.dataset.toggleVerb.split(':');
      const api = state.apis[Number(idxStr)];
      if (!api || verb === 'read') return;
      if (api.verbs.includes(verb)) {
        api.verbs = api.verbs.filter((v) => v !== verb);
      } else {
        api.verbs.push(verb);
      }
      render();
    });
  });

  const maxAmt = document.getElementById('input-max-amount');
  if (maxAmt) maxAmt.addEventListener('input', (e) => { state.autonomy.autonomous_max_amount = Number(e.target.value || 0); });
  const hitlGsm = document.getElementById('input-hitl-gsm');
  if (hitlGsm) hitlGsm.addEventListener('input', (e) => { state.autonomy.hitl_signing_secret_gsm_name = e.target.value.trim(); });

  // Step 3 events
  function setIntegrationOption(newOptId) {
    state.integrationOption = newOptId;
    const opt = getCurrentIntegration();
    state.frontdoorPattern = opt.defaultPattern;
    if (newOptId === 'nobtp' && state.auth.oauth_authorize_url.includes('hana.ondemand.com')) {
      state.auth.oauth_authorize_url = 'https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/authorize';
      state.auth.oauth_token_url = 'https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/token';
    } else if (newOptId !== 'nobtp' && state.auth.oauth_authorize_url.includes('/sap/bc/sec/oauth2/')) {
      state.auth.oauth_authorize_url = 'https://subdomain.authentication.us10.hana.ondemand.com/oauth/authorize';
      state.auth.oauth_token_url = 'https://subdomain.authentication.us10.hana.ondemand.com/oauth/token';
    }
    state.lastRunResult = null;
    render();
  }

  const selOpt = document.getElementById('select-integration-option');
  if (selOpt) selOpt.addEventListener('change', (e) => setIntegrationOption(e.target.value));
  stage.querySelectorAll('[data-select-integration]').forEach((btn) => {
    btn.addEventListener('click', () => setIntegrationOption(btn.dataset.selectIntegration));
  });

  const selPat = document.getElementById('select-frontdoor-pattern');
  if (selPat) selPat.addEventListener('change', (e) => { state.frontdoorPattern = e.target.value; render(); });

  // Step 4 bindings
  stage.querySelectorAll('[data-bind]').forEach((input) => {
    const evt = input.tagName === 'SELECT' ? 'change' : 'input';
    input.addEventListener(evt, (e) => {
      const [section, key] = input.dataset.bind.split('.');
      state[section][key] = e.target.value.trim();
      if (section === 'gcp' && key === 'project_id' && state.gcp.project_id) {
        if (state.gcp.staging_bucket.includes('your-customer-gcp-project')) {
          state.gcp.staging_bucket = `gs://${state.gcp.project_id}-adk-staging`;
        }
        if (state.gcp.agent_engine_sa.includes('your-customer-gcp-project')) {
          state.gcp.agent_engine_sa = `agent-engine-sa@${state.gcp.project_id}.iam.gserviceaccount.com`;
        }
      }
      updateTopBarAndRail();
    });
    if (input.tagName !== 'SELECT') {
      input.addEventListener('blur', () => render());
    }
  });

  stage.querySelectorAll('[data-bind-bool]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const [section, key] = chk.dataset.bindBool.split('.');
      state[section][key] = e.target.checked;
    });
  });

  const btnCopyRedirect = document.getElementById('btn-copy-redirect');
  if (btnCopyRedirect) btnCopyRedirect.addEventListener('click', () => copyText(REDIRECT_URI, 'Copied Redirect URI'));
  const btnCopyGsm = document.getElementById('btn-copy-gsm-cmd');
  if (btnCopyGsm) {
    btnCopyGsm.addEventListener('click', () => {
      const cmd = `printf '%s' '<YOUR_SECRET>' | gcloud secrets create ${state.auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret'} --data-file=- --project=${state.gcp.project_id || '<PROJECT_ID>'}`;
      copyText(cmd, 'Copied Secret Manager command');
    });
  }

  // Step 5 events
  stage.querySelectorAll('[data-preview-tab]').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.activePreviewTab = tab.dataset.previewTab;
      render();
    });
  });

  const btnCopyTab = document.getElementById('btn-copy-active-tab');
  if (btnCopyTab) {
    btnCopyTab.addEventListener('click', () => {
      copyText(document.getElementById('code-preview-box').textContent, 'Copied artifact preview');
    });
  }

  const btnDlParams = document.getElementById('btn-dl-params');
  if (btnDlParams) {
    btnDlParams.addEventListener('click', () => {
      downloadFile('install_params.json', JSON.stringify(buildInstallParams(), null, 2) + '\n', 'application/json');
    });
  }

  const btnCopyAgy = document.getElementById('btn-copy-agy-prompt');
  if (btnCopyAgy) {
    btnCopyAgy.addEventListener('click', () => copyText(buildAntigravityPrompt(buildInstallParams()), 'Copied Antigravity launch prompt'));
  }

  const btnScaffold = document.getElementById('btn-scaffold-validate');
  if (btnScaffold) {
    btnScaffold.addEventListener('click', async () => {
      state.isRunningAction = true;
      state.lastRunResult = null;
      render();
      try {
        const resp = await fetch('/api/scaffold-and-validate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildInstallParams())
        });
        const data = await resp.json();
        if (!resp.ok && !data.validation) {
          state.lastRunResult = { error: data.error || `HTTP ${resp.status}` };
        } else {
          state.lastRunResult = data;
          showToast(data.ok ? 'Scaffold & local validation passed!' : 'Validation finished with warnings');
        }
      } catch (err) {
        state.lastRunResult = { error: `Failed to reach local server: ${err.message}` };
      } finally {
        state.isRunningAction = false;
        render();
      }
    });
  }
}

function render() {
  updateTopBarAndRail();
  const stage = document.getElementById('wizard-stage');
  if (state.step === 1) stage.innerHTML = renderStep1();
  else if (state.step === 2) stage.innerHTML = renderStep2();
  else if (state.step === 3) stage.innerHTML = renderStep3();
  else if (state.step === 4) stage.innerHTML = renderStep4();
  else stage.innerHTML = renderStep5();
  attachStageEvents();
}

// Top-bar global controls
document.getElementById('btn-reset-wizard').addEventListener('click', () => {
  state = createInitialState();
  showToast('Reset setup wizard to defaults');
  render();
});

document.getElementById('import-params-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    if (parsed.use_case?.id) state.useCaseId = parsed.use_case.id;
    if (parsed.use_case?.name) state.customUseCaseName = parsed.use_case.name;
    if (parsed.use_case?.industry) state.customIndustry = parsed.use_case.industry;
    if (parsed.use_case?.sap_edition) state.sapEdition = parsed.use_case.sap_edition;
    if (Array.isArray(parsed.apis) && parsed.apis.length) state.apis = parsed.apis;
    state.allApisEnabled = Boolean(parsed.all_apis_enabled);
    if (parsed.autonomy) state.autonomy = { ...state.autonomy, ...parsed.autonomy };
    if (parsed.integration_option) state.integrationOption = parsed.integration_option;
    if (parsed.auth) state.auth = { ...state.auth, ...parsed.auth };
    if (parsed.gcp) {
      state.gcp = { ...state.gcp, ...parsed.gcp };
      if (parsed.gcp.frontdoor_pattern) state.frontdoorPattern = parsed.gcp.frontdoor_pattern;
    }
    if (parsed.metering) state.metering = { ...state.metering, ...parsed.metering };
    showToast(`Loaded ${file.name}`);
    render();
  } catch (err) {
    showToast(`Invalid JSON: ${err.message}`);
  } finally {
    e.target.value = '';
  }
});

async function bootstrap() {
  try {
    const resp = await fetch('/api/health');
    if (resp.ok) {
      const info = await resp.json();
      serverCapabilities = { available: true, readonly_hosting: Boolean(info.readonly_hosting) };
    }
  } catch {
    serverCapabilities = { available: false, readonly_hosting: true };
  }
  render();
}

bootstrap();
