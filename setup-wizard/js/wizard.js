import { AUTONOMY_MODES, INDUSTRY_USE_CASES, INTEGRATION_OPTIONS, STEP_DOCS, deriveSapOAuthScope } from './catalog_data.js';
import { buildStandaloneHtmlFile } from './doc_viewer.js';

const REDIRECT_URI = 'https://vertexaisearch.cloud.google.com/oauth-redirect';
const GSM_NAME_RE = /^[A-Za-z0-9_-]{1,255}$/;
const SECRET_LEAK_RE = new RegExp(
  '(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}|github_' + 'pat_|ghp_|AIza[0-9A-Za-z_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY)'
);
const DRAFT_STORAGE_KEY = 'ge_sap_setup_studio_draft_v1';
const REGISTRY_STORAGE_KEY = 'ge_sap_agent_registry_v1';

let serverCapabilities = { available: false, hosted_stateless: false, readonly_hosting: false, registry_mode: 'browser_local' };
let workspaceCerts = [];
let registryEntries = [];
let registryDrawerOpen = false;
let troubleshootingDrawerOpen = false;
let uploadedMetadataXmls = {};
let gcpDiscovery = {
  loaded: false,
  loading: false,
  authenticated: false,
  account: '',
  project_id: '',
  region: '',
  vpc_networks: [],
  secrets: [],
  buckets: [],
  service_accounts: [],
  ge_engines: []
};

function cloneUseCaseApis(uc) {
  return uc.apis.map((a) => ({
    ...a,
    selected: true,
    enabled_in_sap: false,
    verbs: [...(a.default_verbs || ['read'])]
  }));
}

let ephemeralByokKey = '';

const DISCOVERY_EXAMPLE_PROMPTS = [
  {
    label: 'AR Credit Holds & Overdue DSO',
    text: 'Triage customer credit blocks on sales orders, overdue AR invoices, customer billing disputes, and open credit memo requests across company codes.'
  },
  {
    label: 'Subcontracting PO Shortages',
    text: 'Identify contract manufacturer subcontracting purchase orders at risk from BOM component shortages and special stock O gaps across plants.'
  },
  {
    label: 'Inbound ASN & Cycle Counts',
    text: 'Track late supplier inbound deliveries (ASNs), receiving dock goods receipts, and physical inventory cycle count variances by plant.'
  }
];

const PRESET_GEMINI_MODELS = [
  { id: 'gemini-3-flash-preview', label: 'gemini-3-flash-preview (Default — Fast & Tool-Calling)' },
  { id: 'gemini-2.5-flash', label: 'gemini-2.5-flash (GA — High-Speed / Low-Cost)' },
  { id: 'gemini-2.5-pro', label: 'gemini-2.5-pro (GA — Complex Multi-Step Reasoning)' }
];

function createInitialState() {
  const defaultUc = INDUSTRY_USE_CASES[0];
  return {
    step: 1,
    activePreviewTab: 'install_params',
    agentModelCustom: false,
    editingScopeIdx: null,
    useCaseId: defaultUc.id,
    lastBlueprintId: defaultUc.id,
    customUseCaseName: defaultUc.name,
    customIndustry: defaultUc.industry,
    customProblemDesc: '',
    isDiscoveringApis: false,
    discoveryResult: null,
    discoveryError: '',
    importDiscoveryJsonText: '',
    sapEdition: 'SAP S/4HANA',
    apis: cloneUseCaseApis(defaultUc),
    allApisEnabled: false,
    autonomy: {
      mode: 'read_only',
      autonomous_max_amount: '',
      hitl_signing_secret_gsm_name: ''
    },
    integrationOption: 'nobtp',
    frontdoorPattern: 'adk_agent_engine',
    oauthEdgeQuickHost: '',
    btpQuickSubdomain: '',
    btpQuickRegion: '',
    certMeta: null,
    certError: '',
    uploadedCertPem: '',
    auth: {
      sap_base_url: '',
      sap_client: '',
      sap_vhost: '',
      use_public_ca: false,
      sap_ca_cert_file: '',
      sap_metadata_user: '',
      sap_metadata_password_gsm_secret: '',
      btp_metadata_destination_name: '',
      oauth_client_id: '',
      oauth_client_secret_gsm_name: '',
      oauth_client_secret_gsm_version: 'latest',
      oauth_authorize_url: '',
      oauth_token_url: '',
      oauth_basic_auth_enabled: true,
      oauth_pkce_enabled: true,
      oauth_scopes_override: '',
      btp_dest_token_url: '',
      btp_dest_api_url: '',
      btp_destination_name: '',
      btp_dest_client_id: '',
      btp_dest_client_secret_gsm_name: '',
      scc_location_id: '',
      btp_mcp_server_urls: '',
      joule_agent_card_url: '',
      connection_name: '',
      connection_location: '',
      ecc_bapi_actions: '',
      sap_snc_enabled: true
    },
    gcp: {
      environment: 'dev',
      project_id: '',
      region: '',
      ge_location: 'global',
      ge_collection: 'default_collection',
      ge_assistant_id: 'default_assistant',
      gemini_enterprise_engine_id: '',
      ge_authorization_id: '',
      cloud_run_service: '',
      cloud_run_max_instances: 5,
      vpc_network: '',
      vpc_subnet: '',
      max_concurrent_sap_calls: 10,
      odata_max_items: 50,
      model_armor_template: '',
      model_armor_scope: 'mutations',
      model_armor_fail_closed: false,
      enterprise_gateway: 'direct_cloud_run',
      apigee_base_url: '',
      apigee_proxy_basepath: '/sap-mcp',
      staging_bucket: '',
      agent_engine_sa: '',
      agent_model: '',
      agent_model_location: 'global',
      agent_display_name: '',
      sharing_scope: 'ALL_USERS',
      reasoning_engine_id: '',
      grounding_data_store_id: ''
    },
    cleanCoreStrict: false,
    enterpriseHardeningOpen: false,
    step5ChecklistOpen: false,
    step5ArtifactsOpen: false,
    metering: {
      bq_dataset: '',
      bq_location: '',
      sink_name: '',
      dashboard_display_name: '',
      provision_monitoring_dashboard: true,
      log_prompt_preview: false
    },
    recordDraft: {
      status: 'live',
      owner: '',
      reasoning_engine_id: '',
      notes: ''
    },
    lastRunResult: null,
    isRunningAction: false,
    isBuildingBundle: false,
    launchMode: 'full',
    checklist: {}
  };
}

let state = createInitialState();

function saveDraftToLocal() {
  try {
    const toSave = {
      ...state,
      lastRunResult: null,
      isRunningAction: false,
      isBuildingBundle: false,
      isDiscoveringApis: false,
      discoveryError: '',
      uploadedCertPem: ''
    };
    if (SECRET_LEAK_RE.test(JSON.stringify(toSave))) return;
    localStorage.setItem(DRAFT_STORAGE_KEY, JSON.stringify(toSave));
  } catch {
    // ignore storage quota / private mode
  }
}

function loadDraftFromLocal() {
  try {
    const raw = localStorage.getItem(DRAFT_STORAGE_KEY);
    if (!raw) return;
    const saved = JSON.parse(raw);
    const base = createInitialState();
    state = {
      ...base,
      ...saved,
      autonomy: { ...base.autonomy, ...(saved.autonomy || {}) },
      auth: { ...base.auth, ...(saved.auth || {}) },
      gcp: { ...base.gcp, ...(saved.gcp || {}) },
      metering: { ...base.metering, ...(saved.metering || {}) },
      recordDraft: { ...base.recordDraft, ...(saved.recordDraft || {}) },
      checklist: saved.checklist || {},
      lastRunResult: null,
      isRunningAction: false,
      isBuildingBundle: false,
      isDiscoveringApis: false,
      discoveryError: '',
      uploadedCertPem: ''
    };
    if (!INTEGRATION_OPTIONS.some((o) => o.id === state.integrationOption)) {
      state.integrationOption = 'nobtp';
    }
    state.frontdoorPattern = state.integrationOption === 'joule_a2a' ? 'joule_a2a' : 'adk_agent_engine';
  } catch {
    // ignore corrupt draft
  }
}

function loadRegistryLocal() {
  try {
    const raw = localStorage.getItem(REGISTRY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : (parsed.entries || []);
  } catch {
    return [];
  }
}

async function persistRegistry() {
  try {
    localStorage.setItem(REGISTRY_STORAGE_KEY, JSON.stringify(registryEntries));
  } catch {
    // ignore
  }
  if (serverCapabilities.available && serverCapabilities.registry_mode !== 'browser_local') {
    try {
      await fetch('/api/registry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entries: registryEntries })
      });
    } catch {
      // non-fatal; localStorage still holds the update
    }
  }
}

function getRegistryEntriesForUseCase(ucId) {
  return registryEntries.filter((e) => e.use_case_id === ucId);
}

function detectRegistryCollisions(params) {
  const proj = (params.gcp.project_id || '').trim().toLowerCase();
  const eng = (params.gcp.gemini_enterprise_engine_id || '').trim().toLowerCase();
  const crSvc = (params.gcp.cloud_run_service || '').trim().toLowerCase();
  const authId = (params.gcp.ge_authorization_id || '').trim().toLowerCase();
  const disp = (params.gcp.agent_display_name || '').trim().toLowerCase();
  const opt = params.integration_option;
  const hits = [];

  for (const entry of registryEntries) {
    if (proj && entry.project_id && entry.project_id.toLowerCase() !== proj) continue;
    const label = `${entry.agent_display_name || entry.use_case_name} (${entry.environment || 'dev'})`;
    if (crSvc && entry.cloud_run_service && entry.cloud_run_service.toLowerCase() === crSvc && (opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx')) {
      hits.push(`Cloud Run service "${params.gcp.cloud_run_service}" is already recorded by ${label}.`);
    }
    if (opt !== 'basic_sbx' && authId && entry.ge_authorization_id && entry.ge_authorization_id.toLowerCase() === authId) {
      hits.push(`Discovery Engine Authorization ID "${params.gcp.ge_authorization_id}" is already recorded by ${label}.`);
    }
    if (eng && disp && entry.gemini_enterprise_engine_id?.toLowerCase() === eng && entry.agent_display_name?.toLowerCase() === disp) {
      hits.push(`Agent Display Name "${params.gcp.agent_display_name}" already exists on App "${params.gcp.gemini_enterprise_engine_id}" (${label}).`);
    }
  }
  return hits;
}

function renderStepDoc(stepNum) {
  const doc = STEP_DOCS[stepNum];
  if (!doc) return '';
  const cols = doc.sections
    .map(
      (s) => `
      <div class="doc-col">
        <h4>${esc(s.heading)}</h4>
        <ul>${s.bullets.map((b) => `<li>${esc(b)}</li>`).join('')}</ul>
      </div>`
    )
    .join('');
  return `
    <details class="doc-drawer">
      <summary>
        <span class="doc-summary-left">
          <span class="material-symbols-outlined" style="font-size:18px">menu_book</span>
          <span>${esc(doc.title)}</span>
        </span>
        <span class="material-symbols-outlined doc-chevron">expand_more</span>
      </summary>
      <div class="doc-body">${cols}</div>
    </details>`;
}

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
  el._t = setTimeout(() => el.classList.remove('show'), 2800);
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

const DOC_PREVIEW_PREFIX = 'ge_sap_doc_preview_';

function openMarkdownInHtmlTab({ title, filename, badge, markdown }) {
  const payload = {
    title: title || 'SAP Handoff Document',
    filename: filename || 'SAP_BASIS_HANDOFF.md',
    badge: badge || 'Handoff Checklist',
    markdown: String(markdown || ''),
    generatedAt: new Date().toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
  };

  let targetUrl = '';
  let revokeAfterMs = 0;

  if (window.location.protocol !== 'file:') {
    try {
      const id = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
      const keys = Object.keys(localStorage)
        .filter((k) => k.startsWith(DOC_PREVIEW_PREFIX) && k !== `${DOC_PREVIEW_PREFIX}latest`)
        .sort();
      while (keys.length >= 6) {
        localStorage.removeItem(keys.shift());
      }
      const serialized = JSON.stringify(payload);
      localStorage.setItem(`${DOC_PREVIEW_PREFIX}${id}`, serialized);
      localStorage.setItem(`${DOC_PREVIEW_PREFIX}latest`, serialized);
      targetUrl = `./viewer.html?id=${encodeURIComponent(id)}`;
    } catch {
      targetUrl = '';
    }
  }

  if (!targetUrl) {
    const html = buildStandaloneHtmlFile(payload);
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    targetUrl = URL.createObjectURL(blob);
    revokeAfterMs = 120000;
  }

  const win = window.open(targetUrl, '_blank');
  if (revokeAfterMs) {
    setTimeout(() => URL.revokeObjectURL(targetUrl), revokeAfterMs);
  }
  if (win) {
    try {
      win.opener = null;
    } catch {
      // ignore cross-context opener restriction
    }
    showToast(`Opened ${payload.filename} in formatted HTML tab`);
  } else {
    showToast('Popup blocked — allow popups for Setup Studio to open the HTML view');
  }
}

function openBasisHandoffHtml() {
  const params = buildInstallParams();
  const ucName = params.use_case?.name || 'SAP Use Case';
  openMarkdownInHtmlTab({
    title: `SAP Basis Handoff — ${ucName}`,
    filename: 'SAP_BASIS_HANDOFF.md',
    badge: 'SAP Basis & Security',
    markdown: buildBasisHandoffPreview(params)
  });
}

function openCloudHandoffHtml() {
  const params = buildInstallParams();
  const ucName = params.use_case?.name || 'SAP Use Case';
  openMarkdownInHtmlTab({
    title: `Cloud Platform & IAM Handoff — ${ucName}`,
    filename: 'CLOUD_PLATFORM_HANDOFF.md',
    badge: 'GCP Platform & IAM',
    markdown: buildCloudPlatformHandoffPreview(params)
  });
}

function openTroubleshootingHtml() {
  const params = buildInstallParams();
  openMarkdownInHtmlTab({
    title: 'GE ↔ SAP Troubleshooting & Diagnostics Guide',
    filename: 'TROUBLESHOOTING.md',
    badge: 'Diagnostics',
    markdown: buildTroubleshootingPreview(params)
  });
}

function openCompliance137800Html() {
  const params = buildInstallParams();
  const ucName = params.use_case?.name || 'SAP Use Case';
  openMarkdownInHtmlTab({
    title: `SAP Policy & Ref Arch 137800 Compliance — ${ucName}`,
    filename: 'SAP_POLICY_137800_COMPLIANCE.md',
    badge: 'SAP Ref Arch 137800',
    markdown: buildCompliance137800Preview(params)
  });
}

function buildCompliance137800Preview(params) {
  const uc = params.use_case || {};
  const gcp = params.gcp || {};
  const autonomy = params.autonomy || {};
  const opt = params.integration_option || 'nobtp';
  const mode = autonomy.mode || 'read_only';
  const apis = params.apis || [];
  const hasApigee = gcp.enterprise_gateway === 'apigee_mcp';
  const hasMa = Boolean((gcp.model_armor_template || '').trim());
  const maxConc = gcp.max_concurrent_sap_calls || 10;
  const maxItems = gcp.odata_max_items || 50;
  const maxInst = gcp.cloud_run_max_instances || 5;

  const patternMap = {
    nobtp: 'SAP Ref Arch 137800 — Pattern 1 (External Customer-Operated MCP Server on Google Cloud, Zero BTP IS)',
    btp_pp: 'SAP Ref Arch 137800 — Pattern 1 + SAP BTP Principal Propagation (XSUAA + Destination + SCC)',
    sap_mcp_btp: 'SAP-Provided Managed Infrastructure — MCP Gateway in SAP Integration Suite',
    joule_a2a: 'SAP-Provided Interoperability — SAP Joule Open A2A via Agent Gateway',
    basic_sbx: 'Non-Production Sandbox PoC Only (Upgrade to Option 1–4 before Production)'
  };
  const apiNames = apis.slice(0, 8).map((a) => `\`${a.service_name}\``).join(', ') || '`N/A`';
  const agentIdStatus =
    opt === 'nobtp'
      ? 'Ready (Hook Built-In — Optional IAS Config)'
      : opt === 'btp_pp'
      ? 'Enforced (Token Exchange Active)'
      : opt === 'basic_sbx'
      ? 'Sandbox Only (Not for Prod)'
      : 'Managed by SAP / Connector';
  const agentIdImpl =
    opt === 'nobtp'
      ? 'Per-user `/nSOAUTH2` OAuth 2.0 + PKCE (`900`s TTL) scoped strictly to Section 1 APIs. For strict Ref Arch `137800` non-passthrough Agent Identity (RFC 8693), enable built-in `AUTH_MODE=token_exchange` against SAP Cloud Identity Services (IAS) — zero BTP IS required.'
      : opt === 'btp_pp'
      ? 'In-memory BTP Destination token exchange swaps incoming XSUAA JWT into a short-lived backend credential (`CERTRULE` / `OAuth2SAMLBearerAssertion`); never forwards raw JWT to S/4HANA.'
      : opt === 'basic_sbx'
      ? 'Technical sandbox user via Secret Manager. Switch to Option 1 (`nobtp` / `token_exchange`) or Option 2 (`btp_pp`) for per-user `PFCG` in Production.'
      : 'Governed by SAP BTP IAS/XSUAA or Integration Connectors SNC technical user.';
  const writePosture =
    mode === 'read_only'
      ? 'Read-Only (`AUTONOMY_MODE=read_only`, `ACTVT=03`, `$0` SAP Digital Access — zero mutation risk)'
      : mode === 'hitl_crud'
      ? 'Human-in-the-Loop (`AUTONOMY_MODE=hitl_crud`, HMAC-signed preflight confirmation required before writes, `DELETE` blocked)'
      : `Threshold-Governed Autonomous (\`AUTONOMY_MODE=autonomous_crud\`, auto-commit \`<= $${autonomy.autonomous_max_amount || 5000}\`, HITL above threshold, \`DELETE\` blocked)`;
  const apigeeCell = hasApigee
    ? `Enforced (\`Apigee SA-SpikeArrest 120pm\` + \`Q-PerCallerQuota 60/min\` + Cloud Run \`RATE_LIMIT_PER_USER_PER_MIN=60\`, \`MAX_CONCURRENT_SAP_CALLS=${maxConc}\`, \`--max-instances=${maxInst}\`, Circuit Breaker \`5 fails / 30s\`)`
    : `Enforced at Cloud Run (\`RATE_LIMIT_PER_USER_PER_MIN=60\`, \`MAX_CONCURRENT_SAP_CALLS=${maxConc}\`, \`--max-instances=${maxInst}\`, Circuit Breaker \`5 fails / 30s\`; optional Apigee MCP bundle available in Step 4C)`;
  const maCell = hasMa
    ? `Enforced (Proxy Layer-1 Prompt-Injection/SoD Shield + Google Cloud Model Armor \`${gcp.model_armor_template}\`)`
    : 'Enforced (Proxy Layer-1 Prompt-Injection & SoD Shield + Hard Anti-Scraping `$filter`/`$top` Gate; optional Google Cloud Model Armor available in Step 4C)';

  return `# SAP API Policy & Ref Arch \`137800\` Governance Compliance Scorecard

**Business Use Case**: ${uc.name || 'Enterprise SAP Agent'}  
**SAP Target Edition**: ${uc.sap_edition || 'SAP S/4HANA'}  
**Architecture Classification**: ${patternMap[opt] || opt}  
**Autonomy & Write Posture**: ${writePosture}  
**Curated Published SAP APIs (${apis.length})**: ${apiNames}  
**Pinned Open-Source MCP Runtime**: \`oisee/odata_mcp_go\` v1.6.0 (immutable commit SHA \`176ee05f8abc21ad9d29307b1c14538c3e4bdc6e\`)

> **Policy Reference Basis**: Mapped directly to **SAP Architecture Center Ref Arch \`137800\`** (*Third-Party MCP Access to SAP Solutions*, Pattern 1, Oct 2026), **SAP API Policy** (General API Controls / Section 2.2.2), **SAP API Policy FAQ v1.3 (Q56)**, and **OWASP MCP Top 10**. Customers/Legal should confirm contractual applicability of SAP API Policy to their specific S/4HANA / RISE Order Form.

---

## 1. Control-by-Control Governance Matrix (\`Ref Arch 137800\` & \`OWASP MCP Top 10\`)

| Governance Control | SAP Policy / \`137800\` Requirement | Implementation in This Deployment | Status |
| :--- | :--- | :--- | :--- |
| **Published APIs Only** | Use only documented SAP Business Accelerator Hub APIs (no undocumented RFC/table scraping). | Curated ${apis.length} standard published OData API(s): ${apiNames}. | Confirmed Enabled |
| **Anti-Scraping & Bulk Extraction Guard (Sec. 2.2.2b)** | Prevent mass extraction / unfiltered scans on high-volume ERP tables (\`ACDOCA\`, \`BSEG\`, \`MSEG\`). | Two-layer proxy wall: self-healing MCP JSON-RPC \`isError: true\` guidance (\`check_anti_scraping_mcp\`, supporting stringified \`params\` & universal discovery) + hard HTTP \`403\` egress enforcement (\`_loopback_sap_egress\`) with \`ODATA_MAX_ITEMS=${maxItems}\` / \`MAX_ODATA_TOP\` ceiling. | Confirmed Enabled |
| **AuthN, AuthZ & Secrets Hygiene** | Authenticate every inbound & outbound call; no long-lived credentials in MCP servers. | Private Cloud Run (\`--no-allow-unauthenticated\`, \`0% allUsers\`), per-user SAP \`PFCG\` enforcement, short-lived OAuth tokens (\`900\`s), secrets strictly in Google Secret Manager.${hasApigee ? ' For Prod Apigee ingress, add `VerifyAPIKey`/Cloud Armor or Internal PSC (see `APIGEE_HANDOFF.md`).' : ''} | Confirmed Enabled |
| **Agent Identity & Token Exchange (RFC 8693)** | Attribute calls to calling agent + retain user context; avoid unconstrained raw token passthrough. | ${agentIdImpl} | ${agentIdStatus} |
| **Rate Limiting, Quotas & Circuit Breakers** | Protect SAP ICM from runaway agent loops; do not exceed underlying SAP API quotas. | ${apigeeCell} | Confirmed Enabled |
| **Input Validation & OWASP MCP Top 10** | Validate/sanitize untrusted AI tool arguments; mitigate prompt injection & unauthorized writes. | ${maCell} | Confirmed Enabled |
| **Transport Security (TLS 1.2+)** | Strict HTTPS end-to-end; zero plain HTTP exposure. | Strict TLS verification (\`ssl.CERT_REQUIRED\` pinned to \`/nSTRUST\` cert or Public CA); Direct VPC / Apigee / HTTPS-only ingress. | Confirmed Enabled |
| **Observability, Tracing & Audit** | Log caller identity, tool, SAP API, status, latency (redact PII/tokens); propagate W3C \`traceparent\`. | Zero-JWT-Leak structured telemetry to Cloud Logging & **BigQuery audit/FinOps sink**, end-to-end W3C \`traceparent\` + \`X-Correlation-ID\` forwarded to SAP (correlating Gemini Enterprise → Apigee → BigQuery → SAP \`SM20\`), Cloud Monitoring \`403\`/\`5xx\`/latency alerts. | Confirmed Enabled |
| **Autonomy & Transaction Safety (Sec. 2.2.2a)** | Prevent uncontrolled autonomous AI mutation loops against ERP records. | ${writePosture}. Every billable write is metered in BigQuery (\`SAP Digital Access\` tracking). | Confirmed Enabled |

---

## 2. Shared Responsibility Matrix (ARB & CISO Sign-Off)

| Architectural Layer | Managed By | Support & Governance Scope |
| :--- | :--- | :--- |
| **Gemini Enterprise, Vertex AI Agent Engine, Apigee X, Cloud Run, Secret Manager, BigQuery** | **Google Cloud** | Managed cloud runtime SLA, IAM/OIDC enforcement, VPC networking, and Cloud KMS encryption. |
| **BYO-MCP Container (\`oisee/odata_mcp_go\` + \`metering_reverse_proxy.py\`) & Apigee Proxy XML** | **Customer Platform / AI Engineering** | Customer-operated OSS workload (Ref Arch \`137800\` Pattern 1): version pinning, security patching, quota tuning, northbound Apigee \`VerifyAPIKey\`/PSC policy. |
| **SAP S/4HANA / ECC OData APIs, \`/nSOAUTH2\`, \`/nPFCG\`, \`/nSTRUST\`, \`/nSICF\`, \`SM20\`** | **Customer SAP Basis & Security (backed by SAP Support)** | Underlying SAP OData API lifecycle, per-user \`PFCG\` authorization boundaries, TLS cert renewal, and SAP licensing/Order Form compliance. |

---

## 3. Customer Operational Responsibilities (\`Ref Arch 137800\` Pattern 1)

Under SAP API Policy FAQ Q56 and Ref Arch \`137800\`, third-party / customer-operated MCP servers are permitted without SAP BTP Integration Suite or Joule, with the customer platform team owning operational lifecycle for the MCP layer:

- [ ] **MCP Spec & Runtime Patching**: Track \`oisee/odata_mcp_go\` releases and MCP specification updates (breaking spec revisions require updating the pinned commit SHA in \`Dockerfile\` and re-running \`pytest\` + dry-run validation).
- [ ] **Apigee Northbound Prod Lock-Down**: Before Production, add \`VerifyAPIKey\` / \`VerifyJWT\`, Cloud Armor IP allowlist, or Internal-Only Apigee PSC so \`/sap-mcp\` is unreachable from untrusted internet callers.
- [ ] **SAP API Quota Alignment**: Confirm \`RATE_LIMIT_PER_USER_PER_MIN\` (\`60\`/min), \`MAX_CONCURRENT_SAP_CALLS\` (\`${maxConc}\`), and Apigee \`SA-SpikeArrest\` / \`Q-PerCallerQuota\` sit strictly within your SAP ICM / Gateway capacity limits.
- [ ] **Optional IAS Agent Identity Upgrade**: If internal security review requires RFC 8693 token exchange (non-passthrough) on Option 1 (\`nobtp\`), register the agent client in **SAP Cloud Identity Services (IAS)** and enable \`AUTH_MODE=token_exchange\` + Secret Manager \`TOKEN_EXCHANGE_CLIENT_SECRET\` (zero BTP IS license required).
- [ ] **Contractual Verification**: Confirm with Procurement/Legal whether SAP API Policy Section 2.2.2 is incorporated into the target SAP S/4HANA / RISE agreement.

---

> **\\* Open-Source Community Accelerator Notice**: Generated by the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack — architectural compliance mapping for technical review only, not formal legal advice.
`;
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

function gsmStatusBadge(secretName) {
  if (!gcpDiscovery.loaded || !gcpDiscovery.authenticated || !secretName) return '';
  if (gcpDiscovery.secrets.includes(secretName)) {
    return '<span class="gsm-badge exists"><span class="material-symbols-outlined" style="font-size:12px">check_circle</span>Exists in GSM</span>';
  }
  return '<span class="gsm-badge missing"><span class="material-symbols-outlined" style="font-size:12px">add_circle</span>Not in GSM yet</span>';
}

function getUploadedMetadataMap() {
  const out = {};
  for (const [slug, meta] of Object.entries(uploadedMetadataXmls)) {
    if (meta && meta.content) out[slug] = meta.content;
  }
  return out;
}

function hasUploadedMetadataForSelection() {
  const selectedSlugs = getSelectedApis().map((a) => a.slug);
  return selectedSlugs.some((slug) => Boolean(uploadedMetadataXmls[slug]?.content));
}

function getSuggestedPlaceholders() {
  const uc = getCurrentUseCase();
  const disc = state.useCaseId === 'custom_sap_usecase' ? state.discoveryResult : null;
  const rawSlug = ((disc && disc.suggested_slug) || (state.useCaseId === 'custom_sap_usecase' ? 'sales-order' : state.useCaseId))
    .replace(/_/g, '-')
    .slice(0, 28);
  const envSuffix = state.gcp.environment && state.gcp.environment !== 'dev' ? `-${state.gcp.environment}` : '';
  const proj = state.gcp.project_id || '<your-gcp-project>';
  const ucShortName =
    state.useCaseId === 'custom_sap_usecase'
      ? ((disc && disc.suggested_name) || state.customUseCaseName || 'Sales Order').split('&')[0].trim().slice(0, 38)
      : uc.name.split('&')[0].trim().slice(0, 38);
  return {
    cloud_run_service: `sap-${rawSlug}${envSuffix}-mcp`,
    ge_authorization_id: `sap-${rawSlug.slice(0, 22)}-oauth`,
    agent_display_name: `SAP ${ucShortName} Specialist`,
    staging_bucket: `gs://${proj}-adk-staging`,
    agent_engine_sa: `agent-engine-sa@${proj}.iam.gserviceaccount.com`
  };
}

function buildInstallParams() {
  const uc = getCurrentUseCase();
  const selectedApis = getSelectedApis().map((a) => ({
    slug: a.slug,
    service_name: a.service_name,
    odata_path: a.odata_path,
    ...(a.apim_path_override ? { apim_path_override: a.apim_path_override } : {}),
    oauth_scope: a.oauth_scope,
    pfcg_objects: a.pfcg_objects || 'S_SERVICE, S_SCOPE',
    entities: a.entities || '',
    selected: true,
    enabled_in_sap: Boolean(a.enabled_in_sap),
    verbs: state.autonomy.mode === 'read_only' ? ['read'] : a.verbs
  }));

  const disc = state.useCaseId === 'custom_sap_usecase' ? state.discoveryResult : null;
  const effectiveUseCaseId =
    state.useCaseId === 'custom_sap_usecase' && disc && disc.suggested_slug
      ? disc.suggested_slug
      : state.useCaseId;
  const proj = state.gcp.project_id || '';
  const effectiveBucket = state.gcp.staging_bucket || (proj ? `gs://${proj}-adk-staging` : '');
  const effectiveAgentSa = state.gcp.agent_engine_sa || (proj ? `agent-engine-sa@${proj}.iam.gserviceaccount.com` : '');

  return {
    schema_version: '1.0',
    use_case: {
      id: effectiveUseCaseId,
      industry: state.customIndustry || uc.industry,
      name: state.customUseCaseName || uc.name,
      sap_edition: state.sapEdition,
      clean_core_policy: state.cleanCoreStrict ? 'strict_standard_only' : 'allow_tier1_z_wrappers',
      ecc_equivalent: (disc && disc.ecc_equivalent) || uc.ecc_equivalent,
      customizing_notes:
        disc && Array.isArray(disc.customizing_notes) && disc.customizing_notes.length
          ? disc.customizing_notes
          : uc.customizing_notes,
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
      region: state.gcp.region || '',
      cloud_run_max_instances: Math.max(1, Math.min(50, Number(state.gcp.cloud_run_max_instances || 5))),
      staging_bucket: effectiveBucket,
      agent_engine_sa: effectiveAgentSa,
      agent_model: state.gcp.agent_model || 'gemini-3-flash-preview',
      frontdoor_pattern: state.integrationOption === 'joule_a2a' ? 'joule_a2a' : 'adk_agent_engine'
    },
    metering: {
      bq_dataset: state.metering.bq_dataset || 'sap_mcp_governance',
      bq_location: state.metering.bq_location || 'US',
      sink_name: state.metering.sink_name || 'sap-byomcp-telemetry-sink',
      dashboard_display_name:
        state.metering.dashboard_display_name || 'SAP BYO-MCP Governance, Latency & Digital Access Cockpit',
      provision_monitoring_dashboard: state.metering.provision_monitoring_dashboard !== false,
      log_prompt_preview: Boolean(state.metering.log_prompt_preview)
    }
  };
}

function buildFrontdoorPreview(params) {
  const opt = params.integration_option;
  const gcp = params.gcp;
  const auth = params.auth;
  const apis = params.apis;
  const pattern = opt === 'joule_a2a' ? 'joule_a2a' : 'adk_agent_engine';

  let mcpUrl = `https://${gcp.cloud_run_service || 'sap-odata-mcp'}-REPLACE.${gcp.region || 'us-central1'}.run.app`;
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
  } else if (gcp.enterprise_gateway === 'apigee_mcp') {
    const apBase = (gcp.apigee_base_url || 'https://apigee.customer.example.com').replace(/\/+$/, '');
    const apBp = (gcp.apigee_proxy_basepath || '/sap-mcp').replace(/\/+$/, '');
    mcpUrl = `${apBase}${apBp.startsWith('/') ? apBp : `/${apBp}`}`;
  }

  return {
    integration_option: opt,
    enterprise_gateway: gcp.enterprise_gateway || 'direct_cloud_run',
    project_id: gcp.project_id || '<YOUR_GCP_PROJECT_ID>',
    region: gcp.region || 'us-central1',
    ge_location: gcp.ge_location || 'global',
    ge_collection: gcp.ge_collection || 'default_collection',
    ge_assistant_id: gcp.ge_assistant_id || 'default_assistant',
    gemini_enterprise_engine_id: gcp.gemini_enterprise_engine_id || '<YOUR_GE_ENGINE_ID>',
    frontdoor_pattern: pattern,
    ge_authorization_id: gcp.ge_authorization_id || 'sap-enterprise-oauth',
    oauth_client_id: auth.oauth_client_id || '<YOUR_OAUTH_CLIENT_ID>',
    oauth_client_secret_gsm_name: auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret',
    oauth_client_secret_gsm_version: auth.oauth_client_secret_gsm_version || 'latest',
    oauth_authorize_url: auth.oauth_authorize_url || '<YOUR_OAUTH_AUTHORIZE_URL>',
    oauth_token_url: auth.oauth_token_url || '<YOUR_OAUTH_TOKEN_URL>',
    oauth_basic_auth_enabled: Boolean(auth.oauth_basic_auth_enabled),
    oauth_pkce_enabled: Boolean(auth.oauth_pkce_enabled),
    oauth_scopes: auth.oauth_scopes,
    mcp_cloud_run_url: mcpUrl,
    mcp_paths: mcpPaths.length ? mcpPaths : ['/mcp/odata'],
    reasoning_engine_id: gcp.reasoning_engine_id || '',
    agent_display_name: gcp.agent_display_name,
    joule_agent_card_url: auth.joule_agent_card_url || '<YOUR_JOULE_AGENT_CARD_URL>',
    sharing_scope: gcp.sharing_scope || 'ALL_USERS',
    unstructured_datastore_ids: []
  };
}

function buildBasisHandoffPreview(params) {
  const optObj = getCurrentIntegration();
  const opt = params.integration_option || 'nobtp';
  const uc = params.use_case || {};
  const auth = params.auth || {};
  const gcp = params.gcp || {};
  const autonomyMode = (params.autonomy && params.autonomy.mode) || 'read_only';
  const edition = uc.sap_edition || 'SAP S/4HANA';
  const isEcc = edition.toUpperCase().includes('ECC');
  const stepPreHint =
    state.step < 3
      ? `\n> **Note (Downloaded at Step ${state.step})**: Currently formatted for \`${optObj.label}\` (Step 3 default). If your landscape uses SAP BTP Principal Propagation, Managed SAP MCP, SAP Joule A2A, or SAP ECC RFC/BAPI, select that path in **Step 3** and re-download for tailored Basis steps.\n`
      : '';

  const actvtText =
    autonomyMode === 'read_only'
      ? 'Read-Only (`ACTVT = 03` Display on all services — `$0` SAP Digital Access Document Impact)'
      : autonomyMode === 'hitl_crud'
      ? 'Governed CRUD (`ACTVT = 03` Display on read-only services; `ACTVT = 01/02/03` ONLY on write-flagged services below — Cloud Run proxy enforces mandatory HMAC HITL confirmation before writes)'
      : `Threshold-Governed Autonomous CRUD (\`ACTVT = 01/02/03\` on write-flagged services; auto-commit \`<= $${params.autonomy.autonomous_max_amount || 5000}\`, mandatory HITL escalation above threshold; \`DELETE\` blocked by default)`;

  const pfcgObjects = [];
  const readOnlySlugs = [];
  const writeSlugs = [];
  const sicfPaths = [];
  const apis = params.apis || [];
  const longSicfServices = [];
  const cdsServices = [];
  const rows = apis
    .map((a) => {
      const svcName = String(a.service_name || '').trim();
      if (svcName.length > 15 && !longSicfServices.includes(svcName)) longSicfServices.push(svcName);
      if (svcName.toUpperCase().endsWith('_CDS') && !cdsServices.includes(svcName)) cdsServices.push(svcName);
      const verbs = autonomyMode === 'read_only' ? ['read'] : a.verbs || ['read'];
      const hasWrite = verbs.some((v) => ['create', 'update', 'delete', 'call'].includes(v));
      const actvtCol = hasWrite ? '`ACTVT 01/02/03`' : '`ACTVT 03`';
      if (hasWrite) writeSlugs.push(`\`${svcName || a.slug}\` (${verbs.join(', ')})`);
      else readOnlySlugs.push(`\`${svcName || a.slug}\``);
      const pfcgStr = (a.pfcg_objects || 'S_SERVICE, S_SCOPE').trim();
      pfcgStr.split(',').forEach((o) => {
        const clean = o.trim();
        if (clean && !pfcgObjects.includes(clean)) pfcgObjects.push(clean);
      });
      if (a.odata_path && !sicfPaths.includes(a.odata_path)) sicfPaths.push(a.odata_path);
      const apimOverride = (a.apim_path_override || '').trim();
      const pathCell =
        `\`${a.odata_path}\`` +
        (opt === 'btp_pp' && apimOverride && apimOverride !== a.odata_path ? ` *(APIM: \`${apimOverride}\`)*` : '');
      const scopeCell = opt === 'basic_sbx' ? '*(N/A — SBX Basic Auth)*' : `\`${a.oauth_scope}\``;
      const sicfFlag = opt === 'nobtp' && svcName.length > 15 ? ' *(⚠️ >15 chars: switch `/nSICF` Handler)*' : '';
      return `| \`${a.slug}\` | \`${svcName}\`${sicfFlag} | ${pathCell} | ${scopeCell} | \`${pfcgStr}\` | ${verbs.join(', ')} (${actvtCol}) | ${
        a.enabled_in_sap ? 'Confirmed Enabled' : 'Pending Basis Activation'
      } |`;
    })
    .join('\n');

  const pfcgSummary = pfcgObjects.length ? pfcgObjects.map((o) => `\`${o}\``).join(', ') : '`S_SERVICE`, `S_SCOPE`';
  const notes = (uc.customizing_notes || []).map((n) => `- ${n}`).join('\n') || '- Verify org-level PFCG restrictions (`BUKRS`, `VKORG`, `WERKS`).';
  const eccNote = uc.ecc_equivalent || 'Wrap corresponding `BAPI_*` / RFC function modules in `/nSEGW` or `@OData.publish: true` CDS views.';

  let quickRunbook = '';
  if (opt === 'nobtp') {
    const longList = longSicfServices.length
      ? longSicfServices.map((s) => `\`${s}\``).join(', ')
      : '*None >15 chars in this selection — confirm `/nSICF` nodes are Active*';
    const cdsStep = cdsServices.length
      ? `3. **\`/nSA38\` → \`/IWFND/R_OAUTH_SCOPES\` (Pre-Activated \`*_CDS\` Views: ${cdsServices.map((s) => `\`${s}\``).join(', ')})**: If any CDS scope is missing in \`/nSOAUTH2\`, run \`/IWFND/R_OAUTH_SCOPES\` (*Create OAuth scope for service*, Package \`$TMP\`).\n`
      : `3. **\`/nSA38\` → \`/IWFND/R_OAUTH_SCOPES\` (If Any \`*_CDS\` Scope Missing)**: Run only if a pre-activated CDS view does not appear in \`/nSOAUTH2\`.\n`;
    quickRunbook = `## 0. SAP Basis Admin Quick-Start Runbook (Execution Order)

Follow these 5 SAP T-Code steps in order (~15–20 mins total) — then fill in the **Reply Table in Section 5**:

1. **\`/n/IWFND/MAINT_SERVICE\` (Activate OData + OAuth Scopes)**: Add/activate the **${apis.length}** service(s) in Section 1 and check **"Enable OAuth for Service"** so SAP registers each \`CHAR 40\` scope (\`Z<Service[:34]>_<ver>\`) in \`OA2_SD_SC\`.
2. **\`/nSICF\` — REQUIRED Handler Fix for \`>15-char\` Services** (${longList}):
   - Newly activated \`>15-char\` services receive an auto-shortened ICF Service Name (\`S4H1000...\` with \`Altern. Name\`), which causes **\`HTTP 401 authentication_failed\`** under the default \`OAT\` handler even when all scopes are granted in \`OA2_SR_CTX_SC\`.
   - **Action**: For each \`>15-char\` service above, open **\`/nSICF\`** → navigate to \`/sap/opu/odata/sap/<service>\` → **Change** → **Handler List** → replace \`/IWFND/CL_SODATA_HTTP_HNDL_OAT\` with **\`/IWFND/CL_SODATA_HTTP_HANDLER\`** → **Save**.
${cdsStep}4. **\`/nSU01\` + \`/nSOAUTH2\` + \`/nPFCG\`**: Create OAuth Client (\`USTYP = B\`, Redirect URI \`${REDIRECT_URI}\`), assign all Section 1 scopes, grant business user \`/nPFCG\` role (\`S_SERVICE\`, \`S_SCOPE\`, functional objects), and create minimal startup \`$metadata\` user.
5. **\`/nSTRUST\` & Ticket Reply**: Export public SSL cert (if internal CA), store secrets directly in Google Secret Manager *(zero passwords in email/tickets)*, and return the non-secret values in **Section 5**.`;
  } else if (opt === 'btp_pp') {
    quickRunbook = `## 0. SAP Basis & BTP Admin Quick-Start Runbook (Execution Order)

1. **\`/n/IWFND/MAINT_SERVICE\` + \`/nSICF\`**: Activate all **${apis.length}** OData service(s) in Section 1 and confirm \`/nSICF\` nodes are **Active**.
2. **\`/nPFCG\` + \`/nSU01\`**: Assign \`S_SERVICE\` + functional objects to named users and confirm each user's **\`/nSU01\` E-Mail Address** exactly matches their BTP/IAS login e-mail.
3. **SAP BTP & Cloud Connector**: Configure XSUAA Redirect URI (\`${REDIRECT_URI}\`), BTP Destination (\`${auth.btp_destination_name || 'S4HANA_PP'}\`), and Cloud Connector \`CERTRULE\` mapping.
4. **Ticket Reply**: Store XSUAA & Destination secrets in Google Secret Manager and return the non-secret endpoints in **Section 5**.`;
  } else if (opt === 'basic_sbx') {
    quickRunbook = `## 0. SAP Sandbox Quick-Start Runbook (Non-Production PoC Only)

1. **\`/n/IWFND/MAINT_SERVICE\` + \`/nSICF\`**: Activate the **${apis.length}** OData service(s) in Section 1 and verify \`/nSICF\` nodes are **Active** *(no \`/nSOAUTH2\` needed)*.
2. **\`/nSU01\` + \`/nPFCG\`**: Create read-only SBX user \`${auth.sap_metadata_user || '<SAP_SBX_USER>'}\` with \`ACTVT = 03\` (Display) only.
3. **\`/nSTRUST\` & Reply**: Export public SSL cert (if internal CA), store password in Secret Manager, and fill in **Section 5**.`;
  } else if (opt === 'joule_a2a') {
    quickRunbook = `## 0. SAP BTP / Joule Admin Quick-Start Runbook

1. **SAP Joule & Agent Gateway**: Confirm SAP Joule is provisioned on SAP BTP and connected to the target S/4HANA tenant (follow [\`SAP-samples/agent-interoperability\`](https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration)).
2. **IAS / XSUAA Client**: Allowlist Redirect URI \`${REDIRECT_URI}\` and verify IAS Subject Name Identifier maps to corporate e-mail / SAP \`SU01\`.
3. **Ticket Reply**: Store OAuth \`client_secret\` in Secret Manager and return the Agent Card & IAS endpoints in **Section 5**.`;
  } else {
    quickRunbook = `## 0. SAP BTP Admin Quick-Start Runbook

1. **SAP Gateway + BTP MCP**: Confirm Section 1 OData services are active and exposed via Managed SAP MCP Server on SAP BTP.
2. **XSUAA / IAS Client**: Allowlist Redirect URI \`${REDIRECT_URI}\` and store OAuth \`client_secret\` in Google Secret Manager.
3. **Ticket Reply**: Return the Managed MCP URL(s) and OAuth endpoints in **Section 5**.`;
  }

  let section1 = '';
  if (opt === 'joule_a2a') {
    section1 = `## 1. SAP Joule Managed Capabilities & Backend Connectivity (Recommended for S/4HANA Cloud Public Edition)

Option 4 federates directly with **SAP Joule via Open A2A & SAP Agent Gateway** — no customer-hosted Cloud Run OData MCP server or \`/nSOAUTH2\` OData scopes are required.

- Confirm SAP Joule is provisioned on SAP BTP and connected to the target SAP S/4HANA tenant (Private or Public Cloud) for this use case.
- Verify the Joule A2A Agent Card endpoint (Section 3) is active and advertises the expected skills.
- **Official SAP Cookbook**: Follow [\`SAP-samples/agent-interoperability\` (Google Cloud Integration)](https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration) for SAP Agent Gateway & IAS consumer system onboarding.`;
  } else {
    const sicfSample = sicfPaths.slice(0, 5).map((p) => `\`${p}\``).join(', ') || '`/sap/opu/odata/sap/<service>/`';
    const scopeHeader =
      opt === 'nobtp'
        ? 'Default OAuth Scope (`S_SCOPE`)'
        : opt === 'btp_pp'
        ? 'OAuth Scope *(if `SOAUTH2`)*'
        : 'OAuth Scope';
    const scopeNote =
      opt === 'nobtp'
        ? '> **Important for Basis**: Confirm exact `CHAR 40` scope IDs in `/nSOAUTH2` → *Scope Assignment* (`OA2_SD_SC`). If your backend uses a different scope ID (e.g. `_0002` or custom namespace), note it in **Section 5** so the AI team can update it via `✎` in Setup Studio Step 1.'
        : opt === 'btp_pp'
        ? '> **SAP BTP Principal Propagation Note**: Activate each OData service in `/n/IWFND/MAINT_SERVICE` (v2) or `/n/IWFND/V4_ADMIN` (v4) and confirm `/nSICF` is **Active**. If propagating users via Cloud Connector X.509 (`CERTRULE`), S/4HANA enforces `S_SERVICE` + functional `PFCG` objects (no NetWeaver `/nSOAUTH2` `S_SCOPE` needed). `S_SCOPE` is only required if your BTP Destination uses `OAuth2SAMLBearerAssertion` directly against S/4HANA `/nSOAUTH2`.'
        : opt === 'basic_sbx'
        ? '> **Sandbox PoC Note**: Activate each OData service in `/n/IWFND/MAINT_SERVICE` (v2) or `/n/IWFND/V4_ADMIN` (v4) and confirm `/nSICF` is **Active**. No `/nSOAUTH2` setup or `S_SCOPE` assignment is needed for Option 5 Sandbox Basic Auth.'
        : '> **Gateway Activation Note**: Confirm these OData services are active in SAP Gateway (`/n/IWFND/MAINT_SERVICE` or `/n/IWFND/V4_ADMIN`) and exposed through your Managed SAP MCP Gateway on SAP BTP.';
    section1 = `## 1. SAP OData Services & Gateway Activation (\`/n/IWFND/MAINT_SERVICE\` or \`/n/IWFND/V4_ADMIN\`)

Please activate the following OData services and confirm their **\`/nSICF\`** nodes are **Active** (${sicfSample}):

| MCP Slug | Technical OData Service | OData Path | ${scopeHeader} | Primary \`PFCG\` Objects | Permitted Verbs & \`ACTVT\` | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
${rows || '| *(N/A — Managed by SAP Joule / BTP)* | - | - | - | - | - | - |'}

${scopeNote}`;
  }

  const actvtBreakdown = [
    ...(writeSlugs.length
      ? [`   - **Write-Permitted (\`ACTVT = 01/02/03\`)**: ${writeSlugs.join(', ')} *(governed by \`${autonomyMode}\`; \`DELETE\` blocked by default at proxy SoD matrix)*.`]
      : []),
    ...(readOnlySlugs.length ? [`   - **Strictly Display-Only (\`ACTVT = 03\`)**: ${readOnlySlugs.join(', ')}.`] : [])
  ].join('\n') || '   - Assign strictly `ACTVT = 03` (Display) across all services.';

  let section2 = '';
  if (opt === 'joule_a2a') {
    section2 = `## 2. SAP Role & Identity Requirements (\`IAS\` / \`/nPFCG\`)

1. **Named Business User Access (\`IAS\` + SAP Joule + \`/nPFCG\`)**:
   - Confirm business users have SAP Joule access roles in SAP BTP / IAS and matching SAP backend functional roles (${pfcgSummary}) restricted to authorized organizational levels (\`BUKRS\`, \`VKORG\`, \`WERKS\`).
   - Verify IAS **Subject Name Identifier** maps cleanly to each user's corporate e-mail / SAP \`SU01\` user.`;
  } else {
    let metaLine = '';
    if (opt === 'basic_sbx') {
      metaLine = `\n2. **Sandbox Technical User (\`/nSU01\` — Non-Production PoC Only)**:\n   - Create read-only SBX user **\`${auth.sap_metadata_user || '<SAP_SBX_USER>'}\`** (\`ACTVT = 03\` Display on Section 1 services) and store its password strictly in Google Secret Manager secret **\`${auth.sap_metadata_password_gsm_secret || 'sap-sbx-basic-password'}\`**.`;
    } else if (opt === 'nobtp' || (opt === 'btp_pp' && !auth.btp_metadata_destination_name)) {
      const btpNote = opt === 'btp_pp' ? ' *(optional for `btp_pp` — skip if uploading OData `$metadata` XML in Step 4A or using `BTP_METADATA_DESTINATION_NAME`)*' : '';
      metaLine = `\n2. **Minimal Startup \`$metadata\` Read User (\`/nSU01\`)**${btpNote}:\n   - Create a technical user **\`${auth.sap_metadata_user || '<SAP_METADATA_USER>'}\`** with *only* OData \`$metadata\` schema-read authorization (\`S_SERVICE\`, zero business table read/write roles) and store its password strictly in Google Secret Manager secret **\`${auth.sap_metadata_password_gsm_secret || 'sap-metadata-password'}\`**. Used strictly once at container boot — never for end-user queries.`;
    }
    const scopeReq = opt === 'nobtp' ? '`S_SCOPE` (all confirmed scopes in Section 1), ' : '';
    const btpEmailLine =
      opt === 'btp_pp'
        ? '\n   - **Critical `/nSU01` E-Mail Alignment**: Verify each business user\'s `/nSU01` **E-Mail Address** exactly matches their SAP BTP / XSUAA / IAS login e-mail (a mismatch causes `HTTP 401 Anmeldung fehlgeschlagen` during Cloud Connector `CERTRULE` propagation).'
        : '';
    section2 = `## 2. SAP Role & Authorization Requirements (\`/nPFCG\` & \`/nSU01\`)

1. **Named Business User Role (\`/nPFCG\` — Enforces Real \`sy-uname\` & \`SM20\` Audit)**:
   - Assign ${scopeReq}\`S_SERVICE\` (for every activated service in Section 1), and functional objects ${pfcgSummary} restricted to authorized organizational levels (\`BUKRS\`, \`VKORG\`, \`WERKS\`).
${actvtBreakdown}${btpEmailLine}${metaLine}
- **SAP Release Guidance (${edition})**: ${isEcc ? eccNote : 'Standard S/4HANA OData services listed in Section 1 apply natively.'}`;
  }

  let section3 = '';
  let section5 = '';
  if (opt === 'nobtp') {
    const certLine = auth.use_public_ca
      ? '- Public Trusted CA selected (`use_public_ca = true`) — no custom `/nSTRUST` cert export required.'
      : `- Export **SSL Server Standard** public X.509 certificate (PEM/CRT — **public cert only, zero private keys**) as \`${auth.sap_ca_cert_file || 'sap_icm_cert.pem'}\` and share the cert Subject \`CN\` / SAN for \`SAP_VHOST\` (\`${auth.sap_vhost || '<CERT_CN>'}\`).`;
    section3 = `### Path 1 — Direct SAP NetWeaver OAuth 2.0 (Without SAP BTP)
1. **\`/nSU01\` + \`/nSOAUTH2\`**:
   - Create System User (\`USTYP = B\`) for OAuth Client ID **\`${auth.oauth_client_id || '<BASIS_TO_PROVIDE_CLIENT_ID>'}\`**.
   - Register Client ID in **\`/nSOAUTH2\`** with **Grant Type = Authorization Code + PKCE**, **Token Lifetime = \`900\`s**, **Redirect URI = \`${REDIRECT_URI}\`**, and assign all confirmed OAuth scopes from Section 1.
   - Verify **\`/nSICF\`** nodes are **Active**: \`/sap/bc/sec/oauth2/authorize\`, \`/sap/bc/sec/oauth2/token\`, \`/sap/public/bc/icf/logoff\`, plus all \`/sap/opu/odata/...\` service paths.
2. **Browser OAuth Edge Lockdown & Corporate SSO (\`/nSAML2\`)**:
   - Expose **ONLY** \`/sap/bc/sec/oauth2/authorize\` and \`/sap/bc/sec/oauth2/token\` on your external SAP Web Dispatcher / External HTTPS Load Balancer + Cloud Armor edge (\`Authorize URL\`: \`${auth.oauth_authorize_url || '<BASIS_TO_PROVIDE_AUTHORIZE_URL>'}\`, \`Token URL\`: \`${auth.oauth_token_url || '<BASIS_TO_PROVIDE_TOKEN_URL>'}\`).
   - **Explicitly DENY \`/sap/opu/odata/*\`** on the external edge — all SAP OData calls travel strictly privately from Cloud Run Direct VPC Egress (\`${gcp.vpc_network || '<VPC_NETWORK>'}\`) to internal SAP ICM (\`${auth.sap_base_url || '<BASIS_TO_PROVIDE_SAP_BASE_URL>'}\`).
   - **Corporate SSO (Recommended)**: Enable **SAP SAML 2.0 (\`/nSAML2\`)** on \`/sap/bc/sec/oauth2/authorize\` against your corporate IdP (Entra ID / Okta / SAP IAS) so business users get seamless SSO instead of raw SAP NetWeaver password prompts.
3. **\`/nSTRUST\` TLS Trust**:
   ${certLine}
4. **Google Secret Manager Targets (Zero Plaintext in Email/Git/Chat)**:
   - OAuth Client Secret → Secret Manager secret: **\`${auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret'}\`**
   - Startup \`$metadata\` Password → Secret Manager secret: **\`${auth.sap_metadata_password_gsm_secret || 'sap-metadata-password'}\`**`;
    section5 = `Copy-paste this table into your ticket reply *(never paste passwords or \`client_secret\` — store secrets directly in Google Secret Manager)*:

| Field Needed by Cloud / AI Team | Expected Format / Notes | Basis Confirmed Value |
| :--- | :--- | :--- |
| **SAP Base URL (Internal ICM)** | \`https://<sap-icm-host>:<port>\` | \`${auth.sap_base_url || 'TBD'}\` |
| **SAP Client (3-digit)** | e.g. \`100\` | \`${auth.sap_client || 'TBD'}\` |
| **TLS Cert CN / SAN (\`SAP_VHOST\`)** | From \`/nSTRUST\` public cert *(or Public CA)* | \`${auth.use_public_ca ? 'Public Trusted CA' : (auth.sap_vhost || 'TBD')}\` |
| **OAuth 2.0 Client ID** | From \`/nSOAUTH2\` | \`${auth.oauth_client_id || 'TBD'}\` |
| **OAuth Authorize URL (Browser Edge)** | \`https://<edge-host>/sap/bc/sec/oauth2/authorize\` | \`${auth.oauth_authorize_url || 'TBD'}\` |
| **OAuth Token URL** | \`https://<edge-host>/sap/bc/sec/oauth2/token\` | \`${auth.oauth_token_url || 'TBD'}\` |
| **Confirmed \`/nSOAUTH2\` Scope IDs** | Confirm defaults in Section 1 or list overrides | \`TBD\` |
| **\`>15-char\` \`/nSICF\` Handler Check** | Confirmed \`/IWFND/CL_SODATA_HTTP_HANDLER\` saved | \`[ ] Confirmed\` |
| **Secrets Stored in Secret Manager** | \`${auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret'}\` + \`${auth.sap_metadata_password_gsm_secret || 'sap-metadata-password'}\` | \`[ ] Stored\` |`;
  } else if (opt === 'btp_pp') {
    section3 = `### Path 2 — SAP BTP Principal Propagation (\`XSUAA\` + Destination + Cloud Connector)
1. **SAP BTP \`XSUAA\` (\`xs-security.json\`)**:
   - Allowlist Redirect URI **\`${REDIRECT_URI}\`** (\`token-validity: 900\`) for Client ID **\`${auth.oauth_client_id || '<BTP_XSUAA_CLIENT_ID>'}\`**.
   - Store XSUAA \`clientsecret\` in Google Secret Manager secret: **\`${auth.oauth_client_secret_gsm_name || 'sap-xsuaa-client-secret'}\`**.
2. **SAP BTP Destination Service (\`${auth.btp_destination_name || 'S4HANA_PP'}\`)**:
   - **Via SAP API Management / OPProxy (Recommended)**: Configure Destination with \`ProxyType = Internet\` + \`Authentication = OAuth2UserTokenExchange\` (or \`OAuth2SAMLBearerAssertion\`) pointing to your APIM host (\`${auth.sap_base_url || 'https://<apim-host>'}\`), where APIM routes via OPProxy + Cloud Connector \`PrincipalPropagation\` to S/4HANA.
   - **Via Direct Cloud Connector**: Configure \`ProxyType = OnPremise\` with \`Authentication = PrincipalPropagation\` (for X.509 \`CERTRULE\`), or \`OAuth2SAMLBearerAssertion\` (if S/4HANA \`/nSAML2\` + \`/nSOAUTH2\` trusts BTP).
   - Store Destination Service (\`lite\`) \`clientsecret\` (\`${auth.btp_dest_client_id || '<BTP_DEST_CLIENT_ID>'}\`) in Google Secret Manager secret: **\`${auth.btp_dest_client_secret_gsm_name || 'sap-btp-dest-secret'}\`**.
3. **SAP Cloud Connector (\`SCC\`) & S/4HANA \`CERTRULE\`**:
   - Expose strictly the OData paths in Section 1 on SCC (Location ID: \`${auth.scc_location_id || '<default>'}\`), verify **\`CERTRULE\`** maps short-lived X.509 certificates to named \`SU01\` accounts, and confirm test users' **\`/nSU01\` E-Mail** matches their BTP login e-mail.
4. **OData \`$metadata\` Schema Warmup (OPProxy / API Management)**:
   - If SAP API Management / OPProxy rejects Basic Auth on \`/$metadata\`, export schema-only \`$metadata\` XML (zero business data) and upload it in Setup Studio Step 4A (or provide a technical \`BTP_METADATA_DESTINATION_NAME\`).`;
    section5 = `- [ ] Confirmed **SAP API Base URL** (API Management / Cloud Connector virtual host), **SAP Client**, & any short APIM proxy base paths
- [ ] Confirmed **XSUAA Client ID**, **Authorize URL**, **Token URL**, and **BTP Destination Name** + **Destination Service Client ID / API URL**
- [ ] Confirmed **\`CERTRULE\`** principal propagation + matching **\`/nSU01\` E-Mail** work for a test business user (\`sy-uname\`) via SCC
- [ ] Confirmed XSUAA \`clientsecret\` and Destination \`clientsecret\` are stored directly in **Google Secret Manager** *(plus optional schema-only \`$metadata\` XML if OPProxy blocks Basic Auth)*`;
  } else if (opt === 'sap_mcp_btp') {
    section3 = `### Path 3 — Managed SAP MCP Gateway on SAP BTP
1. **BTP Managed MCP Server**:
   - Confirm StreamableHTTP MCP endpoint(s) are live & reachable over HTTPS: \`${auth.btp_mcp_server_urls || 'https://<btp-mcp-host>/mcp'}\`.
2. **SAP BTP \`XSUAA\` / \`SAP Cloud Identity (IAS)\` Client**:
   - Allowlist Redirect URI **\`${REDIRECT_URI}\`** for Client ID **\`${auth.oauth_client_id || '<BTP_OAUTH_CLIENT_ID>'}\`**.
   - Store OAuth \`client_secret\` in Google Secret Manager secret: **\`${auth.oauth_client_secret_gsm_name || 'sap-btp-mcp-oauth-secret'}\`**.`;
    section5 = `- [ ] Confirmed HTTPS StreamableHTTP **Managed SAP BTP MCP Server URL(s)**
- [ ] Confirmed **XSUAA / IAS Client ID**, **Authorize URL**, and **Token URL** with Redirect URI allowlisted
- [ ] Confirmed OAuth \`client_secret\` stored directly in **Google Secret Manager**`;
  } else if (opt === 'basic_sbx') {
    const certLine = auth.use_public_ca
      ? '- Public Trusted CA selected (`use_public_ca = true`) — no custom `/nSTRUST` cert export required.'
      : `- Export **SSL Server Standard** public X.509 cert as \`${auth.sap_ca_cert_file || 'sap_icm_cert.pem'}\` (share CN/SAN for \`SAP_VHOST\`: \`${auth.sap_vhost || '<CERT_CN>'}\`).`;
    section3 = `### Path 5 — SAP Basic Auth (Sandbox / PoC Only — Non-Production)
> **Security Notice**: Strictly for non-production **Sandbox (SBX) PoCs** before \`/nSOAUTH2\` or BTP is provisioned. Upgrade to Option 1–4 for per-user \`sy-uname\` / \`PFCG\` enforcement in Production.
1. **\`/nSU01\` + \`/nPFCG\`**: Create read-only SBX user **\`${auth.sap_metadata_user || '<SAP_SBX_USER>'}\`** (\`ACTVT = 03\`) and confirm \`/nSICF\` OData paths are Active (no \`/nSOAUTH2\` needed).
2. **\`/nSTRUST\`**: ${certLine}
3. **Google Secret Manager**: Store SBX password strictly in **\`${auth.sap_metadata_password_gsm_secret || 'sap-sbx-basic-password'}\`**.`;
    section5 = `- [ ] Confirmed SAP SBX **Base URL**, **SAP Client**, and **Cert CN** (\`SAP_VHOST\`)
- [ ] Confirmed SBX technical **Username** (\`ACTVT = 03\` Display only) and exported \`/nSTRUST\` public \`.pem\` cert (if internal CA)
- [ ] Confirmed SBX user password stored directly in **Google Secret Manager**`;
  } else {
    section3 = `### Path 4 — Federated SAP Joule (\`Open A2A\`)
1. **SAP Joule A2A Agent Card**: Verify HTTPS Agent Card returns valid JSON: \`${auth.joule_agent_card_url || 'https://<joule-host>/.well-known/agent.json'}\`.
2. **SAP Cloud Identity (\`IAS\`) / \`XSUAA\` Confidential Client**:
   - Allowlist Redirect URI **\`${REDIRECT_URI}\`** for Client ID **\`${auth.oauth_client_id || '<IAS_CLIENT_ID>'}\`** (Subject Name Identifier = E-Mail).
   - Store OAuth \`client_secret\` in Google Secret Manager secret: **\`${auth.oauth_client_secret_gsm_name || 'sap-joule-oauth-secret'}\`**.`;
    section5 = `- [ ] Confirmed HTTPS **SAP Joule Agent Card URL** (\`/.well-known/agent.json\`)
- [ ] Confirmed **IAS / XSUAA Client ID**, **Authorize URL**, and **Token URL** with Redirect URI allowlisted
- [ ] Confirmed OAuth \`client_secret\` stored directly in **Google Secret Manager**`;
  }

  return `# SAP Basis & Security Prerequisite Handoff Checklist

**Business Use Case**: ${uc.name || 'Custom SAP Use Case'}  
**Industry / Domain**: ${uc.industry || 'Cross-Industry'}  
**Target SAP System**: ${edition} (Client \`${auth.sap_client || 'TBD — Basis to confirm'}\`)  
**Integration Architecture**: ${optObj.label}  
**Autonomy & Access Mode**: ${actvtText}  
**API Activation Status**: ${params.all_apis_enabled ? 'All selected APIs confirmed enabled in SAP (Live Deploy Ready)' : 'Pending Basis confirmation (Offline Dry-Run Ready)'}
${stepPreHint}
---

${quickRunbook}

---

${section1}

---

${section2}

---

## 3. OAuth 2.0, Connectivity, TLS Trust & Secret Manager Wiring

${section3}

---

## 4. Functional & Customizing Watchouts
${notes}

---

## 5. Non-Secret Outputs SAP Basis Must Return to the Cloud / AI Team
${section5}

---

> **\\* Open-Source Community Accelerator Notice**: Generated by the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack & MIT-licensed [\`oisee/odata_mcp_go\`](https://github.com/oisee/odata_mcp_go) — **not an official Google Cloud product or service**. Provided "AS IS" without warranty or Google Cloud SLA; verify all SAP Basis/PFCG roles, OAuth scopes, and SAP licensing prior to production use.
`;
}

function buildCloudPlatformHandoffPreview(params) {
  const opt = params.integration_option;
  const gcp = params.gcp;
  const auth = params.auth;
  const fdPattern = opt === 'joule_a2a' ? 'joule_a2a' : 'adk_agent_engine';
  const proj = gcp.project_id || '<PROJECT_ID>';
  const region = gcp.region || 'us-central1';
  const geLoc = gcp.ge_location || 'global';
  const engineId = gcp.gemini_enterprise_engine_id || '<GE_ENGINE_ID>';
  const vpc = gcp.vpc_network || '<VPC_NETWORK>';
  const bucket = gcp.staging_bucket || `gs://${proj}-adk-staging`;
  const agentSa = gcp.agent_engine_sa || `agent-engine-sa@${proj}.iam.gserviceaccount.com`;
  const noOAuth = opt === 'basic_sbx';
  const isByoMcp = opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx';

  const btpHasBundledMeta = opt === 'btp_pp' && hasUploadedMetadataForSelection();
  const btpNeedsMetaSecret =
    opt === 'btp_pp' &&
    !btpHasBundledMeta &&
    !auth.btp_metadata_destination_name &&
    Boolean(auth.sap_metadata_password_gsm_secret || auth.sap_metadata_user);
  const secrets = [];
  if (!noOAuth) {
    secrets.push(['OAuth 2.0 Client Secret', auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret']);
  }
  if (opt === 'nobtp' || opt === 'basic_sbx' || btpNeedsMetaSecret) {
    secrets.push([
      opt === 'basic_sbx' ? 'SAP SBX Basic Auth Password' : 'SAP $metadata User Password',
      auth.sap_metadata_password_gsm_secret || 'sap-metadata-password'
    ]);
  }
  if (opt === 'btp_pp') {
    secrets.push(['BTP Destination Client Secret', auth.btp_dest_client_secret_gsm_name || 'sap-btp-dest-secret']);
  }
  if (isByoMcp && (params.autonomy.hitl_signing_secret_gsm_name || params.autonomy.mode !== 'read_only')) {
    secrets.push([
      'HITL Preflight HMAC Signing Secret (multi-instance Cloud Run safety)',
      params.autonomy.hitl_signing_secret_gsm_name || 'sap-hitl-hmac-secret'
    ]);
  }
  const secretRows = secrets
    .map(
      ([label, name]) =>
        `| \`${name}\` | ${label} | \`printf '%s' '<PASTE_REAL_SECRET>' \\| gcloud secrets create ${name} --data-file=- --project=${proj}\` |`
    )
    .join('\n');

  const connLine =
    opt === 'nobtp'
      ? `Cloud Run Direct VPC Egress on VPC \`${vpc}\` reaching \`${auth.sap_base_url || '<SAP_BASE_URL>'}\` (no public SAP OData exposure; \`--max-instances=${gcp.cloud_run_max_instances || 5}\`).`
      : opt === 'basic_sbx'
      ? `Private Cloud Run reaching SBX host \`${auth.sap_base_url || '<SAP_SBX_BASE_URL>'}\` (Secret Manager Basic Auth, 0% allUsers).`
      : opt === 'btp_pp'
      ? `Cloud Run -> SAP BTP Destination Service -> SAP Cloud Connector (no direct VPC peering to SAP required; \`--max-instances=${gcp.cloud_run_max_instances || 5}\`).`
      : 'Managed SAP BTP / Joule HTTPS endpoint (no Cloud Run BYO-MCP deployment required).';

  const enterpriseExtras = [
    gcp.model_armor_template ? `Model Armor template \`${gcp.model_armor_template}\` (\`roles/modelarmor.user\`)` : '',
    gcp.enterprise_gateway === 'apigee_mcp' ? 'Apigee MCP Proxy bundle (`apigee-proxy/` + `deploy_apigee_proxy.sh` + `APIGEE_HANDOFF.md`)' : '',
    'Terraform IaC module (`terraform/`)'
  ]
    .filter(Boolean)
    .join(' · ');

  return `# Google Cloud Platform, Network & IAM Handoff Checklist

**Business Use Case**: ${params.use_case.name}
**Integration Option**: \`${opt}\` | **Front Door**: \`${fdPattern}\` | **Autonomy Mode**: \`${params.autonomy.mode}\`
**Target GCP Project**: \`${proj}\` | **Region**: \`${region}\` | **GE Location**: \`${geLoc}\`

> **Modular Separation of Duties**: Your Cloud Platform / IAM team can run \`bash deploy_commands.sh --stage bootstrap --skip-secret-check\` on a blank Day-0 GCP project *in parallel* while SAP Basis completes \`SAP_BASIS_HANDOFF.md\`.

## 1. One-Time Manual GCP Prerequisites
1. Confirm GCP Project \`${proj}\` exists with active billing.
2. Create Gemini Enterprise App \`${engineId}\` once in **Cloud Console → AI Applications → Apps** (location \`${geLoc}\`).
3. Create required Secret Manager entries (never paste passwords in code/Git):

| Secret Name | Purpose | One-Time CLI Command |
| :--- | :--- | :--- |
${secretRows}

## 2. Network, IAM & Enterprise Artifacts Summary
- **Connectivity**: ${connLine}
- **Auto-Provisioned Day-0 Resources (\`--stage bootstrap\`)**: Enables required APIs, creates dedicated least-privilege Runtime SA + \`${agentSa}\` (\`aiplatform.user\`, \`aiplatform.sessionUser\`, \`aiplatform.memoryUser\`, \`logging.logWriter\`, \`monitoring.metricWriter\`, \`cloudtrace.agent\`), and creates GCS staging bucket \`${bucket}\`.
- **Enterprise Production Artifacts**: ${enterpriseExtras}.

## 3. Modular Team-by-Team Execution Commands
\`\`\`bash
# Team A (Cloud Platform / IAM — Day-0 pre-provisioning even before SAP Basis finishes):
bash deploy_commands.sh --stage bootstrap --skip-secret-check

# Once Secret Manager entries exist:
bash deploy_commands.sh --stage bootstrap

# Team B (Cloud / SAP Integration — Private Cloud Run BYO-MCP + BigQuery Metering):
bash deploy_commands.sh --stage mcp

# Team C (AI Engineering — ADK Specialist + Vertex AI Memory Bank):
bash deploy_commands.sh --stage agent

# Team D (Gemini Enterprise Admin — OAuth Authorization + Front-Door Agent Registration):
bash deploy_commands.sh --stage frontdoor

# Or single-team end-to-end deploy in Google Cloud Shell:
bash deploy_commands.sh
\`\`\`
`;
}

function buildCloudShellCommands(params, targetDirRel, mode) {
  const proj = params.gcp.project_id || '<PROJECT_ID>';
  const dir = targetDirRel || `${params.use_case.id.replace(/[^a-zA-Z0-9_-]/g, '-')}-sandbox`;
  const bundle = `${dir}-cloudshell-bundle.tar.gz`;
  const opt = params.integration_option;
  const usesCr = opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx';
  const hasApigee = usesCr && params.gcp?.enterprise_gateway === 'apigee_mcp';
  const baseSetup = [
    `mkdir -p ~/ge-sap-deploy && tar -xzf ~/${bundle} -C ~/ge-sap-deploy`,
    `cd ~/ge-sap-deploy/${dir}`,
    `gcloud config set project ${proj}`
  ];

  if (mode === 'modular' || hasApigee) {
    const stages = [
      '',
      '# Stage 1 — Cloud Platform / IAM (add --skip-secret-check if running before SAP Basis hands over secrets):',
      'bash deploy_commands.sh --stage bootstrap'
    ];
    if (usesCr) {
      stages.push('', '# Optional (10s) — Pre-deploy SAP Basis probe (TLS cert expiry, OAuth edge & $metadata):');
      stages.push('bash preflight_sap.sh');
      stages.push('', '# Stage 2 — Private Cloud Run BYO-MCP + BigQuery Metering & Cloud Monitoring:');
      stages.push('bash deploy_commands.sh --stage mcp');
    }
    if (hasApigee) {
      stages.push('', '# Stage 2B — Apigee X MCP Proxy (patches CLOUD_RUN_URL, binds Token Creator IAM, deploys & smoke-tests /health):');
      stages.push('APIGEE_ENV=eval bash deploy_apigee_proxy.sh');
    }
    if (opt !== 'joule_a2a') {
      stages.push('', '# Stage 3 — Vertex AI Agent Engine (ADK Specialist + Memory Bank):');
      stages.push('bash deploy_commands.sh --stage agent');
    }
    stages.push('', '# Stage 4 — Gemini Enterprise Front-Door (OAuth 2.0 Authorization + Agent Registration):');
    stages.push('bash deploy_commands.sh --stage frontdoor');
    return [...baseSetup, ...stages].join('\n');
  }

  return [...baseSetup, 'bash deploy_commands.sh'].join('\n');
}

function buildAntigravityPrompt(params) {
  const slug = params.use_case.id.replace(/[^a-zA-Z0-9_-]/g, '-');
  const folder = `${slug}-sandbox`;
  const modeLine = params.all_apis_enabled
    ? 'All SAP OData APIs are confirmed enabled in SAP. Run local verification and guide me through executing deploy_commands.sh (or modular --stage bootstrap/mcp/agent/frontdoor) in Google Cloud Shell.'
    : 'SAP Basis activation is still pending. Run this in Offline Dry-Run mode (scaffold, verify_odata_mcp_local.sh, and register_ge_frontdoor.py --dry-run only — or Cloud Platform pre-provisioning via --stage bootstrap --skip-secret-check).';

  return `Read ${folder}/install_params.json generated by the GE <-> SAP Setup Studio and execute a parameter-driven installation using setup-wizard/apply_install_params.py and the workspace skills (integration_option="${params.integration_option}", autonomy_mode="${params.autonomy.mode}", project_id="${params.gcp.project_id || '<YOUR_GCP_PROJECT>'}"). ${modeLine}`;
}

function validateSapOauthScope(scope, opt) {
  const s = String(scope || '').trim();
  if (opt === 'basic_sbx' || opt === 'joule_a2a') return '';
  if (!s) return 'OAuth Scope cannot be blank.';
  if (/\s/.test(s)) return 'OAuth Scope cannot contain spaces.';
  if (!/^[A-Za-z0-9_./:-]+$/.test(s)) return 'Use only letters, digits, _, -, ., /, or :.';
  if (opt === 'nobtp' && s.length > 40) return `Exceeds SAP OA2_SD_SC CHAR 40 limit (${s.length}/40).`;
  return '';
}

function detectSecurityWarnings(params) {
  const warnings = [];
  if (SECRET_LEAK_RE.test(JSON.stringify(params))) {
    warnings.push('Potential plaintext JWT, PAT, or private key detected! Replace with a Google Secret Manager secret name.');
  }
  const opt = params.integration_option;
  const gsmChecks = [
    ...(opt !== 'basic_sbx' ? [['OAuth Client Secret GSM Name', params.auth.oauth_client_secret_gsm_name]] : []),
    ...(opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx'
      ? [['SAP Technical User Password GSM Name', params.auth.sap_metadata_password_gsm_secret]]
      : []),
    ...(opt === 'btp_pp'
      ? [['BTP Destination Secret GSM Name', params.auth.btp_dest_client_secret_gsm_name]]
      : [])
  ];
  for (const [label, val] of gsmChecks) {
    if (val && !GSM_NAME_RE.test(val)) {
      warnings.push(`${label} must be a Secret Manager secret name (letters, digits, hyphens, underscores only — never a raw password).`);
    }
  }
  if (opt === 'nobtp' || opt === 'btp_pp' || opt === 'sap_mcp_btp') {
    for (const a of params.apis || []) {
      const err = validateSapOauthScope(a.oauth_scope, opt);
      if (err) {
        warnings.push(`Invalid OAuth Scope for ${a.service_name || a.slug}: ${err} Fix via ✎ in Step 1.`);
      }
    }
  }
  return warnings;
}

function buildTroubleshootingPreview(params) {
  const proj = params.gcp.project_id || '<PROJECT_ID>';
  const region = params.gcp.region || 'us-central1';
  const crSvc = params.gcp.cloud_run_service || '<CLOUD_RUN_SERVICE>';
  const bqDs = params.metering.bq_dataset || 'sap_mcp_governance';
  const sapClient = params.auth.sap_client || '100';
  return `# Troubleshooting & Diagnostics Quick Reference

## 1. Surface Exact SAP / APIM HTTP Status Codes ([egress])
gcloud logging read \\
  'resource.type="cloud_run_revision" AND resource.labels.service_name="${crSvc}" AND (textPayload:"[egress]" OR jsonPayload.event_type="sap_byomcp_telemetry" OR severity>=ERROR)' \\
  --project=${proj} --limit=25 --format="value(timestamp,severity,textPayload,jsonPayload)"

## 2. Common Fixes
- HTTP 401 "error=authentication_failed" on >15-char OData services (while other services return 200): In /nSICF -> /sap/opu/odata/sap/<service> -> Change -> Handler List, switch /IWFND/CL_SODATA_HTTP_HNDL_OAT to /IWFND/CL_SODATA_HTTP_HANDLER -> Save.
- OAuth Scope missing in /nSOAUTH2 for pre-activated *_CDS views (e.g. C_TRIALBALANCE_CDS): Run /nSA38 -> /IWFND/R_OAUTH_SCOPES (Create OAuth scope for service), then assign in /nSOAUTH2.
- Apigee X HTTP 500 GoogleTokenGenerationFailure: Run 'APIGEE_ENV=eval bash deploy_apigee_proxy.sh' (enables iamcredentials.googleapis.com and binds roles/iam.serviceAccountTokenCreator to service-<PROJECT_NUMBER>@gcp-sa-apigee.iam.gserviceaccount.com).
- HTTP 401 "Anmeldung fehlgeschlagen" / "Logon failed": Request reached SAP S/4HANA ABAP ICF! Confirm your SU01 email matches your BTP/IAS login (CERTRULE), or clear SAP_CLIENT (${sapClient}) if BTP Destination already injects it:
  gcloud run services update ${crSvc} --project=${proj} --region=${region} --update-env-vars="SAP_CLIENT="
- 502 SAP_UPSTREAM_ERROR / MarshalJSON: Run the [egress] command above to see the underlying HTTP 401/403/404/500/503 status from SAP/APIM.
- 404 ApplicationNotFound on SAP API Management: Set the Outbound OData Proxy Path in Step 4A (e.g. /API_SALES_ORDER_SRV/).
- 504 SAP_UPSTREAM_TIMEOUT on cold POST (Create): First ABAP compile can exceed 30s — query SAP before retrying to avoid duplicate documents.
- OAuth popup failure: Verify https://vertexaisearch.cloud.google.com/oauth-redirect is allowlisted and Secret Manager holds the real client secret (not a placeholder string).

## 3. Query BigQuery Metering (Partitioned Table — NO _* suffix!)
bq query --use_legacy_sql=false --project_id=${proj} '
SELECT timestamp, jsonPayload.service_slug, jsonPayload.crud_verb, jsonPayload.digital_access_category,
       jsonPayload.billable_items, jsonPayload.policy_decision, jsonPayload.status_code, jsonPayload.latency_ms
FROM \`${proj}.${bqDs}.run_googleapis_com_stdout\`
WHERE jsonPayload.event_type = "sap_byomcp_telemetry" AND resource.labels.service_name = "${crSvc}"
ORDER BY timestamp DESC LIMIT 20'
`;
}

function detectMissingLiveFields(params) {
  const missing = [];
  const opt = params.integration_option;
  const gcp = params.gcp;
  const auth = params.auth;

  if (!gcp.project_id) missing.push('GCP Project ID');
  if (!state.gcp.region) missing.push('GCP Region');
  if (!gcp.gemini_enterprise_engine_id) missing.push('Gemini Enterprise Engine (App) ID');
  if (!state.gcp.agent_display_name) missing.push('Agent Display Name');
  const noOAuth = opt === 'basic_sbx';
  if (!noOAuth && !state.gcp.ge_authorization_id) missing.push('Discovery Engine Authorization ID');
  if ((opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx') && !state.gcp.cloud_run_service) {
    missing.push('Cloud Run Service Name');
  }
  if (!noOAuth) {
    if (!auth.oauth_client_id) missing.push('OAuth 2.0 Client ID');
    if (!auth.oauth_client_secret_gsm_name) missing.push('OAuth Client Secret (GSM Name)');
    if (!auth.oauth_authorize_url) missing.push('OAuth Authorize Endpoint URL');
    if (!auth.oauth_token_url) missing.push('OAuth Token Endpoint URL');
  }

  if (opt === 'nobtp') {
    if (!auth.sap_base_url) missing.push('SAP Base URL (ICM HTTPS)');
    if (!auth.sap_client) missing.push('SAP Client');
    if (!auth.use_public_ca && !auth.sap_ca_cert_file) missing.push('SAP ICM Public Certificate (upload or toggle Public CA)');
    if (!auth.sap_metadata_user) missing.push('Startup $metadata User');
    if (!auth.sap_metadata_password_gsm_secret) missing.push('Startup $metadata Password (GSM Name)');
    if (!gcp.vpc_network) missing.push('Direct VPC Network');
  } else if (opt === 'basic_sbx') {
    if (!auth.sap_base_url) missing.push('SAP SBX Base URL (ICM HTTPS)');
    if (!auth.sap_client) missing.push('SAP Client');
    if (!auth.use_public_ca && !auth.sap_ca_cert_file) missing.push('SAP ICM Public Certificate (upload or toggle Public CA)');
    if (!auth.sap_metadata_user) missing.push('SAP SBX Technical User (/nSU01)');
    if (!auth.sap_metadata_password_gsm_secret) missing.push('SAP SBX Password (GSM Name)');
  } else if (opt === 'btp_pp') {
    if (!auth.sap_base_url) missing.push('SAP API Base URL (BTP / APIM Host)');
    if (!auth.btp_destination_name) missing.push('BTP Destination Name');
    if (!auth.btp_dest_api_url || !auth.btp_dest_token_url || !auth.btp_dest_client_id) {
      missing.push('SAP BTP Destination Service URLs & Client ID');
    }
    if (!auth.btp_dest_client_secret_gsm_name) missing.push('BTP Destination Secret (GSM Name)');
  } else if (opt === 'sap_mcp_btp') {
    if (!auth.btp_mcp_server_urls) missing.push('Managed SAP BTP MCP Server URL(s)');
  } else if (opt === 'joule_a2a') {
    if (!auth.joule_agent_card_url) missing.push('SAP Joule A2A Agent Card URL');
  }

  if ((opt === 'nobtp' || opt === 'btp_pp' || opt === 'basic_sbx') && gcp.enterprise_gateway === 'apigee_mcp' && !gcp.apigee_base_url) {
    missing.push('Apigee Host Base URL');
  }

  return missing;
}

function updateTopBarAndRail() {
  const statelessItem = document.getElementById('guardrail-stateless');
  if (statelessItem) statelessItem.style.display = serverCapabilities.hosted_stateless ? 'flex' : 'none';
  const regLabel = document.getElementById('registry-btn-label');
  if (regLabel) regLabel.textContent = `Registry (${registryEntries.length})`;

  const opt = getCurrentIntegration();
  const selectedCount = getSelectedApis().length;
  const enabledCount = getSelectedApis().filter((a) => a.enabled_in_sap).length;
  const params = buildInstallParams();
  const missingCount = detectMissingLiveFields(params).length;

  const step4Meta = state.gcp.project_id
    ? `${state.gcp.project_id} (${missingCount ? `${missingCount} left` : 'ready'})`
    : serverCapabilities.hosted_stateless
    ? `${missingCount} required fields`
    : 'Enter SAP & GCP params';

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
      meta: step4Meta,
      done: state.step > 4 && detectSecurityWarnings(params).length === 0 && missingCount === 0
    },
    {
      num: 5,
      title: 'Review, Validate & Deploy',
      meta: state.lastRunResult?.validation?.overall_pass
        ? 'Checks Passed · Ready'
        : serverCapabilities.hosted_stateless
        ? 'Download Cloud Shell Bundle'
        : 'Validate & Launch',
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
  const isCustomMode = state.useCaseId === 'custom_sap_usecase';
  const blueprintItems = INDUSTRY_USE_CASES.filter((item) => item.id !== 'custom_sap_usecase');
  const cards = blueprintItems.map((item) => {
    const existing = getRegistryEntriesForUseCase(item.id);
    const hasLive = existing.some((e) => e.status === 'live');
    const regPill = existing.length
      ? `<span class="pill-tag ${hasLive ? 'green' : 'purple'}">${
          hasLive ? `Live (${existing.length})` : `Recorded (${existing.length})`
        }</span>`
      : '';
    const verifiedPill =
      item.maturity === 'verified'
        ? '<span class="pill-tag green" title="Tested end-to-end against live SAP S/4HANA 2022 & Gemini Enterprise">Live-Verified</span>'
        : '<span class="pill-tag amber" title="Catalog blueprint — verify SAP OData API activation in your landscape">Preview</span>';
    return `
      <button type="button" class="choice-card ${item.id === state.useCaseId ? 'selected' : ''}" data-select-uc="${item.id}">
        <div class="choice-card-top">
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="pill-tag blue">${esc(item.industry)}</span>
            ${verifiedPill}
            ${regPill}
          </div>
          <span class="material-symbols-outlined" style="color:var(--md-sys-color-primary)">${esc(item.icon)}</span>
        </div>
        <div class="choice-card-title">${esc(item.name)}</div>
        <div class="choice-card-desc">${esc(item.summary)}</div>
      </button>`;
  }).join('');

  const apiRows = state.apis.length
    ? state.apis
        .map(
          (a, idx) => `
      <tr>
        <td style="width:40px;text-align:center">
          <input type="checkbox" data-toggle-api="${idx}" ${a.selected ? 'checked' : ''} style="width:16px;height:16px;accent-color:var(--md-sys-color-primary);cursor:pointer">
        </td>
        <td>
          <div class="api-service-head">
            <span class="api-service-code">${esc(a.service_name)}</span>
            <span class="api-slug-badge" title="Internal service slug">${esc(a.slug)}</span>
          </div>
          <div class="api-odata-path">${esc(a.odata_path)}</div>
          ${a.entities ? `<div class="field-hint" style="margin-top:3px">${esc(a.entities)}</div>` : ''}
          ${a.reason ? `<div class="api-reason">↳ ${esc(a.reason)}</div>` : ''}
        </td>
        <td style="width:34%">
          ${(() => {
            const scopeVal = String(a.oauth_scope || '');
            const scopeErr = a.selected ? validateSapOauthScope(scopeVal, state.integrationOption) : '';
            if (state.editingScopeIdx === idx) {
              return `
                <div class="scope-cell-wrap">
                  <input type="text" class="mono api-scope-input ${scopeErr ? 'invalid' : ''}" data-edit-api-scope="${idx}"
                    maxlength="40" value="${esc(scopeVal)}" placeholder="ZAPI_SERVICE_0001"
                    title="SAP OA2_SD_SC CHAR 40 OAuth Scope ID (max 40 chars, no spaces)">
                  <button type="button" class="icon-edit-btn done" data-finish-edit-scope="${idx}" title="Save OAuth Scope (Enter)">
                    <span class="material-symbols-outlined">check</span>
                  </button>
                </div>
                <div class="scope-char-meta">
                  <span>Match exact <code>/nSOAUTH2</code> Scope ID</span>
                  <span class="mono">${scopeVal.length}/40</span>
                </div>
                ${scopeErr ? `<div class="scope-error-msg">${esc(scopeErr)}</div>` : ''}`;
            }
            return `
              <div class="scope-cell-wrap">
                <span class="api-scope-readonly ${scopeErr ? 'invalid' : ''}" title="Auto-derived SAP CHAR-40 OAuth Scope — leave as default unless different in your backend SAP /nSOAUTH2 system">${esc(scopeVal || '(missing scope)')}</span>
                <button type="button" class="icon-edit-btn" data-start-edit-scope="${idx}" title="Edit only if the OAuth Scope name differs in your backend SAP /nSOAUTH2 system">
                  <span class="material-symbols-outlined">edit</span>
                </button>
              </div>
              ${scopeErr ? `<div class="scope-error-msg">${esc(scopeErr)}</div>` : ''}`;
          })()}
        </td>
        <td style="width:165px">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            ${
              /^(Z|Y|\/)/i.test(String(a.service_name || '').trim())
                ? `<span class="pill-tag amber" style="white-space:nowrap" title="Customer-namespace Z*/Y* OData service — verify Clean Core Tier-1 (C1-released CDS/RAP or released BAPI wrapper) & SAP CoE allowlist">Custom Z* · Tier-1</span>`
                : `<span class="pill-tag green" style="white-space:nowrap" title="SAP-released standard OData service (SAP Business Accelerator Hub / api.sap.com)">SAP Released</span>`
            }
            ${
              a.discovered
                ? `<span class="pill-tag blue">Auto-Discovered</span><button type="button" class="btn btn-outlined btn-sm" data-remove-api="${idx}">Remove</button>`
                : a.isCustom
                ? `<button type="button" class="btn btn-outlined btn-sm" data-remove-api="${idx}">Remove</button>`
                : ''
            }
          </div>
        </td>
      </tr>`
        )
        .join('')
    : `<tr><td colspan="4" style="text-align:center;padding:18px;color:var(--md-sys-color-on-surface-variant)">No SAP OData services added yet — describe your scenario above and click <strong>Discover SAP APIs Automatically</strong>, or add a service manually below.</td></tr>`;

  const disc = isCustomMode ? state.discoveryResult : null;
  const sourceLabels = {
    offline_skill_catalog: 'SAP API Catalog (Instant Offline Match)',
    cloud_shell_vertex_ai: 'Cloud Shell Vertex AI Discovery',
    byok_gemini_skill: 'BYO Gemini API Discovery'
  };
  const customDiscoveryHtml = isCustomMode
    ? `<div class="discovery-panel" style="margin-top:0">
         <div class="discovery-header">
           <div class="discovery-title">
             <span class="material-symbols-outlined">auto_awesome</span>
             SAP API Auto-Discovery
           </div>
           <span class="pill-tag green">Instant · Offline Catalog</span>
         </div>
         <div class="field">
           <label for="input-custom-uc-desc">Describe Your SAP Business Problem (Plain English, T-Codes, or Modules)</label>
           <textarea id="input-custom-uc-desc" rows="3" placeholder="e.g. Triage customer credit holds on sales orders, overdue AR invoices, and blocked billing documents across company codes...">${esc(state.customProblemDesc)}</textarea>
         </div>
         <div class="prompt-chips">
           <span class="field-hint" style="margin-right:2px">Try example:</span>
           ${DISCOVERY_EXAMPLE_PROMPTS.map(
             (ex, i) => `<button type="button" class="prompt-chip" data-example-prompt="${i}">${esc(ex.label)}</button>`
           ).join('')}
         </div>
         <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
           <button type="button" id="btn-discover-apis-offline" class="btn btn-primary btn-sm" ${state.isDiscoveringApis ? 'disabled' : ''}>
             <span class="material-symbols-outlined" style="font-size:17px">auto_awesome</span>
             ${state.isDiscoveringApis ? 'Discovering SAP APIs…' : 'Discover SAP APIs Automatically'}
           </button>
           <span class="field-hint">Auto-fills the SAP OData table below, <code>ZAPI_*</code> scopes, <code>PFCG</code> objects &amp; <code>SAP_BASIS_HANDOFF.md</code>.</span>
         </div>
         ${
           state.discoveryError
             ? `<div class="info-banner red"><span class="material-symbols-outlined">error</span><div>${esc(state.discoveryError)}</div></div>`
             : ''
         }
         ${
           disc
             ? disc.count === 0
               ? (() => {
                   const vg = disc.verification_guidance || {};
                   const safeHubUrl =
                     typeof vg.api_hub_url === 'string' && vg.api_hub_url.startsWith('https://api.sap.com/')
                       ? vg.api_hub_url
                       : 'https://api.sap.com/';
                   const steps = Array.isArray(vg.steps) && vg.steps.length ? vg.steps : disc.customizing_notes || [];
                   return `<div class="info-banner amber" style="align-items:flex-start">
                     <span class="material-symbols-outlined" style="margin-top:2px">verified_user</span>
                     <div style="width:100%">
                       <strong>No Verified SAP API Match — Abstaining Instead of Guessing</strong>
                       <div style="margin-top:4px;font-size:12.5px;line-height:1.45">${esc(
                         vg.message ||
                           'No verified standard SAP OData APIs confidently matched your description. Rather than guessing potentially wrong APIs, the service table was left empty.'
                       )}</div>
                       ${
                         vg.sap_tcodes
                           ? `<div class="field-hint" style="margin-top:5px">SAP GUI T-Codes to verify with Basis / Functional team: <code>${esc(vg.sap_tcodes)}</code></div>`
                           : ''
                       }
                       ${
                         steps.length
                           ? `<ul style="margin:6px 0 0 18px;padding:0;font-size:12px;line-height:1.5">${steps
                               .map((s) => `<li>${esc(s)}</li>`)
                               .join('')}</ul>`
                           : ''
                       }
                       <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                         <a href="${esc(safeHubUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-outlined btn-sm" style="display:inline-flex;align-items:center;gap:5px;text-decoration:none">
                           <span class="material-symbols-outlined" style="font-size:15px">open_in_new</span>Search SAP Business Accelerator Hub (api.sap.com)
                         </a>
                         <span class="field-hint">Or expand <strong>Deep AI Discovery</strong> below, or add verified services via <strong>+ Add</strong>.</span>
                       </div>
                     </div>
                   </div>`;
                 })()
               : `<div class="info-banner ${disc.low_confidence ? 'amber' : 'green'}">
                    <span class="material-symbols-outlined">${disc.low_confidence ? 'info' : 'verified'}</span>
                    <div>
                      <strong>Populated ${disc.count} SAP OData APIs</strong> via <code>${esc(sourceLabels[disc.source] || disc.source)}</code>
                      ${disc.matched_domains && disc.matched_domains.length ? ` · Modules: <strong>${esc(disc.matched_domains.join(', '))}</strong>` : ''}
                      <div class="field-hint" style="margin-top:3px">Review, uncheck, or add custom <code>Z*</code> services in the table right below.</div>
                    </div>
                  </div>`
             : ''
         }
         <details class="doc-drawer" style="margin-top:2px">
           <summary>
             <span class="material-symbols-outlined">psychology</span>
             <span>Deep AI Discovery (Optional — Niche SAP Modules Using Your Own Credentials)</span>
             <span class="doc-badge">Bring Your Own Key / Vertex AI</span>
           </summary>
           <div style="padding:10px 14px 14px">
             <div class="field-hint">For niche SAP modules (e.g. Treasury, IS-U, EWM, or custom ABAP), run Deep AI Discovery using <strong>your own</strong> Vertex AI or Gemini API credentials:</div>
             <div class="discovery-subgrid">
               <div class="discovery-subcard">
                 <div style="font-weight:700;font-size:12.5px">Option A — Run in Your Cloud Shell (Vertex AI)</div>
                 <div class="field-hint">Executes <code>gemini-2.5-flash</code> inside your own GCP project using your <code>gcloud</code> token, then paste the JSON output here:</div>
                 <div style="display:flex;gap:8px;flex-wrap:wrap">
                   <button type="button" id="btn-copy-cloudshell-discover" class="btn btn-outlined btn-sm">
                     <span class="material-symbols-outlined" style="font-size:15px">content_copy</span>Copy Cloud Shell Command
                   </button>
                 </div>
                 <textarea id="input-import-discovery-json" rows="3" class="mono" placeholder='Paste JSON output from Cloud Shell here ({"apis": [...]})'>${esc(state.importDiscoveryJsonText)}</textarea>
                 <button type="button" id="btn-import-discovery-json" class="btn btn-tonal btn-sm" ${state.isDiscoveringApis ? 'disabled' : ''}>
                   <span class="material-symbols-outlined" style="font-size:15px">download_done</span>Apply Cloud Shell JSON to Table
                 </button>
               </div>
               <div class="discovery-subcard">
                 <div style="font-weight:700;font-size:12.5px">Option B — Ephemeral BYO Gemini API Key</div>
                 <div class="field-hint">Key stays strictly in browser RAM for this request only — never saved to <code>localStorage</code>, disk, or server logs.</div>
                 <div class="field">
                   <label for="input-byok-gemini-key">Your Gemini API Key (Google AI Studio)</label>
                   <input type="password" id="input-byok-gemini-key" class="mono" autocomplete="off" placeholder="AIza..." value="${esc(ephemeralByokKey)}">
                 </div>
                 <button type="button" id="btn-discover-apis-byok" class="btn btn-outlined btn-sm" ${state.isDiscoveringApis ? 'disabled' : ''}>
                   <span class="material-symbols-outlined" style="font-size:15px">key</span>Discover with My Gemini Key
                 </button>
               </div>
             </div>
           </div>
         </details>
         <div class="grid-2" style="margin-top:4px">
           <div class="field"><label>Custom Use-Case Name</label><input type="text" id="input-custom-uc-name" value="${esc(state.customUseCaseName)}" placeholder="e.g. Sales Order BTP Specialist (auto-filled by Discovery)"></div>
           <div class="field"><label>Industry / Domain</label><input type="text" id="input-custom-uc-industry" value="${esc(state.customIndustry)}" placeholder="e.g. Order-to-Cash / Finance (auto-filled by Discovery)"></div>
         </div>
       </div>`
    : '';

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 1 of 5 · Use Case &amp; SAP APIs</div>
        <h2 class="hero-title">Define Your Business Use Case &amp; Recommended SAP APIs</h2>
        <p class="hero-desc">Choose a pre-built industry blueprint or switch to <strong>Describe Your Own Use Case</strong> to auto-discover SAP S/4HANA or ECC OData APIs from plain English.</p>
        <div class="how-it-works-strip" aria-label="How it works">
          <span><strong>How it works:</strong></span>
          <span class="how-step-pill"><b>1</b> Pick or discover SAP APIs</span>
          <span aria-hidden="true">→</span>
          <span class="how-step-pill"><b>2</b> Configure Auth &amp; GCP</span>
          <span aria-hidden="true">→</span>
          <span class="how-step-pill"><b>3</b> Download &amp; run in Cloud Shell</span>
        </div>
      </div>
      <div class="edition-wrap">
        <div class="segmented-group" role="group" aria-label="SAP Edition" title="Tailors SAP Basis Handoff and Custom Discovery for S/4HANA Private/On-Prem OData APIs vs. ECC 6.0 /nSEGW BAPI wrappers">
          <button type="button" class="segmented-btn ${state.sapEdition === 'SAP S/4HANA' ? 'active' : ''}" data-edition="SAP S/4HANA">S/4HANA (Private / On-Prem)</button>
          <button type="button" class="segmented-btn ${state.sapEdition === 'SAP ECC 6.0' ? 'active' : ''}" data-edition="SAP ECC 6.0">SAP ECC 6.0</button>
        </div>
        <div class="edition-caption">On <strong>S/4HANA Public Cloud</strong>? Use <strong>Option 4 (SAP Joule A2A)</strong> in Step 3 via <a href="https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration" target="_blank" rel="noopener noreferrer">SAP Agent Gateway</a>.</div>
      </div>
    </div>

    ${renderStepDoc(1)}

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title">
          <span class="material-symbols-outlined">${isCustomMode ? 'auto_awesome' : 'category'}</span>
          <span>${isCustomMode ? 'Custom SAP Use Case &amp; API Auto-Discovery' : 'Industry Use-Case Blueprints'}</span>
        </div>
        <div class="segmented-group" role="tablist" aria-label="Use-Case Selection Mode">
          <button type="button" role="tab" aria-selected="${!isCustomMode}" class="segmented-btn ${!isCustomMode ? 'active' : ''}" data-uc-mode="blueprints">
            Industry Blueprints (${blueprintItems.length})
          </button>
          <button type="button" role="tab" aria-selected="${isCustomMode}" class="segmented-btn ${isCustomMode ? 'active' : ''}" data-uc-mode="custom">
            ✨ Describe Your Own Use Case
          </button>
        </div>
      </div>
      ${isCustomMode ? customDiscoveryHtml : `<div class="grid-2">${cards}</div>`}
      ${
        state.sapEdition === 'SAP ECC 6.0'
          ? `<div class="info-banner amber">
               <span class="material-symbols-outlined">info</span>
               <div><strong>SAP ECC 6.0 Guidance:</strong> ${esc((disc && disc.ecc_equivalent) || uc.ecc_equivalent)}</div>
             </div>`
          : ''
      }
    </section>

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">api</span>Recommended SAP OData Services (${getSelectedApis().length} selected)</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <button type="button" id="btn-view-handoff-step1" class="btn btn-tonal btn-sm" title="Open formatted, printable HTML checklist in a new browser tab">
            <span class="material-symbols-outlined" style="font-size:16px">open_in_new</span>View Basis Handoff (HTML)
          </button>
          <button type="button" id="btn-download-handoff-step1" class="btn btn-outlined btn-sm" title="Download raw SAP_BASIS_HANDOFF.md">
            <span class="material-symbols-outlined" style="font-size:16px">download</span>.md
          </button>
        </div>
      </div>
      <div class="table-helper-bubble">
        <span class="material-symbols-outlined">info</span>
        <span><strong>SAP OAuth Scopes (<code>CHAR 40</code>):</strong> Pre-filled using SAP's standard naming formula — leave as default. Click <strong>✎</strong> on a row only if the OAuth Scope ID is named differently in your backend SAP <code>/nSOAUTH2</code> system.</span>
      </div>
      <div class="api-table-wrap">
        <table class="api-table">
          <thead>
            <tr>
              <th style="width:40px;text-align:center">Use</th>
              <th>SAP OData Service, Path &amp; Entities</th>
              <th style="width:34%">OAuth Scope (ZAPI_*)</th>
              <th style="width:165px">Clean Core Tier</th>
            </tr>
          </thead>
          <tbody>${apiRows}</tbody>
        </table>
      </div>

      <div style="margin-top:8px;padding:10px 12px;border-radius:10px;border:1px solid var(--md-sys-color-outline-variant);background:var(--md-sys-color-surface-container-low, #f8fafd)">
        <label class="checkbox-banner ${state.cleanCoreStrict ? 'checked' : ''}" style="padding:4px 6px;margin:0;border:none;background:transparent">
          <input type="checkbox" id="chk-clean-core-strict" ${state.cleanCoreStrict ? 'checked' : ''}>
          <div style="font-size:12px;line-height:1.4">
            <strong>Enforce SAP-Released Standard APIs Only (Strict Clean Core Level A)</strong>
            <div class="field-hint">Blocks custom <code>Z*</code>/<code>Y*</code> OData wrappers during selection &amp; validation. Leave unchecked only if your SAP CoE explicitly allowlists Clean Core Tier-1 <code>Z*</code> RAP / C1-released CDS or ECC <code>/nSEGW</code> BAPI wrappers.</div>
          </div>
        </label>
        ${
          state.cleanCoreStrict && getSelectedApis().some((a) => /^(Z|Y|\/)/i.test(String(a.service_name || '').trim()))
            ? `<div class="info-banner amber" style="margin-top:8px;padding:8px 10px"><span class="material-symbols-outlined" style="font-size:17px">warning</span><div><strong>Strict Clean Core Alert:</strong> Uncheck or remove custom <code>Z*</code> service(s) above before validating, or switch back to Tier-1 Governed <code>Z*</code> mode.</div></div>`
            : ''
        }
      </div>

      <div class="grid-3" style="align-items:end;padding-top:10px;margin-top:8px;border-top:1px solid var(--md-sys-color-outline-variant)">
        <div class="field">
          <label>Add Additional SAP Service (Name)</label>
          <input type="text" id="new-api-name" class="mono" placeholder="e.g. API_BUSINESS_PARTNER or ZAPI_WARRANTY_SRV">
        </div>
        <div class="field">
          <label>OData Path (v2 or v4)</label>
          <input type="text" id="new-api-path" class="mono" placeholder="/sap/opu/odata/sap/API_BUSINESS_PARTNER/">
        </div>
        <div class="field">
          <label>OAuth Scope (S_SCOPE)</label>
          <div style="display:flex;gap:8px">
            <input type="text" id="new-api-scope" class="mono" placeholder="ZAPI_BUSINESS_PARTNER_0001">
            <button type="button" id="btn-add-custom-api" class="btn btn-outlined btn-sm" style="white-space:nowrap">+ Add</button>
          </div>
        </div>
      </div>

      <div class="info-banner blue">
        <span class="material-symbols-outlined">extension</span>
        <div>
          <strong>Modular SAP Core + Optional Enterprise Grounding:</strong> This wizard configures your SAP ERP layer cleanly, and lets you optionally attach an Enterprise Policy / Document Data Store (Vertex AI Search — GCS, Drive, SharePoint) in Step 4 without touching SAP.
        </div>
      </div>
    </section>

    <div class="stage-footer">
      <span class="field-hint">
        Need SAP Basis to activate these first?
        <button type="button" id="btn-view-handoff-step1-link" style="background:none;border:none;padding:0;color:var(--md-sys-color-primary);font:inherit;font-weight:600;text-decoration:underline;cursor:pointer">Open SAP Basis Handoff in HTML tab</button>
        or download <code>SAP_BASIS_HANDOFF.md</code> above.
      </span>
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
          <td style="width:44px;text-align:center">
            <input type="checkbox" data-toggle-enabled="${idx}" ${
        a.enabled_in_sap ? 'checked' : ''
      } style="width:18px;height:18px;accent-color:var(--md-ref-palette-green50);cursor:pointer">
          </td>
          <td>
            <span class="api-service-code">${esc(a.service_name)}</span>
            <div class="api-odata-path">${esc(a.odata_path)}</div>
          </td>
          <td><code>${esc(a.oauth_scope)}</code></td>
          <td><div class="verb-chips">${verbChips}</div></td>
          <td style="white-space:nowrap">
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

    ${renderStepDoc(2)}

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="material-symbols-outlined">task_alt</span>SAP OData API Enablement Confirmation</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <button type="button" id="btn-view-handoff-step2" class="btn btn-tonal btn-sm" title="Open formatted Basis Checklist in a new HTML tab">
            <span class="material-symbols-outlined" style="font-size:16px">open_in_new</span>View Basis Checklist (HTML)
          </button>
          <button type="button" id="btn-download-handoff-step2" class="btn btn-outlined btn-sm" title="Download raw SAP_BASIS_HANDOFF.md">
            <span class="material-symbols-outlined" style="font-size:16px">download</span>.md
          </button>
        </div>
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
            <tr>
              <th style="width:56px;text-align:center">Enabled</th>
              <th>SAP OData Service &amp; Path</th>
              <th style="width:31%">OAuth Scope</th>
              <th style="width:175px;white-space:nowrap">SoD CRUD Matrix</th>
              <th style="width:130px;white-space:nowrap">Basis Status</th>
            </tr>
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
                 <label>Optional HITL Signing Secret (Google Secret Manager Name) ${gsmStatusBadge(state.autonomy.hitl_signing_secret_gsm_name)}</label>
                 <input type="text" id="input-hitl-gsm" list="dl-gsm-secrets" class="mono" placeholder="e.g. sap-hitl-hmac-secret (leave blank for ephemeral key)" value="${esc(state.autonomy.hitl_signing_secret_gsm_name)}">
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
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <span class="pill-tag ${o.maturity === 'verified' ? 'green' : 'amber'}" style="width:fit-content">${esc(o.maturityLabel || (o.maturity === 'verified' ? 'Live-Verified' : 'Preview'))}</span>
          <span class="pill-tag ${o.isNonProd ? 'amber' : 'blue'}" style="width:fit-content">${esc(o.badge)}</span>
        </div>
        <div class="choice-card-desc">${esc(o.summary)}</div>
      </button>`
  ).join('');

  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 3 of 5 · Integration Architecture Selection</div>
        <h2 class="hero-title">Choose Your SAP ↔ Gemini Enterprise Integration Option</h2>
        <p class="hero-desc">Select how Gemini Enterprise authenticates and reaches SAP. Step 4 dynamically displays only the exact endpoints and credentials required for your chosen path.</p>
      </div>
    </div>

    ${renderStepDoc(3)}

    <section class="m3-card">
      <div class="grid-2" style="align-items:end">
        <div class="field">
          <label for="select-integration-option">Integration Option<span class="req-star">*</span></label>
          <select id="select-integration-option">${optionsHtml}</select>
        </div>
        <div class="field">
          <label>Gemini Enterprise Front-Door Runtime</label>
          <div class="runtime-readonly-box" title="Automatically paired with your chosen integration option">
            <span class="material-symbols-outlined">${opt.id === 'joule_a2a' ? 'hub' : 'smart_toy'}</span>
            <span>${
              opt.id === 'joule_a2a'
                ? '<strong>Federated SAP Joule Agent</strong> (Open A2A · SAP Agent Gateway)'
                : '<strong>ADK Agent Engine Specialist</strong> (Private IAM · Zero-Fabrication Prompt)'
            }</span>
          </div>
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

function renderCertControl() {
  const certChips = workspaceCerts
    .map(
      (c) => `
      <button type="button" class="cert-chip ${!state.auth.use_public_ca && state.auth.sap_ca_cert_file === c.path ? 'active' : ''}" data-pick-cert="${esc(c.path)}">
        <span class="material-symbols-outlined" style="font-size:15px">verified</span>
        <span>${esc(c.path)}</span>
        ${c.cn ? `<span class="field-hint">(CN=${esc(c.cn)})</span>` : ''}
      </button>`
    )
    .join('');

  const isVerified = state.auth.use_public_ca || Boolean(state.certMeta || (state.auth.sap_ca_cert_file && workspaceCerts.some((c) => c.path === state.auth.sap_ca_cert_file)));
  const activeMeta = state.certMeta || workspaceCerts.find((c) => c.path === state.auth.sap_ca_cert_file);

  return `
    <div id="cert-dropzone" class="cert-panel ${isVerified ? 'verified' : ''}">
      <div class="cert-panel-row">
        <div>
          <strong style="font-size:13px">SAP ICM Public TLS Certificate (from <code>/nSTRUST</code> — Public Cert Only, Never Private Key)</strong>
          <div class="field-hint">
            Upload your exported <code>.pem</code>/<code>.crt</code> here (copied into <code>.wizard_certs/</code> &amp; gitignored), pick one found in your workspace, or check Public CA below.
          </div>
        </div>
        ${
          !state.auth.use_public_ca
            ? `<label class="btn btn-tonal btn-sm" for="cert-upload-input" style="cursor:pointer">
                 <span class="material-symbols-outlined" style="font-size:16px">upload_file</span>
                 <span>Upload .pem / .crt</span>
                 <input id="cert-upload-input" type="file" accept=".pem,.crt,.cer,application/x-x509-ca-cert" hidden>
               </label>`
            : ''
        }
      </div>

      <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;font-weight:500;cursor:pointer">
        <input type="checkbox" id="chk-use-public-ca" ${state.auth.use_public_ca ? 'checked' : ''} style="width:16px;height:16px;accent-color:var(--md-sys-color-primary)">
        <span>My SAP ICM uses a Commercial Public Trusted CA (e.g., DigiCert / GlobalSign / Let's Encrypt — no <code>/nSTRUST</code> cert export needed)</span>
      </label>

      ${
        !state.auth.use_public_ca
          ? `${
              certChips
                ? `<div class="cert-chip-row"><span class="field-hint" style="font-weight:600">Detected in workspace:</span>${certChips}</div>`
                : ''
            }
             ${(() => {
               if (!activeMeta) {
                 return `<div class="field">
                      <label>Or Enter Relative Workspace Cert Path</label>
                      <input type="text" class="mono" data-bind="auth.sap_ca_cert_file" value="${esc(state.auth.sap_ca_cert_file)}" placeholder="e.g. sap_icm_cert.pem">
                    </div>`;
               }
               let expiryWarnHtml = '';
               if (activeMeta.not_after) {
                 const parsedExp = Date.parse(activeMeta.not_after);
                 if (!Number.isNaN(parsedExp)) {
                   const daysLeft = Math.floor((parsedExp - Date.now()) / 86400000);
                   if (daysLeft < 0) {
                     expiryWarnHtml = `<div class="info-banner error" style="padding:8px 12px;margin-top:6px"><span class="material-symbols-outlined" style="font-size:17px">event_busy</span><div><strong>SAP ICM Certificate Expired (${Math.abs(daysLeft)} day(s) ago):</strong> Export a renewed SSL Server Standard certificate from <code>/nSTRUST</code> before deploying to avoid TLS handshake failures.</div></div>`;
                   } else if (daysLeft <= 45) {
                     expiryWarnHtml = `<div class="info-banner amber" style="padding:8px 12px;margin-top:6px"><span class="material-symbols-outlined" style="font-size:17px">schedule</span><div><strong>Certificate Expiring Soon (${daysLeft} day(s) remaining):</strong> Plan <code>/nSTRUST</code> renewal before Production cutover.</div></div>`;
                   }
                 }
               }
               return `<div class="info-banner green" style="padding:8px 12px">
                      <span class="material-symbols-outlined" style="font-size:17px">lock</span>
                      <div><strong>Verified Public X.509 Cert:</strong> <code>${esc(activeMeta.path || state.auth.sap_ca_cert_file)}</code>
                      ${activeMeta.cn ? ` · Subject CN=<code>${esc(activeMeta.cn)}</code>` : ''}
                      ${activeMeta.not_after ? ` · Expires <code>${esc(activeMeta.not_after)}</code>` : ''}</div>
                    </div>${expiryWarnHtml}`;
             })()}`
          : `<div class="info-banner green" style="padding:8px 12px">
               <span class="material-symbols-outlined" style="font-size:17px">public</span>
               <div>Public Trusted CA enabled — Cloud Run container will validate SAP TLS strictly against the system CA trust store (<code>TLSv1.2 + CERT_REQUIRED</code>).</div>
             </div>`
      }

      ${
        state.certError
          ? `<div class="info-banner error" style="padding:8px 12px">
               <span class="material-symbols-outlined" style="font-size:17px">gpp_bad</span>
               <div>${esc(state.certError)}</div>
             </div>`
          : ''
      }
    </div>
  `;
}

function renderDatalists() {
  const vpcOpts = gcpDiscovery.vpc_networks.map((v) => `<option value="${esc(v)}">`).join('');
  const secOpts = gcpDiscovery.secrets.map((s) => `<option value="${esc(s)}">`).join('');
  const bktOpts = gcpDiscovery.buckets.map((b) => `<option value="${esc(b)}">`).join('');
  const saOpts = gcpDiscovery.service_accounts.map((s) => `<option value="${esc(s)}">`).join('');
  const geOpts = gcpDiscovery.ge_engines
    .map((e) => `<option value="${esc(e.id)}">${esc(e.display_name || e.id)}</option>`)
    .join('');

  return `
    <datalist id="dl-vpcs">${vpcOpts}</datalist>
    <datalist id="dl-gsm-secrets">${secOpts}</datalist>
    <datalist id="dl-buckets">${bktOpts}</datalist>
    <datalist id="dl-service-accounts">${saOpts}</datalist>
    <datalist id="dl-ge-engines">${geOpts}</datalist>
  `;
}

function renderStep4() {
  const opt = getCurrentIntegration();
  const params = buildInstallParams();
  const warnings = detectSecurityWarnings(params);
  const collisions = detectRegistryCollisions(params);
  const suggested = getSuggestedPlaceholders();
  const derivedScopesHint = getComputedScopes().join(', ');
  const projDisplay = state.gcp.project_id || '<PROJECT_ID>';
  const btpHasBundledMeta = opt.id === 'btp_pp' && hasUploadedMetadataForSelection();
  const btpNeedsMetaSecret =
    opt.id === 'btp_pp' &&
    !btpHasBundledMeta &&
    !state.auth.btp_metadata_destination_name &&
    Boolean(state.auth.sap_metadata_password_gsm_secret || state.auth.sap_metadata_user);

  // Build secret helper commands for every secret required by this option
  const requiredSecrets = [];
  if (opt.id !== 'basic_sbx') {
    requiredSecrets.push({ label: 'OAuth Client Secret', name: state.auth.oauth_client_secret_gsm_name || 'sap-oauth-client-secret' });
  }
  if (opt.id === 'nobtp' || opt.id === 'basic_sbx' || btpNeedsMetaSecret) {
    requiredSecrets.push({
      label: opt.id === 'basic_sbx' ? 'SAP SBX Basic Auth Password' : 'SAP $metadata User Password',
      name: state.auth.sap_metadata_password_gsm_secret || 'sap-metadata-password'
    });
  }
  if (opt.id === 'btp_pp') {
    requiredSecrets.push({
      label: 'BTP Destination Secret',
      name: state.auth.btp_dest_client_secret_gsm_name || 'sap-btp-dest-secret'
    });
  }

  const secretCmdStrips = requiredSecrets
    .map((s, idx) => {
      const exists = gcpDiscovery.loaded && gcpDiscovery.secrets.includes(s.name);
      if (exists) return '';
      const cmd = `printf '%s' '<PASTE_REAL_SECRET>' | gcloud secrets create ${s.name} --data-file=- --project=${projDisplay}`;
      return `
        <div class="copy-cmd-strip">
          <code># ${esc(s.label)}: ${esc(cmd)}</code>
          <button type="button" class="btn btn-tonal btn-sm" data-copy-secret-cmd="${idx}">Copy</button>
        </div>`;
    })
    .filter(Boolean)
    .join('');

  // Section 4A: SAP Backend & TLS
  let card4A = '';
  if (opt.id === 'nobtp' || opt.id === 'basic_sbx') {
    const isSbx = opt.id === 'basic_sbx';
    card4A = `
      <section class="m3-card">
        <div class="m3-card-header">
          <div class="m3-card-title"><span class="step-sub-badge">4A</span>${isSbx ? 'SAP Sandbox (SBX) Backend, TLS &amp; Basic Auth (PoC Only)' : 'SAP Backend &amp; TLS Trust (From SAP Basis)'}</div>
          <span class="pill-tag ${isSbx ? 'amber' : 'blue'}">${isSbx ? 'SBX / PoC Only · Non-Prod' : 'Direct Private VPC'}</span>
        </div>
        ${
          isSbx
            ? `<div class="info-banner amber">
                 <span class="material-symbols-outlined">science</span>
                 <div>
                   <strong>Sandbox / PoC Mode (Non-Production Only):</strong> Skips SAP <code>/nSOAUTH2</code> and SAP BTP completely so you can validate a live SBX PoC in minutes.
                   Passwords stay strictly in <strong>Google Secret Manager</strong> and Cloud Run remains private (<code>--no-allow-unauthenticated</code>).
                   Switch to Option 1–4 before Production for named-user <code>PFCG</code> (<code>sy-uname</code>).
                 </div>
               </div>`
            : ''
        }
        <div class="grid-3">
          <div class="field">
            <label>SAP Base URL (ICM HTTPS)<span class="req-star">*</span></label>
            <input type="url" class="mono" data-bind="auth.sap_base_url" value="${esc(state.auth.sap_base_url)}" placeholder="e.g. https://10.x.x.x:44300">
            <span class="field-hint">Where: SAP GUI <code>/nSMICM</code> → Services (HTTPS port) reached over Direct VPC.</span>
          </div>
          <div class="field">
            <label>SAP Client<span class="req-star">*</span></label>
            <input type="text" class="mono" data-bind="auth.sap_client" value="${esc(state.auth.sap_client)}" placeholder="e.g. 100">
            <span class="field-hint">3-digit SAP logon client (e.g. <code>100</code>, <code>200</code>, <code>400</code>).</span>
          </div>
          <div class="field">
            <label>SAP Cert Hostname (SAP_VHOST)</label>
            <input type="text" class="mono" data-bind="auth.sap_vhost" value="${esc(state.auth.sap_vhost)}" placeholder="e.g. s4h.company.local (auto-filled from uploaded cert CN)">
            <span class="field-hint">TLS SNI hostname from <code>/nSTRUST</code> Subject CN when SAP Base URL uses a private IP.</span>
          </div>
        </div>

        ${renderCertControl()}

        <div class="grid-2">
          <div class="field">
            <label>${isSbx ? 'SAP SBX Technical User (/nSU01)' : 'Startup $metadata Technical User (/nSU01)'}<span class="req-star">*</span></label>
            <input type="text" class="mono" data-bind="auth.sap_metadata_user" value="${esc(state.auth.sap_metadata_user)}" placeholder="${isSbx ? 'e.g. SAP_SBX_POC_RO' : 'e.g. SAP_META_RO'}">
            <span class="field-hint">${isSbx ? 'Dedicated read-only SBX user for PoC OData queries (assign ACTVT=03).' : 'Isolated to startup $metadata compilation; never used on runtime user queries.'}</span>
          </div>
          <div class="field">
            <label>${isSbx ? 'SAP SBX Password (GSM Secret Name)' : 'Startup $metadata Password (GSM Secret Name)'}<span class="req-star">*</span> ${gsmStatusBadge(state.auth.sap_metadata_password_gsm_secret)}</label>
            <input type="text" class="mono" list="dl-gsm-secrets" data-bind="auth.sap_metadata_password_gsm_secret" value="${esc(state.auth.sap_metadata_password_gsm_secret)}" placeholder="e.g. sap-metadata-password">
            <span class="field-hint">Enter only the Google Secret Manager name — never paste the raw password.</span>
          </div>
        </div>
        ${isSbx && secretCmdStrips ? `<div style="display:flex;flex-direction:column;gap:6px"><div class="field-hint" style="font-weight:600">Create missing Secret Manager entry via CLI (replace <code>&lt;PASTE_REAL_SECRET&gt;</code> with the actual password before running):</div>${secretCmdStrips}</div>` : ''}
      </section>`;
  }

  // BTP Subaccount Quick-Fill strip (placed at top of 4A for btp_pp so users fill strictly top-to-bottom)
  const btpQuickStrip = `<div class="quick-builder-strip">
           <div class="field">
             <label>Quick-Fill BTP Subaccount URLs · Subdomain</label>
             <input type="text" id="input-btp-subdomain" class="mono" value="${esc(state.btpQuickSubdomain)}" placeholder="e.g. my-subaccount">
           </div>
           <div class="field" style="max-width:160px">
             <label>BTP Region</label>
             <input type="text" id="input-btp-region" class="mono" value="${esc(state.btpQuickRegion)}" placeholder="us30 / us10 / eu10">
           </div>
           <button type="button" id="btn-build-btp-urls" class="btn btn-tonal btn-sm">Build BTP &amp; XSUAA URLs</button>
         </div>`;

  if (opt.id === 'btp_pp') {
    card4A = `
      <section class="m3-card">
        <div class="m3-card-header">
          <div class="m3-card-title"><span class="step-sub-badge">4A</span>SAP BTP Destination Service &amp; SAP API Endpoint</div>
          <span class="pill-tag blue">OAuth2UserTokenExchange / SAMLBearer</span>
        </div>
        ${btpQuickStrip}
        <div class="grid-3">
          <div class="field">
            <label>SAP API Base URL (BTP Destination "URL" field)<span class="req-star">*</span></label>
            <input type="url" class="mono" data-bind="auth.sap_base_url" value="${esc(state.auth.sap_base_url)}" placeholder="e.g. https://<tenant>.apimanagement.us30.hana.ondemand.com">
            <span class="field-hint">Where: <em>BTP Cockpit → Connectivity → Destinations → your destination → URL</em>.</span>
          </div>
          <div class="field">
            <label>SAP Client (Optional if set on BTP Destination)</label>
            <input type="text" class="mono" data-bind="auth.sap_client" value="${esc(state.auth.sap_client)}" placeholder="e.g. 100 (leave blank if BTP sets sap-client)">
            <span class="field-hint">Target SAP S/4HANA client number; leave blank if your BTP destination already supplies it.</span>
          </div>
          <div class="field">
            <label>BTP Destination Name<span class="req-star">*</span></label>
            <input type="text" class="mono" data-bind="auth.btp_destination_name" value="${esc(state.auth.btp_destination_name)}" placeholder="e.g. S4HANA_PP or SAP_APIM_DEST">
            <span class="field-hint">Where: <em>BTP Cockpit → Connectivity → Destinations</em> (exact Name).</span>
          </div>
          <div class="field">
            <label>BTP Destination API URL<span class="req-star">*</span></label>
            <input type="url" class="mono" data-bind="auth.btp_dest_api_url" value="${esc(state.auth.btp_dest_api_url)}" placeholder="e.g. https://destination-configuration.cfapps.us30.hana.ondemand.com">
            <span class="field-hint">Where: Destination Service Key JSON → <code>uri</code> (or use Quick-Fill above).</span>
          </div>
          <div class="field">
            <label>BTP Destination Token URL<span class="req-star">*</span></label>
            <input type="url" class="mono" data-bind="auth.btp_dest_token_url" value="${esc(state.auth.btp_dest_token_url)}" placeholder="e.g. https://<subdomain>.authentication.us30.hana.ondemand.com/oauth/token">
            <span class="field-hint">Where: Destination Service Key JSON → <code>url</code> + <code>/oauth/token</code>.</span>
          </div>
          <div class="field">
            <label>BTP Destination Client ID<span class="req-star">*</span></label>
            <input type="text" class="mono" data-bind="auth.btp_dest_client_id" value="${esc(state.auth.btp_dest_client_id)}" placeholder="e.g. sb-clone...destination-xsappname...">
            <span class="field-hint">Where: <em>Instances → Destination Service (lite) → Service Key → <code>clientid</code></em>.</span>
          </div>
          <div class="field">
            <label>BTP Destination Secret (GSM Secret Name)<span class="req-star">*</span> ${gsmStatusBadge(state.auth.btp_dest_client_secret_gsm_name)}</label>
            <input type="text" class="mono" list="dl-gsm-secrets" data-bind="auth.btp_dest_client_secret_gsm_name" value="${esc(state.auth.btp_dest_client_secret_gsm_name)}" placeholder="e.g. sap-btp-dest-secret">
            <span class="field-hint">Enter only the Google Secret Manager name holding Destination Service Key <code>clientsecret</code>.</span>
          </div>
          <div class="field">
            <label>Startup $metadata User (Optional — Skip if Uploading XML)</label>
            <input type="text" class="mono" data-bind="auth.sap_metadata_user" value="${esc(state.auth.sap_metadata_user)}" placeholder="e.g. SAP_META_RO (leave blank for OPProxy XML mode)">
            <span class="field-hint">Only needed if your endpoint allows Basic Auth on <code>/$metadata</code>.</span>
          </div>
          <div class="field">
            <label>Startup $metadata Password GSM Name (Optional) ${gsmStatusBadge(state.auth.sap_metadata_password_gsm_secret)}</label>
            <input type="text" class="mono" list="dl-gsm-secrets" data-bind="auth.sap_metadata_password_gsm_secret" value="${esc(state.auth.sap_metadata_password_gsm_secret)}" placeholder="e.g. sap-metadata-password (leave blank if using XML)">
            <span class="field-hint">${btpHasBundledMeta ? 'Not required — bundled OData $metadata XML will warm up schema locally.' : 'Leave blank when uploading OData $metadata XML below.'}</span>
          </div>
        </div>
        <div style="margin-top:4px;padding:12px 14px;border-radius:12px;border:1px solid var(--md-sys-color-outline-variant);background:var(--md-sys-color-surface-container-low);display:flex;flex-direction:column;gap:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
            <strong style="font-size:12.5px">Outbound API Management Proxy Path &amp; Optional $metadata Schema XML</strong>
            <span class="pill-tag blue">Step 1 selects SAP Service · Override Path or Attach EDMX XML Here</span>
          </div>
          <div class="field-hint">
            Leave the path blank to keep Step 1's standard <code>/sap/opu/odata/sap/...</code> path, or enter your SAP API Management Proxy Base Path (from <em>Integration Suite → Configure → APIs</em>, e.g. <code>/API_SALES_ORDER_SRV/</code>).
            If your OPProxy rejects Basic Auth on <code>/$metadata</code>, upload the exported EDMX schema <code>.xml</code> (schema only, zero business data) so <code>deploy_commands.sh</code> skips <code>sap-metadata-password</code> automatically.
          </div>
          ${getSelectedApis()
            .map((a) => {
              const idx = state.apis.indexOf(a);
              const base = (state.auth.sap_base_url || 'https://<tenant>.apimanagement.<region>.hana.ondemand.com').replace(/\/+$/, '');
              const effectivePath = a.apim_path_override || a.odata_path;
              const p = effectivePath.startsWith('/') ? effectivePath : `/${effectivePath}`;
              const uploadedMeta = uploadedMetadataXmls[a.slug];
              return `
                <div class="grid-2" style="align-items:center;gap:10px;padding-top:6px;border-top:1px dashed var(--md-sys-color-outline-variant)">
                  <div class="field">
                    <label><code>${esc(a.slug)}</code> · ${esc(a.service_name)} (APIM Proxy Path Override)</label>
                    <input type="text" class="mono" data-edit-api-path="${idx}" value="${esc(a.apim_path_override || '')}" placeholder="Leave blank for ${esc(a.odata_path)} · or e.g. /${esc(a.service_name)}/">
                  </div>
                  <div style="display:flex;flex-direction:column;gap:6px">
                    <div class="field-hint" style="word-break:break-all">
                      Live Target URL: <code data-live-url-preview="${idx}">${esc(base + p)}</code>
                    </div>
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                      <label class="btn btn-outlined btn-sm" style="cursor:pointer">
                        <span class="material-symbols-outlined" style="font-size:15px">upload_file</span>
                        <span>${uploadedMeta ? 'Replace $metadata XML' : 'Upload $metadata XML (Optional)'}</span>
                        <input type="file" accept=".xml,.edmx,application/xml,text/xml" data-upload-meta-xml="${esc(a.slug)}" hidden>
                      </label>
                      ${
                        uploadedMeta
                          ? `<span class="pill-tag green">${esc(uploadedMeta.name)} (${Math.round(uploadedMeta.bytes / 1024) || 1} KB)</span>
                             <button type="button" class="btn btn-outlined btn-sm" data-clear-meta-xml="${esc(a.slug)}">Clear</button>`
                          : ''
                      }
                    </div>
                  </div>
                </div>`;
            })
            .join('')}
        </div>
        <label class="checkbox-banner ${state.auth.use_public_ca ? 'checked' : ''}" style="padding:10px 14px">
          <input type="checkbox" id="chk-use-public-ca" ${state.auth.use_public_ca ? 'checked' : ''}>
          <div style="font-size:12.5px">
            <strong>Public Trusted CA (Recommended for <code>*.hana.ondemand.com</code> / SAP API Management)</strong>
            <div class="field-hint">Uses the container's standard DigiCert/OS CA trust store — no custom <code>/nSTRUST</code> certificate upload required.</div>
          </div>
        </label>
      </section>`;
  } else if (opt.id === 'sap_mcp_btp') {
    card4A = `
      <section class="m3-card">
        <div class="m3-card-header">
          <div class="m3-card-title"><span class="step-sub-badge">4A</span>Managed SAP BTP MCP Gateway Endpoints</div>
          <span class="pill-tag green">Skips Cloud Run &amp; SAP Cert</span>
        </div>
        <div class="field">
          <label>BTP-Hosted StreamableHTTP MCP Server URL(s) (Comma-Separated)<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.btp_mcp_server_urls" value="${esc(state.auth.btp_mcp_server_urls)}" placeholder="https://sap-mcp-gw.cfapps.us10.hana.ondemand.com/mcp">
          <span class="field-hint">ADK sets <code>SAP_MCP_SKIP_CLOUD_RUN_IAM=true</code> and forwards the user's delegated XSUAA/IAS OAuth Bearer token directly to SAP BTP.</span>
        </div>
      </section>`;
  } else if (opt.id === 'joule_a2a') {
    card4A = `
      <section class="m3-card">
        <div class="m3-card-header">
          <div class="m3-card-title"><span class="step-sub-badge">4A</span>SAP Joule Open Agent2Agent (A2A) Card</div>
          <span class="pill-tag green">Skips Cloud Run &amp; ADK</span>
        </div>
        <div class="field">
          <label>SAP Joule Agent Card URL (<code>/.well-known/agent.json</code>)<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.joule_agent_card_url" value="${esc(state.auth.joule_agent_card_url)}" placeholder="https://joule.btp.company.com/.well-known/agent.json">
          <span class="field-hint">Validated live by <code>register_ge_frontdoor.py</code> before wiring <code>a2aAgentDefinition</code> in Gemini Enterprise.</span>
        </div>
      </section>`;
  }

  // OAuth Quick Builder strip in 4B (skipped for btp_pp since it already sits at the top of 4A!)
  const oauthQuickBuilder =
    opt.id === 'nobtp'
      ? `<div class="quick-builder-strip">
           <div class="field">
             <label>Quick-Fill SAP OAuth URLs from Browser-Reachable Edge Host</label>
             <input type="url" id="input-oauth-edge-host" class="mono" value="${esc(state.oauthEdgeQuickHost)}" placeholder="e.g. https://sap-oauth.company.com (ALB / Cloud Armor edge)">
           </div>
           <button type="button" id="btn-build-oauth-urls" class="btn btn-tonal btn-sm">Build Authorize &amp; Token URLs</button>
         </div>`
      : opt.id === 'btp_pp'
      ? ''
      : btpQuickStrip;

  return `
    ${renderDatalists()}
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 4 of 5 · Dynamic Parameters (${esc(opt.shortLabel)})</div>
        <h2 class="hero-title">Configure SAP Endpoints, OAuth Identity &amp; Google Cloud Targets</h2>
        <p class="hero-desc">Only parameters required for <strong>${esc(opt.label)}</strong> appear below. Never paste raw passwords—provide Google Secret Manager secret names only.</p>
      </div>
      ${
        serverCapabilities.available && !serverCapabilities.hosted_stateless
          ? `<button type="button" id="btn-gcp-autodiscover" class="btn btn-tonal" title="Convenience only — skip if starting on a blank Day-0 GCP project" ${gcpDiscovery.loading ? 'disabled' : ''}>
               <span class="material-symbols-outlined">auto_fix_high</span>
               <span>${gcpDiscovery.loading ? 'Detecting from gcloud...' : 'Optional: Auto-Fill from gcloud'}</span>
             </button>`
          : ''
      }
    </div>

    ${renderStepDoc(4)}

    ${
      gcpDiscovery.loaded && gcpDiscovery.token_expired
        ? `<div class="info-banner amber">
             <span class="material-symbols-outlined">key_off</span>
             <div>
               <strong>gcloud session expired (${esc(gcpDiscovery.account)}):</strong> Pre-filled Project <code>${esc(gcpDiscovery.project_id)}</code>,
               but could not list existing VPCs, secrets, or Gemini Enterprise Apps.<br>
               You can type values directly below (auto-fill is strictly optional), or run <code>gcloud auth login</code> in your terminal and click <strong>Optional: Auto-Fill from gcloud</strong> again.
             </div>
           </div>`
        : ''
    }

    ${
      gcpDiscovery.loaded && gcpDiscovery.authenticated
        ? `<div class="info-banner green">
             <span class="material-symbols-outlined">cloud_done</span>
             <div>
               <strong>Connected to active <code>gcloud</code> context:</strong> Project <code>${esc(gcpDiscovery.project_id)}</code>
               (${esc(gcpDiscovery.account)}) · Found <strong>${gcpDiscovery.vpc_networks.length}</strong> VPC(s),
               <strong>${gcpDiscovery.secrets.length}</strong> Secret Manager secret(s),
               <strong>${gcpDiscovery.buckets.length}</strong> bucket(s), and
               <strong>${gcpDiscovery.ge_engines.length}</strong> Gemini Enterprise App(s) — autocomplete enabled below!
             </div>
           </div>`
        : ''
    }

    ${
      warnings.length
        ? `<div class="info-banner error">
             <span class="material-symbols-outlined">gpp_bad</span>
             <div><strong>Security Guardrail Triggered:</strong><br>${warnings.map(esc).join('<br>')}</div>
           </div>`
        : ''
    }

    ${card4A}

    ${
      opt.id === 'basic_sbx'
        ? `<section class="m3-card">
             <div class="m3-card-header">
               <div class="m3-card-title"><span class="step-sub-badge">4B</span>OAuth 2.0 Identity (Skipped for SBX Basic Auth PoC)</div>
               <span class="pill-tag amber">No /nSOAUTH2 or BTP Needed</span>
             </div>
             <div class="field-hint">
               Gemini Enterprise connects directly to the ADK Agent Engine without a user OAuth popup; the private Cloud Run proxy injects your Secret-Manager-backed SBX Basic Auth header in memory. Switch to Option 1–4 when graduating beyond SBX PoC.
             </div>
           </section>`
        : `<section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="step-sub-badge">4B</span>OAuth 2.0 Identity &amp; Principal Propagation</div>
        <span class="pill-tag green">Zero Plaintext Secrets</span>
      </div>

      <div class="copy-cmd-strip">
        <code>Allowlist Redirect URI in SAP / BTP / IAS: ${REDIRECT_URI}</code>
        <button type="button" class="btn btn-tonal btn-sm" id="btn-copy-redirect">Copy URI</button>
      </div>

      ${oauthQuickBuilder}

      <div class="grid-2">
        <div class="field">
          <label>${opt.id === 'nobtp' ? 'SAP SOAUTH2 Client ID' : 'BTP XSUAA / IAS Client ID'}<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="auth.oauth_client_id" value="${esc(state.auth.oauth_client_id)}" placeholder="${opt.id === 'nobtp' ? 'e.g. GE_SAP_CONN' : 'e.g. sb-ge-sap-btp!...'}">
          <span class="field-hint">${opt.id === 'nobtp' ? 'Where: SAP GUI <code>/nSOAUTH2</code> → OAuth 2.0 Client ID (<code>/nSU01</code> System User).' : 'Where: <em>BTP Cockpit → Instances → XSUAA (application) → Service Key → <code>clientid</code></em>.'}</span>
        </div>
        <div class="field">
          <label>OAuth Client Secret (GSM Secret Name)<span class="req-star">*</span> ${gsmStatusBadge(state.auth.oauth_client_secret_gsm_name)}</label>
          <input type="text" class="mono" list="dl-gsm-secrets" data-bind="auth.oauth_client_secret_gsm_name" value="${esc(state.auth.oauth_client_secret_gsm_name)}" placeholder="e.g. sap-oauth-client-secret">
          <span class="field-hint">Enter only the Google Secret Manager name — store the real secret via CLI below.</span>
        </div>
        <div class="field">
          <label>OAuth Authorize Endpoint URL (Browser-Reachable HTTPS)<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_authorize_url" value="${esc(state.auth.oauth_authorize_url)}" placeholder="${opt.id === 'nobtp' ? 'e.g. https://sap-oauth.company.com/sap/bc/sec/oauth2/authorize?sap-client=100' : 'e.g. https://<subdomain>.authentication.us30.hana.ondemand.com/oauth/authorize'}">
          <span class="field-hint">${opt.id === 'nobtp' ? 'Browser-accessible SAP OAuth edge URL (ALB / Cloud Armor / Web Dispatcher).' : 'Where: XSUAA Service Key <code>url</code> + <code>/oauth/authorize</code> (or use Quick-Fill in 4A).'}</span>
        </div>
        <div class="field">
          <label>OAuth Token Endpoint URL<span class="req-star">*</span></label>
          <input type="url" class="mono" data-bind="auth.oauth_token_url" value="${esc(state.auth.oauth_token_url)}" placeholder="${opt.id === 'nobtp' ? 'e.g. https://sap-oauth.company.com/sap/bc/sec/oauth2/token?sap-client=100' : 'e.g. https://<subdomain>.authentication.us30.hana.ondemand.com/oauth/token'}">
          <span class="field-hint">${opt.id === 'nobtp' ? 'Token exchange URL matching the SAP OAuth edge host above.' : 'Where: XSUAA Service Key <code>url</code> + <code>/oauth/token</code>.'}</span>
        </div>
        <div class="field">
          <label>OAuth Scopes (Optional Override · Comma-Separated)</label>
          <input type="text" class="mono" data-bind="auth.oauth_scopes_override" value="${esc(state.auth.oauth_scopes_override)}" placeholder="${opt.id === 'nobtp' ? `Leave blank to auto-use: ${esc(derivedScopesHint || 'ZAPI_* from Step 1')}` : 'Leave blank for default XSUAA/IAS scopes (or enter custom scopes)'}">
          <span class="field-hint">${opt.id === 'nobtp' ? 'Leave blank to automatically request all Step 1 <code>ZAPI_*</code> scopes.' : 'Usually left blank when scopes are granted via SAP BTP Role Collections.'}</span>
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

      ${secretCmdStrips ? `<div style="display:flex;flex-direction:column;gap:6px"><div class="field-hint" style="font-weight:600">Create missing Secret Manager entries via CLI (replace <code>&lt;PASTE_REAL_SECRET&gt;</code> with the actual secret before running):</div>${secretCmdStrips}</div>` : ''}
    </section>`
    }

    <section class="m3-card">
      <div class="m3-card-header">
        <div class="m3-card-title"><span class="step-sub-badge">4C</span>Google Cloud &amp; Gemini Enterprise Targets</div>
        <span class="pill-tag green">Day-0 Blank-Project Ready</span>
      </div>

      ${
        collisions.length
          ? `<div class="info-banner amber">
               <span class="material-symbols-outlined">warning</span>
               <div>
                 <strong>Naming Collision Detected in Agent Registry:</strong><br>
                 ${collisions.map((c) => `• ${esc(c)}`).join('<br>')}
                 <div class="field-hint" style="margin-top:4px">Use a distinct Cloud Run service, Authorization ID, or Display Name unless you intentionally want to update that existing agent in place.</div>
               </div>
             </div>`
          : ''
      }

      <div class="info-banner blue">
        <span class="material-symbols-outlined">rocket_launch</span>
        <div>
          <strong>Zero Prior GCP Setup Required:</strong> <code>deploy_commands.sh</code> automatically enables all required APIs,
          creates dedicated least-privilege Cloud Run &amp; Agent Engine Service Accounts + Secret IAM, creates the GCS staging bucket,
          and provisions BigQuery + Cloud Monitoring. Only 2 one-time GCP prerequisites exist: <strong>(1)</strong> create your Gemini Enterprise App
          in <em>Cloud Console → AI Applications → Apps</em>, and <strong>(2)</strong> store your SAP/OAuth passwords in Secret Manager using the CLI commands above.
        </div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label>Target Environment</label>
          <select data-bind="gcp.environment">
            <option value="sbx" ${state.gcp.environment === 'sbx' ? 'selected' : ''}>sbx (Sandbox / PoC)</option>
            <option value="dev" ${state.gcp.environment === 'dev' ? 'selected' : ''}>dev (Development)</option>
            <option value="qa" ${state.gcp.environment === 'qa' ? 'selected' : ''}>qa (Quality / UAT)</option>
            <option value="prod" ${state.gcp.environment === 'prod' ? 'selected' : ''}>prod (Production)</option>
          </select>
          <span class="field-hint">Recorded in Agent Registry for clean sbx → dev → qa → prod promotion.</span>
        </div>
        <div class="field">
          <label>GCP Project ID<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.project_id" value="${esc(state.gcp.project_id)}" placeholder="e.g. my-sap-gcp-project">
          <span class="field-hint">Where: Cloud Console top project selector (ID, not display name).</span>
        </div>
        <div class="field">
          <label>GCP Region<span class="req-star">*</span></label>
          <input type="text" class="mono" data-bind="gcp.region" value="${esc(state.gcp.region)}" placeholder="e.g. us-central1">
          <span class="field-hint">Region for Cloud Run BYO-MCP &amp; Vertex AI Agent Engine (e.g. <code>us-central1</code>, <code>europe-west4</code>).</span>
        </div>
        <div class="field">
          <label>Gemini Enterprise Location</label>
          <select data-bind="gcp.ge_location">
            <option value="global" ${state.gcp.ge_location === 'global' ? 'selected' : ''}>global (discoveryengine.googleapis.com)</option>
            <option value="us" ${state.gcp.ge_location === 'us' ? 'selected' : ''}>us (us-discoveryengine.googleapis.com)</option>
            <option value="eu" ${state.gcp.ge_location === 'eu' ? 'selected' : ''}>eu (eu-discoveryengine.googleapis.com)</option>
          </select>
          <span class="field-hint">Matches the multi-region where your Gemini Enterprise App was created.</span>
        </div>
        <div class="field">
          <label>Gemini Enterprise Engine (App) ID<span class="req-star">*</span></label>
          <input type="text" class="mono" list="dl-ge-engines" data-bind="gcp.gemini_enterprise_engine_id" value="${esc(state.gcp.gemini_enterprise_engine_id)}" placeholder="e.g. ge-sap-enterprise-app">
          <span class="field-hint">Where: <em>Cloud Console → AI Applications → Apps → ID column</em>.</span>
        </div>
        ${
          opt.id !== 'basic_sbx'
            ? `<div class="field">
                 <label>Discovery Engine Authorization ID<span class="req-star">*</span></label>
                 <input type="text" class="mono" data-bind="gcp.ge_authorization_id" value="${esc(state.gcp.ge_authorization_id)}" placeholder="e.g. ${esc(suggested.ge_authorization_id)}">
                 <span class="field-hint">Any short unique ID you choose — auto-created by <code>register_ge_frontdoor.py</code>.</span>
               </div>`
            : ''
        }
        <div class="field">
          <label>Agent Display Name<span class="req-star">*</span></label>
          <input type="text" data-bind="gcp.agent_display_name" value="${esc(state.gcp.agent_display_name)}" placeholder="e.g. ${esc(suggested.agent_display_name)}">
          <span class="field-hint">Name shown to business users inside the Gemini Enterprise Agent gallery.</span>
        </div>
      </div>

      ${
        opt.usesCloudRun
          ? `<div style="border-top:1px solid var(--md-sys-color-outline-variant);padding-top:14px">
               <div class="field-hint" style="font-weight:700;margin-bottom:10px">Private Cloud Run BYO-MCP &amp; BigQuery Metering</div>
               <div class="grid-3">
                 <div class="field">
                   <label>Cloud Run Service Name<span class="req-star">*</span></label>
                   <input type="text" class="mono" data-bind="gcp.cloud_run_service" value="${esc(state.gcp.cloud_run_service)}" placeholder="e.g. ${esc(suggested.cloud_run_service)}">
                   <span class="field-hint">New private Cloud Run service name (lowercase letters, digits, hyphens).</span>
                 </div>
                 ${
                   opt.id === 'nobtp' || opt.id === 'basic_sbx'
                     ? `<div class="field">
                          <label>Direct VPC Network${opt.id === 'nobtp' ? '<span class="req-star">*</span>' : ' (Optional for HTTPS SBX)'}</label>
                          <input type="text" class="mono" list="dl-vpcs" data-bind="gcp.vpc_network" value="${esc(state.gcp.vpc_network)}" placeholder="e.g. default or sap-vpc">
                          <span class="field-hint">Where: <em>Cloud Console → VPC Network</em> with routing to SAP ICM.</span>
                        </div>
                        <div class="field">
                          <label>VPC Subnet (Optional)</label>
                          <input type="text" class="mono" data-bind="gcp.vpc_subnet" value="${esc(state.gcp.vpc_subnet)}" placeholder="e.g. sap-subnet (leave blank for default)">
                          <span class="field-hint">Only required if using a custom subnet in the selected region.</span>
                        </div>`
                     : ''
                 }
                 <div class="field">
                   <label>BigQuery Metering Dataset (Optional)</label>
                   <input type="text" class="mono" data-bind="metering.bq_dataset" value="${esc(state.metering.bq_dataset)}" placeholder="e.g. sap_mcp_governance (leave blank for default)">
                   <span class="field-hint">Auto-created as <code>sap_mcp_governance</code> if left blank.</span>
                 </div>
                 <div class="field">
                   <label>Cloud Logging Sink Name (Optional)</label>
                   <input type="text" class="mono" data-bind="metering.sink_name" value="${esc(state.metering.sink_name)}" placeholder="e.g. sap-byomcp-telemetry-sink (leave blank for default)">
                   <span class="field-hint">Auto-created as <code>sap-byomcp-telemetry-sink</code> if left blank.</span>
                 </div>
                 <div class="field">
                   <label>BigQuery Location (Optional)</label>
                   <input type="text" class="mono" data-bind="metering.bq_location" value="${esc(state.metering.bq_location)}" placeholder="e.g. US or EU (leave blank for US)">
                   <span class="field-hint">Data residency region for BigQuery audit tables.</span>
                 </div>
               </div>

               <div style="margin-top:12px;padding:12px 14px;border-radius:10px;border:1px solid ${state.metering.log_prompt_preview ? '#f9ab00' : 'var(--md-sys-color-outline-variant)'};background:${state.metering.log_prompt_preview ? 'rgba(249,171,0,0.06)' : 'var(--md-sys-color-surface-container-low, #f8fafd)'}">
                 <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px">
                   <div style="display:flex;align-items:center;gap:6px;font-size:12.5px;font-weight:700;color:var(--md-sys-color-on-surface)">
                     <span class="material-symbols-outlined" style="font-size:17px;color:${state.metering.log_prompt_preview ? '#b06000' : 'var(--md-sys-color-primary)'}">policy</span>
                     <span>Prompt Triage Logging</span>
                   </div>
                   <span class="pill-tag ${state.metering.log_prompt_preview ? 'amber' : 'green'}">${state.metering.log_prompt_preview ? 'Scrubbed Prompt Preview (Dev / UAT)' : 'Zero-PII Metadata Only (Default · Prod)'}</span>
                 </div>
                 <label style="display:flex;align-items:flex-start;gap:10px;cursor:pointer;margin:0">
                   <input type="checkbox" data-bind-bool="metering.log_prompt_preview" data-rerender="true" ${state.metering.log_prompt_preview ? 'checked' : ''} style="margin-top:2px;width:16px;height:16px;accent-color:var(--md-sys-color-primary);cursor:pointer;flex-shrink:0">
                   <div style="font-size:12.5px;line-height:1.45">
                     <strong>Also log redacted prompt preview (160 chars) in <code>/governance</code></strong>
                     <div class="field-hint" style="margin-top:2px">Off by default for Prod (traces correlate by Session/Trace ID with zero prompt text). Turn on for Dev/UAT debugging; emails, JWTs, SSNs &amp; account numbers are auto-scrubbed.</div>
                   </div>
                 </label>
               </div>

               <details id="details-enterprise-hardening" class="doc-drawer" style="margin-top:14px" ${state.enterpriseHardeningOpen || state.gcp.enterprise_gateway === 'apigee_mcp' || state.gcp.model_armor_template ? 'open' : ''}>
                 <summary>
                   <span class="doc-summary-left">
                     <span class="material-symbols-outlined" style="font-size:18px">admin_panel_settings</span>
                     <span>Enterprise Production Hardening <span style="font-weight:400;color:var(--md-sys-color-on-surface-variant)">(Optional: Max Instances, Google Cloud Model Armor, Apigee MCP Proxy)</span></span>
                   </span>
                   <span style="display:inline-flex;align-items:center;gap:8px;flex-shrink:0">
                     <span class="pill-tag blue">Terraform IaC Included</span>
                     <span class="material-symbols-outlined doc-chevron" aria-hidden="true">expand_more</span>
                   </span>
                 </summary>
                 <div style="padding:14px 16px 16px;border-top:1px solid var(--md-sys-color-outline-variant)">
                   <div class="grid-3">
                     <div class="field">
                       <label>Cloud Run Max Instances (Fleet ICM Cap)</label>
                       <input type="number" min="1" max="50" class="mono" data-bind="gcp.cloud_run_max_instances" value="${esc(state.gcp.cloud_run_max_instances)}">
                       <span class="field-hint">Caps fleet-wide SAP ICM concurrency (<code>${Number(state.gcp.cloud_run_max_instances || 5) * Number(state.gcp.max_concurrent_sap_calls || 10)}</code> max in-flight SAP calls).</span>
                     </div>
                     <div class="field">
                       <label>Enterprise API Gateway Layer</label>
                       <select data-bind="gcp.enterprise_gateway" data-rerender="true">
                         <option value="direct_cloud_run" ${state.gcp.enterprise_gateway !== 'apigee_mcp' ? 'selected' : ''}>Direct Private Cloud Run (IAM)</option>
                         <option value="apigee_mcp" ${state.gcp.enterprise_gateway === 'apigee_mcp' ? 'selected' : ''}>Fronted by Apigee MCP Proxy Bundle</option>
                       </select>
                       <span class="field-hint">Exports an importable <code>apigee-proxy/</code> XML bundle &amp; <code>APIGEE_HANDOFF.md</code>.</span>
                     </div>
                     <div class="field">
                       <label>Model Armor Screening Scope</label>
                       <select data-bind="gcp.model_armor_scope">
                         <option value="mutations" ${state.gcp.model_armor_scope !== 'all' ? 'selected' : ''}>Mutations Only (Zero Read Latency)</option>
                         <option value="all" ${state.gcp.model_armor_scope === 'all' ? 'selected' : ''}>All MCP Tool Calls (Reads + Writes)</option>
                       </select>
                       <span class="field-hint">Layer-2 ML prompt-injection &amp; PII filter when template is set.</span>
                     </div>
                   </div>
                   <div class="grid-2" style="margin-top:10px">
                     <div class="field">
                       <label>Google Cloud Model Armor Template Resource Name (Optional)</label>
                       <input type="text" class="mono" data-bind="gcp.model_armor_template" value="${esc(state.gcp.model_armor_template)}" placeholder="projects/my-proj/locations/us-central1/templates/sap-guard">
                       <span class="field-hint">Auto-enables <code>modelarmor.googleapis.com</code> &amp; grants <code>roles/modelarmor.user</code> to Runtime SA.</span>
                     </div>
                     <div class="field" style="justify-content:center">
                       <label class="checkbox-banner ${state.gcp.model_armor_fail_closed ? 'checked' : ''}" style="padding:10px 12px;margin-top:14px">
                         <input type="checkbox" data-bind-bool="gcp.model_armor_fail_closed" ${state.gcp.model_armor_fail_closed ? 'checked' : ''}>
                         <div style="font-size:12px">
                           <strong>Model Armor Fail-Closed (Recommended for Prod)</strong>
                           <div class="field-hint">Block tool calls with <code>403</code> if Model Armor API is unreachable.</div>
                         </div>
                       </label>
                     </div>
                   </div>
                   ${
                     state.gcp.enterprise_gateway === 'apigee_mcp'
                       ? `<div class="grid-2" style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--md-sys-color-outline-variant)">
                            <div class="field">
                              <label>Apigee Host Base URL<span class="req-star">*</span></label>
                              <input type="url" class="mono" data-bind="gcp.apigee_base_url" value="${esc(state.gcp.apigee_base_url)}" placeholder="https://api.company.com">
                              <span class="field-hint">Apigee environment group HTTPS hostname (replaces raw <code>*.run.app</code> in ADK/GE config).</span>
                            </div>
                            <div class="field">
                              <label>Apigee Proxy Base Path</label>
                              <input type="text" class="mono" data-bind="gcp.apigee_proxy_basepath" value="${esc(state.gcp.apigee_proxy_basepath)}" placeholder="/sap-mcp">
                              <span class="field-hint">BasePath mounted in <code>apigee-proxy/apiproxy/proxies/default.xml</code>.</span>
                            </div>
                          </div>`
                       : ''
                   }
                   <div style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--md-sys-color-outline-variant)">
                     <label class="checkbox-banner ${state.metering.provision_monitoring_dashboard !== false ? 'checked' : ''}" style="padding:10px 12px">
                       <input type="checkbox" data-bind-bool="metering.provision_monitoring_dashboard" ${state.metering.provision_monitoring_dashboard !== false ? 'checked' : ''}>
                       <div style="font-size:12px">
                         <strong>Provision Built-In 6-Tile Cloud Monitoring Cockpit (Recommended)</strong>
                         <div class="field-hint">Auto-creates SAP service usage, policy blocks, Digital Access meter, latency &amp; live audit log tiles. Uncheck for <strong>BigQuery Sink &amp; BI Views Only</strong> (connect your existing Looker, Power BI, Tableau, Datadog, or Splunk dashboard to <code>v_sap_byomcp_bi_flat_telemetry</code>).</div>
                       </div>
                     </label>
                   </div>
                 </div>
               </details>
             </div>`
          : ''
      }

      ${
        opt.usesAdk && state.frontdoorPattern === 'adk_agent_engine'
          ? (() => {
              const curModel = (state.gcp.agent_model || '').trim();
              const isPreset = !curModel || PRESET_GEMINI_MODELS.some((m) => m.id === curModel);
              const showCustomModel = state.agentModelCustom || !isPreset;
              const selectedModelOpt = showCustomModel ? '__custom__' : curModel || PRESET_GEMINI_MODELS[0].id;
              const hasAdvancedOverrides = Boolean((state.gcp.staging_bucket || '').trim() || (state.gcp.agent_engine_sa || '').trim());
              return `<div style="border-top:1px solid var(--md-sys-color-outline-variant);padding-top:14px">
                <div class="field-hint" style="font-weight:700;margin-bottom:10px">Vertex AI Agent Engine (ADK Specialist)</div>
                <div class="grid-2" style="grid-template-columns:1fr 1.45fr">
                  <div class="field">
                    <label for="select-agent-model">Gemini Model</label>
                    <select id="select-agent-model" class="mono">
                      ${PRESET_GEMINI_MODELS.map(
                        (m) => `<option value="${esc(m.id)}" ${selectedModelOpt === m.id ? 'selected' : ''}>${esc(m.label)}</option>`
                      ).join('')}
                      <option value="__custom__" ${selectedModelOpt === '__custom__' ? 'selected' : ''}>Custom Vertex AI model ID…</option>
                    </select>
                    ${
                      showCustomModel
                        ? `<input type="text" id="input-agent-model-custom" class="mono" style="margin-top:6px" data-bind="gcp.agent_model" value="${esc(state.gcp.agent_model)}" placeholder="e.g. gemini-2.5-flash-lite">`
                        : ''
                    }
                    <span class="field-hint">Vertex AI global model powering the ADK specialist agent.</span>
                  </div>
                  <div class="field">
                    <label>Enterprise Policy / Document Grounding Data Store (Optional)</label>
                    <input type="text" class="mono" data-bind="gcp.grounding_data_store_id" value="${esc(state.gcp.grounding_data_store_id)}" placeholder="projects/<PROJECT_ID>/locations/global/collections/default_collection/dataStores/<DATASTORE_ID>">
                    <span class="field-hint">Leave blank for <strong>SAP-only mode</strong>, or attach a Vertex AI Search Data Store (GCS, Drive, SharePoint) alongside SAP OData.</span>
                  </div>
                </div>
                <details class="doc-drawer" style="margin-top:12px" ${hasAdvancedOverrides ? 'open' : ''}>
                  <summary>
                    <span class="doc-summary-left">
                      <span class="material-symbols-outlined" style="font-size:17px">tune</span>
                      <span>Advanced Agent Engine Overrides <span style="font-weight:400;color:var(--md-sys-color-on-surface-variant)">(Optional — Staging Bucket &amp; Service Account auto-created if blank)</span></span>
                    </span>
                    <span class="material-symbols-outlined doc-chevron" aria-hidden="true">expand_more</span>
                  </summary>
                  <div style="padding:12px 14px 14px;border-top:1px solid var(--md-sys-color-outline-variant)">
                    <div class="grid-2">
                      <div class="field">
                        <label>GCS Staging Bucket (Auto-Created)</label>
                        <input type="text" class="mono" list="dl-buckets" data-bind="gcp.staging_bucket" value="${esc(state.gcp.staging_bucket)}" placeholder="e.g. ${esc(suggested.staging_bucket)}">
                        <span class="field-hint">Leave blank to auto-create <code>${esc(suggested.staging_bucket)}</code>.</span>
                      </div>
                      <div class="field">
                        <label>Agent Engine Service Account (Auto-Created)</label>
                        <input type="text" class="mono" list="dl-service-accounts" data-bind="gcp.agent_engine_sa" value="${esc(state.gcp.agent_engine_sa)}" placeholder="e.g. ${esc(suggested.agent_engine_sa)}">
                        <span class="field-hint">Leave blank to auto-create least-privilege <code>agent-engine-sa</code>.</span>
                      </div>
                    </div>
                  </div>
                </details>
              </div>`;
            })()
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
  const agyPrompt = buildAntigravityPrompt(params);
  const opt = getCurrentIntegration();
  const warnings = detectSecurityWarnings(params);
  const missingLive = detectMissingLiveFields(params);

  const allowedPreviewTabs = ['install_params', 'frontdoor_config', 'agy_prompt'];
  const activeTab = allowedPreviewTabs.includes(state.activePreviewTab) ? state.activePreviewTab : 'install_params';
  const tabContent = {
    install_params: JSON.stringify(params, null, 2),
    frontdoor_config: JSON.stringify(fdCfg, null, 2),
    agy_prompt: agyPrompt
  }[activeTab];

  let readinessBanner = '';
  if (missingLive.length) {
    readinessBanner = `
      <div class="info-banner ${params.all_apis_enabled ? 'amber' : 'blue'}">
        <span class="material-symbols-outlined">${params.all_apis_enabled ? 'warning' : 'science'}</span>
        <div>
          <strong>${
            params.all_apis_enabled
              ? 'Missing Live Deployment Fields (fill in Step 4 before running deploy_commands.sh):'
              : 'Offline Dry-Run Ready (fill these in Step 4 once SAP Basis replies — or hand CLOUD_PLATFORM_HANDOFF.md to your Cloud team now):'
          }</strong><br>
          ${missingLive.map((m) => `• ${esc(m)}`).join('&nbsp;&nbsp;')}
        </div>
      </div>`;
  }

  const sc = state.lastRunResult && !state.lastRunResult.error ? state.lastRunResult.scaffold : null;
  const val = state.lastRunResult && !state.lastRunResult.error ? state.lastRunResult.validation : null;
  const scaffoldPassed = Boolean(sc && val?.overall_pass);
  const envSuffix = (params.gcp.environment || 'dev').trim().toLowerCase();
  const ucCleanSlug = params.use_case.id.replace(/[^a-zA-Z0-9_-]/g, '-');
  const defaultDirRel = serverCapabilities.hosted_stateless
    ? `${ucCleanSlug}-${envSuffix}-sandbox`
    : `${ucCleanSlug}-sandbox`;
  const targetDirRel = sc?.target_dir_rel || defaultDirRel;
  const bundleName = `${targetDirRel}-cloudshell-bundle.tar.gz`;
  const projId = params.gcp.project_id || '';
  const cloudShellUrl = projId
    ? `https://shell.cloud.google.com/?project=${encodeURIComponent(projId)}`
    : 'https://shell.cloud.google.com/';
  const cloudShellCmds = buildCloudShellCommands(params, targetDirRel, state.launchMode);
  const existingForUc = getRegistryEntriesForUseCase(params.use_case.id);

  let validationHtml = '';
  if (state.lastRunResult) {
    if (state.lastRunResult.error) {
      validationHtml = `<div class="info-banner error"><span class="material-symbols-outlined">error</span><div>${esc(state.lastRunResult.error)}</div></div>`;
    } else {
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
            <strong>${val?.overall_pass ? (serverCapabilities.hosted_stateless ? 'Stateless Validation Passed (Zero Server Retention)!' : 'Scaffold & Local Validation Passed!') : 'Validation Detected Issues'}</strong><br>
            ${
              serverCapabilities.hosted_stateless
                ? `Verified ${(sc?.generated_files || []).length} generated files ephemerally (including <code>deploy_commands.sh</code>, <code>teardown_commands.sh</code>, <code>TROUBLESHOOTING.md</code>, <code>CLOUD_PLATFORM_HANDOFF.md</code>, and <code>SAP_BASIS_HANDOFF.md</code>) — click <strong>Download Cloud Shell Bundle (.tar.gz)</strong> below!`
                : `Generated <code>${esc(sc?.target_dir_rel || '')}/</code> (${(sc?.generated_files || []).length} files including <code>deploy_commands.sh</code>, <code>teardown_commands.sh</code>, <code>TROUBLESHOOTING.md</code>, <code>CLOUD_PLATFORM_HANDOFF.md</code>, <code>SAP_BASIS_HANDOFF.md</code>, and <code>VALIDATION_REPORT.md</code>).`
            }
          </div>
        </div>
        <div class="val-list">${cards}</div>`;
    }
  }

  const hasApigeeGw = (opt.id === 'nobtp' || opt.id === 'btp_pp' || opt.id === 'basic_sbx') && params.gcp?.enterprise_gateway === 'apigee_mcp';
  const frontdoorLabels = {
    adk_agent_engine: 'ADK Agent Engine',
    joule_a2a: 'SAP Joule A2A Federation'
  };
  const autonomyLabels = {
    read_only: 'Read-Only ($0 Digital Access)',
    hitl_crud: 'HITL Governed CRUD',
    autonomous_crud: 'Autonomous Guardrailed CRUD'
  };
  const frontdoorDisplay = frontdoorLabels[fdCfg.frontdoor_pattern] || fdCfg.frontdoor_pattern;
  const autonomyDisplay = autonomyLabels[params.autonomy.mode] || params.autonomy.mode;
  const targetDisplay = params.gcp.project_id
    ? `${params.gcp.project_id} · ${params.gcp.region || 'us-central1'}`
    : 'Dry-Run Mode · No GCP project set yet';
  return `
    <div class="hero-header">
      <div>
        <div class="hero-kicker">Step 5 of 5 · Validate &amp; Launch</div>
        <h2 class="hero-title">Validate Configuration &amp; Launch in Cloud Shell</h2>
        <p class="hero-desc">Run security &amp; guardrail validation, share formatted handoff docs if needed, and download your Cloud Shell deployment bundle.</p>
      </div>
    </div>

    ${readinessBanner}

    <section class="m3-card">
      <div class="m3-card-header" style="margin-bottom:2px">
        <div class="m3-card-title"><span class="material-symbols-outlined">fact_check</span>Configuration Summary</div>
        <span class="field-hint">Snapshot of your selections from Steps 1–4 before validating</span>
      </div>
      <div class="grid-3">
        <div class="review-tile">
          <div class="review-tile-top">
            <span class="pill-tag ${opt.isNonProd ? 'amber' : 'blue'}">Architecture</span>
            <button type="button" class="review-edit-link" data-next-step="3">Edit Step 3</button>
          </div>
          <div class="review-tile-value">${esc(opt.shortLabel)}${hasApigeeGw ? ' + Apigee X' : ''}</div>
          <div class="review-tile-meta">${esc(frontdoorDisplay)} · Env: <strong>${esc(envSuffix.toUpperCase())}</strong> · ${esc(state.sapEdition)}</div>
        </div>
        <div class="review-tile">
          <div class="review-tile-top">
            <span class="pill-tag ${params.all_apis_enabled ? 'green' : 'amber'}">${
    params.all_apis_enabled ? 'Live SAP Ready' : 'Dry-Run · Basis Pending'
  }</span>
            <button type="button" class="review-edit-link" data-next-step="1">Edit Step 1</button>
          </div>
          <div class="review-tile-value">${params.apis.length} SAP OData Service(s)</div>
          <div class="review-tile-meta">${esc(params.use_case.name)}</div>
        </div>
        <div class="review-tile">
          <div class="review-tile-top">
            <span class="pill-tag purple">Autonomy &amp; Target</span>
            <button type="button" class="review-edit-link" data-next-step="2">Edit Step 2</button>
          </div>
          <div class="review-tile-value">${esc(autonomyDisplay)}</div>
          <div class="review-tile-meta">${esc(targetDisplay)}</div>
        </div>
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between">
        <button type="button" id="btn-scaffold-validate" class="btn btn-primary" ${
          state.isRunningAction || warnings.length || !serverCapabilities.available ? 'disabled' : ''
        }>
          <span class="material-symbols-outlined">play_circle</span>
          <span>${
            state.isRunningAction
              ? 'Running Security & Guardrail Tests...'
              : serverCapabilities.hosted_stateless
              ? '1. Validate Configuration'
              : '1. Scaffold & Validate Locally'
          }</span>
        </button>

        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <button type="button" id="btn-view-handoff-step5" class="btn btn-tonal btn-sm" title="Open formatted SAP Basis Handoff in a new HTML tab (Print/PDF & .md/.html export inside)">
            <span class="material-symbols-outlined" style="font-size:16px">open_in_new</span>Basis Handoff
          </button>
          <button type="button" id="btn-view-cloud-handoff-step5" class="btn btn-tonal btn-sm" title="Open formatted Cloud Platform & IAM Handoff in a new HTML tab">
            <span class="material-symbols-outlined" style="font-size:16px">open_in_new</span>Cloud Handoff
          </button>
          <button type="button" id="btn-view-compliance-step5" class="btn btn-tonal btn-sm" title="Open SAP API Policy & Ref Arch 137800 Compliance Scorecard in a formatted HTML tab">
            <span class="material-symbols-outlined" style="font-size:16px">verified_user</span>137800 Compliance
          </button>
          <button type="button" id="btn-dl-params" class="btn btn-outlined btn-sm" title="Export install_params.json for GitOps or later Import JSON">
            <span class="material-symbols-outlined" style="font-size:16px">download</span>Export JSON
          </button>
        </div>
      </div>

      ${validationHtml}
    </section>

    <section class="m3-card launch-panel">
      <div class="m3-card-header">
        <div class="m3-card-title">
          <span class="material-symbols-outlined">terminal</span>
          <span>2. Launch in Google Cloud Shell</span>
        </div>
        <div class="segmented-group">
          <button type="button" class="segmented-btn ${state.launchMode === 'full' ? 'active' : ''}" data-launch-mode="full">Full Deploy</button>
          <button type="button" class="segmented-btn ${state.launchMode === 'modular' ? 'active' : ''}" data-launch-mode="modular">Modular Stages</button>
        </div>
      </div>

      <div class="launch-steps">
        <div class="launch-step-box">
          <div><span class="launch-step-num">1</span><strong>Download Bundle</strong></div>
          <div class="field-hint" style="margin-top:4px">Packages <code>deploy_commands.sh</code>${hasApigeeGw ? ', <code>deploy_apigee_proxy.sh</code>' : ''}, Terraform &amp; handoff docs into <code>.tar.gz</code>.</div>
        </div>
        <div class="launch-step-box">
          <div><span class="launch-step-num">2</span><strong>Upload to Cloud Shell</strong></div>
          <div class="field-hint" style="margin-top:4px">Open Cloud Shell → click <strong>⋮ → Upload</strong> → select <code>${esc(bundleName)}</code>.</div>
        </div>
        <div class="launch-step-box">
          <div><span class="launch-step-num">3</span><strong>Paste &amp; Run</strong></div>
          <div class="field-hint" style="margin-top:4px">Auto-bootstraps APIs, IAM, Private Cloud Run${hasApigeeGw ? ', Apigee X' : ''}, ADK &amp; Gemini Enterprise.</div>
        </div>
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
        <button type="button" id="btn-dl-cloudshell-bundle" class="btn btn-primary" ${
          state.isBuildingBundle || warnings.length || !serverCapabilities.available ? 'disabled' : ''
        } title="Generate and download ready-to-upload Cloud Shell archive">
          <span class="material-symbols-outlined">archive</span>
          <span>${state.isBuildingBundle ? 'Packaging .tar.gz Bundle...' : '2. Download Cloud Shell Bundle (.tar.gz)'}</span>
        </button>
        <a href="${esc(cloudShellUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-tonal" style="text-decoration:none">
          <span class="material-symbols-outlined">open_in_new</span>
          <span>Open Google Cloud Shell${projId ? ` (${esc(projId)})` : ''}</span>
        </a>
        <button type="button" id="btn-copy-cloudshell-cmds" class="btn btn-outlined">
          <span class="material-symbols-outlined">content_copy</span>Copy Commands
        </button>
      </div>

      <pre class="code-preview" id="cloudshell-cmds-box" style="max-height:240px">${esc(cloudShellCmds)}</pre>
    </section>

    <details id="details-step5-checklist" class="doc-drawer" ${state.step5ChecklistOpen ? 'open' : ''}>
      <summary>
        <span class="doc-summary-left">
          <span class="material-symbols-outlined" style="font-size:18px">inventory_2</span>
          <span>Optional: Record Deployment in Agent Registry</span>
        </span>
        <span style="display:inline-flex;align-items:center;gap:8px;flex-shrink:0">
          <span class="pill-tag ${existingForUc.length ? 'green' : 'blue'}">${
            existingForUc.length ? `${existingForUc.length} Recorded` : 'Record Deployment'
          }</span>
          <span class="material-symbols-outlined doc-chevron" aria-hidden="true">expand_more</span>
        </span>
      </summary>
      <div style="padding:14px 16px 16px;border-top:1px solid var(--md-sys-color-outline-variant);display:flex;flex-direction:column;gap:14px">
        <div class="record-box">
          <div style="font-weight:600;font-size:13px">Record Deployment in Agent Registry (Anti-Collision &amp; Tracking)</div>
          <div class="grid-3">
            <div class="field">
              <label>Deployment Status</label>
              <select id="rec-status">
                <option value="live" ${state.recordDraft.status === 'live' ? 'selected' : ''}>Live in Gemini Enterprise</option>
                <option value="bootstrapped" ${state.recordDraft.status === 'bootstrapped' ? 'selected' : ''}>GCP Bootstrapped (Pending SAP Basis)</option>
                <option value="planned" ${state.recordDraft.status === 'planned' ? 'selected' : ''}>Planned / Dry-Run</option>
              </select>
            </div>
            <div class="field">
              <label>Owner / Team</label>
              <input type="text" id="rec-owner" value="${esc(state.recordDraft.owner)}" placeholder="e.g. SAP Finance CoE">
            </div>
            <div class="field">
              <label>Reasoning Engine ID (Optional)</label>
              <input type="text" id="rec-re-id" class="mono" value="${esc(state.recordDraft.reasoning_engine_id || state.gcp.reasoning_engine_id)}" placeholder="e.g. 1234567890123456789">
            </div>
          </div>
          <div style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap">
            <div class="field" style="flex:1;min-width:240px">
              <label>Notes (Optional)</label>
              <input type="text" id="rec-notes" value="${esc(state.recordDraft.notes)}" placeholder="e.g. Verified live Trial Balance & read_only guardrail">
            </div>
            <button type="button" id="btn-record-deployment" class="btn btn-primary btn-sm">
              <span class="material-symbols-outlined" style="font-size:16px">bookmark_added</span>Record in Registry
            </button>
            <button type="button" id="btn-open-registry-inline" class="btn btn-outlined btn-sm">
              <span class="material-symbols-outlined" style="font-size:16px">inventory_2</span>Open Registry (${registryEntries.length})
            </button>
          </div>
        </div>
      </div>
    </details>

    <details id="details-step5-artifacts" class="doc-drawer" ${state.step5ArtifactsOpen ? 'open' : ''}>
      <summary>
        <span class="doc-summary-left">
          <span class="material-symbols-outlined" style="font-size:18px">code</span>
          <span>Advanced: Inspect Raw Config JSON &amp; Antigravity Prompt</span>
        </span>
        <span style="display:inline-flex;align-items:center;gap:8px;flex-shrink:0">
          <span class="pill-tag blue">3 Artifacts</span>
          <span class="material-symbols-outlined doc-chevron" aria-hidden="true">expand_more</span>
        </span>
      </summary>
      <div style="padding:14px 16px 16px;border-top:1px solid var(--md-sys-color-outline-variant);display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div class="preview-tabs" style="margin:0">
            <button type="button" class="preview-tab ${activeTab === 'install_params' ? 'active' : ''}" data-preview-tab="install_params">install_params.json</button>
            <button type="button" class="preview-tab ${activeTab === 'frontdoor_config' ? 'active' : ''}" data-preview-tab="frontdoor_config">frontdoor_config.json</button>
            <button type="button" class="preview-tab ${activeTab === 'agy_prompt' ? 'active' : ''}" data-preview-tab="agy_prompt">Antigravity Prompt</button>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <button type="button" id="btn-copy-active-tab" class="btn btn-outlined btn-sm">
              <span class="material-symbols-outlined" style="font-size:15px">content_copy</span>Copy Tab
            </button>
            <button type="button" id="btn-copy-agy-prompt" class="btn btn-outlined btn-sm">
              <span class="material-symbols-outlined" style="font-size:15px">content_copy</span>Copy AGY Prompt
            </button>
          </div>
        </div>
        <pre class="code-preview" id="code-preview-box">${esc(tabContent)}</pre>
      </div>
    </details>

    <div class="stage-footer">
      <button type="button" class="btn btn-outlined" data-prev-step="4"><span class="material-symbols-outlined">arrow_back</span>Back to Parameters</button>
      <span class="field-hint">Live commands stay inside <code>deploy_commands.sh</code> until you explicitly run them in Cloud Shell.</span>
    </div>
  `;
}

function concreteHostnameFromCn(cn) {
  const val = (cn || '').trim();
  if (!val) return '';
  return val.startsWith('*.') ? `s4h.${val.slice(2)}` : val;
}

async function handleCertFileUpload(file) {
  if (!file) return;
  state.certError = '';
  const content = await file.text();
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(content)) {
    state.certError = 'Private key detected! Export ONLY the SAP public X.509 certificate from /nSTRUST.';
    render();
    return;
  }
  if (!serverCapabilities.available) {
    state.uploadedCertPem = content;
    state.auth.sap_ca_cert_file = file.name;
    state.certMeta = { path: file.name, cn: '', not_after: 'Held in browser memory' };
    showToast(`Loaded ${file.name} in browser memory`);
    render();
    return;
  }
  const endpoint = serverCapabilities.hosted_stateless ? '/api/inspect-cert' : '/api/upload-cert';
  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: file.name, content })
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      state.certError = data.error || `Cert check failed (HTTP ${resp.status})`;
    } else {
      state.uploadedCertPem = content;
      state.auth.sap_ca_cert_file = data.path;
      state.auth.use_public_ca = false;
      state.certMeta = data;
      const suggestedHost = concreteHostnameFromCn(data.cn);
      if (suggestedHost && !state.auth.sap_vhost) {
        state.auth.sap_vhost = suggestedHost;
      }
      if (!serverCapabilities.hosted_stateless) {
        await refreshWorkspaceCerts();
      }
      showToast(
        `${serverCapabilities.hosted_stateless ? 'Verified public cert in memory' : 'Uploaded public cert'} (${data.cn ? `CN=${data.cn}` : data.name})`
      );
    }
  } catch (err) {
    state.certError = `Upload error: ${err.message}`;
  }
  render();
}

async function refreshWorkspaceCerts() {
  if (!serverCapabilities.available || serverCapabilities.hosted_stateless) return;
  try {
    const resp = await fetch('/api/workspace-detect');
    if (resp.ok) {
      const data = await resp.json();
      workspaceCerts = data.certs || [];
      if (!state.auth.sap_ca_cert_file && workspaceCerts.length) {
        state.auth.sap_ca_cert_file = workspaceCerts[0].path;
        state.certMeta = workspaceCerts[0];
        const suggestedHost = concreteHostnameFromCn(workspaceCerts[0].cn);
        if (suggestedHost && !state.auth.sap_vhost) {
          state.auth.sap_vhost = suggestedHost;
        }
      }
    }
  } catch {
    workspaceCerts = [];
  }
}

async function runGcpAutoDiscover() {
  gcpDiscovery.loading = true;
  render();
  try {
    const q = new URLSearchParams();
    if (state.gcp.project_id) q.set('project', state.gcp.project_id);
    if (state.gcp.ge_location) q.set('ge_location', state.gcp.ge_location);
    const resp = await fetch(`/api/gcp-discover?${q.toString()}`);
    if (resp.ok) {
      const data = await resp.json();
      gcpDiscovery = { ...data, loaded: true, loading: false };
      if (!state.gcp.project_id && data.project_id) state.gcp.project_id = data.project_id;
      if (data.region) state.gcp.region = data.region;
      if (data.authenticated) {
        if (!state.gcp.vpc_network && data.vpc_networks?.length) {
          const preferred = data.vpc_networks.find((v) => v !== 'default') || data.vpc_networks[0];
          state.gcp.vpc_network = preferred;
        }
        if (!state.gcp.staging_bucket && data.buckets?.length) {
          state.gcp.staging_bucket = data.buckets.find((b) => b.includes('staging') || b.includes('adk')) || data.buckets[0];
        }
        if (!state.gcp.agent_engine_sa && data.service_accounts?.length) {
          state.gcp.agent_engine_sa =
            data.service_accounts.find((s) => s.includes('agent') || s.includes('sap')) || data.service_accounts[0];
        }
        if (!state.gcp.gemini_enterprise_engine_id && data.ge_engines?.length) {
          state.gcp.gemini_enterprise_engine_id = data.ge_engines[0].id;
        }
        showToast(`Auto-detected GCP context (${data.project_id})`);
      } else if (data.token_expired) {
        showToast('gcloud session expired — run gcloud auth login in terminal');
      } else {
        showToast('No active gcloud login found — run gcloud auth login first');
      }
    }
  } catch (err) {
    gcpDiscovery.loading = false;
    showToast(`GCP discovery failed: ${err.message}`);
  }
  render();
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
      const isCustomUc = uc.id === 'custom_sap_usecase';
      if (!isCustomUc) state.lastBlueprintId = uc.id;
      state.customUseCaseName = isCustomUc ? '' : uc.name;
      state.customIndustry = isCustomUc ? '' : uc.industry;
      state.discoveryResult = null;
      state.discoveryError = '';
      state.apis = cloneUseCaseApis(uc);
      state.allApisEnabled = false;
      state.auth.oauth_scopes_override = '';
      state.lastRunResult = null;
      state.editingScopeIdx = null;
      render();
    });
  });

  stage.querySelectorAll('[data-uc-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetMode = btn.dataset.ucMode;
      const isCurrentlyCustom = state.useCaseId === 'custom_sap_usecase';
      if (targetMode === 'custom' && !isCurrentlyCustom) {
        const uc = INDUSTRY_USE_CASES.find((u) => u.id === 'custom_sap_usecase');
        if (!uc) return;
        state.lastBlueprintId = state.useCaseId;
        state.useCaseId = uc.id;
        state.customUseCaseName = '';
        state.customIndustry = '';
        state.discoveryResult = null;
        state.discoveryError = '';
        state.apis = cloneUseCaseApis(uc);
        state.allApisEnabled = false;
        state.auth.oauth_scopes_override = '';
        state.lastRunResult = null;
        state.editingScopeIdx = null;
        render();
        setTimeout(() => {
          const descEl = document.getElementById('input-custom-uc-desc');
          if (descEl) descEl.focus();
        }, 40);
      } else if (targetMode === 'blueprints' && isCurrentlyCustom) {
        const prevId = state.lastBlueprintId || INDUSTRY_USE_CASES[0].id;
        const uc = INDUSTRY_USE_CASES.find((u) => u.id === prevId && u.id !== 'custom_sap_usecase') || INDUSTRY_USE_CASES[0];
        state.useCaseId = uc.id;
        state.customUseCaseName = uc.name;
        state.customIndustry = uc.industry;
        state.discoveryResult = null;
        state.discoveryError = '';
        state.apis = cloneUseCaseApis(uc);
        state.allApisEnabled = false;
        state.auth.oauth_scopes_override = '';
        state.lastRunResult = null;
        state.editingScopeIdx = null;
        render();
      }
    });
  });

  const applyDiscoveredResult = (res) => {
    state.apis = (res.apis || []).map((a) => ({
      slug: a.slug,
      service_name: a.service_name,
      odata_path: a.odata_path,
      oauth_scope: a.oauth_scope,
      pfcg_objects: a.pfcg_objects || 'S_SERVICE, S_SCOPE',
      entities: a.entities || 'Standard OData Entity Sets',
      reason: a.reason || '',
      selected: true,
      enabled_in_sap: false,
      verbs: ['read'],
      isCustom: false,
      discovered: true
    }));
    if (res.suggested_name) state.customUseCaseName = res.suggested_name;
    if (res.suggested_industry) state.customIndustry = res.suggested_industry;
    state.allApisEnabled = false;
    state.auth.oauth_scopes_override = '';
    state.lastRunResult = null;
    state.discoveryError = '';
    state.discoveryResult = {
      source: res.source || 'offline_skill_catalog',
      low_confidence: Boolean(res.low_confidence),
      verification_guidance: res.verification_guidance || null,
      matched_domains: res.matched_domains || [],
      customizing_notes: res.customizing_notes || [],
      ecc_equivalent: res.ecc_equivalent || '',
      suggested_slug: res.suggested_slug || 'custom_sap',
      cloud_shell_discovery_command: res.cloud_shell_discovery_command || '',
      count: state.apis.length
    };
    showToast(
      state.apis.length > 0
        ? `Discovered ${state.apis.length} verified SAP OData API${state.apis.length === 1 ? '' : 's'}`
        : 'No verified offline API match — review verification guidance below'
    );
    render();
  };

  const runApiDiscovery = async (mode) => {
    if (mode === 'offline' || mode === 'byok') {
      if (!(state.customProblemDesc || '').trim() && !(state.customUseCaseName || '').trim()) {
        state.discoveryError = 'Describe your SAP business problem first (or click one of the example chips above).';
        render();
        return;
      }
    }
    if (mode === 'byok' && !ephemeralByokKey.trim()) {
      state.discoveryError = 'Enter your ephemeral Gemini API key in Option B, or use Offline Catalog Discovery above.';
      render();
      return;
    }
    if (mode === 'import_json' && !(state.importDiscoveryJsonText || '').trim()) {
      state.discoveryError = 'Paste the JSON output from Cloud Shell first.';
      render();
      return;
    }
    state.isDiscoveringApis = true;
    state.discoveryError = '';
    render();
    try {
      const payload = {
        mode,
        description: state.customProblemDesc || state.customUseCaseName || '',
        sap_edition: state.sapEdition,
        industry: state.customIndustry === 'Custom' ? '' : state.customIndustry,
        use_case_name: state.customUseCaseName === 'Custom SAP Use Case (Standard or Z* APIs)' ? '' : state.customUseCaseName
      };
      if (mode === 'byok') payload.byok_api_key = ephemeralByokKey.trim();
      if (mode === 'import_json') payload.payload = state.importDiscoveryJsonText.trim();
      const resp = await fetch('/api/discover-apis', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || `Discovery failed (HTTP ${resp.status})`);
      }
      state.isDiscoveringApis = false;
      applyDiscoveredResult(data);
    } catch (err) {
      state.isDiscoveringApis = false;
      state.discoveryError = err.message || 'API discovery failed.';
      render();
    }
  };

  const customDesc = document.getElementById('input-custom-uc-desc');
  if (customDesc) customDesc.addEventListener('input', (e) => { state.customProblemDesc = e.target.value; });
  const customName = document.getElementById('input-custom-uc-name');
  if (customName) customName.addEventListener('input', (e) => { state.customUseCaseName = e.target.value; });
  const customInd = document.getElementById('input-custom-uc-industry');
  if (customInd) customInd.addEventListener('input', (e) => { state.customIndustry = e.target.value; });
  const importJsonEl = document.getElementById('input-import-discovery-json');
  if (importJsonEl) importJsonEl.addEventListener('input', (e) => { state.importDiscoveryJsonText = e.target.value; });
  const byokEl = document.getElementById('input-byok-gemini-key');
  if (byokEl) byokEl.addEventListener('input', (e) => { ephemeralByokKey = e.target.value; });

  stage.querySelectorAll('[data-example-prompt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ex = DISCOVERY_EXAMPLE_PROMPTS[Number(btn.dataset.examplePrompt)];
      if (!ex) return;
      state.customProblemDesc = ex.text;
      state.customUseCaseName = ex.label;
      state.customIndustry = 'Custom';
      runApiDiscovery('offline');
    });
  });

  const btnDiscOffline = document.getElementById('btn-discover-apis-offline');
  if (btnDiscOffline) btnDiscOffline.addEventListener('click', () => runApiDiscovery('offline'));

  const btnDiscByok = document.getElementById('btn-discover-apis-byok');
  if (btnDiscByok) btnDiscByok.addEventListener('click', () => runApiDiscovery('byok'));

  const btnImportJson = document.getElementById('btn-import-discovery-json');
  if (btnImportJson) btnImportJson.addEventListener('click', () => runApiDiscovery('import_json'));

  const btnCopyCs = document.getElementById('btn-copy-cloudshell-discover');
  if (btnCopyCs) {
    btnCopyCs.addEventListener('click', async () => {
      let cmd = state.discoveryResult && state.discoveryResult.cloud_shell_discovery_command;
      if (!cmd) {
        const desc = (state.customProblemDesc || state.customUseCaseName || 'Custom SAP business scenario').replace(/'/g, "'\"'\"'");
        cmd =
          '# Runs in YOUR Cloud Shell using YOUR Vertex AI credentials\n' +
          'export PROJECT_ID="$(gcloud config get-value project)"\n' +
          `export SAP_EDITION='${state.sapEdition}'\n` +
          `export USE_CASE_DESC='${desc}'\n` +
          "python3 - <<'PY'\n" +
          "import json, os, subprocess, urllib.request\n" +
          "proj = os.environ['PROJECT_ID']\n" +
          "tok = subprocess.check_output(['gcloud', 'auth', 'print-access-token'], text=True).strip()\n" +
          "prompt = f\"You are an SAP OData API Advisor. Recommend ONLY verified standard SAP OData v2/v4 APIs for {os.environ['SAP_EDITION']}. STRICT ANTI-HALLUCINATION RULE: NEVER guess or invent an API_* service name; if not 100% certain a released SAP API exists, return an empty list 'apis': [] and put SAP Business Accelerator Hub search keywords & SAP GUI T-codes in 'customizing_notes'. Business scenario: {os.environ['USE_CASE_DESC']}. Return ONLY strict JSON with keys: suggested_name, suggested_industry, ecc_equivalent, customizing_notes (list), apis (list of objects with slug, service_name, odata_path, oauth_scope, pfcg_objects, entities, reason).\"\n" +
          "url = f'https://us-central1-aiplatform.googleapis.com/v1/projects/{proj}/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent'\n" +
          "body = json.dumps({'contents':[{'role':'user','parts':[{'text':prompt}]}],'generationConfig':{'responseMimeType':'application/json','temperature':0.0,'maxOutputTokens':2048}}).encode()\n" +
          "req = urllib.request.Request(url, data=body, headers={'Authorization':f'Bearer {tok}','Content-Type':'application/json'})\n" +
          "with urllib.request.urlopen(req, timeout=30) as r:\n" +
          "  out = json.loads(r.read().decode())\n" +
          "print(out['candidates'][0]['content']['parts'][0]['text'])\n" +
          "PY";
      }
      await copyText(cmd, 'Cloud Shell Vertex AI Discovery command');
    });
  }

  stage.querySelectorAll('[data-toggle-api]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      state.apis[Number(chk.dataset.toggleApi)].selected = e.target.checked;
      state.allApisEnabled = getSelectedApis().length > 0 && getSelectedApis().every((a) => a.enabled_in_sap);
      render();
    });
  });

  stage.querySelectorAll('[data-start-edit-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.editingScopeIdx = Number(btn.dataset.startEditScope);
      render();
      const inp = stage.querySelector(`[data-edit-api-scope="${state.editingScopeIdx}"]`);
      if (inp) {
        inp.focus();
        inp.select();
      }
    });
  });

  stage.querySelectorAll('[data-finish-edit-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.finishEditScope);
      if (state.apis[idx]) {
        state.apis[idx].oauth_scope = String(state.apis[idx].oauth_scope || '').replace(/\s+/g, '').toUpperCase();
        saveDraftToBrowser();
      }
      state.editingScopeIdx = null;
      render();
    });
  });

  stage.querySelectorAll('[data-edit-api-scope]').forEach((input) => {
    input.addEventListener('input', (e) => {
      const idx = Number(input.dataset.editApiScope);
      if (state.apis[idx]) {
        state.apis[idx].oauth_scope = e.target.value.replace(/\s+/g, '');
        saveDraftToBrowser();
        const meta = input.closest('td')?.querySelector('.scope-char-meta .mono');
        if (meta) meta.textContent = `${state.apis[idx].oauth_scope.length}/40`;
      }
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === 'Escape') {
        e.preventDefault();
        const idx = Number(input.dataset.editApiScope);
        if (e.key === 'Enter' && state.apis[idx]) {
          state.apis[idx].oauth_scope = String(state.apis[idx].oauth_scope || '').replace(/\s+/g, '').toUpperCase();
          saveDraftToBrowser();
        }
        state.editingScopeIdx = null;
        render();
      }
    });
  });

  stage.querySelectorAll('[data-remove-api]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.apis.splice(Number(btn.dataset.removeApi), 1);
      render();
    });
  });

  const chkCleanCore = document.getElementById('chk-clean-core-strict');
  if (chkCleanCore) {
    chkCleanCore.addEventListener('change', (e) => {
      state.cleanCoreStrict = e.target.checked;
      saveDraftToLocal();
      render();
    });
  }

  const btnAddApi = document.getElementById('btn-add-custom-api');
  if (btnAddApi) {
    btnAddApi.addEventListener('click', () => {
      const name = document.getElementById('new-api-name').value.trim();
      let path = document.getElementById('new-api-path').value.trim();
      const scope = document.getElementById('new-api-scope').value.trim();
      if (!name) return showToast('Enter a technical SAP service name first');
      if (state.cleanCoreStrict && /^(Z|Y|\/)/i.test(name)) {
        return showToast('Blocked by Strict Clean Core policy — uncheck "SAP-Released Standard APIs Only" to add a Tier-1 Z* wrapper');
      }
      if (!path) path = `/sap/opu/odata/sap/${name}/`;
      const slug = name.toLowerCase().replace(/^z?api_/, '').replace(/_srv.*$/, '').replace(/[^a-z0-9_]/g, '_') || 'custom_api';
      state.apis.push({
        slug,
        service_name: name,
        odata_path: path,
        oauth_scope: scope || deriveSapOAuthScope(name),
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

  ['btn-view-handoff-step1', 'btn-view-handoff-step1-link', 'btn-view-handoff-step2', 'btn-view-handoff-step5'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('click', openBasisHandoffHtml);
  });

  const btnViewCloudStep5 = document.getElementById('btn-view-cloud-handoff-step5');
  if (btnViewCloudStep5) {
    btnViewCloudStep5.addEventListener('click', openCloudHandoffHtml);
  }

  const btnViewComplianceStep5 = document.getElementById('btn-view-compliance-step5');
  if (btnViewComplianceStep5) {
    btnViewComplianceStep5.addEventListener('click', openCompliance137800Html);
  }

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
  if (maxAmt) {
    maxAmt.addEventListener('input', (e) => {
      const raw = e.target.value.trim();
      state.autonomy.autonomous_max_amount = raw === '' ? '' : Number(raw);
    });
  }
  const hitlGsm = document.getElementById('input-hitl-gsm');
  if (hitlGsm) hitlGsm.addEventListener('input', (e) => { state.autonomy.hitl_signing_secret_gsm_name = e.target.value.trim(); });

  // Step 3 events
  function setIntegrationOption(newOptId) {
    state.integrationOption = newOptId;
    const opt = getCurrentIntegration();
    state.frontdoorPattern = opt.defaultPattern;
    if (newOptId === 'btp_pp' && !state.auth.sap_ca_cert_file && !state.uploadedCertPem) {
      state.auth.use_public_ca = true;
    }
    state.lastRunResult = null;
    render();
  }

  const selOpt = document.getElementById('select-integration-option');
  if (selOpt) selOpt.addEventListener('change', (e) => setIntegrationOption(e.target.value));
  stage.querySelectorAll('[data-select-integration]').forEach((btn) => {
    btn.addEventListener('click', () => setIntegrationOption(btn.dataset.selectIntegration));
  });

  const selModel = document.getElementById('select-agent-model');
  if (selModel) {
    selModel.addEventListener('change', (e) => {
      if (e.target.value === '__custom__') {
        state.agentModelCustom = true;
        render();
        const customInput = document.getElementById('input-agent-model-custom');
        if (customInput) customInput.focus();
      } else {
        state.agentModelCustom = false;
        state.gcp.agent_model = e.target.value;
        render();
      }
    });
  }

  // Step 4 events: Cert Upload, Dropzone, Pick Chip, Public CA Toggle
  const chkPublicCa = document.getElementById('chk-use-public-ca');
  if (chkPublicCa) {
    chkPublicCa.addEventListener('change', (e) => {
      state.auth.use_public_ca = e.target.checked;
      state.certError = '';
      render();
    });
  }

  const certUpload = document.getElementById('cert-upload-input');
  if (certUpload) {
    certUpload.addEventListener('change', (e) => handleCertFileUpload(e.target.files?.[0]));
  }

  const dropzone = document.getElementById('cert-dropzone');
  if (dropzone) {
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      handleCertFileUpload(e.dataTransfer?.files?.[0]);
    });
  }

  stage.querySelectorAll('[data-pick-cert]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const picked = workspaceCerts.find((c) => c.path === btn.dataset.pickCert);
      if (!picked) return;
      state.auth.use_public_ca = false;
      state.auth.sap_ca_cert_file = picked.path;
      state.certMeta = picked;
      state.certError = '';
      const suggestedHost = concreteHostnameFromCn(picked.cn);
      if (suggestedHost) state.auth.sap_vhost = suggestedHost;
      showToast(`Selected ${picked.path}${suggestedHost ? ` · SAP_VHOST=${suggestedHost}` : ''}`);
      render();
    });
  });

  // Step 4: Quick OAuth URL builders
  const btnBuildOauth = document.getElementById('btn-build-oauth-urls');
  if (btnBuildOauth) {
    btnBuildOauth.addEventListener('click', () => {
      const rawHost = (document.getElementById('input-oauth-edge-host').value || '').trim().replace(/\/+$/, '');
      if (!rawHost) return showToast('Enter your browser-reachable OAuth edge host first');
      state.oauthEdgeQuickHost = rawHost;
      const clientQ = state.auth.sap_client ? `?sap-client=${encodeURIComponent(state.auth.sap_client)}` : '';
      state.auth.oauth_authorize_url = `${rawHost}/sap/bc/sec/oauth2/authorize${clientQ}`;
      state.auth.oauth_token_url = `${rawHost}/sap/bc/sec/oauth2/token${clientQ}`;
      showToast('Populated SAP SOAUTH2 Authorize & Token URLs');
      render();
    });
  }

  const btnBuildBtp = document.getElementById('btn-build-btp-urls');
  if (btnBuildBtp) {
    btnBuildBtp.addEventListener('click', () => {
      const sub = (document.getElementById('input-btp-subdomain').value || '').trim();
      const reg = (document.getElementById('input-btp-region').value || 'us10').trim();
      if (!sub) return showToast('Enter your BTP subaccount subdomain first');
      state.btpQuickSubdomain = sub;
      state.btpQuickRegion = reg;
      state.auth.oauth_authorize_url = `https://${sub}.authentication.${reg}.hana.ondemand.com/oauth/authorize`;
      state.auth.oauth_token_url = `https://${sub}.authentication.${reg}.hana.ondemand.com/oauth/token`;
      if (state.integrationOption === 'btp_pp') {
        state.auth.btp_dest_token_url = `https://${sub}.authentication.${reg}.hana.ondemand.com/oauth/token`;
        state.auth.btp_dest_api_url = `https://destination-configuration.cfapps.${reg}.hana.ondemand.com`;
      }
      showToast(`Populated SAP BTP (${reg}) OAuth URLs`);
      render();
    });
  }

  const btnGcpDiscover = document.getElementById('btn-gcp-autodiscover');
  if (btnGcpDiscover) {
    btnGcpDiscover.addEventListener('click', () => runGcpAutoDiscover());
  }

  stage.querySelectorAll('[data-edit-api-path]').forEach((input) => {
    input.addEventListener('input', (e) => {
      const idx = Number(input.dataset.editApiPath);
      if (!state.apis[idx]) return;
      let val = e.target.value.trim();
      if (val && !val.startsWith('/')) val = `/${val}`;
      state.apis[idx].apim_path_override = val;
      const preview = stage.querySelector(`[data-live-url-preview="${idx}"]`);
      if (preview) {
        const base = (state.auth.sap_base_url || 'https://<tenant>.apimanagement.<region>.hana.ondemand.com').replace(/\/+$/, '');
        const effectivePath = val || state.apis[idx].odata_path;
        preview.textContent = base + (effectivePath.startsWith('/') ? effectivePath : `/${effectivePath}`);
      }
      saveDraftToLocal();
    });
  });

  stage.querySelectorAll('[data-upload-meta-xml]').forEach((input) => {
    input.addEventListener('change', async (e) => {
      const slug = input.dataset.uploadMetaXml;
      const file = e.target.files?.[0];
      if (!file || !slug) return;
      try {
        const text = await file.text();
        if (SECRET_LEAK_RE.test(text)) {
          showToast('Rejected file: secret/key pattern detected inside XML');
          return;
        }
        const head = text.slice(0, 2000).toLowerCase();
        if (!head.includes('<edmx:edmx') && !head.includes('<edmx') && !head.includes('<schema')) {
          showToast('Invalid EDMX file: expected SAP OData $metadata XML (<edmx:Edmx> or <Schema>)');
          return;
        }
        uploadedMetadataXmls[slug] = { name: file.name, content: text, bytes: text.length };
        showToast(`Attached $metadata XML (${file.name}) for ${slug}`);
        render();
      } catch (err) {
        showToast(`Failed to read XML: ${err.message}`);
      } finally {
        e.target.value = '';
      }
    });
  });

  stage.querySelectorAll('[data-clear-meta-xml]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slug = btn.dataset.clearMetaXml;
      delete uploadedMetadataXmls[slug];
      showToast(`Cleared $metadata XML for ${slug}`);
      render();
    });
  });

  // Step 4 field bindings
  stage.querySelectorAll('[data-bind]').forEach((input) => {
    const evt = input.tagName === 'SELECT' ? 'change' : 'input';
    input.addEventListener(evt, (e) => {
      const [section, key] = input.dataset.bind.split('.');
      const nextVal = e.target.value.trim();
      state[section][key] = nextVal;
      if (section === 'auth' && key === 'sap_base_url') {
        const base = (nextVal || 'https://<tenant>.apimanagement.<region>.hana.ondemand.com').replace(/\/+$/, '');
        stage.querySelectorAll('[data-live-url-preview]').forEach((el) => {
          const apiObj = state.apis[Number(el.dataset.liveUrlPreview)];
          if (apiObj) {
            const eff = apiObj.apim_path_override || apiObj.odata_path;
            el.textContent = base + (eff.startsWith('/') ? eff : `/${eff}`);
          }
        });
      }

      // Keep optional bucket & SA inputs cleanly blank — update only their grey placeholder hints!
      if (section === 'gcp' && key === 'project_id') {
        const projHint = nextVal || '<your-gcp-project>';
        const bktInput = stage.querySelector('[data-bind="gcp.staging_bucket"]');
        if (bktInput) bktInput.placeholder = `e.g. gs://${projHint}-adk-staging (leave blank to auto-use)`;
        const saInput = stage.querySelector('[data-bind="gcp.agent_engine_sa"]');
        if (saInput) saInput.placeholder = `e.g. agent-engine-sa@${projHint}.iam.gserviceaccount.com (leave blank to auto-use)`;
      }
      updateTopBarAndRail();
      if (input.dataset.rerender === 'true') render();
    });
    if (input.tagName !== 'SELECT') {
      input.addEventListener('blur', () => render());
    }
  });

  stage.querySelectorAll('[data-bind-bool]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const [section, key] = chk.dataset.bindBool.split('.');
      state[section][key] = e.target.checked;
      saveDraftToLocal();
      if (chk.dataset.rerender === 'true') render();
    });
  });

  const detHardening = document.getElementById('details-enterprise-hardening');
  if (detHardening) {
    detHardening.addEventListener('toggle', () => {
      state.enterpriseHardeningOpen = detHardening.open;
    });
  }

  const detStep5Checklist = document.getElementById('details-step5-checklist');
  if (detStep5Checklist) {
    detStep5Checklist.addEventListener('toggle', () => {
      state.step5ChecklistOpen = detStep5Checklist.open;
    });
  }

  const detStep5Artifacts = document.getElementById('details-step5-artifacts');
  if (detStep5Artifacts) {
    detStep5Artifacts.addEventListener('toggle', () => {
      state.step5ArtifactsOpen = detStep5Artifacts.open;
    });
  }

  const btnCopyRedirect = document.getElementById('btn-copy-redirect');
  if (btnCopyRedirect) btnCopyRedirect.addEventListener('click', () => copyText(REDIRECT_URI, 'Copied Redirect URI'));

  stage.querySelectorAll('[data-copy-secret-cmd]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const codeEl = btn.parentElement.querySelector('code');
      const cmd = codeEl.textContent.replace(/^#\s*[^:]+:\s*/, '');
      copyText(cmd, 'Copied gcloud secrets create command');
    });
  });

  // Step 5 events
  stage.querySelectorAll('[data-preview-tab]').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.activePreviewTab = tab.dataset.previewTab;
      state.step5ArtifactsOpen = true;
      render();
    });
  });

  stage.querySelectorAll('[data-launch-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.launchMode = btn.dataset.launchMode;
      render();
    });
  });

  stage.querySelectorAll('[data-toggle-checklist]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      state.checklist[chk.dataset.toggleChecklist] = e.target.checked;
      render();
    });
  });

  const btnCopyTab = document.getElementById('btn-copy-active-tab');
  if (btnCopyTab) {
    btnCopyTab.addEventListener('click', () => {
      copyText(document.getElementById('code-preview-box').textContent, 'Copied artifact preview');
    });
  }

  const btnOpenTabHtml = document.getElementById('btn-open-active-tab-html');
  if (btnOpenTabHtml) {
    btnOpenTabHtml.addEventListener('click', () => {
      if (state.activePreviewTab === 'basis_handoff') openBasisHandoffHtml();
      else if (state.activePreviewTab === 'cloud_handoff') openCloudHandoffHtml();
      else if (state.activePreviewTab === 'compliance_137800') openCompliance137800Html();
      else if (state.activePreviewTab === 'troubleshooting') openTroubleshootingHtml();
    });
  }

  const btnCopyCloudShell = document.getElementById('btn-copy-cloudshell-cmds');
  if (btnCopyCloudShell) {
    btnCopyCloudShell.addEventListener('click', () => {
      copyText(document.getElementById('cloudshell-cmds-box').textContent, 'Copied Cloud Shell launch commands');
    });
  }

  const btnDlBundle = document.getElementById('btn-dl-cloudshell-bundle');
  if (btnDlBundle) {
    btnDlBundle.addEventListener('click', async () => {
      state.isBuildingBundle = true;
      render();
      try {
        const resp = await fetch('/api/build-bundle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            params: buildInstallParams(),
            cert_pem: state.uploadedCertPem || '',
            metadata_xml_files: getUploadedMetadataMap()
          })
        });
        if (!resp.ok) {
          let errMsg = `HTTP ${resp.status}`;
          try {
            const errJson = await resp.json();
            errMsg = errJson.error || errMsg;
          } catch {}
          showToast(`Bundle failed: ${errMsg}`);
          return;
        }
        const disp = resp.headers.get('Content-Disposition') || '';
        const match = disp.match(/filename="([^"]+)"/);
        const filename = match ? match[1] : 'sap-cloudshell-bundle.tar.gz';
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        state.checklist.eng_bundle = true;
        showToast(`Downloaded ${filename}`);
      } catch (err) {
        showToast(`Bundle download error: ${err.message}`);
      } finally {
        state.isBuildingBundle = false;
        render();
      }
    });
  }

  const recStatus = document.getElementById('rec-status');
  if (recStatus) recStatus.addEventListener('change', (e) => { state.recordDraft.status = e.target.value; saveDraftToLocal(); });
  const recOwner = document.getElementById('rec-owner');
  if (recOwner) recOwner.addEventListener('input', (e) => { state.recordDraft.owner = e.target.value; saveDraftToLocal(); });
  const recReId = document.getElementById('rec-re-id');
  if (recReId) recReId.addEventListener('input', (e) => { state.recordDraft.reasoning_engine_id = e.target.value.trim(); saveDraftToLocal(); });
  const recNotes = document.getElementById('rec-notes');
  if (recNotes) recNotes.addEventListener('input', (e) => { state.recordDraft.notes = e.target.value; saveDraftToLocal(); });

  const btnRecord = document.getElementById('btn-record-deployment');
  if (btnRecord) {
    btnRecord.addEventListener('click', async () => {
      const p = buildInstallParams();
      const entry = {
        id: `${p.use_case.id}_${p.gcp.environment || 'dev'}_${(p.gcp.cloud_run_service || p.gcp.agent_display_name || 'agent').toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        use_case_id: p.use_case.id,
        use_case_name: p.use_case.name,
        industry: p.use_case.industry,
        sap_edition: p.use_case.sap_edition,
        integration_option: p.integration_option,
        autonomy_mode: p.autonomy.mode,
        environment: p.gcp.environment || 'dev',
        status: state.recordDraft.status || 'live',
        owner: state.recordDraft.owner || '',
        notes: state.recordDraft.notes || '',
        project_id: p.gcp.project_id || '',
        region: p.gcp.region || 'us-central1',
        gemini_enterprise_engine_id: p.gcp.gemini_enterprise_engine_id || '',
        ge_authorization_id: p.integration_option === 'basic_sbx' ? '' : (p.gcp.ge_authorization_id || ''),
        cloud_run_service: p.gcp.cloud_run_service || '',
        agent_display_name: p.gcp.agent_display_name || p.use_case.name,
        reasoning_engine_id: state.recordDraft.reasoning_engine_id || p.gcp.reasoning_engine_id || '',
        apis: p.apis.map((a) => a.service_name),
        updated_at: new Date().toISOString(),
        params_snapshot: p
      };
      const existingIdx = registryEntries.findIndex((e) => e.id === entry.id);
      if (existingIdx >= 0) {
        registryEntries[existingIdx] = entry;
      } else {
        registryEntries.unshift(entry);
      }
      await persistRegistry();
      showToast(`Recorded "${entry.agent_display_name}" (${entry.environment}) in Agent Registry`);
      render();
    });
  }

  const btnOpenRegInline = document.getElementById('btn-open-registry-inline');
  if (btnOpenRegInline) {
    btnOpenRegInline.addEventListener('click', () => {
      registryDrawerOpen = true;
      renderRegistryDrawer();
    });
  }

  const btnDlParams = document.getElementById('btn-dl-params');
  if (btnDlParams) {
    btnDlParams.addEventListener('click', () => {
      downloadFile('install_params.json', JSON.stringify(buildInstallParams(), null, 2) + '\n', 'application/json');
    });
  }

  const btnDlCloudHandoff = document.getElementById('btn-dl-cloud-handoff');
  if (btnDlCloudHandoff) {
    btnDlCloudHandoff.addEventListener('click', () => {
      downloadFile('CLOUD_PLATFORM_HANDOFF.md', buildCloudPlatformHandoffPreview(buildInstallParams()), 'text/markdown;charset=utf-8');
    });
  }

  const btnOpenTsInline = document.getElementById('btn-open-troubleshooting-inline');
  if (btnOpenTsInline) {
    btnOpenTsInline.addEventListener('click', () => {
      troubleshootingDrawerOpen = true;
      renderTroubleshootingDrawer();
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
      const endpoint = serverCapabilities.hosted_stateless ? '/api/validate-ephemeral' : '/api/scaffold-and-validate';
      try {
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            params: buildInstallParams(),
            cert_pem: state.uploadedCertPem || '',
            metadata_xml_files: getUploadedMetadataMap()
          })
        });
        const data = await resp.json();
        if (!resp.ok && !data.validation) {
          state.lastRunResult = { error: data.error || `HTTP ${resp.status}` };
        } else {
          state.lastRunResult = data;
          showToast(data.ok ? 'All security & guardrail checks passed!' : 'Validation finished with warnings');
        }
      } catch (err) {
        state.lastRunResult = { error: `Failed to reach Setup Studio server: ${err.message}` };
      } finally {
        state.isRunningAction = false;
        render();
      }
    });
  }
}

function applyParamsSnapshot(parsed) {
  if (parsed.use_case?.id) state.useCaseId = parsed.use_case.id;
  if (parsed.use_case?.name) state.customUseCaseName = parsed.use_case.name;
  if (parsed.use_case?.industry) state.customIndustry = parsed.use_case.industry;
  if (parsed.use_case?.sap_edition) state.sapEdition = parsed.use_case.sap_edition;
  state.cleanCoreStrict = parsed.use_case?.clean_core_policy === 'strict_standard_only';
  if (Array.isArray(parsed.apis) && parsed.apis.length) state.apis = parsed.apis;
  state.allApisEnabled = Boolean(parsed.all_apis_enabled);
  if (parsed.autonomy) state.autonomy = { ...state.autonomy, ...parsed.autonomy };
  if (parsed.integration_option) {
    state.integrationOption = INTEGRATION_OPTIONS.some((o) => o.id === parsed.integration_option)
      ? parsed.integration_option
      : 'nobtp';
  }
  if (parsed.auth) state.auth = { ...state.auth, ...parsed.auth };
  if (parsed.gcp) {
    state.gcp = { ...state.gcp, ...parsed.gcp };
  }
  state.frontdoorPattern = state.integrationOption === 'joule_a2a' ? 'joule_a2a' : 'adk_agent_engine';
  if (parsed.metering) state.metering = { ...state.metering, ...parsed.metering };
  state.lastRunResult = null;
}

function renderRegistryDrawer() {
  const backdrop = document.getElementById('registry-backdrop');
  const drawer = document.getElementById('registry-drawer');
  if (!backdrop || !drawer) return;
  backdrop.hidden = !registryDrawerOpen;
  if (!registryDrawerOpen) return;

  const modeLabel =
    serverCapabilities.registry_mode === 'gcs'
      ? 'Shared Team GCS Registry'
      : serverCapabilities.registry_mode === 'server_file'
      ? 'Local Workspace File'
      : 'Browser Local + JSON Export/Import';

  const cardsHtml = registryEntries.length
    ? registryEntries
        .map(
          (e, idx) => `
          <div class="registry-card">
            <div class="registry-card-top">
              <div>
                <strong style="font-size:13.5px">${esc(e.agent_display_name || e.use_case_name)}</strong>
                <div class="field-hint">${esc(e.use_case_name)} · ${esc(e.integration_option)} · <code>${esc(e.autonomy_mode || 'read_only')}</code></div>
              </div>
              <div style="display:flex;gap:5px;flex-wrap:wrap">
                <span class="pill-tag ${e.status === 'live' ? 'green' : e.status === 'bootstrapped' ? 'purple' : 'amber'}">${esc(e.status || 'live')}</span>
                <span class="pill-tag blue">${esc(e.environment || 'dev')}</span>
              </div>
            </div>
            <div class="registry-meta-grid">
              <div>Project: <code>${esc(e.project_id || '—')}</code></div>
              <div>GE App: <code>${esc(e.gemini_enterprise_engine_id || '—')}</code></div>
              <div>Cloud Run: <code>${esc(e.cloud_run_service || '—')}</code></div>
              <div>OAuth ID: <code>${esc(e.ge_authorization_id || 'None (SBX)')}</code></div>
              ${e.reasoning_engine_id ? `<div>Reasoning Eng: <code>${esc(e.reasoning_engine_id)}</code></div>` : ''}
              ${e.owner ? `<div>Owner: <strong>${esc(e.owner)}</strong></div>` : ''}
            </div>
            ${e.notes ? `<div class="field-hint">${esc(e.notes)}</div>` : ''}
            <div class="field-hint">APIs: ${(e.apis || []).map((a) => `<code>${esc(a)}</code>`).join(', ') || '—'} · Updated ${esc((e.updated_at || '').slice(0, 10))}</div>
            <div class="registry-actions">
              ${e.params_snapshot ? `<button type="button" class="btn btn-tonal btn-sm" data-reg-load="${idx}">Load / Clone into Wizard</button>` : ''}
              <button type="button" class="btn btn-outlined btn-sm" data-reg-cycle-status="${idx}">Toggle Status</button>
              <button type="button" class="btn btn-outlined btn-sm" data-reg-delete="${idx}">Remove</button>
            </div>
          </div>`
        )
        .join('')
    : `<div class="info-banner blue">
         <span class="material-symbols-outlined">inventory_2</span>
         <div>
           <strong>No agents recorded yet.</strong><br>
           Finish Step 5 and click <strong>Record in Agent Registry</strong> (or import an existing <code>agent_registry.json</code> from a teammate) to track deployed use cases like P2P or O2C and prevent naming collisions.
         </div>
       </div>`;

  const discoverCmd = `PROJECT_ID="${state.gcp.project_id || '<PROJECT_ID>'}" ENGINE_ID="${state.gcp.gemini_enterprise_engine_id || '<GE_ENGINE_ID>'}" python3 -c 'import json,os,subprocess,urllib.request; p=os.environ["PROJECT_ID"]; e=os.environ["ENGINE_ID"]; t=subprocess.check_output(["gcloud","auth","print-access-token"]).decode().strip(); n=subprocess.check_output(["gcloud","projects","describe",p,"--format=value(projectNumber)"]).decode().strip(); u=f"https://discoveryengine.googleapis.com/v1alpha/projects/{n}/locations/global/collections/default_collection/engines/{e}/assistants/default_assistant/agents"; r=urllib.request.urlopen(urllib.request.Request(u,headers={"Authorization":f"Bearer {t}","X-Goog-User-Project":p})); print(json.dumps(json.loads(r.read().decode()).get("agents",[]),indent=2))'`;

  drawer.innerHTML = `
    <div class="registry-head">
      <div>
        <h2><span class="material-symbols-outlined" style="color:var(--md-sys-color-primary)">inventory_2</span>Agent Deployment Registry</h2>
        <div class="field-hint">${esc(modeLabel)} · ${registryEntries.length} recorded agent(s)</div>
      </div>
      <button type="button" id="btn-close-registry" class="btn btn-outlined btn-sm">Close</button>
    </div>
    <div class="registry-body">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button type="button" id="btn-export-registry" class="btn btn-tonal btn-sm">
          <span class="material-symbols-outlined" style="font-size:15px">download</span>Export agent_registry.json
        </button>
        <label class="btn btn-outlined btn-sm" for="import-registry-input" style="cursor:pointer">
          <span class="material-symbols-outlined" style="font-size:15px">upload</span>Import agent_registry.json
          <input id="import-registry-input" type="file" accept="application/json,.json" hidden>
        </label>
      </div>

      ${cardsHtml}

      <details class="doc-drawer">
        <summary>
          <span class="doc-summary-left">
            <span class="material-symbols-outlined" style="font-size:16px">terminal</span>
            <span>Inspect Live Agents in Your GCP Project via Cloud Shell</span>
          </span>
          <span class="material-symbols-outlined doc-chevron">expand_more</span>
        </summary>
        <div style="padding:10px 14px;border-top:1px solid var(--md-sys-color-outline-variant);display:flex;flex-direction:column;gap:8px">
          <div class="field-hint">Run in Cloud Shell to list every live agent currently registered in your Gemini Enterprise App:</div>
          <pre class="code-preview" style="max-height:140px">${esc(discoverCmd)}</pre>
          <button type="button" id="btn-copy-reg-discover" class="btn btn-tonal btn-sm" style="width:fit-content">Copy Cloud Shell Command</button>
        </div>
      </details>
    </div>
  `;

  document.getElementById('btn-close-registry')?.addEventListener('click', () => {
    registryDrawerOpen = false;
    renderRegistryDrawer();
  });

  document.getElementById('btn-export-registry')?.addEventListener('click', () => {
    downloadFile(
      'agent_registry.json',
      JSON.stringify({ schema_version: '1.0', exported_at: new Date().toISOString(), entries: registryEntries }, null, 2) + '\n',
      'application/json'
    );
  });

  document.getElementById('import-registry-input')?.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const incoming = Array.isArray(parsed) ? parsed : (parsed.entries || []);
      if (!Array.isArray(incoming)) throw new Error('Expected entries array');
      const byId = new Map(registryEntries.map((item) => [item.id, item]));
      for (const item of incoming) {
        if (item && item.id) byId.set(item.id, item);
      }
      registryEntries = Array.from(byId.values());
      await persistRegistry();
      showToast(`Imported ${incoming.length} registry entry(ies)`);
      render();
      renderRegistryDrawer();
    } catch (err) {
      showToast(`Registry import failed: ${err.message}`);
    } finally {
      e.target.value = '';
    }
  });

  document.getElementById('btn-copy-reg-discover')?.addEventListener('click', () => {
    copyText(discoverCmd, 'Copied live agent discovery command');
  });

  drawer.querySelectorAll('[data-reg-load]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const entry = registryEntries[Number(btn.dataset.regLoad)];
      if (!entry?.params_snapshot) return;
      applyParamsSnapshot(entry.params_snapshot);
      state.recordDraft = {
        status: entry.status || 'live',
        owner: entry.owner || '',
        reasoning_engine_id: entry.reasoning_engine_id || '',
        notes: entry.notes || ''
      };
      registryDrawerOpen = false;
      state.step = 4;
      showToast(`Loaded "${entry.agent_display_name}" into wizard`);
      renderRegistryDrawer();
      render();
    });
  });

  drawer.querySelectorAll('[data-reg-cycle-status]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const entry = registryEntries[Number(btn.dataset.regCycleStatus)];
      if (!entry) return;
      const order = ['planned', 'bootstrapped', 'live'];
      entry.status = order[(order.indexOf(entry.status || 'live') + 1) % order.length];
      entry.updated_at = new Date().toISOString();
      await persistRegistry();
      render();
      renderRegistryDrawer();
    });
  });

  drawer.querySelectorAll('[data-reg-delete]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      registryEntries.splice(Number(btn.dataset.regDelete), 1);
      await persistRegistry();
      showToast('Removed entry from Agent Registry');
      render();
      renderRegistryDrawer();
    });
  });
}

function renderTroubleshootingDrawer() {
  const backdrop = document.getElementById('troubleshooting-backdrop');
  const drawer = document.getElementById('troubleshooting-drawer');
  if (!backdrop || !drawer) return;
  backdrop.hidden = !troubleshootingDrawerOpen;
  if (!troubleshootingDrawerOpen) return;

  const p = buildInstallParams();
  const proj = p.gcp.project_id || '<PROJECT_ID>';
  const region = p.gcp.region || 'us-central1';
  const crSvc = p.gcp.cloud_run_service || '<CLOUD_RUN_SERVICE>';
  const bqDs = p.metering.bq_dataset || 'sap_mcp_governance';

  const egressCmd = `gcloud logging read \\\n  'resource.type="cloud_run_revision" AND resource.labels.service_name="${crSvc}" AND (textPayload:"[egress]" OR jsonPayload.event_type="sap_byomcp_telemetry" OR severity>=ERROR)' \\\n  --project=${proj} --limit=25 --format="value(timestamp,severity,textPayload,jsonPayload)"`;

  const bqCmd = `bq query --use_legacy_sql=false --project_id=${proj} '\nSELECT timestamp, jsonPayload.service_slug, jsonPayload.crud_verb, jsonPayload.digital_access_category,\n       jsonPayload.billable_items, jsonPayload.policy_decision, jsonPayload.status_code, jsonPayload.latency_ms, jsonPayload.caller_hash\nFROM \`${proj}.${bqDs}.run_googleapis_com_stdout\`\nWHERE jsonPayload.event_type = "sap_byomcp_telemetry" AND resource.labels.service_name = "${crSvc}"\nORDER BY timestamp DESC LIMIT 20'`;

  const clearClientCmd = `gcloud run services update ${crSvc} --project=${proj} --region=${region} --update-env-vars="SAP_CLIENT="`;

  const items = [
    {
      tag: 'SAP ABAP ICF · 401',
      tagClass: 'amber',
      symptom: '[egress] ... -> HTTP 401 "Anmeldung fehlgeschlagen" / "Logon failed"',
      cause: 'Great news: your request reached SAP S/4HANA! ABAP ICF rejected logon because (1) your SAP SU01 user email does not match your BTP/IAS login email (CERTRULE), or (2) SAP_CLIENT does not match the target client.',
      fix: 'Match your SU01 email to your BTP/IAS email — or clear SAP_CLIENT on Cloud Run if your BTP Destination already supplies sap-client.',
      cmd: clearClientCmd,
      cmdLabel: 'Copy Clear SAP_CLIENT Command'
    },
    {
      tag: 'BYO-MCP · 502',
      tagClass: 'amber',
      symptom: '502 SAP_UPSTREAM_ERROR or odata-mcp "Error encoding response: ... MarshalJSON"',
      cause: 'SAP Gateway / APIM returned an HTTP >=400 or HTML error page. Upstream odata-mcp drops malformed error frames, so the metering proxy returns a clean 502.',
      fix: 'Run the [egress] Cloud Run log command at the top of this drawer to inspect the exact redacted HTTP 401/403/404/500/503 status and SAP message.'
    },
    {
      tag: 'SAP BTP · 401',
      tagClass: 'amber',
      symptom: 'SAP upstream auth resolution (btp_pp) failed',
      cause: 'BTP Destination Service token exchange failed — most often because Google Secret Manager still holds a placeholder value instead of the real clientsecret from the BTP Service Key.',
      fix: `Add the real clientsecret as a new version (printf '%s' 'REAL_SECRET' | gcloud secrets versions add <SECRET_NAME> --project=${proj} --data-file=-) and re-run bash deploy_commands.sh --stage mcp.`
    },
    {
      tag: 'SAP APIM · 404',
      tagClass: 'blue',
      symptom: 'HTTP 404 ApplicationNotFound on *.apimanagement.*.hana.ondemand.com',
      cause: 'SAP API Management exposes proxies under a short base path (e.g. /API_SALES_ORDER_SRV/) rather than /sap/opu/odata/sap/...',
      fix: 'In Step 4A, fill in the Outbound API Management Proxy Path Override for each API, verify the Live Target URL preview, and redeploy (--stage mcp).'
    },
    {
      tag: 'OPProxy · Warmup',
      tagClass: 'blue',
      symptom: 'HTTP 401 during Startup $metadata Warmup (btp_pp)',
      cause: 'SAP API Management / OPProxy rejects technical Basic Auth even on /$metadata.',
      fix: 'Upload the exported OData $metadata EDMX .xml in Step 4A (schema only, zero business data) — deploy_commands.sh automatically bundles metadata/<slug>.xml and skips sap-metadata-password.'
    },
    {
      tag: 'Cold POST · 504',
      tagClass: 'purple',
      symptom: 'HTTP 504 SAP_UPSTREAM_TIMEOUT on first Create (Sales Order / PO / Invoice)',
      cause: 'First cold ABAP VA01/ME21N/MIRO OData POST compile can exceed 30 seconds while SAP still commits the document.',
      fix: 'Always query SAP first to check if the document was created before retrying (prevents duplicates). Subsequent warm POSTs finish in 2–5 seconds.'
    },
    {
      tag: 'OAuth 2.0 Popup',
      tagClass: 'amber',
      symptom: 'Gemini Enterprise OAuth popup fails (redirect_uri_mismatch / invalid_client)',
      cause: 'https://vertexaisearch.cloud.google.com/oauth-redirect is missing from /nSOAUTH2 or BTP xs-security.json, or the GSM OAuth secret is mismatched.',
      fix: 'Allowlist https://vertexaisearch.cloud.google.com/oauth-redirect, verify basicAuthenticationEnabled=true, confirm the GSM secret, and re-run bash deploy_commands.sh --stage frontdoor.'
    },
    {
      tag: 'Cloud Shell & BQ',
      tagClass: 'green',
      symptom: 'Cloud Shell "No space left on device" or BigQuery "run_googleapis_com_stdout_* does not match any table"',
      cause: 'Cloud Shell $HOME has a 5 GB quota (ADK venv now installs in /tmp/ge-sap-venv-adk), and the Logging sink uses a single partitioned table (no _* suffix).',
      fix: 'Run rm -rf ~/.cache/pip if needed, and query run_googleapis_com_stdout directly (use the copyable BigQuery query below).'
    }
  ];

  drawer.innerHTML = `
    <div class="registry-head">
      <div>
        <h2><span class="material-symbols-outlined" style="color:var(--md-sys-color-primary)">troubleshoot</span>Troubleshooting &amp; Diagnostics</h2>
        <div class="field-hint">Tailored to <code>${esc(proj)}</code> · <code>${esc(crSvc)}</code> (also bundled as <code>TROUBLESHOOTING.md</code>)</div>
      </div>
      <button type="button" id="btn-close-troubleshooting" class="btn btn-outlined btn-sm">Close</button>
    </div>
    <div class="registry-body">
      <div class="ts-card" style="border-color:var(--md-sys-color-primary)">
        <div class="ts-card-head">
          <div class="ts-symptom">1. First Command to Run on Any Agent Error (Redacted [egress] &amp; Telemetry Logs)</div>
          <span class="pill-tag blue">Zero-JWT-Leak</span>
        </div>
        <pre class="code-preview" style="max-height:110px">${esc(egressCmd)}</pre>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" id="btn-copy-ts-egress" class="btn btn-tonal btn-sm">Copy Cloud Run Log Command</button>
          <button type="button" id="btn-dl-ts-md" class="btn btn-outlined btn-sm">Download TROUBLESHOOTING.md</button>
        </div>
      </div>

      ${items
        .map(
          (item, i) => `
          <div class="ts-card">
            <div class="ts-card-head">
              <div class="ts-symptom">${esc(item.symptom)}</div>
              <span class="pill-tag ${item.tagClass}">${esc(item.tag)}</span>
            </div>
            <div class="ts-cause"><strong>Why:</strong> ${esc(item.cause)}</div>
            <div class="ts-fix"><strong>Fix:</strong> ${esc(item.fix)}</div>
            ${
              item.cmd
                ? `<div class="copy-cmd-strip" style="margin-top:2px">
                     <code>${esc(item.cmd)}</code>
                     <button type="button" class="btn btn-tonal btn-sm" data-copy-ts-item="${i}">Copy</button>
                   </div>`
                : ''
            }
          </div>`
        )
        .join('')}

      <div class="ts-card">
        <div class="ts-card-head">
          <div class="ts-symptom">Verify BigQuery SAP Digital Access Metering (Partitioned Table)</div>
          <span class="pill-tag green">No _* Suffix</span>
        </div>
        <pre class="code-preview" style="max-height:130px">${esc(bqCmd)}</pre>
        <button type="button" id="btn-copy-ts-bq" class="btn btn-tonal btn-sm" style="width:fit-content">Copy BigQuery Query</button>
      </div>
    </div>
  `;

  document.getElementById('btn-close-troubleshooting')?.addEventListener('click', () => {
    troubleshootingDrawerOpen = false;
    renderTroubleshootingDrawer();
  });
  document.getElementById('btn-copy-ts-egress')?.addEventListener('click', () => {
    copyText(egressCmd, 'Copied Cloud Run [egress] diagnostic command');
  });
  document.getElementById('btn-copy-ts-bq')?.addEventListener('click', () => {
    copyText(bqCmd, 'Copied BigQuery metering query');
  });
  document.getElementById('btn-dl-ts-md')?.addEventListener('click', () => {
    downloadFile('TROUBLESHOOTING.md', buildTroubleshootingPreview(buildInstallParams()), 'text/markdown;charset=utf-8');
  });
  drawer.querySelectorAll('[data-copy-ts-item]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const it = items[Number(btn.dataset.copyTsItem)];
      if (it?.cmd) copyText(it.cmd, it.cmdLabel || 'Copied command');
    });
  });
}

function render() {
  saveDraftToLocal();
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
document.getElementById('btn-open-troubleshooting')?.addEventListener('click', () => {
  troubleshootingDrawerOpen = true;
  renderTroubleshootingDrawer();
});

document.getElementById('troubleshooting-backdrop')?.addEventListener('click', (e) => {
  if (e.target.id === 'troubleshooting-backdrop') {
    troubleshootingDrawerOpen = false;
    renderTroubleshootingDrawer();
  }
});

document.getElementById('btn-open-registry')?.addEventListener('click', () => {
  registryDrawerOpen = true;
  renderRegistryDrawer();
});

document.getElementById('registry-backdrop')?.addEventListener('click', (e) => {
  if (e.target.id === 'registry-backdrop') {
    registryDrawerOpen = false;
    renderRegistryDrawer();
  }
});

document.getElementById('btn-reset-wizard').addEventListener('click', () => {
  if (!window.confirm('Reset all Setup Studio inputs back to blank defaults?')) return;
  try { localStorage.removeItem(DRAFT_STORAGE_KEY); } catch {}
  ephemeralByokKey = '';
  uploadedMetadataXmls = {};
  state = createInitialState();
  showToast('Reset setup wizard draft to blank defaults');
  render();
});

document.getElementById('import-params-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    applyParamsSnapshot(parsed);
    showToast(`Loaded ${file.name}`);
    render();
  } catch (err) {
    showToast(`Invalid JSON: ${err.message}`);
  } finally {
    e.target.value = '';
  }
});

async function bootstrap() {
  loadDraftFromLocal();
  registryEntries = loadRegistryLocal();
  try {
    const resp = await fetch('/api/health');
    if (resp.ok) {
      const info = await resp.json();
      serverCapabilities = {
        available: true,
        hosted_stateless: Boolean(info.hosted_stateless || info.readonly_hosting),
        readonly_hosting: Boolean(info.readonly_hosting),
        registry_mode: info.registry_mode || 'browser_local',
        governance_live_bq: Boolean(info.governance_live_bq)
      };
      const govDot = document.getElementById('gov-live-dot');
      if (govDot && serverCapabilities.governance_live_bq) {
        govDot.style.display = 'inline-block';
      }
      try {
        const meResp = await fetch('/api/me');
        if (meResp.status === 401) {
          window.location.href = '/login';
          return;
        }
        if (meResp.ok) {
          const me = await meResp.json();
          const chipUser = document.getElementById('chip-user-auth');
          const emailSpan = document.getElementById('chip-user-email');
          const signOutBtn = document.getElementById('btn-sign-out');
          if (me.mode !== 'passcode' && me.email && me.email.includes('@') && chipUser && emailSpan) {
            emailSpan.textContent = me.email;
            chipUser.style.display = 'inline-flex';
          }
          if (me.can_logout && signOutBtn) {
            signOutBtn.style.display = 'inline-flex';
          }
        }
      } catch {
        // ignore
      }
      if (serverCapabilities.registry_mode !== 'browser_local') {
        const regResp = await fetch('/api/registry');
        if (regResp.ok) {
          const regData = await regResp.json();
          if (Array.isArray(regData.entries)) registryEntries = regData.entries;
        }
      }
    }
  } catch {
    serverCapabilities = { available: false, hosted_stateless: true, readonly_hosting: true, registry_mode: 'browser_local' };
  }
  await refreshWorkspaceCerts();
  render();
}

bootstrap();
