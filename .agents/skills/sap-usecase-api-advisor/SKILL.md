---
name: sap-usecase-api-advisor
description: >-
  Advises SAP newcomers and architects on which standard SAP S/4HANA OData (v2/v4) APIs,
  SAP ECC 6.0 SEGW/BAPI wrappers, ZAPI_* OAuth scopes, and PFCG authorization objects
  are required for a specific industry or business use case (such as Automotive Vehicle
  Recall, AP/AR Duplicate Invoice Processing, OTIF Backorders, Plant Maintenance, Pharma
  Batch Quarantine, or Finance Close), generates a shareable SAP_BASIS_HANDOFF.md
  checklist, and prepares modular inputs (including full offline Dry-Run mode) for
  sap-odata-mcp-go, sap-byomcp-metering-governance, and sap-gemini-enterprise-frontdoor.
  Activate this skill FIRST whenever a user describes a business use case, asks how to
  start, or wants to dry-run a new SAP scenario without knowing technical SAP API names.
---

# Step 0: Business Use-Case → SAP OData API Advisor (`sap-usecase-api-advisor`)

Most business stakeholders, Cloud Engineers, and developers start from a **business outcome** (e.g., *"Vehicle Recall traceability"* or *"Duplicate Invoice detection in AP/AR"*), not from memorized SAP technical OData service names. This skill bridges that gap—translating any industry use case into a concrete **SAP API & Security Blueprint**, a **copy-paste SAP Basis Handoff Ticket**, and **ready-to-scaffold inputs** (with full **Dry-Run** support) while keeping the architecture **strictly modular around SAP** so non-SAP apps, legacy DBs, unstructured docs, and public datasets can be plugged in cleanly in future releases.

---

## Step-by-Step Advisory Workflow

### Step 1: Gather 3 Plain-English Inputs (Or Launch the GM3 Setup Wizard UI)
> **Interactive UI Option**: Users who prefer a visual parameter form (checkboxes for SAP API activation, 4-option Integration dropdown, dynamic OAuth/endpoint fields, and 1-click validation) can launch `python3 setup-wizard/server.py --open` and pass the resulting `install_params.json` directly into `python3 setup-wizard/apply_install_params.py --params <path>`.

If working conversationally in chat, keep questions brief and jargon-free:
1. **Industry & Business Use Case**: What problem should the agent solve? (e.g., *Automotive Vehicle Recall*, *AP/AR Duplicate Invoice & 3-Way Match*, *Unplanned Plant Downtime*, *Order Backorder Triage*).
2. **SAP Landscape**: Are they running **SAP S/4HANA** (On-Premise / RISE Private Cloud) or **SAP ECC 6.0**?
3. **Execution Mode, Autonomy & Integration Option**:
   - **API Enablement / Mode**: Are the SAP APIs already enabled (Live Deployment) or pending Basis activation (Offline Dry-Run)?
   - **Autonomy Mode**: `read_only` (default Day-1 `$0` Digital Access), `hitl_crud` (SoD + HMAC confirm), or `autonomous_crud` (threshold-governed).
   - **Integration Option** (4 supported paths in [GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md](../../../docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md)): **`nobtp`** (OAuth No BTP), **`btp_pp`** (BTP Principal Propagation), **`sap_mcp_btp`** (Managed SAP MCP on BTP), or **`joule_a2a`** (SAP Joule Open A2A).

---

### Step 2: Map the Use Case to Verified SAP OData APIs
1. Read [references/sap_usecase_api_catalog.md](./references/sap_usecase_api_catalog.md) and match the user's industry and business scenario.
2. **If the scenario involves a specialized SAP Industry Solution (`IS-*`) not in the local catalog** (e.g., `IS-Utilities`, `IS-Oil`, `IS-Healthcare`, `SAP S/4HANA Banking`), perform a targeted `search_web` query against `api.sap.com` (`"SAP S/4HANA" OData "API_" <use-case>`) to verify exact SAP Business Accelerator Hub technical service names—never invent fake `API_*` service names.
3. **Present a Clear, Jargon-Translated Blueprint**:
   - **Core SAP OData APIs (Current Release Scope)**: Table showing `Slug`, `SAP Technical Service Name`, `OData Version (v2/v4)`, `Primary Entity Sets & Key Fields`, `Default OAuth Scope (ZAPI_*)`, `SAP PFCG Objects`, `SAP ECC 6.0 Equivalent` (if applicable), and `SAP Digital Access Impact` (`$0 FREE_READ` on Day 1).
   - **SAP Customizing / Master-Data Watchouts**: Highlight critical SAP functional prerequisites (for example, `LFB1-REPRF` Double Invoice Check & Message Area `M8` for Duplicate Invoices, or Equipment/Batch classification characteristics for Vehicle Recalls).
   - **Future-Release Modular Plug-In Seams (Out of Current Execution Scope, Zero Refactor Needed Later)**: Briefly note in 2–3 bullets where external systems (non-SAP apps/MCPs, legacy DBs via MCP Toolbox, unstructured GCS/Drive PDFs, or public NHTSA/weather/market BigQuery datasets) can attach later as peer tools or Gemini Enterprise Data Stores without altering the SAP MCP server.

---

### Step 3: Generate the Shareable SAP Basis Handoff Checklist — Then **STOP & WAIT FOR APPROVAL**
1. Populate [resources/sap_basis_handoff_template.md](./resources/sap_basis_handoff_template.md) and write `SAP_BASIS_HANDOFF.md` in an isolated target folder (e.g., `<usecase>-sandbox/SAP_BASIS_HANDOFF.md`, gitignored by default) so the user can hand a single, self-contained checklist to their SAP Basis & Security administrator covering:
   - Exact `/n/IWFND/MAINT_SERVICE` (v2) / `/n/IWFND/V4_ADMIN` (v4) services to activate with **Enable OAuth for Service**
   - Exact `ZAPI_*` OAuth scopes and `/nPFCG` role authorizations (`S_SCOPE` + `ACTVT = 03` Display + org levels)
   - Path 1 (`/nSOAUTH2` + `/nSTRUST`) or Path 2 (SAP BTP `XSUAA` + `Destination` + Cloud Connector `CERTRULE`) setup steps
2. **MANDATORY STOP GATE (Do NOT Auto-Scaffold Skills 1–3)**:
   - **STOP HERE by default** after presenting the SAP API Blueprint table and link to `SAP_BASIS_HANDOFF.md`.
   - Do **not** generate `Dockerfile`, `entrypoint.sh`, `metering_reverse_proxy.py`, `hints.json`, `agent.py`, or `frontdoor_config.json`, and do **not** chain into `sap-odata-mcp-go`, `sap-byomcp-metering-governance`, or `sap-gemini-enterprise-frontdoor` until the user reviews the API list and explicitly confirms how to proceed (unless the user explicitly wrote *"skip the review pause and scaffold immediately"*).
   - End your Step 3 reply cleanly by asking which option the user wants next:
     1. **Pause here** — review/adjust the SAP APIs or send `SAP_BASIS_HANDOFF.md` to SAP Basis first.
     2. **Run an offline dry-run scaffold** — build `<usecase>-sandbox/` and validate Read-Only gating, Zero-JWT-Leak, and Gemini Enterprise registration locally without live SAP.
     3. **Proceed to live deployment** — deploy to private Cloud Run, provision BigQuery metering/monitoring, and publish into Gemini Enterprise (if Basis is already complete).

---

### Step 4: Execute Offline Dry-Run Scaffolding OR Live Deployment *(Only After User Confirms)*

- **If User Confirms Offline Dry-Run Mode (Testing Before Live SAP)**:
  1. Reuse `<usecase>-sandbox/` (auto-ignored by `.gitignore`).
  2. Scaffold the complete multi-API deployment for the confirmed SAP services using **`sap-odata-mcp-go`**, **`sap-byomcp-metering-governance`**, and **`sap-gemini-enterprise-frontdoor`**:
     - `ODATA_SERVICES_MAP` pre-wired with all confirmed SAP OData paths
     - Use-case-specific `hints.json` (key-padding rules, `$expand` navigation properties, mandatory `$filter` keys for those exact SAP tables)
     - Domain-tailored `agent.py` (`AGENT_SYSTEM_INSTRUCTION` & multi-API `SAP_MCP_SERVER_URLS` with automatic `<slug>_` tool prefixes) and `frontdoor_config.json` (with all required `oauth_scopes` and `mcp_paths`)
  3. Run **`verify_odata_mcp_local.sh`** and **`register_ge_frontdoor.py --config frontdoor_config.json --dry-run`** (plus `python3 -m py_compile` / `cloudpickle` multi-toolset verification) and write detailed outputs to `VALIDATION_REPORT.md`.
- **If User Confirms Live Deployment (SAP Basis Prerequisites Complete)**:
  - Hand the confirmed `ODATA_SERVICES_MAP`, `hints.json`, `oauth_scopes`, and `AGENT_SYSTEM_INSTRUCTION` directly into **`sap-odata-mcp-go`** $\rightarrow$ **`sap-byomcp-metering-governance`** $\rightarrow$ **`sap-gemini-enterprise-frontdoor`** for live Cloud Run + BigQuery metering + Gemini Enterprise deployment.

