# Gemini Enterprise ↔ SAP S/4HANA & ECC Open-Source Skill Pack

Customer-owned **Antigravity Skills** and step-by-step OAuth 2.0 configuration guides (both **Without SAP BTP** via native ABAP `SOAUTH2` and **With SAP BTP** via `XSUAA` + Destination Principal Propagation, plus **SAP Joule `A2A`**) to make **Google Cloud Gemini Enterprise** the secure business-user front door for SAP ERP alongside Google Workspace, GCS, and BigQuery.

---

## Repository Layout (Modular 4-Skill Pipeline)

```text
.
├── GEMINI.md                                 # Always-on onboarding router (routes newcomers & install_params.json)
├── setup-wizard/                             # GM3 Parameter-Driven Setup Studio UI (python3 setup-wizard/server.py)
│   ├── index.html & css/ & js/               # 5-Step Material 3 UI (Use Case -> API Gate -> 5 Integration Options -> Params -> Validate)
│   ├── server.py & auth_gate.py              # Zero-dependency local & Cloud Run HTTP server + controlled access gate
│   ├── apply_install_params.py               # Deterministic CLI scaffolder & local validator reading install_params.json
│   └── enterprise_generators.py              # Terraform IaC (`terraform/`), Apigee X MCP Proxy (`apigee-proxy/` + `deploy_apigee_proxy.sh`), and 137800 compliance docs
├── tests/ & .github/workflows/ci.yml         # Offline pytest suite (proxy, scaffolder, discovery, auth) + CI Terraform validate
├── .agents/skills/
│   ├── sap-usecase-api-advisor/              # Skill 0: Maps industry use cases -> SAP OData APIs (or ECC /nSEGW wrappers) + generates SAP_BASIS_HANDOFF.md
│   ├── sap-odata-mcp-go/                     # Skill 1: Scaffolds immutable SHA-pinned MIT oisee/odata_mcp_go (v1.6.0) on private Cloud Run
│   ├── sap-byomcp-metering-governance/       # Skill 2: Pooled Zero-JWT-Leak reverse proxy, anti-scraping, BTP token cache, Model Armor, 3 Autonomy Modes, BQ metering
│   └── sap-gemini-enterprise-frontdoor/      # Skill 3: Preflight, Secret-Manager OAuth registrar, ADK Agent Engine (OData MCP), BTP MCP & Joule A2A
└── docs/
    └── GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md   # Complete Basis, BTP, OAuth 2.0 & Gemini Enterprise setup guide
```

---

## Key Capabilities & Modular Architecture

- **Use-Case-First Onboarding (Zero SAP Jargon Required)**: Start from a business problem (*Trial Balance Report & Multi-Ledger Close Triage*, *AP/AR Duplicate Invoice Detection*, *OTIF Backorders*, *P2P Sourcing*, *Automotive Vehicle Recall*, *Plant Maintenance*, *Pharma Batch Quarantine*)—`sap-usecase-api-advisor` recommends the exact SAP S/4HANA OData APIs (or ECC 6.0 `/nSEGW` OData wrappers), `ZAPI_*` scopes (`CHAR 40`), `PFCG` objects, and generates formatted HTML/Markdown **`SAP_BASIS_HANDOFF.md`**, **`CLOUD_PLATFORM_HANDOFF.md`**, and **`SAP_POLICY_137800_COMPLIANCE.md`** checklists.
- **5 Integration Paths (100% OData / MCP / A2A — SAP Ref Arch `137800` Aligned)**: Choose between **OAuth Direct (No-BTP)**, **SAP BTP Principal Propagation**, **Managed SAP MCP on BTP**, **SAP Joule A2A**, or **SBX Basic Auth PoC** (non-production only).
- **Enterprise Production Hardening**:
  - Immutable Git SHA pinning (`oisee/odata_mcp_go` **`v1.6.0`** / `176ee05f...`), pooled keep-alive HTTP clients, self-healing anti-scraping `$filter`/`$top` guard, per-user rate limiting, circuit breaker, W3C `traceparent`, optional RFC 8693 IAS token exchange, stable JWT `sub`-claim audit hashing, mandatory Secret-Manager `HITL_SIGNING_SECRET` on write modes, bounded Cloud Run `--max-instances`, and active Go worker `/healthz` liveness probes.
  - **Terraform IaC Export (`terraform/`)** emitted inside every scaffolded bundle alongside `deploy_commands.sh`.
  - Optional **Google Cloud Model Armor** Layer-2 prompt-injection/PII screening (`MODEL_ARMOR_TEMPLATE`) and 1-command **Apigee X MCP Proxy (`apigee-proxy/` + `deploy_apigee_proxy.sh` + `APIGEE_HANDOFF.md`)**.
- **100% Customer-Owned Runtime & Principal Propagation (`sy-uname`)**: Runs in your own Google Cloud project (`--no-allow-unauthenticated` Cloud Run + Vertex AI Agent Engine + Secret Manager + BigQuery), preserving per-user SAP `PFCG` permissions and `SM20` audit trails With or Without SAP BTP.
- **Zero-JWT-Leak & Day-1 Read-Only Safety**: Enforces `--read-only` + `READ_ONLY_MODE=true` (`$0` SAP Digital Access document impact on Day-1 pilots), pins SAP ICM TLS certificates (`ssl.CERT_REQUIRED`), scrubs JWTs/cookies across all logs, and streams SAP Digital Access & FinOps telemetry into BigQuery.

---

## Quickstart: Visual Setup Studio UI *or* Antigravity Chat

### Option A — Parameter-Driven Setup Wizard UI *(Recommended, Zero Dependencies)*
Launch the Google Material 3 (`GM3`) guided installer directly from the cloned repo:
```bash
git clone https://github.com/srimanas-sap/ge-sap-skills.git
cd ge-sap-skills
python3 setup-wizard/server.py --open   # Opens http://127.0.0.1:8765
```
1. **Pick Industry & Use Case** $\rightarrow$ review recommended SAP OData APIs / ECC BAPIs (or add custom `Z*` APIs) and download `SAP_BASIS_HANDOFF.md`.
2. **Confirm API Enablement & Autonomy Mode** $\rightarrow$ check off activated SAP APIs (or leave unchecked for Offline Dry-Run) and choose `read_only`, `hitl_crud`, or `autonomous_crud`.
3. **Select Integration Option** $\rightarrow$ `OAuth No BTP`, `BTP Principal Propagation`, `SAP MCP on BTP`, `SAP Joule A2A`, or `Basic Auth (SBX PoC)`.
4. **Fill Dynamic Endpoints, Secret Manager Names & Optional Enterprise Hardening** $\rightarrow$ zero plaintext passwords; optionally attach a Google Cloud Model Armor template or Apigee X MCP Proxy gateway.
5. **Click "Validate Configuration" & Download Bundle** $\rightarrow$ generates `<usecase>-sandbox/` (`install_params.json`, `frontdoor_config.json`, `deploy_commands.sh`, `terraform/`, optional `apigee-proxy/` + `deploy_apigee_proxy.sh`, `SAP_POLICY_137800_COMPLIANCE.md`, `VALIDATION_REPORT.md`) and verifies all security/autonomy checks before running any billable cloud command.

### Option B — Conversational Quickstart in Google Antigravity

1. **Clone & Open in Google Antigravity** *(no install required — Antigravity loads `.agents/skills/` and `GEMINI.md` automatically)*:
   ```bash
   git clone https://github.com/srimanas-sap/ge-sap-skills.git
   ```
2. **Step 1 — Discover SAP APIs & Generate the Basis Checklist *(Stops Here for Review)***:
   Prompt Antigravity in plain English:
   > *"I want to build a Gemini Enterprise agent for Duplicate Invoice Processing (or Vehicle Recall) on SAP S/4HANA (Direct No-BTP mode). Recommend the SAP OData APIs and scopes I need and generate `SAP_BASIS_HANDOFF.md`."*
   - Antigravity recommends the exact SAP OData APIs, writes `SAP_BASIS_HANDOFF.md`, and **stops** so you can review the API scope or send the checklist to SAP Basis before any code is scaffolded.
3. **Step 2 *(Optional)* — Run an Offline Dry-Run Before SAP Basis Finishes**:
   Once you approve the API list, reply:
   > *"Approved — run the offline dry-run scaffold and validate Read-Only gating, Zero-JWT-Leak, and Gemini Enterprise config locally."*
4. **Step 3 — Complete SAP Basis Prerequisites**:
   Share `SAP_BASIS_HANDOFF.md` + [docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md](./docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md) (**Path 1: Direct No-BTP `SOAUTH2`** or **Path 2: SAP BTP Principal Propagation**) with your SAP Basis/Security admin so they activate the services and store the OAuth secret in Google Secret Manager.
5. **Step 4 — Deploy Private SAP MCP + Turn On Gating, Metering & Monitoring + Go Live**:
   Prompt Antigravity:
   > *"Deploy our scaffolded SAP MCP stack to private Cloud Run in project `<YOUR_GCP_PROJECT>` (`<YOUR_REGION>`) with Read-Only gating ON (`READ_ONLY_MODE=true`), run `provision_customer_metering.sh` for BigQuery SAP Digital Access metering & the Cloud Monitoring dashboard, and publish into Gemini Enterprise App `<YOUR_GE_APP_ID>` using Secret Manager secret `<YOUR_OAUTH_SECRET>`."*

---

## Built-In Gating, Metering, Monitoring & Offline CI

- **Gating (Safety Switches)**: Enforces `READ_ONLY_MODE=true` + `--read-only` (blocks all SAP writes with `403` on Day 1), `--no-allow-unauthenticated` private Cloud Run (`--max-instances` bounded), `MAX_CONCURRENT_SAP_CALLS=10` ICM backpressure, per-user SAP `PFCG` (`sy-uname`), optional **Google Cloud Model Armor**, and `Zero-JWT-Leak` log redaction.
- **Metering (BigQuery FinOps & SAP Licensing)**: `provision_customer_metering.sh` (and `terraform/monitoring_bq.tf`) creates `sap_mcp_governance` with advisory SQL views separating **`$0 FREE_READ` / `FREE_SIMULATION`** from **`BILLABLE_DOCUMENT_CREATE`**, plus `v_pfcg_authorization_denials` (`401`/`403`) and `v_mcp_latency_and_token_finops` using stable JWT `sub`-claim principal hashes.
- **Monitoring (Live Cockpit)**: Automatically provisions a **Cloud Monitoring Dashboard** tracking `2xx` vs. `401`/`403` `PFCG` blocks and p50/p95 SAP latency, paired with active Go worker liveness probes on `/healthz`.
- **Automated Offline Test Suite**: Run `pytest -v tests/` (also executed automatically in `.github/workflows/ci.yml` alongside `bash -n`, `node --check`, and `terraform validate`).

---

## License & Attribution

Templates and scripts in this repository wrap the unmodified MIT-licensed open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary pinned to an immutable release commit SHA at build time. Always verify SAP Digital Access and named-user licensing requirements with your organization's SAP licensing team.


