# Gemini Enterprise ↔ SAP S/4HANA & ECC Open-Source Skill Pack

Customer-owned **Antigravity Skills** and step-by-step OAuth 2.0 configuration guides (both **Without SAP BTP** via native ABAP `SOAUTH2` and **With SAP BTP** via `XSUAA` + Destination Principal Propagation, plus **SAP Joule `A2A`**) to make **Google Cloud Gemini Enterprise** the secure business-user front door for SAP ERP alongside Google Workspace, GCS, and BigQuery.

---

## Repository Layout (Modular 4-Skill Pipeline)

```text
.
├── GEMINI.md                                 # Always-on onboarding router (routes newcomers & install_params.json)
├── setup-wizard/                             # GM3 Parameter-Driven Setup Studio UI (python3 setup-wizard/server.py)
│   ├── index.html & css/ & js/               # 5-Step Material 3 UI (Use Case -> API Gate -> 4 Integration Options -> Params -> Validate)
│   ├── server.py                             # Zero-dependency local & Cloud Run HTTP server
│   └── apply_install_params.py               # Deterministic CLI scaffolder & local validator reading install_params.json
├── .agents/skills/
│   ├── sap-usecase-api-advisor/              # Skill 0: Maps industry use cases -> SAP OData APIs + generates SAP_BASIS_HANDOFF.md
│   ├── sap-odata-mcp-go/                     # Skill 1: Scaffolds MIT oisee/odata_mcp_go on private Cloud Run (1..N SAP APIs)
│   ├── sap-byomcp-metering-governance/       # Skill 2: Zero-JWT-Leak reverse proxy, 3 Autonomy Modes, No-BTP & BTP auth, BigQuery metering
│   └── sap-gemini-enterprise-frontdoor/      # Skill 3: Preflight, Secret-Manager-backed OAuth registrar, multi-API ADK, BTP MCP & Joule A2A
└── docs/
    └── GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md   # Complete Basis, BTP, OAuth 2.0 & Gemini Enterprise setup guide
```

---

## Key Capabilities & Modular Architecture

- **Use-Case-First Onboarding (Zero SAP Jargon Required)**: Start from a business problem (*Automotive Vehicle Recall*, *AP/AR Duplicate Invoice Detection*, *OTIF Backorders*, *Plant Maintenance*, *Pharma Batch Quarantine*)—`sap-usecase-api-advisor` recommends the exact SAP S/4HANA or ECC OData APIs, `ZAPI_*` scopes, `PFCG` objects, and generates a shareable **`SAP_BASIS_HANDOFF.md`** checklist for your SAP Basis team.
- **Modular SAP Core (Plug-in Ready for Future Releases)**: Keeps this skill pack cleanly focused on **SAP ERP**, while exposing modular extension seams (`root_agent.tools` & Gemini Enterprise Data Stores) so non-SAP SaaS apps, legacy SQL DBs, unstructured PDFs, and public BigQuery datasets can be plugged in later with zero refactoring.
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
1. **Pick Industry & Use Case** $\rightarrow$ review recommended SAP OData APIs (or add custom `Z*` APIs) and download `SAP_BASIS_HANDOFF.md`.
2. **Confirm API Enablement & Autonomy Mode** $\rightarrow$ check off activated SAP APIs (or leave unchecked for Offline Dry-Run) and choose `read_only`, `hitl_crud`, or `autonomous_crud`.
3. **Select Integration Option** $\rightarrow$ `OAuth No BTP`, `BTP Principal Propagation`, `SAP MCP on BTP`, or `SAP Joule A2A`.
4. **Fill Dynamic Endpoints & Secret Manager Names** $\rightarrow$ zero plaintext passwords; only fields required for your option appear.
5. **Click "Scaffold & Validate Locally"** $\rightarrow$ generates `<usecase>-sandbox/` (`install_params.json`, `frontdoor_config.json`, `deploy_commands.sh`, `VALIDATION_REPORT.md`) and verifies all security/autonomy checks before running any billable cloud command.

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

## Built-In Gating, Metering & Monitoring (Zero Extra Code)

- **Gating (Safety Switches)**: Enforces `READ_ONLY_MODE=true` + `--read-only` (blocks all SAP writes with `403` on Day 1), `--no-allow-unauthenticated` private Cloud Run, `MAX_CONCURRENT_SAP_CALLS=10` ICM backpressure, per-user SAP `PFCG` (`sy-uname`), and `Zero-JWT-Leak` log redaction. Flip to Phase 2 writes only when ready (`READ_ONLY_MODE=false` + HITL approval).
- **Metering (BigQuery FinOps & SAP Licensing)**: `provision_customer_metering.sh` creates `sap_mcp_governance` with executive SQL views separating **`$0 FREE_READ` / `FREE_SIMULATION`** from **`BILLABLE_DOCUMENT_CREATE`**, plus `v_pfcg_authorization_denials` (`401`/`403`) and `v_mcp_latency_and_token_finops`.
- **Monitoring (Live Cockpit)**: Automatically provisions a **Cloud Monitoring Dashboard** tracking `2xx` vs. `401`/`403` `PFCG` blocks and p50/p95 SAP latency.


---

## License & Attribution

Templates and scripts in this repository wrap the unmodified MIT-licensed open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary at build time. Always verify SAP Digital Access and named-user licensing requirements with your organization's SAP licensing team.

