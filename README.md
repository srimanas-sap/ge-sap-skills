# GE ↔ SAP Setup Studio & Modular Skill Pack

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/srimanas-sap/ge-sap-skills.git&cloudshell_open_in_editor=README.md)

> **Community Open-Source Accelerator — Important Notice**
>
> This repository is an **independent, community open-source accelerator** licensed under the [Apache License 2.0](./LICENSE). It is **not an officially supported Google product or service**, nor an official SAP product, and reflects only the open-source contributions of its individual authors — not the official views, endorsements, warranties, or guidance of Google LLC, SAP SE, or any employer.
>
> All code, Terraform modules, and templates are provided **"AS IS"** without warranty or SLA. Customers are solely responsible for reviewing generated IAM policies, networking, SAP Basis/`PFCG` authorizations, and SAP Digital Access / named-user licensing with their own security and licensing teams before production use. All product names and trademarks belong to their respective owners.

---

## What This Accelerator Does

Connect **SAP S/4HANA** or **SAP ECC 6.0** to **Google Cloud Gemini Enterprise** (`Discovery Engine`) in minutes — **With or Without SAP BTP** — with per-user SAP `PFCG` principal propagation (`sy-uname`), Day-1 Read-Only guardrails, BigQuery SAP Digital Access metering, and a built-in **Executive Governance & Prompt-to-SAP Triage Cockpit (`/governance`)**.

```text
Business User (Gemini Enterprise)
   │  (Delegated Per-User SAP OAuth 2.0 Token + Zero-PII Turn IDs)
   ▼
Vertex AI Agent Engine (ADK SAP Specialist)
   │  (Optional: Apigee X MCP Proxy — SpikeArrest, Quota, Cloud Run OIDC)
   ▼
Private Cloud Run (0% allUsers)
   ├── Metering & Governance Reverse Proxy (Zero-JWT-Leak, Anti-Scraping, Model Armor, Autonomy Gates)
   └── MIT oisee/odata_mcp_go (Pinned v1.6.0 SHA, Strict TLS) ──► SAP S/4HANA / ECC OData APIs (PFCG + SM20)
   │
   └──► Structured Telemetry (Cloud Logging → BigQuery `sap_mcp_governance`)
           └──► Built-In Material 3 Governance & Prompt-Triage Cockpit (`/governance` inside Setup Studio)
```

---

## Before You Start (Prerequisites)

| Requirement | What You Need |
| :--- | :--- |
| **1. Google Cloud Project** | A GCP project with billing enabled and permissions to deploy Cloud Run, Secret Manager, BigQuery, Vertex AI Agent Engine, and Discovery Engine. |
| **2. Google Cloud Shell** *(or local `gcloud`)* | Easiest path: click **Open in Cloud Shell** above (comes with `git`, `gcloud`, `python3`, `bq`, and `terraform` pre-installed). |
| **3. Gemini Enterprise App** | An existing Gemini Enterprise (Discovery Engine) App / Engine ID in `global`, `us`, or `eu`. |
| **4. SAP System & Basis Contact** | SAP S/4HANA (or ECC 6.0 with `/nSEGW` OData wrappers). **Don't know the SAP API names yet?** Step 1 of Setup Studio recommends them automatically and exports a shareable **`SAP_BASIS_HANDOFF.md`** checklist for your SAP Basis team. |

---

## Quickstart: Deploy in 4 Simple Steps

### Step 1 — Clone the Repo & Launch **GE ↔ SAP Setup Studio**

First, clone the repository on your **laptop** or in **Google Cloud Shell**:

```bash
git clone --depth 1 https://github.com/srimanas-sap/ge-sap-skills.git ~/ge-sap-studio-src
cd ~/ge-sap-studio-src
```

Then choose **Option 1A** *(fastest — 30 seconds, zero cloud resources)* or **Option 1B** *(hosted team URL on Cloud Run + live `/governance` cockpit)*:

#### Option 1A: Run Setup Studio Locally or in Cloud Shell Web Preview *(Fastest · Zero Cloud Infra)*

```bash
# On your local laptop (macOS / Linux) — opens http://127.0.0.1:8765 automatically:
python3 setup-wizard/server.py --open

# OR inside Google Cloud Shell — then click "Web Preview" → "Preview on port 8080":
python3 setup-wizard/server.py --port 8080
```
*(Uses Python standard library only — zero `pip install` required.)*

#### Option 1B: Deploy Setup Studio + Live `/governance` Cockpit to Your Own Cloud Run *(Shared Team URL)*

Run in **Google Cloud Shell** (replace `<YOUR_PROJECT_ID>` and choose ONE access gate):

```bash
# Mode 1 (Corporate Org — Recommended): Native Cloud Run IAP (0% public internet exposure)
bash setup-wizard/deploy_setup_studio.sh \
  --project <YOUR_PROJECT_ID> \
  --region us-central1 \
  --iap \
  --iap-members "user:you@example.com" \
  --governance-bq-project <YOUR_PROJECT_ID> \
  --governance-bq-dataset sap_mcp_governance

# Mode 2 (Fast Sandbox / Team Pilot): Secret-Manager Passcode Gate (5-attempt lockout)
gcloud services enable secretmanager.googleapis.com --project=<YOUR_PROJECT_ID>
printf '%s' '<CHOOSE_STRONG_PASSCODE>' | gcloud secrets create setup-studio-pilot-code \
  --project=<YOUR_PROJECT_ID> --replication-policy=automatic --data-file=-
bash setup-wizard/deploy_setup_studio.sh \
  --project <YOUR_PROJECT_ID> \
  --region us-central1 \
  --passcode-gsm setup-studio-pilot-code \
  --governance-bq-project <YOUR_PROJECT_ID> \
  --governance-bq-dataset sap_mcp_governance
```

> **Least-Privilege by Design**: Without `--governance-bq-project`, Setup Studio runs with **0 project IAM roles**. Adding `--governance-bq-project` grants strictly `roles/bigquery.jobUser` + **dataset-only `READER`** on `sap_mcp_governance` (0% access to any other BigQuery dataset).
>
> **Updating your hosted Setup Studio later (keeps existing auth & secrets):**
> ```bash
> git -C ~/ge-sap-studio-src pull --ff-only \
>   && bash ~/ge-sap-studio-src/setup-wizard/deploy_setup_studio.sh \
>        --project <YOUR_PROJECT_ID> --region us-central1 --preserve-auth \
>        --governance-bq-project <YOUR_PROJECT_ID> --governance-bq-dataset sap_mcp_governance
> ```

---

### Step 2 — Configure Your SAP Agent in the 5-Tab Guided Studio

Open your Setup Studio URL and walk through the 5 tabs:

1. **Tab 1 — Use Case, SAP Edition & Clean Core API Allowlist**: Choose **`S/4HANA (Private / On-Prem)`** or **`SAP ECC 6.0`** *(on **S/4HANA Cloud Public Edition**? Use **Option 4 — SAP Joule A2A** via SAP Agent Gateway)*. Pick an industry blueprint or auto-discover APIs; every API is badged **`SAP Released`** vs. **`Custom Z* · Tier-1`** with an optional **Strict Clean Core Level A** lock and read-only `CHAR 40` OAuth scopes (inline `✎` override if your backend differs). Download **`SAP_BASIS_HANDOFF.md`** (formatted HTML/PDF or Markdown with T-Code Quick-Start Runbook & `>15-char` `/nSICF` handler check) for your SAP Basis admin.
2. **Tab 2 — SAP API Readiness & Autonomy Mode**: Check off activated SAP OData services (or leave unchecked for an **Offline Dry-Run**) and choose **`Read-Only` (Day-1 default, `$0` SAP Digital Access)**, **`Governed CRUD (Mandatory HITL)`**, or **`Threshold-Governed Autonomous CRUD`**.
3. **Tab 3 — Integration Architecture (5 Ref Arch `137800` Paths)**: Choose **OAuth Direct (No-BTP)**, **SAP BTP Principal Propagation**, **Managed SAP MCP on BTP**, **SAP Joule A2A**, or **Basic Auth (SBX PoC only)**.
4. **Tab 4 — Endpoints, Secrets, Gemini Model, Grounding & Prompt Triage**:
   - Enter GCP project/region, Gemini Enterprise App ID, SAP host, and **Secret Manager secret names** (zero plaintext passwords ever enter config).
   - Pick your **Gemini Model** (`gemini-3-flash-preview` default, `gemini-2.5-flash`, `gemini-2.5-pro`, or custom Vertex AI model ID) and optionally attach an **Enterprise Policy / Document Grounding Data Store** (Vertex AI Search — GCS PDFs, Drive, SharePoint) to auto-mount `VertexAiSearchTool` alongside live SAP OData tools.
   - *(Optional)* Upload SAP `$metadata.xml` schema files — Setup Studio automatically parses exact **EntitySets, Keys, mandatory `P_*` CDS parameters, and `$select` properties** into `hints.json` & `usecase_playbook.txt` to prevent OData hallucinations.
   - Review **Prompt Triage Logging** (**Zero-PII Metadata Only** by default for Prod; optional dual opt-in scrubbed 160-char prompt preview for Dev/UAT) and optional **Enterprise Production Hardening** (**Apigee X MCP Proxy**, **Google Cloud Model Armor**, or **BigQuery-Only** telemetry).
5. **Tab 5 — Validate & Download Cloud Shell Bundle**: Review the **Configuration Summary**, click **Validate Configuration** (runs offline Clean Core, `CHAR 40` scope, Zero-JWT-Leak & autonomy smoke tests), and download `<usecase>-cloudshell-bundle.tar.gz`.

#### Setup Studio Visual Walkthrough (Tabs 1–4)

*Tab 1 — Industry Blueprints, Clean Core API Allowlist (`SAP Released` badges) & Read-Only `CHAR 40` OAuth Scopes (`✎` override):*

![Tab 1: Industry Blueprints, Clean Core Allowlist, and SAP OData Services](docs/images/studio-step1-usecase-cleancore.png)

*Tab 2 — SAP API Activation Gate (Offline Dry-Run vs. Live Mode) & 3-Tier Agent Autonomy Policy:*

![Tab 2: SAP API Activation Confirmation and 3-Tier Autonomy Policy](docs/images/studio-tab2-autonomy.png)

*Tab 3 — 5 SAP Reference Architecture `137800` Integration Paths (including Option 4 SAP Joule A2A for S/4HANA Cloud Public Edition):*

![Tab 3: Integration Architecture Selection](docs/images/studio-step3-architecture.png)

*Tab 4 (SAP & OAuth Config) — SAP Backend Strict TLS Trust & Zero-Plaintext-Secret OAuth 2.0 Identity:*

![Tab 4: SAP Backend TLS Trust and OAuth 2.0 Principal Propagation](docs/images/studio-tab4-sap-oauth.png)

*Tab 4 (GCP, Model & Privacy) — Google Cloud Targets, Zero-PII Prompt Triage Logging, Gemini Model Selector & Optional Document Grounding:*

![Tab 4: GCP Targets, Prompt Triage Logging, Gemini Model Selector, and Document Grounding](docs/images/studio-tab4-gcp-model.png)

---

### Step 3 — Upload the `.tar.gz` Bundle to Cloud Shell & Deploy Your SAP Agent

Once you download `<usecase>-cloudshell-bundle.tar.gz` from **Tab 5** of Setup Studio:

1. Open **Google Cloud Shell** (`https://shell.cloud.google.com`) in your target GCP project.
2. Click the top-right **`⋮` (More) → Upload → Choose Files**, and select `<usecase>-cloudshell-bundle.tar.gz` (it uploads straight into `~/`).
3. Extract the bundle and run the preflight + 4 staged deployment commands:

```bash
mkdir -p ~/ge-sap-deploy && tar -xzf ~/<usecase>-cloudshell-bundle.tar.gz -C ~/ge-sap-deploy
cd ~/ge-sap-deploy/<usecase>-sandbox
gcloud config set project <YOUR_PROJECT_ID>

# 1. Verify SAP HTTPS, TLS cert & OData $metadata reachability (10 seconds)
bash preflight_sap.sh

# 2. Deploy in 4 clean, auditable stages (or use terraform/ for GitOps IaC):
bash deploy_commands.sh --stage bootstrap   # Enable APIs, verify Secret Manager & IAM
bash deploy_commands.sh --stage mcp         # Build & deploy PRIVATE Cloud Run MCP + BigQuery Sink + Monitoring
# (Optional — if you enabled Apigee MCP Proxy in Tab 4):
# bash deploy_apigee_proxy.sh
bash deploy_commands.sh --stage agent       # Deploy Vertex AI Agent Engine ADK Specialist (optional: prefix STRICT_GROUNDED_ONLY=true)
bash deploy_commands.sh --stage frontdoor   # Register OAuth & publish agent into Gemini Enterprise
```

Every downloaded bundle also includes:
- **`UAT_TEST_PROMPTS.md`**: Ready-to-paste prompts to validate reads, anti-scraping, and read-only guardrails in Gemini Enterprise.
- **`terraform/`**: Complete Terraform IaC (`main.tf`, `cloudrun.tf`, `monitoring_bq.tf`, `iam.tf`) for enterprise GitOps pipelines.
- **`SAP_BASIS_HANDOFF.md`**, **`CLOUD_PLATFORM_HANDOFF.md`**, **`APIGEE_HANDOFF.md`**, **`SAP_POLICY_137800_COMPLIANCE.md`**, and **`TROUBLESHOOTING.md`**.

---

### Step 4 — Monitor, Audit & Triage Prompts Live in `/governance`

Click **`Governance`** in the Setup Studio top bar (shows a green live dot when connected to BigQuery):

- **6 Executive KPI Cards**: Total SAP MCP Calls, **`$0` SAP Digital Access Impact**, Guardrails Enforced, Unique Named SAP Principals (hashed `sy-uname`), p50/p95 SAP Latency, and **FinOps Context & Est. Spend**.
- **Interactive Charts & Multi-Agent Filters**: Filter by **Agent / Cloud Run**, **SAP OData Service**, **Policy Decision**, time window (`1h`/`24h`/`7d`/`30d`), **`Hide MCP Control Plane`**, **`Refresh Live`**, and **`Auto (30s)`** (all timestamps automatically render in your browser's local timezone with canonical UTC on hover and CSV export).
- **Prompt-to-SAP Triage Inspector**: Switch to **`Group by Prompt Turn`** or click **any audit row** to open the slide-over Triage Inspector showing the step-by-step SAP OData call waterfall (`#1 → #2 → #3`), exact `odata_target` and `decision_detail`, and **1-click deep links** to **Cloud Trace**, **Cloud Run `[egress]` Logs**, **Vertex AI Agent Engine Traces**, and a ready-to-copy `gcloud logging read` command.
- **Offline / Shareable Executive Snapshot**: Prefer zero-infra static reports? Run `bash generate_exec_dashboard.sh` inside any bundle folder to export a single self-contained, interactive `SAP_GOVERNANCE_DASHBOARD.html` (works offline, CSV export, Print/PDF).

#### Live `/governance` & Prompt-to-SAP Triage Screenshots

*Executive SAP AI Governance, Digital Access & FinOps Cockpit (`/governance` inside Setup Studio):*

![SAP AI Governance, Digital Access & FinOps Cockpit](docs/images/governance-cockpit.png)

*Zero-JWT-Leak Governance Audit Trail — `Group by Prompt Turn` view correlating multi-call SAP OData turns with zero PII:*

![Group by Prompt Turn Audit Trail](docs/images/governance-prompt-turns.png)

*Prompt & Trace Triage Inspector slide-over drawer — Zero-PII correlation IDs, exact SAP OData target/verdict, and step-by-step call waterfall:*

![Prompt & Trace Triage Inspector Drawer](docs/images/governance-triage-inspector.png)

---

## 5 Supported SAP Integration Paths (SAP Ref Arch `137800` Aligned)

| Integration Option | Best For | User Identity (`PFCG` / `SM20`) | SAP BTP Required? |
| :--- | :--- | :--- | :--- |
| **1. OAuth Direct (No-BTP)** | S/4HANA Private Cloud / On-Prem / ECC with `/nSEGW` | Per-user `SOAUTH2` OAuth 2.0 | **No** |
| **2. SAP BTP Principal Propagation** | Landscapes standardized on BTP Destination + Cloud Connector | Per-user `XSUAA` / `IAS` → SAP `CERTRULE` | Yes |
| **3. Managed SAP MCP on BTP** | Consuming SAP-managed MCP servers hosted on BTP | Per-user `IAS` / `XSUAA` OAuth | Yes |
| **4. SAP Joule A2A Federation** | **S/4HANA Cloud Public Edition (GROW)** & Joule-enabled landscapes (see [`SAP-samples/agent-interoperability`](https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration)) | Per-user `IAS` / OIDC | Yes (Joule) |
| **5. Basic Auth (SBX PoC Only)** | Rapid non-production Sandbox testing before `SOAUTH2` setup | Technical SBX user (non-prod only) | **No** |

---

## Alternative: Conversational Onboarding in Antigravity

If you use Google Antigravity, simply clone and open this repo — `.agents/skills/` and `GEMINI.md` load automatically:
1. Describe your business problem (e.g., *"Build a Gemini Enterprise agent for Duplicate Invoice Detection on S/4HANA without BTP"*).
2. `sap-usecase-api-advisor` recommends the exact SAP OData APIs, `ZAPI_*` scopes, and `PFCG` objects, generates `SAP_BASIS_HANDOFF.md`, and **pauses for review**.
3. Approve for an **Offline Dry-Run** or live **Cloud Run + Metering + Gemini Enterprise** deployment.

---

## Security Guardrails & Offline Automated Tests

- **Private Cloud Run Only**: Generated SAP BYO-MCP services enforce `--no-allow-unauthenticated` (`0%` `allUsers`), bounded `--max-instances`, per-user rate limits, circuit breaker, and active worker `/healthz` probes.
- **Zero-JWT-Leak & Strict TLS**: Scrubs Bearer tokens, JWTs, cookies, and Basic auth across all logs; pins customer SAP ICM TLS certificates (`ssl.CERT_REQUIRED`).
- **Immutable Upstream Pin**: Compiles MIT-licensed [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) **`v1.6.0`** pinned to commit SHA `176ee05f...`.
- **Self-Healing Guardrails**: Enforces Day-1 Read-Only (`AUTONOMY_MODE=read_only`), anti-scraping `$filter`/`$top` gates, SoD verb matrix, optional **Google Cloud Model Armor**, and mandatory Secret-Manager `HITL_SIGNING_SECRET` on write modes.
- **Run Offline Test Suite Locally** (also executed on every push in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)):
  ```bash
  pip install pytest "httpx>=0.27.0,<1.0.0" "starlette>=0.37.0"
  pytest -v tests/
  ```

---

## Repository Layout

```text
.
├── LICENSE                                   # Apache License 2.0
├── GEMINI.md                                 # Always-on Antigravity onboarding router
├── setup-wizard/                             # GM3 Parameter-Driven Setup Studio + Live /governance UI
│   ├── deploy_setup_studio.sh                # 1-command Cloud Run self-hoster (--iap / --passcode-gsm / --google-oidc / --governance-bq-project)
│   ├── server.py & auth_gate.py              # Zero-dependency HTTP server, auth gate & stdlib BigQuery REST API
│   ├── index.html & css/ & js/               # 5-Step Material 3 Wizard UI + Registry + Troubleshooting
│   ├── apply_install_params.py               # Deterministic CLI scaffolder & local security validator
│   └── enterprise_generators.py              # Terraform IaC, Apigee X MCP Proxy, 137800 Compliance & Dashboard scripts
├── .agents/skills/
│   ├── sap-usecase-api-advisor/              # Skill 0: Industry use cases -> SAP OData APIs + SAP_BASIS_HANDOFF.md
│   ├── sap-odata-mcp-go/                     # Skill 1: SHA-pinned MIT oisee/odata_mcp_go private Cloud Run container
│   ├── sap-byomcp-metering-governance/       # Skill 2: Zero-JWT-Leak proxy, BigQuery views, 6-tile Monitoring & Material 3 /governance UI
│   └── sap-gemini-enterprise-frontdoor/      # Skill 3: Preflight, Secret-Manager OAuth registrar & ADK Agent Engine specialist
├── docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md  # Detailed SAP Basis, SOAUTH2, BTP & Gemini Enterprise walkthrough
└── tests/ & .github/workflows/ci.yml         # Offline pytest suite, bash/JS syntax lint & Terraform validate CI
```

---

## License & Third-Party Attribution

- Licensed under the **[Apache License 2.0](./LICENSE)**.
- Container build templates wrap the unmodified MIT-licensed open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) project, fetched and compiled directly from its pinned upstream release SHA at build time.
- Reference architectures cite publicly available SAP Architecture Center documentation (including Reference Architecture `137800`). Always validate SAP licensing and security posture with your organization's legal, Basis, and InfoSec teams.
