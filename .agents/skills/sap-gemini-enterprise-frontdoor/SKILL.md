---
name: sap-gemini-enterprise-frontdoor
description: >-
  Connects, authorizes, and publishes customer-owned SAP BYO-MCP servers
  (oisee/odata_mcp_go), Google ADK Agent Engine specialists (McpToolset with
  delegated user OAuth), or federated SAP Joule A2A agents into Google Cloud
  Gemini Enterprise (Discovery Engine) alongside unstructured Workspace, GCS,
  and BigQuery data stores. Use this skill whenever the user needs to make
  Gemini Enterprise the business-user front door for SAP S/4HANA or SAP ECC.
---

# Gemini Enterprise Front-Door Skill (`sap-gemini-enterprise-frontdoor`)

Antigravity skills (`sap-odata-mcp-go` and `sap-byomcp-metering-governance`) are **build-time** accelerators that stand up and govern the SAP MCP runtime in the customer's GCP project. Business users, however, interact exclusively through **Google Cloud Gemini Enterprise (`Discovery Engine`)** as their unified enterprise front door across unstructured data (Google Drive, Gmail, GCS PDFs, SharePoint), BigQuery Cortex analytics, and live SAP ERP.

This skill automates and validates the **last-mile deployment and registration into Gemini Enterprise** with **0% OAuth secret leakage** and **end-to-end SAP principal propagation (`sy-uname`)**.

---

## 1. Choose the Gemini Enterprise Front-Door Pattern

Before running scripts, confirm which of the three Gemini Enterprise registration patterns matches the customer's use case:

| Pattern | Architecture | When to Choose |
| :--- | :--- | :--- |
| **Pattern B: Domain ADK Specialist on Agent Engine** (`adk_agent_engine` — *Recommended*) | Gemini Enterprise App $\rightarrow$ Vertex AI Agent Engine (`google-adk` + `McpToolset` + `X-Serverless-Authorization`) $\rightarrow$ Private Cloud Run MCP $\rightarrow$ SAP | **Recommended for Enterprise Rollouts**: Preserves `--no-allow-unauthenticated` on Cloud Run (`0%` `allUsers`), automates 100% via REST API (`authorizationConfig.toolAuthorizations`), embeds SAP `ALPHA`/`PFCG`/HITL guardrails, and enables Vertex AI Memory Bank. |
| **Pattern A: Direct Custom MCP Connector** (`direct_custom_mcp`) | Gemini Enterprise App $\rightarrow$ Cloud Run (`odata_mcp_go` + Metering Proxy) $\rightarrow$ SAP | Zero Python agent maintenance for quick POCs where Gemini Enterprise's native planner calls MCP directly (requires Private Agent Gateway or Cloud Run IAM allowance since `custom_mcp` sends a single `Authorization` header). |
| **Pattern C: Federated SAP Joule Agent** (`joule_a2a`) | Gemini Enterprise App $\rightarrow$ Open `A2A` (`/.well-known/agent.json`) $\rightarrow$ SAP Joule (BTP) $\rightarrow$ SAP | Customer already licensed SAP Joule and wants Gemini Enterprise as the cross-enterprise front door orchestrating Workspace + BigQuery + Joule. |

---

## 2. Non-Negotiable Security & Principal Propagation Guardrails

1. **Zero Secret Leakage (`client_secret`)**:
   - **Never** accept or pass OAuth Client Secrets as CLI arguments, environment literals, or plaintext files.
   - Store the SAP `SOAUTH2` / BTP `XSUAA` / `IAS` Client Secret in **Google Secret Manager** and let `scripts/register_ge_frontdoor.py` fetch it in memory right before calling the Discovery Engine `authorizations` API.
2. **SAP `client_secret_basic` & PKCE Compatibility on `serverSideOauth2`**:
   - Both SAP NetWeaver `/sap/bc/sec/oauth2/token` (`SOAUTH2`) and SAP BTP `XSUAA` `/oauth/token` require **HTTP Basic Authentication** (`Authorization: Basic base64(client_id:client_secret)`) and reject `client_secret_post`.
   - Always keep `"oauth_basic_auth_enabled": true` (`basicAuthenticationEnabled: true`) and `"oauth_pkce_enabled": true` (`pkceVerificationEnabled: true`) in `frontdoor_config.json`, and include `client_id=<CLIENT_ID>&response_type=code` in `oauth_authorize_url`.
3. **Private Cloud Run Dual-Header IAM (`--no-allow-unauthenticated`)**:
   - Keep customer SAP MCP Cloud Run services private (`--no-allow-unauthenticated`). Never grant `allUsers` `roles/run.invoker`.
   - Grant `roles/run.invoker` strictly to `<agent-engine-sa>@<PROJECT_ID>.iam.gserviceaccount.com` (Pattern B) and `service-<PROJECT_NUMBER>@gcp-sa-discoveryengine.iam.gserviceaccount.com` (Pattern A).
   - In Pattern B ([agent.py](./examples/adk_sap_delegated_agent/agent.py)), `_CloudRunDualTokenAuth` attaches `X-Serverless-Authorization: Bearer <Google_OIDC_ID_Token>` for Cloud Run IAM while `header_provider` forwards the logged-in user's SAP OAuth token in `Authorization: Bearer` to `odata_mcp_go --forward-mcp-headers`.
4. **Standardized OAuth Redirect URI & Vertex Model Endpoint**:
   - Allowlist `https://vertexaisearch.cloud.google.com/oauth-redirect` in SAP `SOAUTH2` (`/nSOAUTH2`), SAP BTP `XSUAA` (`xs-security.json`), or SAP Cloud Identity (`IAS`).
   - In Pattern B, configure `Gemini(model=AGENT_MODEL, client_kwargs={"location": AGENT_MODEL_LOCATION})` (defaulting to `gemini-3-flash-preview` on Vertex AI `global` endpoint, so `us-central1` Reasoning Engines never hit regional model `404`s).

---

## 3. Step-by-Step Execution Workflow

### Step 1: Run Gemini Enterprise Front-Door Preflight
Execute `scripts/preflight_ge_frontdoor.sh` against the customer's GCP project to verify APIs, Org Policies, Cloud Run IAM bindings, and Gemini Enterprise Engine reachability:
```bash
bash .agents/skills/sap-gemini-enterprise-frontdoor/scripts/preflight_ge_frontdoor.sh \
  --project "$PROJECT_ID" \
  --region "${REGION:-us-central1}" \
  --engine-id "$GEMINI_ENTERPRISE_ENGINE_ID" \
  --mcp-service "${MCP_SERVICE_NAME:-sap-odata-mcp}" \
  --agent-sa "$AGENT_ENGINE_SA"
```

### Step 2: Prepare Customer Front-Door Configuration
Copy [resources/frontdoor_config.example.json](./resources/frontdoor_config.example.json) to `frontdoor_config.json` and populate `project_id`, `gemini_enterprise_engine_id`, `oauth_client_id`, `oauth_client_secret_gsm_name`, `oauth_authorize_url`, `oauth_token_url`, `oauth_scopes`, and `frontdoor_pattern`.

### Step 3: Deploy & Register into Gemini Enterprise
- **If Pattern B (`adk_agent_engine` — Recommended)**:
  1. Copy [examples/adk_sap_delegated_agent/agent.py](./examples/adk_sap_delegated_agent/agent.py) and [examples/adk_sap_delegated_agent/deploy_to_agent_engine.py](./examples/adk_sap_delegated_agent/deploy_to_agent_engine.py), deploy to Vertex AI Agent Engine (supporting both initial `create` and in-place `update` + Memory Bank), and note the `reasoning_engine_id`.
  2. Run `python3 .agents/skills/sap-gemini-enterprise-frontdoor/scripts/register_ge_frontdoor.py --config frontdoor_config.json --dry-run`, then run without `--dry-run` to create/patch `serverSideOauth2` and upsert `adkAgentDefinition` + `authorizationConfig.toolAuthorizations` onto `/assistants/default_assistant/agents`.
- **If Pattern A (`direct_custom_mcp`)**:
  1. Run `register_ge_frontdoor.py --config frontdoor_config.json` (`--dry-run` first) to create/verify the Discovery Engine OAuth `Authorization` resource.
  2. Attach `https://<cloud-run>/mcp/<domain>` under **Gemini Enterprise → App → Connected Data Stores → Custom MCP Server**.
- **If Pattern C (`joule_a2a`)**:
  1. Run `register_ge_frontdoor.py --config frontdoor_config.json` (`--dry-run` first) to validate SAP Joule's `/.well-known/agent.json` Agent Card and register `a2aAgentDefinition` + `authorizationConfig.toolAuthorizations`.

### Step 4: Unify Structured SAP + Unstructured Enterprise Context
Confirm that unstructured data stores (Google Drive, Gmail, GCS contract buckets, SharePoint, BigQuery Cortex views) are attached to the **same** Gemini Enterprise App (`engine_id`), then run a cross-source verification prompt (see [references/ge_discovery_engine_reference.md](./references/ge_discovery_engine_reference.md)).
