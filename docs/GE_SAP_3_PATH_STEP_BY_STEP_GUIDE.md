# Step-by-Step Customer Implementation Guide: Gemini Enterprise ↔ SAP Integration

> **Operating Model & Support Boundary**
> This guide enables customer SAP Basis, Cloud Security, and Platform Engineering teams (or their SI Partner) to connect **Google Cloud Gemini Enterprise** to **SAP S/4HANA / SAP ECC** using standard SAP interfaces, MIT-licensed open-source MCP tooling ([`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go)), and customer-owned Cloud Monitoring/BigQuery telemetry. All runtime infrastructure, credentials, and operational monitoring reside 100% inside the customer's own Google Cloud and SAP environments.

---

## Step 0: Identify Required SAP OData APIs for Your Business Use Case (`sap-usecase-api-advisor`)

Don't know which SAP technical OData services (`API_*` or `Z*`) your business scenario needs? Open this repository in **Google Antigravity** and describe your industry use case in plain English (for example, *"Automotive Vehicle Recall traceability"* or *"AP/AR Duplicate Invoice detection & 3-way match"*):
1. **`sap-usecase-api-advisor`** maps your scenario against its industry catalog ([sap_usecase_api_catalog.md](../.agents/skills/sap-usecase-api-advisor/references/sap_usecase_api_catalog.md)) across **Automotive/Manufacturing, Finance (`AP/AR/R2R`), Retail/CPG, Pharma/Chemicals, Utilities/Asset Management, High Tech**, and **SAP ECC 6.0**.
2. It generates a ready-to-share **`SAP_BASIS_HANDOFF.md`** checklist containing the exact `/n/IWFND/MAINT_SERVICE` technical names, `ZAPI_*` OAuth scopes, and `PFCG` authorization objects for your SAP Basis team—and can run a complete **offline dry-run scaffold** while Basis completes activation.

---

## Choose Your Integration Path

| Path | When to Use | SAP BTP Required? | Identity & Principal Propagation | Runtime Used |
| :--- | :--- | :--- | :--- | :--- |
| **Path 1: Direct SAP NetWeaver OAuth 2.0** | Customer has Cloud Interconnect / HA VPN (or RISE/GCP VPC) and wants to avoid SAP BTP middleware licensing. | **No (`$0` BTP)** | Native ABAP `SOAUTH2` (`Auth Code + PKCE` or `SAML 2.0 Bearer`) → `PFCG` (`sy-uname`) | Customer Cloud Run (`odata_mcp_go` + Metering Proxy) + ADK Agent Engine |
| **Path 2: SAP BTP Principal Propagation** | Customer standardizes on SAP BTP Integration Suite or permits only outbound SAP Cloud Connector tunnels. | **Yes** | `XSUAA` OAuth → BTP `Destination` (`OAuth2SAMLBearerAssertion`) → `SCC CERTRULE` → `PFCG` | Customer Cloud Run (`odata_mcp_go` + Metering Proxy `AUTH_MODE=btp_pp`) + ADK Agent Engine |
| **Path 3: SAP Joule Coexistence (`A2A`)** | Customer actively deploys **SAP Joule** and wants Gemini Enterprise as the cross-enterprise front door. | **Yes (Joule)** | Federated OIDC / OAuth 2.0 (`SAP Cloud Identity - IAS` / `XSUAA`) | Native Peer-to-Peer Open `A2A` (`/.well-known/agent.json`) |

---

## Path 1: Direct SAP NetWeaver Gateway OAuth 2.0 (Without SAP BTP)

### Phase 1A — SAP Basis & OAuth 2.0 Configuration in SAP GUI (~20 Minutes)
1. **Activate Target OData Services (`/n/IWFND/MAINT_SERVICE` for v2 or `/n/IWFND/V4_ADMIN` for v4)**
   - Click **Add Service** (`System Alias = LOCAL`), select your standard or custom `Z*` OData services (e.g., `API_SALES_ORDER_SRV`, `API_MATERIAL_STOCK_SRV`, `API_BUSINESS_PARTNER`), and check **Enable OAuth for Service** so SAP creates the corresponding `ZAPI_*` OAuth 2.0 scopes (e.g., `ZAPI_SALES_ORDER_SRV_0001`).
2. **Verify ICF Endpoints (`/nSICF`)**
   - Confirm active status on `/sap/bc/sec/oauth2/authorize`, `/sap/bc/sec/oauth2/token`, `/sap/opu/odata/sap/<service>`, and `/sap/public/bc/icf/logoff`.
   - Note: SAP NetWeaver `/sap/bc/sec/oauth2/token` requires **HTTP Basic Authentication** (`client_secret_basic`), which Skill #3 configures automatically (`"basicAuthenticationEnabled": true`).
3. **Create OAuth 2.0 Client (`/nSOAUTH2`)**
   - Create an `SU01` System User (`USTYP = B`, e.g., `GE_SAP_CONN`) whose password serves as the OAuth `client_secret`, then register Client ID `GE_SAP_CONN` in `/nSOAUTH2` with **Token Lifetime = `900`s** and assign only the required `ZAPI_*` scopes.
   - **Authorization Code + PKCE Setup**: Enable **Authorization Code** + **PKCE**, set **Redirect URI = `https://vertexaisearch.cloud.google.com/oauth-redirect`**, and expose *only* `/sap/bc/sec/oauth2/*` and `/sap/public/*` through a Cloud Armor / Envoy Global External ALB URL-map (aborting `/sap/opu/odata/*`, `/sap/bc/gui/*`, and `/` with `HTTP 403`).
   - Store the `GE_SAP_CONN` client secret in **Google Secret Manager** (`printf '%s' '<SECRET>' | gcloud secrets create sap-oauth-client-secret --data-file=- --project=$PROJECT_ID`).
4. **Assign Least-Privilege User Role (`/nPFCG`)**
   - In the business user's `PFCG` role, add authorization object **`S_SCOPE`** with the exact `ZAPI_*` scopes and restrict organizational levels (`VKORG`, `BUKRS`, `ACTVT = 03` Display for Day-1 read-only pilots).
   - Also create a minimal `$metadata`-only read user (`S_SERVICE` metadata introspection only, zero business table access) for container startup schema loading, and store its password in **Google Secret Manager** (isolated on the `127.0.0.1:3000` loopback adapter so it is never used on runtime queries).
5. **Export SAP ICM TLS Certificate (`/nSTRUST`)**
   - Export the SAP ICM SSL Server Standard public certificate (`sap_icm_cert.pem`) so the Cloud Run container pins TLS 1.2+ strictly (`ssl.CERT_REQUIRED` via `certs/sap_icm_cert.crt` and optional `SAP_VHOST` SNI).

### Phase 1B — Scaffold & Deploy Customer BYO-MCP + Metering on Cloud Run
1. Copy `.agents/skills/` into your repository's `.agents/skills/` folder.
2. Prompt Antigravity:
   > *"Use `sap-odata-mcp-go` and `sap-byomcp-metering-governance` to scaffold a read-only (`--read-only` and `READ_ONLY_MODE=true`) Cloud Run MCP server for `API_SALES_ORDER_SRV` in Direct No-BTP mode using `./sap_icm_cert.pem`, Direct VPC Egress (`--vpc-egress=private-ranges-only`), and `--no-allow-unauthenticated`. Run `verify_odata_mcp_local.sh` before deploying."*
3. Provision the serverless BigQuery sink and Cloud Monitoring cockpit using `provision_customer_metering.sh` and `bigquery_metering_schema.sql`.

### Phase 1C — Wire into Gemini Enterprise Front Door (`sap-gemini-enterprise-frontdoor`)
1. Run `preflight_ge_frontdoor.sh` to verify APIs, Org Policies, and least-privilege `roles/run.invoker` on your private Cloud Run service (`agent-engine-sa@<PROJECT>.iam.gserviceaccount.com`, keeping `--no-allow-unauthenticated` and `0%` `allUsers`).
2. Deploy the delegated ADK specialist (`examples/adk_sap_delegated_agent/agent.py` + `deploy_to_agent_engine.py`), which attaches `X-Serverless-Authorization` for Cloud Run IAM while passing the user's SAP `SOAUTH2` token in `Authorization: Bearer` (`Gemini(..., client_kwargs={"location": "global"})` + Vertex AI Memory Bank).
3. Run `register_ge_frontdoor.py` (`--dry-run` then live) to create the Secret-Manager-backed Discovery Engine `Authorization` (`basicAuthenticationEnabled: true`, `pkceVerificationEnabled: true`, `client_id=<CLIENT_ID>` in `authorizationUri`) and publish the agent (`authorizationConfig.toolAuthorizations`) onto your Gemini Enterprise App alongside Google Drive, Gmail, GCS PDFs, and BigQuery.

---

## Path 2: SAP BTP Integration Suite & Principal Propagation (With SAP BTP)

### Phase 2A — SAP BTP & Cloud Connector Configuration
1. **SAP BTP XSUAA (`xs-security.json`)**:
   - Configure `oauth2-configuration.redirect-uris` to include `https://vertexaisearch.cloud.google.com/oauth-redirect` and set `token-validity` to `900`:
     ```json
     {
       "xsappname": "ge-sap-btp-frontdoor",
       "tenant-mode": "dedicated",
       "oauth2-configuration": {
         "redirect-uris": ["https://vertexaisearch.cloud.google.com/oauth-redirect"],
         "token-validity": 900
       }
     }
     ```
   - Store the XSUAA `clientsecret` in **Google Secret Manager**.
2. **SAP BTP Destination Service**:
   - Create an HTTP Destination (e.g., `S4HANA_PP`) with `ProxyType = OnPremise` and `Authentication = OAuth2SAMLBearerAssertion` pointing to your SAP Cloud Connector virtual host, and bind Destination Service credentials via Secret Manager (`BTP_DEST_TOKEN_URL`, `BTP_DEST_API_URL`, `BTP_DESTINATION_NAME`, `BTP_DEST_CLIENT_ID`, `BTP_DEST_CLIENT_SECRET`).
3. **SAP Cloud Connector & S/4HANA `CERTRULE`**:
   - Allow strictly `/sap/opu/odata/sap/` (and `/sap/public/bc/icf/logoff`) on the virtual host.
   - Verify transaction `CERTRULE` in S/4HANA maps short-lived X.509 certificates (`CN=${email}`) to named `SU01` SAP accounts (`PFCG` enforced, `SM20` audited).

### Phase 2B — Deploy Customer BYO-MCP + Metering on Cloud Run (`AUTH_MODE=btp_pp`)
1. Deploy using `sap-odata-mcp-go` + `sap-byomcp-metering-governance` with `AUTH_MODE=btp_pp`.
   - `metering_reverse_proxy.py` (`_resolve_sap_auth_header`) exchanges the incoming user XSUAA JWT against SAP BTP Destination Service (`OAuth2SAMLBearerAssertion`) in ephemeral memory (zero disk/log persistence) and forwards the resulting authorization header to local `odata_mcp_go` (`--forward-mcp-headers --universal --read-only`).
   - *(Alternative)*: If your SAP BTP CoE already hosts a **Managed MCP Gateway directly on SAP BTP**, skip Phase 2B and point `SAP_MCP_SERVER_URL` in Phase 2C directly to your BTP MCP URL.

### Phase 2C — Wire into Gemini Enterprise Front Door (`sap-gemini-enterprise-frontdoor`)
1. Populate `frontdoor_config.json` with your XSUAA `oauth_authorize_url` (`https://<subdomain>.authentication.<region>.hana.ondemand.com/oauth/authorize?client_id=<XSUAA_CLIENT_ID>&response_type=code` — omitting raw `uaa.user` scope if unmapped), `oauth_token_url`, and `"oauth_basic_auth_enabled": true`.
2. Deploy Pattern B (`deploy_to_agent_engine.py`) and run `register_ge_frontdoor.py` to publish into Gemini Enterprise alongside Google Workspace, GCS, and BigQuery data stores.

---

## Path 3: SAP Joule Coexistence via Open Agent2Agent (`A2A`)

### Phase 3A — SAP Joule / BTP AI Core Prerequisites
1. Confirm your SAP Joule or custom SAP BTP AI Core agent exposes a valid HTTPS **A2A Agent Card** (`/.well-known/agent.json`) declaring `capabilities.streaming`, `skills`, and OAuth/OIDC `securitySchemes`.
2. Create an OIDC / OAuth 2.0 Confidential Client in **SAP Cloud Identity Services (`IAS`)** or `XSUAA` allowing redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect` and store its secret in Google Secret Manager.

### Phase 3B — Register Federated A2A Agent in Gemini Enterprise (`sap-gemini-enterprise-frontdoor`)
1. Run `register_ge_frontdoor.py` with `"frontdoor_pattern": "joule_a2a"` to validate SAP Joule's `/.well-known/agent.json` Agent Card, create the Secret-Manager-backed `IAS`/`XSUAA` `Authorization`, and upsert `a2aAgentDefinition` + `authorizationConfig.toolAuthorizations` onto `/assistants/default_assistant/agents`.
2. Attach Google Drive, Gmail, GCS contract repositories, and BigQuery Cortex views to the same Gemini Enterprise App—enabling seamless multi-system prompts where Gemini synthesizes unstructured documents & BigQuery analytics and delegates ERP execution to SAP Joule.
