# Gemini Enterprise (`Discovery Engine`) ↔ SAP Front-Door Reference & Troubleshooting

## 1. End-to-End 3-Skill Customer Assembly Line

```text
[Build-Time in Antigravity]                                    [Runtime Business User Front Door]
  Skill #1: sap-odata-mcp-go          (Cloud Run OData MCP)  ─┐
  Skill #2: sap-byomcp-metering       (Zero-Leak + BigQuery) ─┼─► Skill #3: sap-gemini-enterprise-frontdoor
                                                              │      └─► Gemini Enterprise Web App
                                                              │           ├─ SAP Live ERP (ADK / MCP / A2A)
                                                              │           ├─ Unstructured (Drive, Gmail, GCS PDFs)
                                                              │           └─ Analytics (BigQuery Cortex)
```

---

## 2. Identity Provider & OAuth 2.0 Redirect Nuances

All Gemini Enterprise user-delegated OAuth 2.0 flows use Google Cloud's managed callback endpoint:
```text
https://vertexaisearch.cloud.google.com/oauth-redirect
```

### A. Direct SAP NetWeaver Gateway (`SOAUTH2` — No BTP)
- **Authorize URI**: `https://<customer-oauth-edge>/sap/bc/sec/oauth2/authorize?client_id=<CLIENT_ID>&response_type=code&sap-client=100&scope=<ZAPI_SCOPE>`
- **Token URI**: `https://<customer-oauth-edge>/sap/bc/sec/oauth2/token?sap-client=100`
- **Mandatory Discovery Engine `serverSideOauth2` Flags**:
  - `"basicAuthenticationEnabled": true`: SAP NetWeaver `/sap/bc/sec/oauth2/token` requires RFC 6749 `client_secret_basic` (`Authorization: Basic`) and rejects `client_secret_post` (`HTTP 401 invalid_client`).
  - `"pkceVerificationEnabled": true`: Enables RFC 7636 PKCE (`S256`) matching `/nSOAUTH2` Authorization Code + PKCE clients.
- **Hardening**: Expose only `/sap/bc/sec/oauth2/*` and `/sap/public/*` on the Global External ALB Envoy URL-map while aborting `/sap/opu/odata/*`, `/sap/bc/gui/*`, and `/` with `HTTP 403` + Cloud Armor WAF.

### B. SAP BTP `XSUAA` (`xs-security.json` — With BTP)
- **Authorize URI**: `https://<subdomain>.authentication.<region>.hana.ondemand.com/oauth/authorize?client_id=<XSUAA_CLIENT_ID>&response_type=code`
- **Token URI**: `https://<subdomain>.authentication.<region>.hana.ondemand.com/oauth/token`
- **Flags**: Keep `"basicAuthenticationEnabled": true`. Do **not** append `&scope=uaa.user` if the custom XSUAA client only declares application-specific `$XSAPPNAME.<scope>` entries, or XSUAA will return `invalid_scope`.
- **Principal Propagation**: Set `AUTH_MODE=btp_pp` on the Cloud Run Metering Proxy so it exchanges the incoming XSUAA JWT against SAP BTP Destination Service (`OAuth2SAMLBearerAssertion`) in ephemeral memory before calling SAP Cloud Connector → `CERTRULE` → `PFCG`.

### C. SAP Cloud Identity Services (`IAS` — for Managed BTP MCP or SAP Joule `A2A`)
- Register an OpenID Connect / OAuth 2.0 Confidential Client in `IAS` allowing `https://vertexaisearch.cloud.google.com/oauth-redirect` and enable **Subject Name Identifier = E-Mail** so downstream `CERTRULE` / `SU01` principal propagation maps cleanly.

---

## 3. Troubleshooting Checklist

| Symptom in Gemini Enterprise | Root Cause | Fix |
| :--- | :--- | :--- |
| **`"Error during authorization"` right after SAP logon** | Discovery Engine defaulted to `client_secret_post` instead of `Authorization: Basic`, or PKCE mismatch | Ensure `"oauth_basic_auth_enabled": true` and `"oauth_pkce_enabled": true` in `frontdoor_config.json` and re-run `register_ge_frontdoor.py` |
| **`HTTP 400: The 'agent.authorizations' field is deprecated`** | Legacy Discovery Engine v1alpha payload field | Use `"authorizationConfig": {"toolAuthorizations": [...]}` (already handled by `register_ge_frontdoor.py`) |
| **`"I couldn't complete this request"` (`404 Publisher model ... not found` in `us-central1`)** | Regional Reasoning Engine defaulted `GOOGLE_CLOUD_LOCATION` to `us-central1` for a `global` Gemini 3 model | Use `Gemini(model="gemini-3-flash-preview", client_kwargs={"location": "global"})` in `agent.py` |
| **`403 Forbidden` calling private Cloud Run MCP (`--no-allow-unauthenticated`)** | Single `Authorization` header carrying SAP token instead of Google IAM OIDC token | Use Pattern B (`_CloudRunDualTokenAuth` in `agent.py` sends `X-Serverless-Authorization: Bearer <Google_ID_Token>` + `Authorization: Bearer <SAP_OAuth_Token>`) and grant `roles/run.invoker` to `agent-engine-sa` |
| **`ModuleNotFoundError: No module named 'mcp'` on Agent Engine** | `mcp` SDK is an optional extra in `google-adk 2.x` | Include `"mcp>=1.20.0"` explicitly in `requirements` inside `deploy_to_agent_engine.py` |

---

## 4. Multi-Source Front-Door Verification Prompt

Once your SAP agent and unstructured data stores are attached to the same Gemini Enterprise App, run this end-to-end validation prompt as a business user:

> *"Find the latest customer purchase order PDF or dispute email in Google Drive, check current unrestricted stock and open sales orders for those materials in SAP S/4HANA, compare against historical margin trends in BigQuery, and run a zero-commit preflight check before proposing any ERP action."*
