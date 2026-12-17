# SAP Basis & Security Prerequisite Handoff Checklist

**Business Use Case**: `<USE_CASE_NAME>`  
**Industry / Domain**: `<INDUSTRY_DOMAIN>`  
**Target SAP System**: `<SAP_S4HANA_OR_ECC>` (Client `<SAP_CLIENT>`)  
**Selected Connectivity & Auth Path**: `<PATH_1_DIRECT_SOAUTH2_OR_PATH_2_SAP_BTP>`  
**Day-1 Access Mode**: **Read-Only (`ACTVT = 03` Display — `$0` SAP Digital Access Document Impact)**

---

## 1. OData Services to Activate in SAP Gateway

Please activate the following SAP OData services in **`/n/IWFND/MAINT_SERVICE`** (OData v2, `System Alias = LOCAL` or Hub alias) or **`/n/IWFND/V4_ADMIN`** (OData v4), checking **"Enable OAuth for Service"** on each v2 service so SAP generates the corresponding `ZAPI_*` OAuth 2.0 scope:

| MCP Slug | Technical OData Service Name | OData Path | OAuth 2.0 Scope (`S_SCOPE`) | Key Entities Exposed |
| :--- | :--- | :--- | :--- | :--- |
| `<slug_1>` | `<API_SERVICE_1>` | `/sap/opu/odata/sap/<API_SERVICE_1>/` | `<ZAPI_SERVICE_1_0001>` | `<Entities>` |
| `<slug_2>` | `<API_SERVICE_2>` | `/sap/opu/odata/sap/<API_SERVICE_2>/` | `<ZAPI_SERVICE_2_0001>` | `<Entities>` |

Also verify in **`/nSICF`** that `/sap/opu/odata/sap/<service>`, `/sap/bc/sec/oauth2/authorize`, `/sap/bc/sec/oauth2/token`, and `/sap/public/bc/icf/logoff` are **Active**.

> **Live S/4HANA Basis Watchouts**:
> - **Pre-Activated `*_CDS` Services**: If an already-active CDS service (e.g. `C_TRIALBALANCE_CDS`) is missing from `/nSOAUTH2` (`OA2_SD_SC`), run **`/nSA38` → `/IWFND/R_OAUTH_SCOPES`** (`Service Doc. Identifier = ZC_TRIALBALANCE_CDS_0001`, *Create OAuth scope for service*) to generate the scope without re-adding the service.
> - **`/nSICF` `Altern. Name` Handler (>15-char services)**: If a newly activated >15-char OData service gets an auto-generated Service Name (e.g. `S4H1000...` with `Altern. Name`) and returns `HTTP 401 authentication_failed` despite valid scopes in `OA2_SR_CTX_SC`, switch its `/nSICF` **Handler List** from `/IWFND/CL_SODATA_HTTP_HNDL_OAT` to **`/IWFND/CL_SODATA_HTTP_HANDLER`**.

---

## 2. SAP Role & Authorization Setup (`/nPFCG` & `/nSU01`)

1. **Named Business User Role (`/nPFCG`)**:
   - Add authorization object **`S_SCOPE`** containing all OAuth scopes listed in Section 1.
   - Add authorization object **`S_SERVICE`** for the activated OData services.
   - Restrict functional authorization objects (`<PFCG_OBJECTS>`) to **`ACTVT = 03` (Display)** and approved organizational levels (`Company Code`, `Plant`, `Sales Org`, `Purchasing Org`).
2. **Minimal Startup `$metadata` Read User (`/nSU01`)**:
   - Create a technical user with *only* OData `$metadata` schema-read authorization (`S_SERVICE`, zero business table read/write roles). Used strictly once at container boot to compile OData schemas; never used for user queries.

---

## 3. OAuth 2.0 & TLS Trust Setup

### If Using Path 1 — Direct SAP NetWeaver OAuth 2.0 (Without SAP BTP)
1. **`/nSU01` + `/nSOAUTH2`**:
   - Create System User (`USTYP = B`, e.g., `<OAUTH_CLIENT_ID>`) and register OAuth 2.0 Client `<OAUTH_CLIENT_ID>` in `/nSOAUTH2`.
   - Enable **Authorization Code** + **PKCE**, set **Token Lifetime = `900`s**, set **Redirect URI = `https://vertexaisearch.cloud.google.com/oauth-redirect`**, and assign all `ZAPI_*` scopes from Section 1.
2. **`/nSTRUST`**:
   - Export the **SSL Server Standard** public certificate as `sap_icm_cert.pem` (and share the certificate `CN` / SAN hostname if connecting via private IP).

### If Using Path 2 — SAP BTP Principal Propagation (`XSUAA` + Destination + Cloud Connector)
1. **SAP BTP `XSUAA` (`xs-security.json`)**: Allowlist Redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect` (`token-validity: 900`).
2. **SAP BTP `Destination` + Cloud Connector (`SCC`)**: Configure an HTTP Destination via SAP API Management/OPProxy (`ProxyType = Internet`, `Authentication = OAuth2UserTokenExchange`/`OAuth2SAMLBearerAssertion` -> SCC `PrincipalPropagation`) or directly on Cloud Connector (`ProxyType = OnPremise`, `Authentication = PrincipalPropagation` for `CERTRULE`, or `OAuth2SAMLBearerAssertion` with `/nSAML2` + `/nSOAUTH2`). Expose only the OData paths in Section 1 on `SCC`, verify `CERTRULE` maps user certificates to `SU01` accounts, and confirm each business user's `/nSU01` E-Mail matches their BTP login e-mail.

---

## 4. Functional / Customizing Notes for This Use Case
- `<FUNCTIONAL_PREREQ_NOTES>`

---

## 5. Non-Secret Outputs to Return to the Cloud / AI Team
- [ ] SAP Base URL (`https://<host>:<port>`), `SAP_CLIENT`, and `SAP_VHOST` (cert CN, if Path 1)
- [ ] OAuth 2.0 Client ID, Authorize URL, Token URL, and confirmed `ZAPI_*` scope names
- [ ] Secret Manager secret names holding (1) OAuth `client_secret` and (2) `$metadata` user password *(store directly in Google Secret Manager — never send passwords via email/chat)*
