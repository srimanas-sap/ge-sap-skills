# Gemini Enterprise ↔ SAP S/4HANA & ECC Open-Source Skill Pack

Customer-owned **Antigravity Skills** and step-by-step OAuth 2.0 configuration guides (both **Without SAP BTP** via native ABAP `SOAUTH2` and **With SAP BTP** via `XSUAA` + Destination Principal Propagation, plus **SAP Joule `A2A`**) to make **Google Cloud Gemini Enterprise** the secure business-user front door for SAP ERP alongside Google Workspace, GCS, and BigQuery.

---

## Repository Layout

```text
.
├── .agents/skills/
│   ├── sap-odata-mcp-go/                 # Skill 1: Scaffolds MIT oisee/odata_mcp_go on private Cloud Run (--universal, --read-only, pinned SAP TLS)
│   ├── sap-byomcp-metering-governance/   # Skill 2: Zero-JWT-Leak reverse proxy, No-BTP & BTP auth bridge, BigQuery Digital Access & FinOps metering
│   └── sap-gemini-enterprise-frontdoor/  # Skill 3: Preflight, Secret-Manager-backed OAuth registrar, ADK Agent Engine specialist & Joule A2A connector
└── docs/
    └── GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md  # Complete Basis, BTP, OAuth 2.0 & Gemini Enterprise setup guide
```

---

## Key Capabilities & Security Architecture

- **100% Customer-Owned Runtime & Credentials**: Runs inside your own Google Cloud project (`Cloud Run` + `Vertex AI Agent Engine` + `Secret Manager` + `BigQuery`) connected to your SAP landscape over Private VPC / Cloud Interconnect or SAP Cloud Connector.
- **End-to-End SAP Principal Propagation (`sy-uname`)**: Preserves per-user SAP `PFCG` authorizations (`V_VBAK_VKO`, `BUKRS`, `ACTVT`) and `SM20` audit trails using either Direct SAP NetWeaver `SOAUTH2` (`AUTH_MODE=nobtp`) or SAP BTP `XSUAA` + `Destination` `OAuth2SAMLBearerAssertion` (`AUTH_MODE=btp_pp`).
- **Zero-Trust Private Cloud Run (`--no-allow-unauthenticated`)**: Uses dual-header authentication (`X-Serverless-Authorization` Google OIDC ID token + `Authorization: Bearer` user SAP OAuth token) so Cloud Run MCP endpoints never require public `allUsers` access.
- **Zero-JWT-Leak & Day-1 Read-Only Safety**: Enforces `--read-only` + `READ_ONLY_MODE=true` (`0%` SAP mutation risk on Day-1 pilots), pins SAP ICM X.509 certificates (`ssl.CERT_REQUIRED`), scrubs JWTs/cookies across all logs, and streams structured telemetry into BigQuery for **SAP Digital Access** compliance and LLM token FinOps.

---

## Quickstart (5 Minutes in Google Antigravity)

1. **Clone or copy `.agents/skills/` and `docs/`** into your project workspace.
2. **Complete the SAP OAuth 2.0 prerequisites** for your chosen path (**Path 1: Without SAP BTP** or **Path 2: With SAP BTP**) and activate whichever standard or custom `Z*` SAP OData v2/v4 APIs your use case requires in [docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md](./docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md).
3. **Scaffold & deploy your private SAP MCP server + metering stack** (supports `1..N` SAP APIs per deployment via `ODATA_SERVICES_MAP`) by prompting Antigravity:
   > *"Use `sap-odata-mcp-go` and `sap-byomcp-metering-governance` to scaffold a read-only (`--read-only` and `READ_ONLY_MODE=true`) Cloud Run service in project `<YOUR_GCP_PROJECT>` (`<YOUR_REGION>`) using `./sap_icm_cert.pem`, VPC `<YOUR_VPC>` (`--vpc-egress=private-ranges-only`), and `--no-allow-unauthenticated` for `<YOUR_ODATA_SERVICES, e.g. API_SALES_ORDER_SRV, API_MATERIAL_STOCK_SRV, or Z*>`. Run `verify_odata_mcp_local.sh` before deploying."*
4. **Publish into Gemini Enterprise** by prompting Antigravity:
   > *"Use `sap-gemini-enterprise-frontdoor` (Pattern B `adk_agent_engine`) to connect our deployed SAP MCP endpoints into Gemini Enterprise using our Secret Manager OAuth secret."*

---

## License & Attribution

Templates and scripts in this repository wrap the unmodified MIT-licensed open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary at build time. Always verify SAP Digital Access and named-user licensing requirements with your organization's SAP licensing team.
