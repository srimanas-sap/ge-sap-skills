# Gemini Enterprise ↔ SAP S/4HANA & ECC Open-Source Skill Pack

Customer-owned **Antigravity Skills** and step-by-step OAuth 2.0 configuration guides (both **Without SAP BTP** via native ABAP `SOAUTH2` and **With SAP BTP** via `XSUAA` + Destination Principal Propagation, plus **SAP Joule `A2A`**) to make **Google Cloud Gemini Enterprise** the secure business-user front door for SAP ERP alongside Google Workspace, GCS, and BigQuery.

---

## Repository Layout (Modular 4-Skill Pipeline)

```text
.
├── GEMINI.md                                 # Always-on onboarding router (routes newcomers & new use cases to Step 0)
├── .agents/skills/
│   ├── sap-usecase-api-advisor/              # Skill 0: Maps industry use cases -> SAP OData APIs + generates SAP_BASIS_HANDOFF.md
│   ├── sap-odata-mcp-go/                     # Skill 1: Scaffolds MIT oisee/odata_mcp_go on private Cloud Run (1..N SAP APIs)
│   ├── sap-byomcp-metering-governance/       # Skill 2: Zero-JWT-Leak reverse proxy, No-BTP & BTP auth bridge, BigQuery Digital Access metering
│   └── sap-gemini-enterprise-frontdoor/      # Skill 3: Preflight, Secret-Manager-backed OAuth registrar, multi-API ADK & Joule A2A connector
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

## Quickstart in Google Antigravity

1. **Clone this repository** and open it in **Google Antigravity**.
2. **Step 0 — Discover Required SAP APIs (or Run an Offline Dry-Run)** by prompting Antigravity:
   > *"I want to build an agent for Vehicle Recall in Manufacturing (or Duplicate Invoice Processing in AP/AR) on SAP S/4HANA. Advise which SAP OData APIs and scopes are needed, generate the SAP Basis handoff checklist, and run a local dry-run scaffold."*
3. **Complete SAP Basis Prerequisites**: Hand the generated `SAP_BASIS_HANDOFF.md` + [docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md](./docs/GE_SAP_3_PATH_STEP_BY_STEP_GUIDE.md) (**Path 1: Without SAP BTP** or **Path 2: With SAP BTP**) to your SAP Basis/Security admin to activate the recommended APIs and store the OAuth secret in Google Secret Manager.
4. **Deploy Private SAP MCP + Metering & Publish into Gemini Enterprise**:
   > *"Deploy our scaffolded read-only SAP MCP stack to private Cloud Run in project `<YOUR_GCP_PROJECT>` (`<YOUR_REGION>`), provision BigQuery metering, and publish it into Gemini Enterprise App `<YOUR_GE_APP_ID>` using Secret Manager secret `<YOUR_OAUTH_SECRET>`."*

---

## License & Attribution

Templates and scripts in this repository wrap the unmodified MIT-licensed open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary at build time. Always verify SAP Digital Access and named-user licensing requirements with your organization's SAP licensing team.

