# SAP Digital Access & Operational Metering Guide for BYO-MCP

When connecting external AI agents (Gemini Enterprise, Vertex AI ADK) to SAP S/4HANA or ECC via **Bring Your Own MCP**, operational governance and SAP Digital Access compliance remain the customer's responsibility.

## Typical SAP Digital Access Classification Categories

| MCP / OData Operation | Telemetry Category | Typical Licensing Impact | Best Practice |
| :--- | :--- | :--- | :--- |
| `GET` Entity / List / Filter / Count | `FREE_READ` | `$0` (Reads do not generate Digital Access documents) | Keep `READ_ONLY_MODE=true` for Day-1 pilots; always apply `$select` & `--max-items 50`. |
| `POST` to `*SIMULATION*` (e.g., `API_SALES_ORDER_SIMULATION_SRV`) | `FREE_SIMULATION` | `$0` (Zero-commit ATP & pricing check) | Prefer simulation endpoints for agentic reasoning before asking human confirmation. |
| `PATCH` / `PUT` / `DELETE` on Existing Document | `FREE_MODIFICATION` | `$0` (Updates to existing documents do not create new document count) | Require user confirmation (`readOnlyHint=false`) and named-user `PFCG`. |
| `POST` Creating Sales Order / Purchase Order / Invoice | `BILLABLE_DOCUMENT_CREATE` | Counts per SAP Digital Access rules (e.g. line-item / document weight) | Gate behind explicit Human-in-the-Loop confirmation and track monthly in `v_monthly_sap_digital_access_audit`. |

*Note: Always verify specific contract terms with your organization's SAP licensing team.*
