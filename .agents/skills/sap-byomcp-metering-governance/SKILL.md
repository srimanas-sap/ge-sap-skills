---
name: sap-byomcp-metering-governance
description: >-
  Instruments customer-owned BYO-MCP servers (such as oisee/odata_mcp_go, FastMCP, or Node MCP)
  with Zero-JWT-Leak reverse-proxy governance, SAP Digital Access license metering, Cloud Monitoring
  dashboards, and BigQuery FinOps/audit sinks. Use this skill whenever a customer deploys BYO-MCP
  for SAP on Google Cloud and needs operational monitoring, token/byte metering, PFCG 403 alerting,
  or SAP Digital Access compliance tracking in their own GCP project.
---

# SAP BYO-MCP Metering, Monitoring & Governance Skill

When an enterprise chooses **Bring Your Own MCP (BYO-MCP)** to connect Gemini Enterprise or ADK agents to SAP S/4HANA / ECC, operational observability, rate-limiting, audit logging, and **SAP Digital Access license metering** are owned by the customer. This skill wraps *any* local MCP worker (including `oisee/odata_mcp_go` bound to `127.0.0.1:3001..300N`) with a hardened `0.0.0.0:8080` front proxy, a `127.0.0.1:3000` pinned-TLS SAP egress & `$metadata` bridge, and a zero-maintenance **Cloud Logging → BigQuery + Cloud Monitoring** stack in the customer's GCP project.

## Core Capabilities Added

1. **Zero-JWT-Leak Reverse Proxy, Auth Bridge & Loopback TLS Adapter** ([metering_reverse_proxy.py](./examples/metering_reverse_proxy.py)):
   - Scrubs `eyJ...` JWTs, `Bearer`/`Basic`/`SAML2.0`, `x-csrf-token`, `SAP_SESSIONID`, and `MYSAPSSO2` cookies across all loggers.
   - Exposes both `/health` and `/healthz` (note: Google Cloud Run's GFE intercepts `/healthz`, so external callers should query `/health` for JSON diagnostics).
   - Enforces per-request `Authorization: Bearer` validation, `follow_redirects=False`, `Accept: application/json` on `POST /mcp` (preventing upstream `odata_mcp_go` SSE hangs), in-flight SAP ICM concurrency backpressure (`MAX_CONCURRENT_SAP_CALLS=10`), and `READ_ONLY_MODE=true` mutation blocking.
   - Supports **both** authentication architectures out of the box:
     - **Path 1 (`AUTH_MODE=nobtp`)**: Direct SAP NetWeaver `SOAUTH2` Bearer header pass-through.
     - **Path 2 (`AUTH_MODE=btp_pp`)**: Ephemeral in-memory SAP BTP Destination Service (`OAuth2SAMLBearerAssertion`) token exchange (`BTP_DEST_TOKEN_URL`, `BTP_DEST_API_URL`, `BTP_DESTINATION_NAME`, `BTP_DEST_CLIENT_ID` / `BTP_DEST_CLIENT_SECRET`).
   - Provides `sap_egress_app` on `127.0.0.1:3000` for `odata_mcp_go`: enforces `ssl.CERT_REQUIRED` pinned to `certs/sap_icm_cert.crt` (with optional `SAP_VHOST` TLS SNI), pre-warms `/$metadata`, and isolates startup `$metadata` credentials from runtime user tokens.
2. **Customer-Owned SAP Digital Access & FinOps Metering**:
   - Inspects MCP `tools/call` payloads (`universal` `action`/`target` or `create_*`/`get_*` tool names) and emits structured JSON logs (`event_type = "sap_byomcp_telemetry"`) capturing:
     - `caller_hash` (salted SHA-256 prefix—never raw PII or JWTs)
     - `digital_access_category` (`FREE_READ`, `FREE_SIMULATION`, `FREE_MODIFICATION`, `BILLABLE_DOCUMENT_CREATE` — see [sap_digital_access_rules.md](./references/sap_digital_access_rules.md))
     - `latency_ms`, `status_code` (preserving `401`/`403` SAP `PFCG` authorization denials), `response_bytes`, and `estimated_llm_tokens` (`response_bytes / 4`).
3. **Serverless BigQuery Sink & Cloud Monitoring Dashboard**:
   - Routes structured `sap_byomcp_telemetry` logs directly into BigQuery via a Cloud Logging Sink (zero database servers to manage) and creates executive FinOps/Compliance SQL views.

## Step-by-Step Implementation Procedure

1. **Attach the Governance & Metering Proxy**:
   - Copy [metering_reverse_proxy.py](./examples/metering_reverse_proxy.py) into the customer's MCP container directory so `app` fronts `127.0.0.1:3001..300N` MCP workers on `0.0.0.0:$PORT` and `sap_egress_app` fronts SAP ICM on `127.0.0.1:3000`.
   - Ensure `httpx`, `starlette`, and `uvicorn` are listed in `requirements.txt`.
2. **Provision Customer GCP Metering Infrastructure**:
   - Run [provision_customer_metering.sh](./scripts/provision_customer_metering.sh) (`PROJECT_ID=<your-project> DATASET=${DATASET:-sap_mcp_governance} SINK_NAME=${SINK_NAME:-sap-byomcp-telemetry-sink} CLOUD_RUN_SERVICE=<optional-service-filter> ./provision_customer_metering.sh`) to create/update:
     1. BigQuery dataset (`${DATASET}`, location `${BQ_LOCATION:-US}`)
     2. Cloud Logging → BigQuery partitioned sink (`${SINK_NAME}`, optionally scoped to `${CLOUD_RUN_SERVICE}`, with `--condition=None` IAM compatibility)
     3. Idempotent Cloud Monitoring dashboard (`${DASHBOARD_DISPLAY_NAME}`) rendered from [cloud_monitoring_dashboard.json](./resources/cloud_monitoring_dashboard.json)
3. **Create Executive Audit & FinOps Views in BigQuery**:
   - Once the first MCP call auto-creates `${SINK_TABLE:-run_googleapis_com_stdout}`, re-run [provision_customer_metering.sh](./scripts/provision_customer_metering.sh) (which automatically substitutes `${PROJECT_ID}`, `${DATASET}`, `${SINK_TABLE}`, and `${TELEMETRY_EVENT_TYPE}` in [bigquery_metering_schema.sql](./resources/bigquery_metering_schema.sql)) to create `v_monthly_sap_digital_access_audit`, `v_pfcg_authorization_denials`, and `v_mcp_latency_and_token_finops`.
4. **Verify Zero-JWT-Leak & Telemetry Delivery**:
   - Invoke `/health` and one read-only MCP tool call, then query Cloud Logging to confirm `sap_byomcp_telemetry` records appear with `caller_hash` populated and **zero** `eyJ...` or `SAP_SESSIONID` tokens present.
