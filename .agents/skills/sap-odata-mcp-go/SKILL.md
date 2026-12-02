---
name: sap-odata-mcp-go
description: >-
  Scaffolds, configures, and deploys a customer-owned SAP S/4HANA or SAP ECC OData (v2/v4)
  MCP server on Google Cloud Run using the MIT-licensed open-source oisee/odata_mcp_go binary.
  Use this skill when the user wants to expose standard or custom Z* SAP OData services to
  Gemini Enterprise or ADK agents using open-source odata_mcp_go, universal tool mode,
  Direct SAP SOAUTH2 (No-BTP), or SAP BTP Principal Propagation.
---

# SAP OData MCP Builder (`oisee/odata_mcp_go` on Cloud Run)

This skill scaffolds a production-hardened, customer-owned SAP OData v2/v4 MCP deployment around the unmodified MIT open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary, paired with a local front proxy and loopback TLS/`$metadata` bridge so it runs cleanly on Google Cloud Run and Gemini Enterprise with **0% JWT leakage** and **Day-1 Read-Only safety**.

## Architectural Rules (Critical `odata_mcp_go` Nuances)

1. **Never Bind `odata-mcp` Directly to `0.0.0.0:8080` on Cloud Run**:
   `odata_mcp_go` requires `--allow-all-interfaces`, container-level `--tls`, and a static `--mcp-token` when bound to `0.0.0.0`, which conflicts with Cloud Run TLS termination and Gemini Enterprise's per-user `Authorization: Bearer` OAuth header.
   - **Required Pattern**: Bind each `odata-mcp` worker strictly to **`127.0.0.1:3001..300N`** (`--transport streamable-http --http-addr 127.0.0.1:<port> --mcp-token-file /tmp/odata_mcp_<slug>.token --forward-mcp-headers`) behind the `0.0.0.0:8080` front reverse-proxy from the `sap-byomcp-metering-governance` skill ([entrypoint.sh](./resources/entrypoint.sh)).
2. **Always Enable `--universal` and `--legacy-dates` for Large SAP Services (`50+` Entities)**:
   Standard SAP services like `API_BUSINESS_PARTNER` or `API_SALES_ORDER_SRV` generate 150–485 CRUD tools (~37,000 tokens). Always pass `--universal` (collapses schema to 1 universal tool at ~600 tokens, `>98%` reduction), `--legacy-dates` (converts SAP `/Date(...)/` epochs; note `--convert-dates-from-sap` is **not** a valid `odata_mcp_go` flag), and `--max-items 50`.
3. **Support 3 Autonomy Modes (`AUTONOMY_MODE`), Per-Service CRUD Blast-Radius Control & Ban `--trace-mcp`**:
   - **`read_only`** *(Default for Day-1 pilots)*: Passes `--read-only` (`-ro`) on all workers and sets `READ_ONLY_MODE=true` (`0%` SAP mutation risk, `$0` Digital Access).
   - **`hitl_crud`** *(Governed CRUD)*: Omits `--read-only` only on write-permitted workers declared in `SERVICE_PERMISSIONS_MAP` (e.g., `supplier_invoice=read,create,update;business_partner=read` — `DELETE` omitted by default); pairs with the metering proxy's mandatory **Simulate $\rightarrow$ Confirm** HMAC HITL preflight gate (`HTTP 409`).
   - **`autonomous_crud`** *(Threshold-Governed Autonomous CRUD)*: Enables CRUD on write-permitted workers with automatic execution `<= AUTONOMOUS_MAX_AMOUNT` (escalating above threshold or `DELETE` to HITL) plus indirect prompt-injection screening.
   - **NEVER** pass `--trace-mcp` in cloud containers (it writes raw protocol frames & headers to `/tmp/mcp_trace_*.log`).
   - Keep `--response-metadata=false` (default) to strip verbose SAP `__metadata` URIs.
4. **Isolate Startup `$metadata` Credentials from Per-User Runtime `Authorization: Bearer`**:
   - In upstream `odata_mcp_go` (`internal/client/http.go`), passing `ODATA_USERNAME` / `ODATA_PASSWORD` directly to `odata-mcp` causes `req.SetBasicAuth()` to **overwrite** forwarded `Authorization: Bearer` headers on runtime calls.
   - Instead, clear `ODATA_USERNAME`/`ODATA_PASSWORD` on the `odata-mcp` child process and route `odata-mcp` through the container-local `127.0.0.1:3000` loopback SAP egress adapter (`metering_reverse_proxy:sap_egress_app`), which:
     1. Pre-warms and caches `<service>/$metadata?sap-client=<SAP_CLIENT>` using Secret-Manager `SAP_METADATA_USER` / `SAP_METADATA_PASSWORD` (bypassing `odata-mcp`'s hardcoded 30s Go startup client timeout during cold ABAP MPC compilation).
     2. Requires and forwards **only** the caller's `Authorization: Bearer` token on all runtime entity reads (`0%` metadata-user fallback).
5. **Strict SAP TLS Certificate Pinning (`.crt` + SNI `SAP_VHOST`)**:
   - Copy the SAP ICM public certificate (`sap_icm_cert.pem` exported from `/nSTRUST`) into `certs/sap_icm_cert.crt` (Debian `update-ca-certificates` requires the `.crt` extension).
   - When connecting over Direct VPC Egress (`--vpc-egress=private-ranges-only`) to a private SAP IP (`SAP_BASE_URL=https://10.x.x.x:44300`) whose `/nSTRUST` certificate uses an internal hostname or X.509 v1 CN (`SAP_VHOST=vhcal...`), the loopback TLS adapter enforces `ssl.CERT_REQUIRED` pinned to `/app/certs/sap_icm_cert.crt` with TLS SNI `SAP_VHOST`—never disabling TLS verification.

## Step-by-Step Scaffolding Procedure

1. **Collect Target Parameters (Non-Secret Only)**:
   Ask the user for:
   - Target SAP OData v2/v4 service paths (e.g., `sales_order=/sap/opu/odata/sap/API_SALES_ORDER_SRV/`)
   - **Autonomy Mode**: `read_only` (default for Day-1 pilots), `hitl_crud`, or `autonomous_crud` — plus optional per-service `SERVICE_PERMISSIONS_MAP` (mapping `PFCG` `ACTVT`: `03` Read, `01` Create, `02` Change, `06` Delete) and `AUTONOMOUS_MAX_AMOUNT` (if `autonomous_crud`)
   - Auth path: `nobtp` (Direct SAP NetWeaver `SOAUTH2`) or `btp_pp` (SAP BTP XSUAA + Destination + Cloud Connector)
   - `SAP_BASE_URL`, optional `SAP_VHOST` (for TLS SNI hostname matching), `SAP_CLIENT`, GCP Project ID, Region, VPC Network/Subnet, and the Secret Manager secret name holding the `$metadata`-only read password
2. **Copy & Tailor Build Templates**:
   - Copy [Dockerfile.odata-mcp](./resources/Dockerfile.odata-mcp) to `Dockerfile` and place the SAP ICM certificate at `certs/sap_icm_cert.crt`.
   - Copy [sap-hints.json](./resources/sap-hints.json) to `hints.json` (provides SAP `ALPHA` leading-zero, `$expand`, and `/Date(...)` guidance).
   - Copy [entrypoint.sh](./resources/entrypoint.sh) and pair with `metering_reverse_proxy.py` from **`sap-byomcp-metering-governance`**.
   - Consult [sap_odata_go_flags.md](./references/sap_odata_go_flags.md) if entity wildcards (`--entities`) or function imports (`--read-only-but-functions`) are requested.
3. **Validate Locally Before Deploying**:
   Run [verify_odata_mcp_local.sh](./scripts/verify_odata_mcp_local.sh) inside the scaffolded service directory to verify `--trace-mcp` is absent, strict `CERT_REQUIRED` TLS pinning is intact, `AUTONOMY_MODE` (`read_only` 403, SoD `DELETE` 403, prompt-injection 403, HMAC HITL `409`) and Zero-JWT-Leak ASGI checks pass.
4. **Deploy to Customer Cloud Run**:
   Deploy with `--no-allow-unauthenticated`, Secret Manager secret mounts (`--set-secrets`), and `--vpc-egress=private-ranges-only`, then wire into Gemini Enterprise using **`sap-gemini-enterprise-frontdoor`** (note: check `/health` rather than `/healthz`, as Cloud Run's Google Front End reserves `/healthz`).

## Output & Communication Rules (Keep Chat Concise)

- **No walls of text in chat**: Summarize results in a scannable **3-Step Launch Card** (~20–25 lines max): (1) compact SAP OData API & scope table, (2) 1-line `PASS/FAIL` status + link to `SAP_BASIS_HANDOFF.md` and `VALIDATION_REPORT.md`, and (3) the user's exact 3 next actions.
- **Offload plumbing to files**: Write deep technical details (loopback port layout `127.0.0.1:3001..N`, SAP ALPHA padding rules, Dockerfile layers, and static audit logs) into `SAP_BASIS_HANDOFF.md` and `VALIDATION_REPORT.md`—never dump raw internal test logs or exhaustive file listings into chat unless asked.
- **State guardrails in plain English (1 line)**: Note clearly what the skill enforced automatically (e.g., *unmodified MIT `odata_mcp_go` in read-only `--universal` mode, strict SAP cert pinning, and zero `--trace-mcp` token dumps*).
