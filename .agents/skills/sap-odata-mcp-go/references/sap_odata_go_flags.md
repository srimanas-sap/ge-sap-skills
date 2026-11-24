# `oisee/odata_mcp_go` Flag Reference for SAP S/4HANA & ECC on Cloud Run

| Flag | Recommended Setting for SAP + Gemini Enterprise | Rationale |
| :--- | :--- | :--- |
| `--transport` | `streamable-http` | Modern MCP HTTP transport exposing `POST /mcp` and `GET /health`. |
| `--http-addr` | `127.0.0.1:3001` | Keeps `odata-mcp` bound locally behind the `0.0.0.0:8080` Metering & Auth Reverse Proxy. |
| `--mcp-token-file` | `/tmp/odata_mcp_<slug>.token` | Ephemeral per-boot token file required by `odata_mcp_go`'s `ValidateHTTPSecurity` even on `127.0.0.1` (avoids tokens in CLI arguments while preserving `--forward-mcp-headers`). |
| `--forward-mcp-headers` | Enabled (with `ODATA_USERNAME` unset on `odata-mcp`) | Passes per-user `Authorization: Bearer` (or BTP SAML assertion) from the front proxy to SAP so `PFCG` (`sy-uname`) is enforced per caller without `req.SetBasicAuth` overwriting it. |
| `--universal` | Enabled for services with `>25` entity sets | Collapses 150–485 generated CRUD tools into 1 universal tool (`action`, `target`, `params`), cutting tool schema tokens by `>98%`. |
| `--read-only` (`-ro`) | Enabled on Day 1 | Hides all `create`, `update`, `delete`, and mutating function imports (`0%` SAP write risk). |
| `--read-only-but-functions` (`-robf`) | Optional Phase 2 | Keeps entity sets read-only while allowing safe OData function imports. |
| `--entities` | e.g., `"A_SalesOrder,A_SalesOrderItem"` | Restricts tool generation strictly to approved entity sets inside large SAP services. |
| `--legacy-dates` | `true` (default) | Automatically converts legacy SAP `/Date(1730332800000)/` strings into ISO-8601 dates (note: `--convert-dates-from-sap` does not exist in `odata_mcp_go`). |
| `--response-metadata` | `false` (default) | Strips verbose `__metadata` URI blocks from OData v2 payloads to save LLM context tokens. |
| `--max-items` | `50` | Prevents runaway full-table reads against HANA/ICM memory. |
| `--trace-mcp` | **FORBIDDEN in Cloud Run** | Writes raw JSON-RPC frames & headers to `/tmp/mcp_trace_*.log`; must never be enabled in cloud environments. |
