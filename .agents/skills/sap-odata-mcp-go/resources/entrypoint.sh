#!/usr/bin/env bash
set -euo pipefail

# Launches the loopback SAP strict-TLS & $metadata warmup adapter (127.0.0.1:3000),
# 1..N localhost odata-mcp workers (--universal, --forward-mcp-headers, --legacy-dates),
# and starts the 0.0.0.0:8080 Zero-JWT-Leak & Digital Access Metering Front Proxy.
#
# Format of ODATA_SERVICES_MAP env var:
#   "sales_order=/sap/opu/odata/sap/API_SALES_ORDER_SRV/,material_stock=/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/"

export SAP_BASE_URL="${SAP_BASE_URL:?SAP_BASE_URL is required (e.g. https://10.x.x.x:44300)}"
export SAP_CLIENT="${SAP_CLIENT:-100}"
export READ_ONLY_MODE="${READ_ONLY_MODE:-true}"
ODATA_SERVICES_MAP="${ODATA_SERVICES_MAP:-sales_order=/sap/opu/odata/sap/API_SALES_ORDER_SRV/}"
SAP_EGRESS_PORT="${SAP_EGRESS_PORT:-3000}"

echo "[init] Starting loopback strict-TLS SAP ICM egress adapter on 127.0.0.1:${SAP_EGRESS_PORT}..."
uvicorn metering_reverse_proxy:sap_egress_app \
  --host 127.0.0.1 \
  --port "${SAP_EGRESS_PORT}" \
  --no-access-log &
EGRESS_PID=$!

for _ in $(seq 1 25); do
  if curl -fsS "http://127.0.0.1:${SAP_EGRESS_PORT}/_internal_ready" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${EGRESS_PID}" 2>/dev/null; then
    echo "[fatal] SAP strict-TLS egress adapter exited unexpectedly." >&2
    exit 1
  fi
  sleep 0.2
done

BASE_PORT=3001
WORKER_ROUTES=""

IFS=',' read -ra ENTRIES <<< "${ODATA_SERVICES_MAP}"
for entry in "${ENTRIES[@]}"; do
  slug="${entry%%=*}"
  path="${entry#*=}"
  port="${BASE_PORT}"
  BASE_PORT=$((BASE_PORT + 1))

  local_service_url="http://127.0.0.1:${SAP_EGRESS_PORT}${path}"
  meta_path="${path%/}/\$metadata"
  echo "[init] Pre-warming SAP schema '${meta_path}' via pinned TLS adapter..."
  curl -sS --max-time 190 "http://127.0.0.1:${SAP_EGRESS_PORT}/_internal_warmup?path=${meta_path}" || true
  echo ""

  ro_flag=()
  if [[ "${READ_ONLY_MODE}" == "true" ]]; then
    ro_flag=("--read-only")
  fi

  INTERNAL_TOKEN_FILE="/tmp/odata_mcp_${slug}.token"
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" > "${INTERNAL_TOKEN_FILE}"
  chmod 600 "${INTERNAL_TOKEN_FILE}"

  echo "[init] Starting upstream odata-mcp worker '${slug}' on 127.0.0.1:${port} (read_only=${READ_ONLY_MODE})..."
  env -u ODATA_USERNAME -u ODATA_PASSWORD -u ODATA_USER -u ODATA_PASS \
    /usr/local/bin/odata-mcp \
      --transport streamable-http \
      --http-addr "127.0.0.1:${port}" \
      --mcp-token-file "${INTERNAL_TOKEN_FILE}" \
      --forward-mcp-headers \
      --universal \
      --legacy-dates \
      --max-items 50 \
      --hints-file /app/hints.json \
      "${ro_flag[@]}" \
      --service "${local_service_url}" &
  WORKER_PID=$!

  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      echo "[init] Worker '${slug}' ready on 127.0.0.1:${port}."
      break
    fi
    if ! kill -0 "${WORKER_PID}" 2>/dev/null; then
      echo "[fatal] odata-mcp worker '${slug}' failed during startup metadata initialization." >&2
      exit 1
    fi
    sleep 0.5
  done

  WORKER_ROUTES="${WORKER_ROUTES:+${WORKER_ROUTES},}${slug}=http://127.0.0.1:${port}/mcp"
done

export UPSTREAM_MCP_ROUTES="${WORKER_ROUTES}"
echo "[init] Starting Zero-JWT-Leak Metering Front Proxy on 0.0.0.0:${PORT:-8080}..."
exec uvicorn metering_reverse_proxy:app --host 0.0.0.0 --port "${PORT:-8080}" --no-access-log
