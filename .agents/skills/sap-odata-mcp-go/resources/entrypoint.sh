#!/usr/bin/env bash
set -euo pipefail

# Launches the loopback SAP strict-TLS & $metadata warmup adapter (127.0.0.1:3000),
# 1..N localhost odata-mcp workers (--universal, --forward-mcp-headers, --legacy-dates),
# and starts the 0.0.0.0:8080 Zero-JWT-Leak & Digital Access Metering Front Proxy.
#
# Format of ODATA_SERVICES_MAP env var:
#   "sales_order=/sap/opu/odata/sap/API_SALES_ORDER_SRV/,material_stock=/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/"

export SAP_BASE_URL="${SAP_BASE_URL:?SAP_BASE_URL is required (e.g. https://10.x.x.x:44300)}"
export SAP_CLIENT="${SAP_CLIENT:-}"
export READ_ONLY_MODE="${READ_ONLY_MODE:-true}"
ODATA_SERVICES_MAP="${ODATA_SERVICES_MAP:?ODATA_SERVICES_MAP is required (e.g. odata=/sap/opu/odata/sap/API_SALES_ORDER_SRV/)}"

SAP_EGRESS_HOST="${SAP_EGRESS_HOST:-127.0.0.1}"
SAP_EGRESS_PORT="${SAP_EGRESS_PORT:-3000}"
WORKER_BASE_PORT="${WORKER_BASE_PORT:-3001}"
SAP_WARMUP_MAX_TIME="${SAP_WARMUP_MAX_TIME:-190}"
ODATA_UNIVERSAL_MODE="${ODATA_UNIVERSAL_MODE:-true}"
ODATA_LEGACY_DATES="${ODATA_LEGACY_DATES:-true}"
ODATA_MAX_ITEMS="${ODATA_MAX_ITEMS:-50}"
ODATA_HINTS_FILE="${ODATA_HINTS_FILE:-/app/hints.json}"
ODATA_ENTITIES="${ODATA_ENTITIES:-}"
ODATA_ALLOW_FUNCTIONS="${ODATA_ALLOW_FUNCTIONS:-false}"
LISTEN_HOST="${LISTEN_HOST:-0.0.0.0}"
LISTEN_PORT="${PORT:-8080}"

echo "[init] Starting loopback strict-TLS SAP ICM egress adapter on ${SAP_EGRESS_HOST}:${SAP_EGRESS_PORT}..."
uvicorn metering_reverse_proxy:sap_egress_app \
  --host "${SAP_EGRESS_HOST}" \
  --port "${SAP_EGRESS_PORT}" \
  --no-access-log &
EGRESS_PID=$!

for _ in $(seq 1 25); do
  if curl -fsS "http://${SAP_EGRESS_HOST}:${SAP_EGRESS_PORT}/_internal_ready" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${EGRESS_PID}" 2>/dev/null; then
    echo "[fatal] SAP strict-TLS egress adapter exited unexpectedly." >&2
    exit 1
  fi
  sleep 0.2
done

BASE_PORT="${WORKER_BASE_PORT}"
WORKER_ROUTES=""

IFS=',' read -ra ENTRIES <<< "${ODATA_SERVICES_MAP}"
for entry in "${ENTRIES[@]}"; do
  slug="${entry%%=*}"
  path="${entry#*=}"
  port="${BASE_PORT}"
  BASE_PORT=$((BASE_PORT + 1))

  local_service_url="http://${SAP_EGRESS_HOST}:${SAP_EGRESS_PORT}${path}"
  meta_path="${path%/}/\$metadata"
  echo "[init] Pre-warming SAP schema '${meta_path}' via pinned TLS adapter..."
  curl -sS --max-time "${SAP_WARMUP_MAX_TIME}" "http://${SAP_EGRESS_HOST}:${SAP_EGRESS_PORT}/_internal_warmup?path=${meta_path}" || true
  echo ""

  worker_flags=()
  if [[ "${ODATA_UNIVERSAL_MODE}" == "true" ]]; then
    worker_flags+=("--universal")
  fi
  if [[ "${ODATA_LEGACY_DATES}" == "true" ]]; then
    worker_flags+=("--legacy-dates")
  fi
  if [[ -f "${ODATA_HINTS_FILE}" ]]; then
    worker_flags+=("--hints-file" "${ODATA_HINTS_FILE}")
  fi
  if [[ -n "${ODATA_ENTITIES}" ]]; then
    worker_flags+=("--entities" "${ODATA_ENTITIES}")
  fi
  if [[ "${READ_ONLY_MODE}" == "true" ]]; then
    if [[ "${ODATA_ALLOW_FUNCTIONS}" == "true" ]]; then
      worker_flags+=("--read-only-but-functions")
    else
      worker_flags+=("--read-only")
    fi
  fi

  INTERNAL_TOKEN_FILE="/tmp/odata_mcp_${slug}.token"
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" > "${INTERNAL_TOKEN_FILE}"
  chmod 600 "${INTERNAL_TOKEN_FILE}"

  echo "[init] Starting upstream odata-mcp worker '${slug}' on ${SAP_EGRESS_HOST}:${port} (read_only=${READ_ONLY_MODE})..."
  env -u ODATA_USERNAME -u ODATA_PASSWORD -u ODATA_USER -u ODATA_PASS \
    /usr/local/bin/odata-mcp \
      --transport streamable-http \
      --http-addr "${SAP_EGRESS_HOST}:${port}" \
      --mcp-token-file "${INTERNAL_TOKEN_FILE}" \
      --forward-mcp-headers \
      --max-items "${ODATA_MAX_ITEMS}" \
      "${worker_flags[@]}" \
      --service "${local_service_url}" &
  WORKER_PID=$!

  for _ in $(seq 1 60); do
    if curl -fsS "http://${SAP_EGRESS_HOST}:${port}/health" >/dev/null 2>&1; then
      echo "[init] Worker '${slug}' ready on ${SAP_EGRESS_HOST}:${port}."
      break
    fi
    if ! kill -0 "${WORKER_PID}" 2>/dev/null; then
      echo "[fatal] odata-mcp worker '${slug}' failed during startup metadata initialization." >&2
      exit 1
    fi
    sleep 0.5
  done

  WORKER_ROUTES="${WORKER_ROUTES:+${WORKER_ROUTES},}${slug}=http://${SAP_EGRESS_HOST}:${port}/mcp"
done

export UPSTREAM_MCP_ROUTES="${WORKER_ROUTES}"
echo "[init] Starting Zero-JWT-Leak Metering Front Proxy on ${LISTEN_HOST}:${LISTEN_PORT}..."
exec uvicorn metering_reverse_proxy:app --host "${LISTEN_HOST}" --port "${LISTEN_PORT}" --no-access-log
