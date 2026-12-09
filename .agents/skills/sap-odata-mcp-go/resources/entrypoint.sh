#!/usr/bin/env bash
set -euo pipefail

# Launches the loopback SAP strict-TLS & $metadata warmup adapter (127.0.0.1:3000),
# 1..N localhost odata-mcp workers (--universal, --forward-mcp-headers, --legacy-dates),
# and starts the 0.0.0.0:8080 Zero-JWT-Leak, Autonomy-Governed & Digital Access Metering Proxy.
#
# Autonomy Modes (`AUTONOMY_MODE`):
#   - read_only       : All workers run with --read-only (Day-1 CISO pilot, $0 Digital Access)
#   - hitl_crud       : Write-allowed workers omit --read-only; proxy enforces SoD + HITL preflight
#   - autonomous_crud : Write-allowed workers omit --read-only; proxy auto-commits <= threshold & escalates above
#
# Format of ODATA_SERVICES_MAP env var:
#   "sales_order=/sap/opu/odata/sap/API_SALES_ORDER_SRV/,material_stock=/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/"
# Optional per-service CRUD permissions (`SERVICE_PERMISSIONS_MAP`, semicolon-separated):
#   "sales_order=read,create,update;material_stock=read"

export SAP_BASE_URL="${SAP_BASE_URL:?SAP_BASE_URL is required (e.g. https://10.x.x.x:44300)}"
export SAP_CLIENT="${SAP_CLIENT:-}"

# Backward-compatible resolution of AUTONOMY_MODE vs legacy READ_ONLY_MODE
if [[ -z "${AUTONOMY_MODE:-}" ]]; then
  if [[ "${READ_ONLY_MODE:-true}" == "false" ]]; then
    AUTONOMY_MODE="hitl_crud"
  else
    AUTONOMY_MODE="read_only"
  fi
fi
export AUTONOMY_MODE
if [[ "${AUTONOMY_MODE}" == "read_only" ]]; then
  export READ_ONLY_MODE="true"
else
  export READ_ONLY_MODE="false"
  if [[ -z "${HITL_SIGNING_SECRET:-}" && "${ALLOW_EPHEMERAL_HITL_KEY:-false}" != "true" ]]; then
    echo "[fatal] HITL_SIGNING_SECRET (via Google Secret Manager) is required when AUTONOMY_MODE=${AUTONOMY_MODE} for multi-instance Cloud Run safety." >&2
    exit 1
  fi
fi

ODATA_SERVICES_MAP="${ODATA_SERVICES_MAP:?ODATA_SERVICES_MAP is required (e.g. odata=/sap/opu/odata/sap/API_SALES_ORDER_SRV/)}"
SERVICE_PERMISSIONS_MAP="${SERVICE_PERMISSIONS_MAP:-}"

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

service_allows_writes() {
  local target_slug="$1"
  if [[ "${AUTONOMY_MODE}" == "read_only" ]]; then
    return 1
  fi
  if [[ -z "${SERVICE_PERMISSIONS_MAP}" ]]; then
    return 0
  fi
  local perm_entry p_slug p_verbs
  IFS=';' read -ra PERMS <<< "${SERVICE_PERMISSIONS_MAP}"
  for perm_entry in "${PERMS[@]}"; do
    p_slug="${perm_entry%%=*}"
    p_verbs="${perm_entry#*=}"
    if [[ "${p_slug}" == "${target_slug}" ]]; then
      if [[ "${p_verbs}" =~ (create|update|delete|call) ]]; then
        return 0
      else
        return 1
      fi
    fi
  done
  # Fail closed to read-only if SERVICE_PERMISSIONS_MAP is set and slug is unlisted
  return 1
}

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

  worker_mode="crud"
  if ! service_allows_writes "${slug}"; then
    worker_mode="read_only"
    if [[ "${ODATA_ALLOW_FUNCTIONS}" == "true" ]]; then
      worker_flags+=("--read-only-but-functions")
    else
      worker_flags+=("--read-only")
    fi
  fi

  INTERNAL_TOKEN_FILE="/tmp/odata_mcp_${slug}.token"
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" > "${INTERNAL_TOKEN_FILE}"
  chmod 600 "${INTERNAL_TOKEN_FILE}"

  echo "[init] Starting upstream odata-mcp worker '${slug}' on ${SAP_EGRESS_HOST}:${port} (autonomy=${AUTONOMY_MODE}, worker=${worker_mode})..."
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
export SAP_EGRESS_HEALTH_URL="http://${SAP_EGRESS_HOST}:${SAP_EGRESS_PORT}/_internal_ready"
echo "[init] Starting Zero-JWT-Leak Autonomy & Metering Front Proxy on ${LISTEN_HOST}:${LISTEN_PORT} (autonomy=${AUTONOMY_MODE})..."
exec uvicorn metering_reverse_proxy:app --host "${LISTEN_HOST}" --port "${LISTEN_PORT}" --no-access-log
