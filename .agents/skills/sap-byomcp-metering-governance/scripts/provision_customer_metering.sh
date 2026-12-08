#!/usr/bin/env bash
set -euo pipefail

# Provisions Customer-Owned SAP BYO-MCP Metering & Monitoring in the Customer's GCP Project:
# 1. BigQuery dataset (${DATASET})
# 2. Cloud Logging -> BigQuery Sink (${SINK_NAME}) routing structured telemetry events
# 3. Cloud Monitoring Dashboard (${DASHBOARD_DISPLAY_NAME})
# 4. BigQuery Compliance & FinOps Views (applied automatically if sink table exists)

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID to your GCP project}"
BQ_LOCATION="${BQ_LOCATION:-US}"
DATASET="${DATASET:-sap_mcp_governance}"
SINK_NAME="${SINK_NAME:-sap-byomcp-telemetry-sink}"
SINK_TABLE="${SINK_TABLE:-run_googleapis_com_stdout}"
TELEMETRY_EVENT_TYPE="${TELEMETRY_EVENT_TYPE:-sap_byomcp_telemetry}"
CLOUD_RUN_SERVICE="${CLOUD_RUN_SERVICE:-}"
DASHBOARD_DISPLAY_NAME="${DASHBOARD_DISPLAY_NAME:-SAP BYO-MCP Governance, Latency & Digital Access Cockpit}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

LOG_FILTER="resource.type=\"cloud_run_revision\" AND jsonPayload.event_type=\"${TELEMETRY_EVENT_TYPE}\""
if [[ "${FILTER_SINGLE_SERVICE:-false}" == "true" && -n "${CLOUD_RUN_SERVICE}" ]]; then
  LOG_FILTER="${LOG_FILTER} AND resource.labels.service_name=\"${CLOUD_RUN_SERVICE}\""
fi

echo "1️⃣ Ensuring BigQuery dataset ${PROJECT_ID}:${DATASET} exists (location=${BQ_LOCATION})..."
if ! bq --project_id="${PROJECT_ID}" ls "${DATASET}" >/dev/null 2>&1; then
  bq --location="${BQ_LOCATION}" mk --dataset "${PROJECT_ID}:${DATASET}"
fi

echo "2️⃣ Ensuring Cloud Logging -> BigQuery Sink (${SINK_NAME}) exists..."
if ! gcloud logging sinks describe "${SINK_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud logging sinks create "${SINK_NAME}" \
    "bigquery.googleapis.com/projects/${PROJECT_ID}/datasets/${DATASET}" \
    --log-filter="${LOG_FILTER}" \
    --use-partitioned-tables \
    --project="${PROJECT_ID}"
else
  gcloud logging sinks update "${SINK_NAME}" \
    "bigquery.googleapis.com/projects/${PROJECT_ID}/datasets/${DATASET}" \
    --log-filter="${LOG_FILTER}" \
    --project="${PROJECT_ID}" >/dev/null
fi

WRITER_IDENTITY="$(gcloud logging sinks describe "${SINK_NAME}" --project="${PROJECT_ID}" --format='value(writerIdentity)')"
echo "3️⃣ Granting BigQuery Data Editor to Sink identity (${WRITER_IDENTITY})..."
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="${WRITER_IDENTITY}" \
  --role="roles/bigquery.dataEditor" \
  --condition=None \
  --quiet >/dev/null

echo "4️⃣ Ensuring Cloud Monitoring Dashboard (${DASHBOARD_DISPLAY_NAME}) exists..."
EXISTING_DASHBOARD="$(gcloud monitoring dashboards list --project="${PROJECT_ID}" --filter="displayName=\"${DASHBOARD_DISPLAY_NAME}\"" --format='value(name)' | head -n 1)"
if [[ -z "${EXISTING_DASHBOARD}" ]]; then
  TMP_DASH="$(mktemp)"
  trap 'rm -f "${TMP_DASH}"' EXIT
  DASH_TEMPLATE="${SCRIPT_DIR}/../resources/cloud_monitoring_dashboard.json" \
  DASH_NAME="${DASHBOARD_DISPLAY_NAME}" \
  SVC_NAME="${CLOUD_RUN_SERVICE}" \
  python3 - <<'PY' > "${TMP_DASH}"
import json, os, pathlib

cfg = json.loads(pathlib.Path(os.environ["DASH_TEMPLATE"]).read_text(encoding="utf-8"))
cfg["displayName"] = os.environ["DASH_NAME"]
svc = os.environ.get("SVC_NAME", "").strip()
if svc:
    for w in cfg.get("gridLayout", {}).get("widgets", []):
        for ds in w.get("xyChart", {}).get("dataSets", []):
            tsf = ds.get("timeSeriesQuery", {}).get("timeSeriesFilter", {})
            if "filter" in tsf:
                tsf["filter"] += f' resource.label."service_name"="{svc}"'
print(json.dumps(cfg, indent=2))
PY
  gcloud monitoring dashboards create \
    --config-from-file="${TMP_DASH}" \
    --project="${PROJECT_ID}"
else
  echo "   ℹ️  Dashboard already exists (${EXISTING_DASHBOARD}); skipping duplicate creation."
fi

render_views_sql() {
  sed \
    -e "s|\${PROJECT_ID}|${PROJECT_ID}|g" \
    -e "s|\${DATASET}|${DATASET}|g" \
    -e "s|\${SINK_TABLE}|${SINK_TABLE}|g" \
    -e "s|\${TELEMETRY_EVENT_TYPE}|${TELEMETRY_EVENT_TYPE}|g" \
    "${SCRIPT_DIR}/../resources/bigquery_metering_schema.sql"
}

if bq --project_id="${PROJECT_ID}" show "${PROJECT_ID}:${DATASET}.${SINK_TABLE}" >/dev/null 2>&1; then
  echo "5️⃣ Sink table ${PROJECT_ID}:${DATASET}.${SINK_TABLE} detected — applying BigQuery views..."
  if ! render_views_sql | bq --project_id="${PROJECT_ID}" query --use_legacy_sql=false; then
    echo "   ⚠️  Skipped BigQuery view refresh for now (existing sink table schema is awaiting its first new telemetry event to auto-evolve)." >&2
    echo "   ℹ️  Re-run provision_customer_metering.sh after your first live MCP call to apply the latest executive views." >&2
  fi
else
  echo "ℹ️  Sink table ${PROJECT_ID}:${DATASET}.${SINK_TABLE} will be auto-created on first MCP call."
  echo "   Re-run this script afterward to create the BigQuery executive views automatically."
fi

echo "✅ Customer BYO-MCP Metering & Monitoring provisioned!"
