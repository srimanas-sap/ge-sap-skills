#!/usr/bin/env bash
set -euo pipefail

# Provisions Customer-Owned SAP BYO-MCP Metering & Monitoring in the Customer's GCP Project:
# 1. BigQuery dataset (${DATASET})
# 2. Cloud Logging -> BigQuery Sink (${SINK_NAME}) routing structured telemetry events (always enabled for any BI/SIEM tool)
# 3. Optional (default=true): Log-Based Metric (sap_byomcp_governance_events) + 6-Tile Cloud Monitoring Cockpit
#    Set PROVISION_MONITORING_DASHBOARD=false to skip Cloud Monitoring dashboard and connect only your own BI/SIEM tool to BigQuery.
# 4. BigQuery Compliance, FinOps & Flat BI/SIEM Views (applied automatically if sink table exists)

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID to your GCP project}"
BQ_LOCATION="${BQ_LOCATION:-US}"
DATASET="${DATASET:-sap_mcp_governance}"
SINK_NAME="${SINK_NAME:-sap-byomcp-telemetry-sink}"
SINK_TABLE="${SINK_TABLE:-run_googleapis_com_stdout}"
TELEMETRY_EVENT_TYPE="${TELEMETRY_EVENT_TYPE:-sap_byomcp_telemetry}"
CLOUD_RUN_SERVICE="${CLOUD_RUN_SERVICE:-}"
DASHBOARD_DISPLAY_NAME="${DASHBOARD_DISPLAY_NAME:-SAP BYO-MCP Governance, Latency & Digital Access Cockpit}"
PROVISION_MONITORING_DASHBOARD="${PROVISION_MONITORING_DASHBOARD:-true}"
LOG_METRIC_NAME="${LOG_METRIC_NAME:-sap_byomcp_governance_events}"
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

DASHBOARD_URL=""
if [[ "${PROVISION_MONITORING_DASHBOARD}" == "true" ]]; then
  echo "4️⃣ Ensuring Log-Based Metric (${LOG_METRIC_NAME}) & 6-Tile Cloud Monitoring Cockpit exist..."
  TMP_METRIC="$(mktemp)"
  TMP_DASH="$(mktemp)"
  trap 'rm -f "${TMP_METRIC}" "${TMP_DASH}"' EXIT

  if ! gcloud logging metrics describe "${LOG_METRIC_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    cat > "${TMP_METRIC}" <<EOF
{
  "name": "${LOG_METRIC_NAME}",
  "description": "SAP BYO-MCP governance telemetry by OData service_slug, policy_decision, SAP Digital Access category, and CRUD verb.",
  "filter": "resource.type=\"cloud_run_revision\" AND jsonPayload.event_type=\"${TELEMETRY_EVENT_TYPE}\"",
  "metricDescriptor": {
    "metricKind": "DELTA",
    "valueType": "INT64",
    "unit": "1",
    "labels": [
      {"key": "service_slug", "valueType": "STRING", "description": "SAP OData service slug"},
      {"key": "policy_decision", "valueType": "STRING", "description": "Governance policy decision"},
      {"key": "digital_access", "valueType": "STRING", "description": "SAP Digital Access billing category"},
      {"key": "crud_verb", "valueType": "STRING", "description": "CRUD verb"}
    ]
  },
  "labelExtractors": {
    "service_slug": "EXTRACT(jsonPayload.service_slug)",
    "policy_decision": "EXTRACT(jsonPayload.policy_decision)",
    "digital_access": "EXTRACT(jsonPayload.digital_access_category)",
    "crud_verb": "EXTRACT(jsonPayload.crud_verb)"
  }
}
EOF
    gcloud logging metrics create "${LOG_METRIC_NAME}" \
      --config-from-file="${TMP_METRIC}" \
      --project="${PROJECT_ID}" >/dev/null
    echo "   ✅ Created log-based metric: logging.googleapis.com/user/${LOG_METRIC_NAME}"
  else
    echo "   ℹ️  Log-based metric logging.googleapis.com/user/${LOG_METRIC_NAME} already exists."
  fi

  EXISTING_DASHBOARD="$(gcloud monitoring dashboards list --project="${PROJECT_ID}" --filter="displayName=\"${DASHBOARD_DISPLAY_NAME}\"" --format='value(name)' | head -n 1)"
  EXISTING_ETAG=""
  if [[ -n "${EXISTING_DASHBOARD}" ]]; then
    EXISTING_ETAG="$(gcloud monitoring dashboards describe "${EXISTING_DASHBOARD}" --project="${PROJECT_ID}" --format='value(etag)' 2>/dev/null || true)"
  fi

  DASH_TEMPLATE="${SCRIPT_DIR}/../resources/cloud_monitoring_dashboard.json" \
  DASH_NAME="${DASHBOARD_DISPLAY_NAME}" \
  SVC_NAME="${CLOUD_RUN_SERVICE}" \
  DASH_ETAG="${EXISTING_ETAG}" \
  python3 - <<'PY' > "${TMP_DASH}"
import json, os, pathlib

cfg = json.loads(pathlib.Path(os.environ["DASH_TEMPLATE"]).read_text(encoding="utf-8"))
cfg["displayName"] = os.environ["DASH_NAME"]
etag = os.environ.get("DASH_ETAG", "").strip()
if etag:
    cfg["etag"] = etag
svc = os.environ.get("SVC_NAME", "").strip()
if svc:
    for w in cfg.get("gridLayout", {}).get("widgets", []):
        for ds in w.get("xyChart", {}).get("dataSets", []):
            tsf = ds.get("timeSeriesQuery", {}).get("timeSeriesFilter", {})
            if "filter" in tsf:
                tsf["filter"] += f' resource.label."service_name"="{svc}"'
        lp = w.get("logsPanel")
        if isinstance(lp, dict) and lp.get("filter"):
            lp["filter"] += f' AND resource.labels.service_name="{svc}"'
print(json.dumps(cfg, indent=2))
PY

  if [[ -z "${EXISTING_DASHBOARD}" ]]; then
    CREATED_NAME="$(gcloud monitoring dashboards create \
      --config-from-file="${TMP_DASH}" \
      --project="${PROJECT_ID}" \
      --format='value(name)')"
    DASH_ID="${CREATED_NAME##*/}"
    echo "   ✅ Created 6-tile Cloud Monitoring Cockpit (id=${DASH_ID})."
  else
    gcloud monitoring dashboards update "${EXISTING_DASHBOARD}" \
      --config-from-file="${TMP_DASH}" \
      --project="${PROJECT_ID}" >/dev/null
    DASH_ID="${EXISTING_DASHBOARD##*/}"
    echo "   ✅ Updated Cloud Monitoring Cockpit in-place to 6-tile SAP Governance layout (id=${DASH_ID})."
  fi
  if [[ -n "${DASH_ID:-}" ]]; then
    DASHBOARD_URL="https://console.cloud.google.com/monitoring/dashboards/builder/${DASH_ID}?project=${PROJECT_ID}"
  fi
else
  echo "4️⃣ Skipping Cloud Monitoring Dashboard (PROVISION_MONITORING_DASHBOARD=false — BigQuery Sink & BI Views Only mode)."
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
  echo "5️⃣ Sink table ${PROJECT_ID}:${DATASET}.${SINK_TABLE} detected — applying 4 BigQuery Executive & BI/SIEM views..."
  if ! render_views_sql | bq --project_id="${PROJECT_ID}" query --use_legacy_sql=false; then
    echo "   ⚠️  Skipped BigQuery view refresh for now (existing sink table schema is awaiting its first new telemetry event to auto-evolve)." >&2
    echo "   ℹ️  Re-run provision_customer_metering.sh after your first live MCP call to apply the latest executive views." >&2
  fi
else
  echo "ℹ️  Sink table ${PROJECT_ID}:${DATASET}.${SINK_TABLE} will be auto-created on first MCP call."
  echo "   Re-run this script afterward to create the 4 BigQuery executive & BI/SIEM views automatically."
fi

echo ""
echo "✅ Customer BYO-MCP Metering & Governance Provisioned!"
if [[ -n "${DASHBOARD_URL}" ]]; then
  echo "   📊 Cloud Monitoring Cockpit : ${DASHBOARD_URL}"
fi
echo "   🗄️  BigQuery Governance Sink : https://console.cloud.google.com/bigquery?project=${PROJECT_ID}&ws=!1m4!1m3!3m2!1s${PROJECT_ID}!2s${DATASET}"
echo "   ✨ Executive UI Dashboard    : Run 'bash generate_exec_dashboard.sh --serve' (Material 3 KPI cards, charts & PDF/CSV)"
echo "   🔌 Connect Existing BI/SIEM  : Point Looker Studio, Looker, Power BI, Tableau, Datadog, or Splunk to:"
echo "                                  ${PROJECT_ID}.${DATASET}.v_sap_byomcp_bi_flat_telemetry"
