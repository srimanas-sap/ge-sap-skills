#!/usr/bin/env bash
set -euo pipefail

# Provisions Customer-Owned SAP BYO-MCP Metering & Monitoring in the Customer's GCP Project:
# 1. BigQuery dataset `sap_mcp_governance`
# 2. Cloud Logging -> BigQuery Sink routing structured `sap_byomcp_telemetry` events
# 3. Cloud Monitoring Dashboard for MCP QPS, p95 SAP latency & 401/403 PFCG denials

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID to your GCP project}"
BQ_LOCATION="${BQ_LOCATION:-US}"
DATASET="sap_mcp_governance"
SINK_NAME="sap-byomcp-telemetry-sink"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "1️⃣ Ensuring BigQuery dataset ${PROJECT_ID}:${DATASET} exists..."
if ! bq --project_id="${PROJECT_ID}" ls "${DATASET}" >/dev/null 2>&1; then
  bq --location="${BQ_LOCATION}" mk --dataset "${PROJECT_ID}:${DATASET}"
fi

echo "2️⃣ Ensuring Cloud Logging -> BigQuery Sink (${SINK_NAME}) exists..."
if ! gcloud logging sinks describe "${SINK_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud logging sinks create "${SINK_NAME}" \
    "bigquery.googleapis.com/projects/${PROJECT_ID}/datasets/${DATASET}" \
    --log-filter='resource.type="cloud_run_revision" AND jsonPayload.event_type="sap_byomcp_telemetry"' \
    --use-partitioned-tables \
    --project="${PROJECT_ID}"
fi

WRITER_IDENTITY="$(gcloud logging sinks describe "${SINK_NAME}" --project="${PROJECT_ID}" --format='value(writerIdentity)')"
echo "3️⃣ Granting BigQuery Data Editor to Sink identity (${WRITER_IDENTITY})..."
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="${WRITER_IDENTITY}" \
  --role="roles/bigquery.dataEditor" \
  --condition=None \
  --quiet >/dev/null

echo "4️⃣ Creating Cloud Monitoring Dashboard..."
gcloud monitoring dashboards create \
  --config-from-file="${SCRIPT_DIR}/../resources/cloud_monitoring_dashboard.json" \
  --project="${PROJECT_ID}"

echo "✅ Customer BYO-MCP Metering & Monitoring provisioned! Once first MCP calls flow, apply resources/bigquery_metering_schema.sql."
