-- Customer-Owned BigQuery Executive & BI-Connector Views for SAP BYO-MCP Governance
-- Template variables (${PROJECT_ID}, ${DATASET}, ${SINK_TABLE}, ${TELEMETRY_EVENT_TYPE}) are
-- substituted automatically by scripts/provision_customer_metering.sh (or via envsubst).
-- Connect any enterprise BI / SIEM tool (Looker, Looker Studio, Power BI, Tableau, Splunk, Datadog)
-- directly to `${PROJECT_ID}.${DATASET}.v_sap_byomcp_bi_flat_telemetry` or the summary views below.

-- 1. Monthly SAP Digital Access License Audit (Free Reads/Simulations vs. Billable Creates)
CREATE OR REPLACE VIEW `${PROJECT_ID}.${DATASET}.v_monthly_sap_digital_access_audit` AS
SELECT
  FORMAT_TIMESTAMP('%Y-%m', timestamp) AS billing_month,
  jsonPayload.service_slug AS sap_service,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.autonomy_mode'), 'unspecified') AS autonomy_mode,
  jsonPayload.crud_verb AS crud_verb,
  jsonPayload.digital_access_category AS digital_access_category,
  COUNT(*) AS total_mcp_invocations,
  SUM(CAST(jsonPayload.billable_items AS INT64)) AS estimated_billable_documents,
  COUNT(DISTINCT jsonPayload.caller_hash) AS distinct_named_principals
FROM `${PROJECT_ID}.${DATASET}.${SINK_TABLE}`
WHERE jsonPayload.event_type = '${TELEMETRY_EVENT_TYPE}'
GROUP BY 1, 2, 3, 4, 5
ORDER BY 1 DESC, 6 DESC;

-- 2. Security, Autonomy Gate, Anti-Scraping & SAP PFCG Authorization Denial Monitor
CREATE OR REPLACE VIEW `${PROJECT_ID}.${DATASET}.v_pfcg_authorization_denials` AS
SELECT
  timestamp,
  resource.labels.service_name AS cloud_run_service,
  jsonPayload.caller_hash AS principal_hash,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.trace_id'), '') AS trace_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.correlation_id'), '') AS correlation_id,
  jsonPayload.service_slug AS sap_service,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.autonomy_mode'), 'unspecified') AS autonomy_mode,
  jsonPayload.crud_verb AS crud_verb,
  jsonPayload.tool_name AS mcp_tool,
  CAST(jsonPayload.status_code AS INT64) AS http_status,
  jsonPayload.policy_decision AS policy_decision
FROM `${PROJECT_ID}.${DATASET}.${SINK_TABLE}`
WHERE jsonPayload.event_type = '${TELEMETRY_EVENT_TYPE}'
  AND (CAST(jsonPayload.status_code AS INT64) >= 400 OR jsonPayload.policy_decision NOT IN ('ALLOWED', 'ALLOWED_HITL_CONFIRMED', 'ALLOWED_AUTONOMOUS_THRESHOLD'))
ORDER BY timestamp DESC;

-- 3. SAP ICM Latency & LLM Context Token FinOps Telemetry
CREATE OR REPLACE VIEW `${PROJECT_ID}.${DATASET}.v_mcp_latency_and_token_finops` AS
SELECT
  DATE(timestamp) AS call_date,
  resource.labels.service_name AS cloud_run_service,
  jsonPayload.service_slug AS sap_service,
  COUNT(*) AS call_count,
  ROUND(AVG(CAST(jsonPayload.latency_ms AS FLOAT64)), 1) AS avg_sap_latency_ms,
  APPROX_QUANTILES(CAST(jsonPayload.latency_ms AS FLOAT64), 100)[OFFSET(95)] AS p95_sap_latency_ms,
  SUM(CAST(jsonPayload.response_bytes AS INT64)) AS total_odata_bytes,
  SUM(CAST(jsonPayload.estimated_llm_tokens AS INT64)) AS estimated_context_tokens
FROM `${PROJECT_ID}.${DATASET}.${SINK_TABLE}`
WHERE jsonPayload.event_type = '${TELEMETRY_EVENT_TYPE}'
GROUP BY 1, 2, 3
ORDER BY 1 DESC, 4 DESC;

-- 4. Flat BI / SIEM Connector View (Looker, Looker Studio, Power BI, Tableau, Datadog, Splunk)
-- Exposes clean, flat columns with zero nested STRUCT parsing required by external dashboards.
CREATE OR REPLACE VIEW `${PROJECT_ID}.${DATASET}.v_sap_byomcp_bi_flat_telemetry` AS
SELECT
  timestamp AS event_ts,
  DATE(timestamp) AS event_date,
  FORMAT_TIMESTAMP('%Y-%m', timestamp) AS billing_month,
  resource.labels.service_name AS cloud_run_service,
  resource.labels.location AS gcp_region,
  jsonPayload.caller_hash AS principal_hash,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.trace_id'), '') AS trace_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.correlation_id'), '') AS correlation_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.session_id'), '') AS session_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.invocation_id'), '') AS invocation_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.prompt_hash'), '') AS prompt_hash,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.prompt_preview'), '') AS prompt_preview,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.odata_target'), '') AS odata_target,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.decision_detail'), '') AS decision_detail,
  jsonPayload.service_slug AS sap_service,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.mcp_method'), '') AS mcp_method,
  jsonPayload.tool_name AS mcp_tool,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '$.autonomy_mode'), 'unspecified') AS autonomy_mode,
  jsonPayload.crud_verb AS crud_verb,
  jsonPayload.digital_access_category AS digital_access_category,
  SAFE_CAST(jsonPayload.billable_items AS INT64) AS billable_items,
  jsonPayload.policy_decision AS policy_decision,
  SAFE_CAST(jsonPayload.status_code AS INT64) AS http_status,
  SAFE_CAST(jsonPayload.latency_ms AS FLOAT64) AS latency_ms,
  SAFE_CAST(jsonPayload.response_bytes AS INT64) AS response_bytes,
  SAFE_CAST(jsonPayload.estimated_llm_tokens AS INT64) AS estimated_llm_tokens
FROM `${PROJECT_ID}.${DATASET}.${SINK_TABLE}`
WHERE jsonPayload.event_type = '${TELEMETRY_EVENT_TYPE}';
