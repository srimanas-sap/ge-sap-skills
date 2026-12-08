-- Customer-Owned BigQuery Executive Views for SAP BYO-MCP Metering & Digital Access Compliance
-- Template variables (${PROJECT_ID}, ${DATASET}, ${SINK_TABLE}, ${TELEMETRY_EVENT_TYPE}) are
-- substituted automatically by scripts/provision_customer_metering.sh (or via envsubst).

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

-- 2. Security, Autonomy Gate & SAP PFCG Authorization Denial Monitor (401 / 403 / 409 / Policy Blocks)
CREATE OR REPLACE VIEW `${PROJECT_ID}.${DATASET}.v_pfcg_authorization_denials` AS
SELECT
  timestamp,
  jsonPayload.caller_hash AS principal_hash,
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
  jsonPayload.service_slug AS sap_service,
  COUNT(*) AS call_count,
  ROUND(AVG(CAST(jsonPayload.latency_ms AS FLOAT64)), 1) AS avg_sap_latency_ms,
  APPROX_QUANTILES(CAST(jsonPayload.latency_ms AS FLOAT64), 100)[OFFSET(95)] AS p95_sap_latency_ms,
  SUM(CAST(jsonPayload.response_bytes AS INT64)) AS total_odata_bytes,
  SUM(CAST(jsonPayload.estimated_llm_tokens AS INT64)) AS estimated_context_tokens
FROM `${PROJECT_ID}.${DATASET}.${SINK_TABLE}`
WHERE jsonPayload.event_type = '${TELEMETRY_EVENT_TYPE}'
GROUP BY 1, 2
ORDER BY 1 DESC, 3 DESC;
