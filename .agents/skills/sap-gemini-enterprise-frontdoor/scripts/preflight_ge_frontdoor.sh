#!/usr/bin/env bash
# ==============================================================================
# preflight_ge_frontdoor.sh
# Validates Google Cloud Gemini Enterprise (Discovery Engine) readiness before
# wiring a customer-owned SAP BYO-MCP server, ADK Agent Engine specialist, or
# SAP Joule A2A agent as the enterprise front door.
# ==============================================================================
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-}"
REGION="${REGION:-us-central1}"
ENGINE_ID="${ENGINE_ID:-}"
MCP_SERVICE="${MCP_SERVICE:-}"
AGENT_SA="${AGENT_SA:-}"
GE_LOCATION="${GE_LOCATION:-global}"
GE_COLLECTION="${GE_COLLECTION:-default_collection}"
DE_API_VERSION="${DE_API_VERSION:-v1alpha}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --engine-id) ENGINE_ID="$2"; shift 2 ;;
    --mcp-service) MCP_SERVICE="$2"; shift 2 ;;
    --agent-sa) AGENT_SA="$2"; shift 2 ;;
    --ge-location) GE_LOCATION="$2"; shift 2 ;;
    --ge-collection) GE_COLLECTION="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$PROJECT_ID" || -z "$ENGINE_ID" ]]; then
  echo "Usage: $0 --project <PROJECT_ID> --engine-id <GE_ENGINE_ID> [--region us-central1] [--ge-location global] [--ge-collection default_collection] [--mcp-service <CLOUD_RUN_SVC>] [--agent-sa <SA_EMAIL>]" >&2
  exit 1
fi

echo "🔍 [1/5] Resolving project number for '${PROJECT_ID}'..."
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
DE_SERVICE_AGENT="service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com"
echo "   ✅ Project Number: ${PROJECT_NUMBER}"
echo "   ✅ Discovery Engine Service Agent: ${DE_SERVICE_AGENT}"

echo "🔍 [2/5] Checking required Google Cloud APIs..."
REQUIRED_APIS=(
  "discoveryengine.googleapis.com"
  "aiplatform.googleapis.com"
  "secretmanager.googleapis.com"
  "run.googleapis.com"
)
ENABLED_APIS="$(gcloud services list --enabled --project="$PROJECT_ID" --format='value(config.name)')"
for api in "${REQUIRED_APIS[@]}"; do
  if echo "$ENABLED_APIS" | grep -qx "$api"; then
    echo "   ✅ API enabled: ${api}"
  else
    echo "   ⚠️  Missing API: ${api} -> Run: gcloud services enable ${api} --project=${PROJECT_ID}"
  fi
done

echo "🔍 [3/5] Checking Org Policy 'discoveryengine.managed.disableCustomMcpServerConnector'..."
if POLICY_OUT="$(gcloud resource-manager org-policies describe discoveryengine.managed.disableCustomMcpServerConnector --project="$PROJECT_ID" --effective --format=json 2>/dev/null)"; then
  if echo "$POLICY_OUT" | grep -q '"enforced": true'; then
    echo "   ⚠️  Org Policy 'disableCustomMcpServerConnector' is ENFORCED."
    echo "      For Pattern A (Direct Custom MCP Connector), ask your Org Policy Admin to disable this constraint on project '${PROJECT_ID}' (or use Pattern B ADK Agent Engine)."
  else
    echo "   ✅ Custom MCP Server connectors are permitted by Org Policy."
  fi
else
  echo "   ℹ️  Could not read effective Org Policy (insufficient orgpolicy.policy.get permission or constraint unset); continuing."
fi

if [[ -n "$MCP_SERVICE" ]]; then
  echo "🔍 [4/5] Auditing Cloud Run IAM on '${MCP_SERVICE}' (${REGION})..."
  IAM_JSON="$(gcloud run services get-iam-policy "$MCP_SERVICE" --project="$PROJECT_ID" --region="$REGION" --format=json)"
  if echo "$IAM_JSON" | grep -q "allUsers"; then
    echo "   ❌ SECURITY FAIL: '${MCP_SERVICE}' allows unauthenticated 'allUsers'! Remove immediately:"
    echo "      gcloud run services remove-iam-policy-binding ${MCP_SERVICE} --member=allUsers --role=roles/run.invoker --region=${REGION} --project=${PROJECT_ID}"
    exit 2
  else
    echo "   ✅ Zero public 'allUsers' exposure confirmed (--no-allow-unauthenticated)."
  fi

  if echo "$IAM_JSON" | grep -q "$DE_SERVICE_AGENT"; then
    echo "   ✅ Discovery Engine Service Agent (${DE_SERVICE_AGENT}) has IAM binding on '${MCP_SERVICE}'."
  else
    echo "   ⚠️  Discovery Engine Service Agent lacks roles/run.invoker on '${MCP_SERVICE}'. For Pattern A, grant:"
    echo "      gcloud run services add-iam-policy-binding ${MCP_SERVICE} --member='serviceAccount:${DE_SERVICE_AGENT}' --role='roles/run.invoker' --region=${REGION} --project=${PROJECT_ID}"
  fi

  if [[ -n "$AGENT_SA" ]]; then
    if echo "$IAM_JSON" | grep -q "$AGENT_SA"; then
      echo "   ✅ Agent Engine SA (${AGENT_SA}) has IAM binding on '${MCP_SERVICE}'."
    else
      echo "   ⚠️  Agent Engine SA lacks roles/run.invoker on '${MCP_SERVICE}'. For Pattern B, grant:"
      echo "      gcloud run services add-iam-policy-binding ${MCP_SERVICE} --member='serviceAccount:${AGENT_SA}' --role='roles/run.invoker' --region=${REGION} --project=${PROJECT_ID}"
    fi
  fi
else
  echo "ℹ️  [4/5] Skipping Cloud Run MCP IAM audit (--mcp-service not specified, e.g., SAP Joule A2A mode)."
fi

echo "🔍 [5/5] Verifying Gemini Enterprise Engine '${ENGINE_ID}' (location=${GE_LOCATION}, collection=${GE_COLLECTION})..."
TOKEN="$(gcloud auth print-access-token)"
if [[ "${GE_LOCATION}" == "global" ]]; then
  DE_HOST="https://discoveryengine.googleapis.com"
else
  DE_HOST="https://${GE_LOCATION}-discoveryengine.googleapis.com"
fi
ENGINE_URL="${DE_HOST}/${DE_API_VERSION}/projects/${PROJECT_NUMBER}/locations/${GE_LOCATION}/collections/${GE_COLLECTION}/engines/${ENGINE_ID}"
TMP_ENGINE_RESP="$(mktemp)"
trap 'rm -f "${TMP_ENGINE_RESP}"' EXIT
HTTP_CODE="$(/usr/bin/curl -s -o "${TMP_ENGINE_RESP}" -w '%{http_code}' \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "X-Goog-User-Project: ${PROJECT_ID}" \
  "$ENGINE_URL")"

if [[ "$HTTP_CODE" == "200" ]]; then
  echo "   ✅ Gemini Enterprise Engine '${ENGINE_ID}' is active and reachable (HTTP 200)."
else
  echo "   ⚠️  Discovery Engine returned HTTP ${HTTP_CODE} for engine '${ENGINE_ID}'. Verify engine ID, location '${GE_LOCATION}', and roles/discoveryengine.admin."
fi

echo "🎉 Gemini Enterprise Front-Door preflight complete."
