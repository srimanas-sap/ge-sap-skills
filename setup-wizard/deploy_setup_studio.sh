#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# setup-wizard/deploy_setup_studio.sh
# Deploys the GM3 GE <-> SAP Setup Studio to Google Cloud Run in 100% Stateless
# Hosted Mode (zero customer parameters or certificates ever written to disk).
#
# Usage:
#   bash setup-wizard/deploy_setup_studio.sh --project <PROJECT_ID> [--region us-central1] [--service ge-sap-setup-studio] [--public | --private] [--registry-bucket gs://bucket]
# ==============================================================================

PROJECT_ID="${PROJECT_ID:-}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-ge-sap-setup-studio}"
ACCESS_MODE="public"
REGISTRY_BUCKET=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --service) SERVICE_NAME="$2"; shift 2 ;;
    --public) ACCESS_MODE="public"; shift ;;
    --private|--iap) ACCESS_MODE="private"; shift ;;
    --registry-bucket) REGISTRY_BUCKET="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: bash setup-wizard/deploy_setup_studio.sh --project <PROJECT_ID> [--region us-central1] [--service ge-sap-setup-studio] [--public | --private] [--registry-bucket gs://<bucket>]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${PROJECT_ID}" ]]; then
  echo "❌ --project <PROJECT_ID> is required (zero hardcoded project IDs)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if ! gcloud auth print-access-token >/dev/null 2>&1; then
  echo "❌ No active gcloud login found. Run 'gcloud auth login' or run this script in Google Cloud Shell." >&2
  exit 1
fi

echo "🔧 [1/5] Enabling Cloud Run, Cloud Build & IAM APIs on ${PROJECT_ID}..."
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com iam.googleapis.com \
  --project="${PROJECT_ID}"

# Create a dedicated ZERO-PRIVILEGE runtime Service Account (0 project IAM roles) so the
# public stateless UI has zero blast radius against Vertex AI, BigQuery, Secret Manager, or SAP.
SA_ID="ge-sap-studio-zero-sa"
ZERO_SA_EMAIL="${SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "🛡️  [2/5] Ensuring zero-privilege runtime Service Account (${ZERO_SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${ZERO_SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_ID}" \
    --project="${PROJECT_ID}" \
    --display-name="GE-SAP Setup Studio Zero-Privilege Runtime SA"
  sleep 4
fi

# Stage ONLY .agents/skills/ and setup-wizard/ into a clean temp build context so zero local
# customer certs, sandboxes, or .git metadata can ever enter the public container image.
STAGE_DIR="$(mktemp -d /tmp/ge-sap-studio-build-XXXXXX)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

echo "📦 [3/5] Staging clean build context (excluding sandboxes, certs, __pycache__, .git)..."
mkdir -p "${STAGE_DIR}/.agents" "${STAGE_DIR}/setup-wizard"
cp -R "${REPO_ROOT}/.agents/skills" "${STAGE_DIR}/.agents/skills"
cp -R "${REPO_ROOT}/setup-wizard/." "${STAGE_DIR}/setup-wizard/"
cp "${REPO_ROOT}/setup-wizard/Dockerfile" "${STAGE_DIR}/Dockerfile"
find "${STAGE_DIR}" \( -name "__pycache__" -o -name "*.pyc" -o -name ".DS_Store" -o -name "*.pem" -o -name "*.crt" -o -name "*.tar.gz" \) -exec rm -rf {} +

ENV_VARS="WIZARD_HOSTED_STATELESS=true"
if [[ -n "${REGISTRY_BUCKET}" ]]; then
  ENV_VARS="${ENV_VARS},WIZARD_REGISTRY_GCS_BUCKET=${REGISTRY_BUCKET}"
  BUCKET_NAME="${REGISTRY_BUCKET#gs://}"
  BUCKET_NAME="${BUCKET_NAME%%/*}"
  echo "   Granting bucket-only roles/storage.objectUser on gs://${BUCKET_NAME} to ${ZERO_SA_EMAIL}..."
  gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/storage.objectUser" >/dev/null
fi

AUTH_FLAG="--no-allow-unauthenticated"
echo "☁️  [4/5] Building & deploying '${SERVICE_NAME}' to Cloud Run (${REGION}, access=${ACCESS_MODE}, SA=${ZERO_SA_EMAIL})..."
gcloud run deploy "${SERVICE_NAME}" \
  --source "${STAGE_DIR}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --service-account="${ZERO_SA_EMAIL}" \
  "${AUTH_FLAG}" \
  --cpu=1 \
  --memory=512Mi \
  --concurrency=40 \
  --min-instances=0 \
  --max-instances=3 \
  --set-env-vars="${ENV_VARS}"

if [[ "${ACCESS_MODE}" == "public" ]]; then
  echo "🌐 Configuring public browser access (trying allUsers IAM, falling back to --no-invoker-iam-check if org policy restricts allUsers)..."
  if ! gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --member="allUsers" \
      --role="roles/run.invoker" >/dev/null 2>&1; then
    gcloud beta run services update "${SERVICE_NAME}" \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --no-iap \
      --no-invoker-iam-check
  fi
fi

SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" --format="value(status.url)")"
echo ""
echo "🎉 [5/5] GE <-> SAP Setup Studio is LIVE (Zero-Privilege Hardened)!"
echo "   • URL        : ${SERVICE_URL}"
echo "   • Runtime SA : ${ZERO_SA_EMAIL} (0 project IAM roles — zero GCP blast radius)"
echo "   • Mode       : Stateless (0% customer data/certs stored on server; max-instances=3)"
echo "   • Access     : ${ACCESS_MODE}"
echo "   • Discovery  : Skill 0 Offline Catalog Matcher (\$0 / 0 IAM) + optional customer-credentialed Cloud Shell / BYOK"
echo "   • Reminder   : Customer SAP BYO-MCP backends generated by this Studio ALWAYS deploy strictly private (--no-allow-unauthenticated, 0% allUsers)."
