#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# setup-wizard/deploy_setup_studio.sh
# Deploys the GM3 GE <-> SAP Setup Studio to Google Cloud Run in 100% Stateless
# Hosted Mode on a dedicated Zero-Privilege Service Account (0 project IAM roles).
#
# Access Modes:
#   1. --iap          (Recommended on @google.com-org GCP projects; 0% public exposure)
#                     Combine with --iap-members "user:a@google.com,group:team@google.com"
#   2. --google-oidc  (Controlled teammate pilot on isolated orgs like sandbox projects)
#                     App-level Google OAuth 2.0 + PKCE + fail-closed email/domain allowlist
#                     Requires: --google-client-id <ID> --allowed-emails "a@...,b@..."
#                               (and Secret Manager secret setup-studio-google-oauth-secret)
#   3. --passcode-gsm <SECRET_NAME>
#                     Fast Secret-Manager-backed pilot passcode gate (5-attempt lockout)
#   4. --private      Strictly private (--invoker-iam-check --no-iap; gcloud proxy only)
#   5. --public       Public stateless launch (0-role SA, max-instances=3, $0 offline discovery)
# ==============================================================================

PROJECT_ID="${PROJECT_ID:-}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-ge-sap-setup-studio}"
ACCESS_MODE="private"
REGISTRY_BUCKET=""

# Native IAP options
IAP_MEMBERS=""

# App-level Google OIDC allowlist options
GOOGLE_CLIENT_ID=""
GOOGLE_CLIENT_SECRET_GSM="setup-studio-google-oauth-secret"
SESSION_SECRET_GSM="setup-studio-session-secret"
ALLOWED_EMAILS=""
ALLOWED_DOMAINS=""
ACCESS_CONTACT=""

# Optional Passcode pilot mode
PASSCODE_GSM=""

# Optional Opt-In Live Governance & FinOps Cockpit (least-privilege single-dataset BigQuery read)
GOVERNANCE_BQ_PROJECT=""
GOVERNANCE_BQ_DATASET="sap_mcp_governance"
GOVERNANCE_BQ_VIEW="v_sap_byomcp_bi_flat_telemetry"

usage() {
  cat <<'EOF'
Usage:
  bash setup-wizard/deploy_setup_studio.sh --project <PROJECT_ID> [options]

Core Options:
  --project <ID>                  Target GCP Project ID (required)
  --region <REGION>               Cloud Run region (default: us-central1)
  --service <NAME>                Cloud Run service name (default: ge-sap-setup-studio)
  --registry-bucket <gs://...>    Optional GCS bucket for shared Agent Registry (private/IAP)

Optional Live Governance Cockpit (/governance — disabled by default for 0-IAM posture):
  --governance-bq-project <ID>    Enable live BigQuery Governance Cockpit on this GCP project
  --governance-bq-dataset <NAME>  BigQuery governance dataset (default: sap_mcp_governance)
  --governance-bq-view <NAME>     BigQuery flat telemetry view (default: v_sap_byomcp_bi_flat_telemetry)

Access Modes (choose one; default: --private):
  --preserve-auth                 In-place code/config update keeping existing Cloud Run auth, secrets & ingress
  --iap                           Lock down with native Cloud Run IAP (0% public)
    --iap-members <CSV>           Comma-separated IAP members (e.g. "user:a@co.com,group:g@co.com")
  --google-oidc                   App-level Google Sign-In (OAuth 2.0 + PKCE) + Email Allowlist
    --google-client-id <ID>       Google OAuth 2.0 Web Client ID
    --google-client-secret-gsm <N> Secret Manager name for Client Secret (default: setup-studio-google-oauth-secret)
    --session-secret-gsm <N>      Secret Manager name for cookie HMAC key (auto-created if missing)
    --allowed-emails <CSV>        Strict comma-separated teammate emails
    --allowed-domains <CSV>       Optional comma-separated verified Google domains
    --access-contact <TEXT>       Contact shown on Access Denied page
  --passcode-gsm <SECRET_NAME>    App-level pilot passcode stored in Secret Manager
  --private                       Strictly private (--invoker-iam-check --no-iap)
  --public                        Public stateless launch (0-role SA, max-instances=3)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --service) SERVICE_NAME="$2"; shift 2 ;;
    --registry-bucket) REGISTRY_BUCKET="$2"; shift 2 ;;
    --governance-bq-project) GOVERNANCE_BQ_PROJECT="$2"; shift 2 ;;
    --governance-bq-dataset) GOVERNANCE_BQ_DATASET="$2"; shift 2 ;;
    --governance-bq-view) GOVERNANCE_BQ_VIEW="$2"; shift 2 ;;
    --preserve-auth) ACCESS_MODE="preserve"; shift ;;
    --iap) ACCESS_MODE="iap"; shift ;;
    --iap-members) IAP_MEMBERS="$2"; shift 2 ;;
    --google-oidc) ACCESS_MODE="google_oidc"; shift ;;
    --google-client-id) GOOGLE_CLIENT_ID="$2"; shift 2 ;;
    --google-client-secret-gsm) GOOGLE_CLIENT_SECRET_GSM="$2"; shift 2 ;;
    --session-secret-gsm) SESSION_SECRET_GSM="$2"; shift 2 ;;
    --allowed-emails) ALLOWED_EMAILS="$2"; shift 2 ;;
    --allowed-domains) ALLOWED_DOMAINS="$2"; shift 2 ;;
    --access-contact) ACCESS_CONTACT="$2"; shift 2 ;;
    --passcode-gsm) ACCESS_MODE="passcode"; PASSCODE_GSM="$2"; shift 2 ;;
    --private) ACCESS_MODE="private"; shift ;;
    --public) ACCESS_MODE="public"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${PROJECT_ID}" ]]; then
  echo "❌ --project <PROJECT_ID> is required (zero hardcoded project IDs)." >&2
  exit 1
fi

if [[ "${ACCESS_MODE}" == "google_oidc" ]]; then
  if [[ -z "${GOOGLE_CLIENT_ID}" ]]; then
    echo "❌ --google-oidc requires --google-client-id <OAUTH_WEB_CLIENT_ID>." >&2
    exit 1
  fi
  if [[ -z "${ALLOWED_EMAILS}" && -z "${ALLOWED_DOMAINS}" ]]; then
    echo "❌ --google-oidc is fail-closed: provide --allowed-emails and/or --allowed-domains." >&2
    exit 1
  fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if ! gcloud auth print-access-token >/dev/null 2>&1; then
  echo "❌ No active gcloud login found. Run 'gcloud auth login' or run this script in Google Cloud Shell." >&2
  exit 1
fi

if [[ "${ACCESS_MODE}" == "preserve" ]]; then
  if ! gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" >/dev/null 2>&1; then
    echo "❌ --preserve-auth requires existing Cloud Run service '${SERVICE_NAME}' in ${PROJECT_ID}/${REGION}." >&2
    exit 1
  fi
fi

APIS="run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com iam.googleapis.com"
if [[ "${ACCESS_MODE}" == "iap" ]]; then
  APIS="${APIS} iap.googleapis.com"
fi
if [[ "${ACCESS_MODE}" == "google_oidc" || "${ACCESS_MODE}" == "passcode" ]]; then
  APIS="${APIS} secretmanager.googleapis.com"
fi
if [[ -n "${GOVERNANCE_BQ_PROJECT}" ]]; then
  APIS="${APIS} bigquery.googleapis.com"
fi

echo "🔧 [1/5] Enabling required APIs on ${PROJECT_ID}..."
# shellcheck disable=SC2086
gcloud services enable ${APIS} --project="${PROJECT_ID}"

# Create a dedicated ZERO-PRIVILEGE runtime Service Account (0 project IAM roles) so the
# hosted UI has zero blast radius against Vertex AI, BigQuery, or SAP backends.
SA_ID="ge-sap-studio-zero-sa"
ZERO_SA_EMAIL="${SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "🛡️  [2/5] Ensuring zero-privilege runtime Service Account (${ZERO_SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${ZERO_SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_ID}" \
    --project="${PROJECT_ID}" \
    --display-name="GE-SAP Setup Studio Zero-Privilege Runtime SA"
  sleep 4
fi

ensure_session_secret() {
  if ! gcloud secrets describe "${SESSION_SECRET_GSM}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "   Creating random 32-byte HMAC session signing secret '${SESSION_SECRET_GSM}' in Secret Manager..."
    python3 -c "import secrets; print(secrets.token_hex(32), end='')" | \
      gcloud secrets create "${SESSION_SECRET_GSM}" \
        --project="${PROJECT_ID}" \
        --replication-policy="automatic" \
        --data-file=- >/dev/null
  fi
  gcloud secrets add-iam-policy-binding "${SESSION_SECRET_GSM}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" >/dev/null
}

# Build env vars using '^|^' delimiter so comma-separated allowlists never split
ENV_LIST=("WIZARD_HOSTED_STATELESS=true")
SECRET_MOUNTS=()

if [[ -n "${REGISTRY_BUCKET}" ]]; then
  ENV_LIST+=("WIZARD_REGISTRY_GCS_BUCKET=${REGISTRY_BUCKET}")
  BUCKET_NAME="${REGISTRY_BUCKET#gs://}"
  BUCKET_NAME="${BUCKET_NAME%%/*}"
  echo "   Granting bucket-only roles/storage.objectUser on gs://${BUCKET_NAME} to ${ZERO_SA_EMAIL}..."
  gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/storage.objectUser" >/dev/null
fi

if [[ -n "${GOVERNANCE_BQ_PROJECT}" ]]; then
  echo "📊 Configuring opt-in least-privilege BigQuery read for /governance (${GOVERNANCE_BQ_PROJECT}.${GOVERNANCE_BQ_DATASET})..."
  # 1. Allow running read queries in the governance project (grants ZERO data access to any dataset by itself)
  gcloud projects add-iam-policy-binding "${GOVERNANCE_BQ_PROJECT}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/bigquery.jobUser" \
    --condition=None >/dev/null
  # 2. Grant dataset-ONLY READER strictly on GOVERNANCE_BQ_DATASET (never project-wide dataViewer)
  BQ_TOKEN="$(gcloud auth print-access-token)"
  python3 - "${GOVERNANCE_BQ_PROJECT}" "${GOVERNANCE_BQ_DATASET}" "${ZERO_SA_EMAIL}" "${BQ_TOKEN}" <<'PY'
import json, sys, urllib.error, urllib.parse, urllib.request
proj, ds, sa, tok = sys.argv[1:5]
url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{urllib.parse.quote(proj, safe='')}/datasets/{urllib.parse.quote(ds, safe='')}"
req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        meta = json.loads(r.read().decode("utf-8"))
except urllib.error.HTTPError as e:
    if e.code == 404:
        print(f"   ⚠️  Dataset {proj}:{ds} not found yet — re-run after '--stage metering' to grant dataset READER.")
        sys.exit(0)
    raise
access = meta.get("access") or []
already = any(
    isinstance(a, dict)
    and str(a.get("userByEmail") or "").lower() == sa.lower()
    and a.get("role") in ("READER", "WRITER", "OWNER")
    for a in access
)
if already:
    print(f"   ✅ {sa} already has dataset-only READER on {proj}:{ds}.")
else:
    access.append({"role": "READER", "userByEmail": sa})
    patch = urllib.request.Request(
        url,
        data=json.dumps({"access": access}).encode("utf-8"),
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        method="PATCH",
    )
    with urllib.request.urlopen(patch, timeout=15):
        pass
    print(f"   ✅ Granted dataset-only READER on {proj}:{ds} to {sa} (0% access to other datasets).")
PY
  ENV_LIST+=(
    "GOVERNANCE_BQ_PROJECT=${GOVERNANCE_BQ_PROJECT}"
    "GOVERNANCE_BQ_DATASET=${GOVERNANCE_BQ_DATASET}"
    "GOVERNANCE_BQ_VIEW=${GOVERNANCE_BQ_VIEW}"
  )
fi

if [[ "${ACCESS_MODE}" == "preserve" ]]; then
  : # Existing auth env vars, secrets & ingress policy preserved via --update-env-vars
elif [[ "${ACCESS_MODE}" == "iap" ]]; then
  ENV_LIST+=("WIZARD_AUTH_MODE=none" "WIZARD_TRUST_IAP_HEADER=true")
elif [[ "${ACCESS_MODE}" == "google_oidc" ]]; then
  if ! gcloud secrets describe "${GOOGLE_CLIENT_SECRET_GSM}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "❌ Secret Manager secret '${GOOGLE_CLIENT_SECRET_GSM}' not found in ${PROJECT_ID}." >&2
    echo "   Create it first with:" >&2
    echo "   printf '%s' '<YOUR_GOOGLE_OAUTH_CLIENT_SECRET>' | gcloud secrets create ${GOOGLE_CLIENT_SECRET_GSM} --project=${PROJECT_ID} --replication-policy=automatic --data-file=-" >&2
    exit 1
  fi
  gcloud secrets add-iam-policy-binding "${GOOGLE_CLIENT_SECRET_GSM}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" >/dev/null
  ensure_session_secret
  ENV_LIST+=(
    "WIZARD_AUTH_MODE=google_oidc"
    "WIZARD_GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}"
    "WIZARD_ALLOWED_EMAILS=${ALLOWED_EMAILS}"
    "WIZARD_ALLOWED_DOMAINS=${ALLOWED_DOMAINS}"
  )
  if [[ -n "${ACCESS_CONTACT}" ]]; then
    ENV_LIST+=("WIZARD_ACCESS_CONTACT=${ACCESS_CONTACT}")
  fi
  SECRET_MOUNTS+=(
    "WIZARD_GOOGLE_CLIENT_SECRET=${GOOGLE_CLIENT_SECRET_GSM}:latest"
    "WIZARD_SESSION_SECRET=${SESSION_SECRET_GSM}:latest"
  )
elif [[ "${ACCESS_MODE}" == "passcode" ]]; then
  if ! gcloud secrets describe "${PASSCODE_GSM}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "❌ Secret Manager secret '${PASSCODE_GSM}' not found in ${PROJECT_ID}." >&2
    exit 1
  fi
  gcloud secrets add-iam-policy-binding "${PASSCODE_GSM}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${ZERO_SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" >/dev/null
  ensure_session_secret
  ENV_LIST+=("WIZARD_AUTH_MODE=passcode")
  SECRET_MOUNTS+=(
    "WIZARD_ACCESS_CODE=${PASSCODE_GSM}:latest"
    "WIZARD_SESSION_SECRET=${SESSION_SECRET_GSM}:latest"
  )
else
  ENV_LIST+=("WIZARD_AUTH_MODE=none")
fi

# Stage ONLY .agents/skills/ and setup-wizard/ into a clean temp build context
STAGE_DIR="$(mktemp -d /tmp/ge-sap-studio-build-XXXXXX)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

echo "📦 [3/5] Staging clean build context (excluding sandboxes, certs, __pycache__, .git)..."
mkdir -p "${STAGE_DIR}/.agents" "${STAGE_DIR}/setup-wizard"
cp -R "${REPO_ROOT}/.agents/skills" "${STAGE_DIR}/.agents/skills"
cp -R "${REPO_ROOT}/setup-wizard/." "${STAGE_DIR}/setup-wizard/"
cp "${REPO_ROOT}/setup-wizard/Dockerfile" "${STAGE_DIR}/Dockerfile"
find "${STAGE_DIR}" \( -name "__pycache__" -o -name "*.pyc" -o -name ".DS_Store" -o -name "*.pem" -o -name "*.crt" -o -name "*.tar.gz" \) -exec rm -rf {} +

IFS='|'
ENV_VARS_ARG="^|^${ENV_LIST[*]}"
unset IFS

DEPLOY_ARGS=(
  gcloud run deploy "${SERVICE_NAME}"
  --source "${STAGE_DIR}"
  --project="${PROJECT_ID}"
  --region="${REGION}"
  --service-account="${ZERO_SA_EMAIL}"
  --cpu=1
  --memory=512Mi
  --concurrency=40
  --min-instances=0
  --max-instances=3
)
if [[ "${ACCESS_MODE}" == "preserve" ]]; then
  DEPLOY_ARGS+=(--update-env-vars="${ENV_VARS_ARG}")
else
  DEPLOY_ARGS+=(--no-allow-unauthenticated --set-env-vars="${ENV_VARS_ARG}")
  if [[ ${#SECRET_MOUNTS[@]} -gt 0 ]]; then
    IFS=','
    DEPLOY_ARGS+=(--set-secrets="${SECRET_MOUNTS[*]}")
    unset IFS
  else
    DEPLOY_ARGS+=(--clear-secrets)
  fi
fi

echo "☁️  [4/5] Building & deploying '${SERVICE_NAME}' to Cloud Run (${REGION}, access=${ACCESS_MODE}, SA=${ZERO_SA_EMAIL})..."
"${DEPLOY_ARGS[@]}"

if [[ "${ACCESS_MODE}" == "preserve" ]]; then
  echo "🔒 Preserved existing Cloud Run auth settings, secrets & ingress policy."
elif [[ "${ACCESS_MODE}" == "iap" ]]; then
  echo "🔒 Configuring native Cloud Run IAP (0% public access)..."
  gcloud beta run services update "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --invoker-iam-check \
    --iap
  PROJECT_NUM="$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")"
  gcloud beta services identity create --service=iap.googleapis.com --project="${PROJECT_ID}" >/dev/null 2>&1 || true
  gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --member="serviceAccount:service-${PROJECT_NUM}@gcp-sa-iap.iam.gserviceaccount.com" \
    --role="roles/run.invoker" >/dev/null
  if [[ -n "${IAP_MEMBERS}" ]]; then
    IFS=',' read -ra MEMBERS_ARR <<< "${IAP_MEMBERS}"
    for m in "${MEMBERS_ARR[@]}"; do
      m_clean="$(echo "${m}" | xargs)"
      [[ -z "${m_clean}" ]] && continue
      echo "   Granting IAP access to ${m_clean}..."
      gcloud beta iap web add-iam-policy-binding \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --resource-type=cloud-run \
        --service="${SERVICE_NAME}" \
        --member="${m_clean}" \
        --role="roles/iap.httpsResourceAccessor" >/dev/null
    done
  fi
elif [[ "${ACCESS_MODE}" == "private" ]]; then
  echo "🔒 Enforcing strictly private Cloud Run (--invoker-iam-check --no-iap)..."
  gcloud beta run services update "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --invoker-iam-check \
    --no-iap
else
  # google_oidc, passcode, or public: allow HTTPS browser reachability to /login (app enforces auth)
  echo "🌐 Configuring HTTPS ingress (app auth_mode=${ACCESS_MODE})..."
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
echo "🎉 [5/5] GE <-> SAP Setup Studio is LIVE!"
echo "   • Studio URL : ${SERVICE_URL}"
echo "   • Governance : ${SERVICE_URL}/governance"
if [[ -n "${GOVERNANCE_BQ_PROJECT}" ]]; then
  echo "   • Live BQ    : ${GOVERNANCE_BQ_PROJECT}.${GOVERNANCE_BQ_DATASET}.${GOVERNANCE_BQ_VIEW} (dataset-only READER + jobUser)"
else
  echo "   • Runtime SA : ${ZERO_SA_EMAIL} (0 project IAM roles — resource-only secret/bucket access if configured)"
fi
echo "   • Mode       : Stateless (0% customer data/certs stored on server; max-instances=3)"
echo "   • Access     : ${ACCESS_MODE}"
echo "   • Discovery  : Skill 0 Offline Catalog Matcher (\$0 / 0 IAM) + optional customer-credentialed Cloud Shell / BYOK"
if [[ "${ACCESS_MODE}" == "google_oidc" ]]; then
  echo "   • Google OAuth Authorized Redirect URI (add BOTH canonical & project-number URLs if used):"
  echo "       ${SERVICE_URL}/auth/callback"
  echo "   • Allowlist  : emails='${ALLOWED_EMAILS}' domains='${ALLOWED_DOMAINS}'"
elif [[ "${ACCESS_MODE}" == "iap" ]]; then
  echo "   • IAP Policy : 0% public internet access; only granted IAP members can sign in."
fi
echo "   • Reminder   : Customer SAP BYO-MCP backends generated by this Studio ALWAYS deploy strictly private (--no-allow-unauthenticated, 0% allUsers)."
