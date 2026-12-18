#!/usr/bin/env python3
"""
enterprise_generators.py
Modular generators for enterprise production artifacts emitted by Setup Studio:
  1. Terraform IaC module (`terraform/*.tf` + `terraform.tfvars.example`)
  2. Importable Apigee MCP Proxy XML bundle (`apigee-proxy/`) + `APIGEE_HANDOFF.md`
  3. SAP ECC 6.0 RFC/BAPI Handoff (`ECC_RFC_BAPI_HANDOFF.md`) with 3-path matrix & sapjco3/S_RFC/SNC guide
"""

from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any
from xml.sax.saxutils import escape as xml_escape

BYO_MCP_OPTIONS = ("nobtp", "btp_pp", "basic_sbx")


def _hcl_str(val: Any) -> str:
    return json.dumps(str(val if val is not None else ""))


def _hcl_str_list(items: list[str]) -> str:
    if not items:
        return "[]"
    inner = ",\n    ".join(_hcl_str(x) for x in items)
    return f"[\n    {inner},\n  ]"


def _sanitize_id(raw: str, fallback: str = "sap-mcp") -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    return cleaned or fallback


def extract_ecc_bapi_actions(params: dict[str, Any]) -> list[str]:
    """Resolve explicit or catalog-derived SAP ECC RFC/BAPI function module names."""
    auth = params.get("auth") or {}
    raw_actions = auth.get("ecc_bapi_actions")
    found: list[str] = []
    if isinstance(raw_actions, list):
        for item in raw_actions:
            s = str(item or "").strip()
            if s and s not in found:
                found.append(s)
    elif isinstance(raw_actions, str) and raw_actions.strip():
        for part in re.split(r"[,;\n]+", raw_actions):
            s = part.strip()
            if s and s not in found:
                found.append(s)

    if found:
        return found

    # Extract BAPI_*/CSAP_*/RFC_* identifiers from selected APIs or use_case.ecc_equivalent
    bapi_re = re.compile(r"\b(?:BAPI|CSAP|RFC|Z_?BAPI|Z_?RFC)[A-Z0-9_]{3,}\b")
    for api in params.get("apis") or []:
        if not isinstance(api, dict):
            continue
        for key in ("ecc_bapi", "notes", "name"):
            for m in bapi_re.findall(str(api.get(key) or "").upper()):
                if m not in found:
                    found.append(m)
    uc_ecc = str((params.get("use_case") or {}).get("ecc_equivalent") or "").upper()
    for m in bapi_re.findall(uc_ecc):
        if m not in found:
            found.append(m)

    return found or ["BAPI_SALESORDER_GETLIST", "BAPI_SALESORDER_GETSTATUS", "BAPI_MATERIAL_AVAILABILITY"]


def generate_terraform_module(
    target_dir: pathlib.Path,
    params: dict[str, Any],
    *,
    odata_services_map: str,
    permissions_map: str,
    required_secrets: list[str],
    mounted_secrets: list[str],
    apis_to_enable: list[str],
    has_bundled_metadata: bool = False,
) -> list[str]:
    """Emit a terraform validate-clean `terraform/` directory inside `target_dir`."""
    tf_dir = target_dir / "terraform"
    tf_dir.mkdir(parents=True, exist_ok=True)

    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    metering = params.get("metering") or {}

    proj = gcp.get("project_id") or "your-gcp-project-id"
    region = gcp.get("region") or "us-central1"
    ge_loc = gcp.get("ge_location") or "global"
    engine_id = gcp.get("gemini_enterprise_engine_id") or "your-ge-engine-id"
    cr_svc = _sanitize_id(gcp.get("cloud_run_service") or target_dir.name.replace("-sandbox", ""), "sap-odata-mcp")
    vpc = gcp.get("vpc_network") or ""
    subnet = gcp.get("vpc_subnet") or ""
    agent_sa_email = gcp.get("agent_engine_sa") or f"agent-engine-sa@{proj}.iam.gserviceaccount.com"
    agent_sa_id = _sanitize_id(agent_sa_email.split("@", 1)[0], "agent-engine-sa")[:28]
    runtime_sa_id = f"{cr_svc[:24]}-sa"
    raw_bucket = (gcp.get("staging_bucket") or f"{proj}-adk-staging").strip()
    staging_bucket_name = raw_bucket[5:] if raw_bucket.startswith("gs://") else raw_bucket

    autonomy_mode = str(autonomy.get("mode") or "read_only").strip().lower()
    max_amt = str(autonomy.get("autonomous_max_amount") if autonomy.get("autonomous_max_amount") not in (None, "") else 5000)
    max_instances = max(1, min(50, int(gcp.get("cloud_run_max_instances") or 5)))
    max_concurrent = max(1, min(50, int(gcp.get("max_concurrent_sap_calls") or 10)))
    odata_max_items = max(1, min(500, int(gcp.get("odata_max_items") or 50)))

    model_armor_tpl = str(gcp.get("model_armor_template") or "").strip()
    model_armor_scope = str(gcp.get("model_armor_scope") or "mutations").strip().lower() or "mutations"
    model_armor_fail_closed = bool(gcp.get("model_armor_fail_closed"))
    enterprise_gateway = str(gcp.get("enterprise_gateway") or "direct_cloud_run").strip().lower()
    fd_pattern = "joule_a2a" if opt == "joule_a2a" else (gcp.get("frontdoor_pattern") or "adk_agent_engine")

    bq_dataset = str(metering.get("bq_dataset") or "sap_mcp_governance").strip()
    bq_location = str(metering.get("bq_location") or "US").strip()
    sink_name = _sanitize_id(metering.get("sink_name") or "sap-byomcp-telemetry-sink", "sap-byomcp-telemetry-sink")
    dashboard_title = str(metering.get("dashboard_display_name") or "SAP BYO-MCP Governance, Latency & Digital Access Cockpit")

    dedup_apis = list(dict.fromkeys(apis_to_enable))
    dedup_secrets = list(dict.fromkeys(s for s in required_secrets if s))
    dedup_mounted = list(dict.fromkeys(s for s in mounted_secrets if s))

    files: dict[str, str] = {}

    # 1. versions.tf
    files["versions.tf"] = """terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
"""

    # 2. variables.tf
    var_blocks = [
        """variable "project_id" {
  description = "Target customer Google Cloud project ID."
  type        = string
}""",
        """variable "region" {
  description = "Primary Google Cloud region for Cloud Run, Artifact Registry, and Vertex AI Agent Engine."
  type        = string
  default     = "us-central1"
}""",
        """variable "ge_location" {
  description = "Gemini Enterprise (Discovery Engine) location (e.g., global, us, eu)."
  type        = string
  default     = "global"
}""",
        """variable "gemini_enterprise_engine_id" {
  description = "Existing Gemini Enterprise (Discovery Engine) App / Engine ID."
  type        = string
}""",
        """variable "autonomy_mode" {
  description = "SAP write governance tier: read_only, hitl_crud, or autonomous_crud."
  type        = string
  default     = "read_only"

  validation {
    condition     = contains(["read_only", "hitl_crud", "autonomous_crud"], var.autonomy_mode)
    error_message = "autonomy_mode must be read_only, hitl_crud, or autonomous_crud."
  }
}""",
        """variable "autonomous_max_amount" {
  description = "Monetary ceiling for autonomous_crud before escalating to HITL."
  type        = string
  default     = "5000"
}""",
        """variable "staging_bucket_name" {
  description = "GCS bucket name for Vertex AI Agent Engine staging (and sapjco3 for ECC RFC)."
  type        = string
}""",
    ]
    if opt in BYO_MCP_OPTIONS:
        var_blocks.extend([
            """variable "cloud_run_service_name" {
  description = "Private Cloud Run BYO-MCP service name."
  type        = string
}""",
            """variable "container_image" {
  description = "Built BYO-MCP container image URI in Artifact Registry (e.g., us-central1-docker.pkg.dev/PROJECT/REPO/IMAGE:TAG)."
  type        = string
}""",
            """variable "cloud_run_max_instances" {
  description = "Upper bound on Cloud Run instances (caps fleet-wide SAP ICM concurrency = max_instances * max_concurrent_sap_calls)."
  type        = number
  default     = 5
}""",
            """variable "max_concurrent_sap_calls" {
  description = "Per-instance SAP ICM concurrency semaphore."
  type        = number
  default     = 10
}""",
            """variable "sap_base_url" {
  description = "SAP OData HTTPS base URL (S/4HANA ICM, Web Dispatcher, or BTP API Management)."
  type        = string
}""",
            """variable "vpc_network" {
  description = "Optional VPC network name for Direct VPC Egress (required for Direct No-BTP private SAP)."
  type        = string
  default     = ""
}""",
            """variable "vpc_subnet" {
  description = "Optional VPC subnet name for Direct VPC Egress."
  type        = string
  default     = ""
}""",
            """variable "model_armor_template" {
  description = "Optional Google Cloud Model Armor template resource name (projects/P/locations/L/templates/T)."
  type        = string
  default     = ""
}""",
            """variable "model_armor_scope" {
  description = "Model Armor screening scope: mutations (default) or all."
  type        = string
  default     = "mutations"
}""",
            """variable "model_armor_fail_closed" {
  description = "If true, block tool calls when Model Armor is unreachable."
  type        = bool
  default     = false
}""",
            """variable "bq_dataset_id" {
  description = "BigQuery dataset for SAP Digital Access & FinOps telemetry."
  type        = string
  default     = "sap_mcp_governance"
}""",
            """variable "bq_location" {
  description = "BigQuery dataset location (e.g., US, EU)."
  type        = string
  default     = "US"
}""",
            """variable "apigee_runtime_sa_email" {
  description = "Optional Apigee runtime service account email granted roles/run.invoker when enterprise_gateway=apigee_mcp."
  type        = string
  default     = ""
}""",
            """variable "enable_cloud_monitoring_dashboard" {
  description = "Set false to provision only the BigQuery sink & views (for customers connecting their own Looker, Power BI, Tableau, Datadog, or Splunk dashboard)."
  type        = bool
  default     = true
}""",
        ])
    elif opt == "app_integration_rfc":
        var_blocks.extend([
            """variable "connection_name" {
  description = "Google Cloud Integration Connectors SAP ERP connection name."
  type        = string
  default     = "sap-ecc-rfc-conn"
}""",
            """variable "connection_location" {
  description = "Google Cloud Integration Connectors location."
  type        = string
  default     = "us-central1"
}""",
        ])

    files["variables.tf"] = "\n\n".join(var_blocks) + "\n"

    # 3. terraform.tfvars.example (zero plaintext secrets)
    tfvars_lines = [
        f"# Generated from {target_dir.name}/install_params.json ({opt} | autonomy={autonomy_mode})",
        "# Copy to terraform.tfvars and review before running `terraform plan` / `terraform apply`.",
        "# Zero plaintext secrets are stored here — populate Secret Manager secret versions out-of-band.",
        "",
        f"project_id                  = {_hcl_str(proj)}",
        f"region                      = {_hcl_str(region)}",
        f"ge_location                 = {_hcl_str(ge_loc)}",
        f"gemini_enterprise_engine_id = {_hcl_str(engine_id)}",
        f"autonomy_mode               = {_hcl_str(autonomy_mode)}",
        f"autonomous_max_amount       = {_hcl_str(max_amt)}",
        f"staging_bucket_name         = {_hcl_str(staging_bucket_name)}",
    ]
    if opt in BYO_MCP_OPTIONS:
        tfvars_lines.extend([
            f"cloud_run_service_name      = {_hcl_str(cr_svc)}",
            f"container_image             = {_hcl_str(f'{region}-docker.pkg.dev/{proj}/sap-byomcp/{cr_svc}:v1.6.0')}",
            f"cloud_run_max_instances     = {max_instances}",
            f"max_concurrent_sap_calls    = {max_concurrent}",
            f"sap_base_url                = {_hcl_str(auth.get('sap_base_url') or 'https://<SAP_HOST>:<PORT>')}",
            f"vpc_network                 = {_hcl_str('' if vpc.startswith('<') else vpc)}",
            f"vpc_subnet                  = {_hcl_str(subnet)}",
            f"model_armor_template        = {_hcl_str(model_armor_tpl)}",
            f"model_armor_scope           = {_hcl_str(model_armor_scope)}",
            f"model_armor_fail_closed     = {'true' if model_armor_fail_closed else 'false'}",
            f"bq_dataset_id                     = {_hcl_str(bq_dataset)}",
            f"bq_location                       = {_hcl_str(bq_location)}",
            f"enable_cloud_monitoring_dashboard = {'true' if metering.get('provision_monitoring_dashboard', True) else 'false'}",
            'apigee_runtime_sa_email           = ""',
        ])
    elif opt == "app_integration_rfc":
        tfvars_lines.extend([
            f"connection_name             = {_hcl_str(auth.get('connection_name') or 'sap-ecc-rfc-conn')}",
            f"connection_location         = {_hcl_str(auth.get('connection_location') or region)}",
        ])
    files["terraform.tfvars.example"] = "\n".join(tfvars_lines) + "\n"

    # 4. main.tf (APIs, Secrets shells, Artifact Registry, GCS staging bucket)
    main_parts = [
        """data "google_project" "current" {
  project_id = var.project_id
}

locals {
  required_apis = toset("""
        + _hcl_str_list(dedup_apis)
        + """
  )
  secret_names = toset("""
        + _hcl_str_list(dedup_secrets)
        + """
  )
  discovery_engine_sa = "service-${data.google_project.current.number}@gcp-sa-discoveryengine.iam.gserviceaccount.com"
}

resource "google_project_service" "enabled_apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# Secret Manager containers only (populate secret versions out-of-band; zero plaintext secrets in Terraform state)
resource "google_secret_manager_secret" "sap_secrets" {
  for_each  = local.secret_names
  project   = var.project_id
  secret_id = each.value

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}"""
    ]

    if fd_pattern == "adk_agent_engine":
        main_parts.append(
            """resource "google_storage_bucket" "adk_staging" {
  name                        = var.staging_bucket_name
  project                     = var.project_id
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  depends_on = [google_project_service.enabled_apis]
}"""
        )

    if opt in BYO_MCP_OPTIONS:
        main_parts.append(
            """resource "google_artifact_registry_repository" "sap_byomcp" {
  project       = var.project_id
  location      = var.region
  repository_id = "sap-byomcp"
  description   = "Customer-owned SAP BYO-MCP container images (immutable pinned odata_mcp_go builds)"
  format        = "DOCKER"

  depends_on = [google_project_service.enabled_apis]
}"""
        )

    files["main.tf"] = "\n\n".join(main_parts) + "\n"

    # 5. iam.tf
    iam_parts: list[str] = []
    if fd_pattern == "adk_agent_engine":
        agent_roles = [
            "roles/aiplatform.user",
            "roles/aiplatform.sessionUser",
            "roles/aiplatform.memoryUser",
            "roles/logging.logWriter",
            "roles/monitoring.metricWriter",
            "roles/cloudtrace.agent",
        ]
        if str(gcp.get("grounding_data_store_id") or "").strip():
            agent_roles.append("roles/discoveryengine.viewer")
        if opt == "app_integration_rfc":
            agent_roles.extend([
                "roles/connectors.invoker",
                "roles/integrations.integrationInvoker",
            ])
        iam_parts.append(
            f"""resource "google_service_account" "agent_engine_sa" {{
  project      = var.project_id
  account_id   = {_hcl_str(agent_sa_id)}
  display_name = "Gemini Enterprise SAP ADK Agent SA"

  depends_on = [google_project_service.enabled_apis]
}}

resource "google_project_iam_member" "agent_engine_roles" {{
  for_each = toset({_hcl_str_list(agent_roles)})
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${{google_service_account.agent_engine_sa.email}}"
}}

resource "google_storage_bucket_iam_member" "agent_engine_staging_viewer" {{
  bucket = google_storage_bucket.adk_staging.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${{google_service_account.agent_engine_sa.email}}"
}}

resource "google_project_iam_member" "discovery_engine_aiplatform_user" {{
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${{local.discovery_engine_sa}}"
}}"""
        )

    if opt in BYO_MCP_OPTIONS:
        iam_parts.append(
            f"""resource "google_service_account" "mcp_runtime_sa" {{
  project      = var.project_id
  account_id   = {_hcl_str(runtime_sa_id)}
  display_name = "SAP BYO-MCP Cloud Run Runtime SA"

  depends_on = [google_project_service.enabled_apis]
}}

resource "google_secret_manager_secret_iam_member" "runtime_secret_access" {{
  for_each  = toset({_hcl_str_list(dedup_mounted)})
  project   = var.project_id
  secret_id = google_secret_manager_secret.sap_secrets[each.value].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${{google_service_account.mcp_runtime_sa.email}}"
}}

resource "google_project_iam_member" "runtime_model_armor_user" {{
  count   = var.model_armor_template != "" ? 1 : 0
  project = var.project_id
  role    = "roles/modelarmor.user"
  member  = "serviceAccount:${{google_service_account.mcp_runtime_sa.email}}"
}}"""
        )

    files["iam.tf"] = ("\n\n".join(iam_parts) + "\n") if iam_parts else "# No custom service accounts required for this integration option.\n"

    # 6. cloudrun.tf (BYO-MCP options only)
    if opt in BYO_MCP_OPTIONS:
        static_envs: list[tuple[str, str]] = [
            ("AUTH_MODE", _hcl_str(opt)),
            ("AUTONOMY_MODE", "var.autonomy_mode"),
            ("READ_ONLY_MODE", 'var.autonomy_mode == "read_only" ? "true" : "false"'),
            ("AUTONOMOUS_MAX_AMOUNT", "var.autonomous_max_amount"),
            ("SAP_BASE_URL", "var.sap_base_url"),
            ("ODATA_SERVICES_MAP", _hcl_str(odata_services_map)),
            ("MAX_CONCURRENT_SAP_CALLS", "tostring(var.max_concurrent_sap_calls)"),
            ("ODATA_MAX_ITEMS", _hcl_str(str(odata_max_items))),
            ("RATE_LIMIT_PER_USER_PER_MIN", '"60"'),
            ("CIRCUIT_BREAKER_FAIL_THRESHOLD", '"5"'),
            ("CIRCUIT_BREAKER_OPEN_S", '"30"'),
            ("ALLOW_PROMPT_PREVIEW_LOGGING", '"true"' if bool((params.get("metering") or {}).get("log_prompt_preview", False)) else '"false"'),
            ("MODEL_ARMOR_TEMPLATE", "var.model_armor_template"),
            ("MODEL_ARMOR_SCOPE", "var.model_armor_scope"),
            ("MODEL_ARMOR_FAIL_CLOSED", 'var.model_armor_fail_closed ? "true" : "false"'),
        ]
        sap_client_val = str(auth.get("sap_client") or "").strip()
        if sap_client_val or opt in ("nobtp", "basic_sbx"):
            static_envs.append(("SAP_CLIENT", _hcl_str(sap_client_val or "100")))
        if auth.get("sap_vhost"):
            static_envs.append(("SAP_VHOST", _hcl_str(auth["sap_vhost"])))
        if auth.get("sap_metadata_user"):
            static_envs.append(("SAP_METADATA_USER", _hcl_str(auth["sap_metadata_user"])))
            if opt == "basic_sbx":
                static_envs.append(("SAP_BASIC_USER", _hcl_str(auth["sap_metadata_user"])))
        if permissions_map:
            static_envs.append(("SERVICE_PERMISSIONS_MAP", _hcl_str(permissions_map)))
        if opt == "btp_pp":
            static_envs.extend([
                ("BTP_DEST_TOKEN_URL", _hcl_str(auth.get("btp_dest_token_url") or "https://<subdomain>.authentication.<region>.hana.ondemand.com/oauth/token")),
                ("BTP_DEST_API_URL", _hcl_str(auth.get("btp_dest_api_url") or "https://destination-configuration.cfapps.<region>.hana.ondemand.com")),
                ("BTP_DESTINATION_NAME", _hcl_str(auth.get("btp_destination_name") or "S4HANA_PP")),
                ("BTP_DEST_CLIENT_ID", _hcl_str(auth.get("btp_dest_client_id") or "<BTP_DEST_CLIENT_ID>")),
            ])
            if str(auth.get("btp_metadata_destination_name") or "").strip():
                static_envs.append(("BTP_METADATA_DESTINATION_NAME", _hcl_str(auth["btp_metadata_destination_name"])))

        env_blocks = "\n".join(
            f"""      env {{
        name  = {_hcl_str(k)}
        value = {v}
      }}"""
            for k, v in static_envs
        )

        secret_env_pairs: list[tuple[str, str]] = []
        btp_meta_dest = str(auth.get("btp_metadata_destination_name") or "").strip()
        explicit_meta_sec = str(auth.get("sap_metadata_password_gsm_secret") or "").strip()
        btp_needs_meta = (
            opt == "btp_pp"
            and not has_bundled_metadata
            and not btp_meta_dest
            and bool(explicit_meta_sec or str(auth.get("sap_metadata_user") or "").strip())
        )
        if opt in ("nobtp", "basic_sbx") or btp_needs_meta:
            meta_sec = explicit_meta_sec or "sap-metadata-password"
            secret_env_pairs.append(("SAP_METADATA_PASSWORD", meta_sec))
            if opt == "basic_sbx":
                secret_env_pairs.append(("SAP_BASIC_PASSWORD", meta_sec))
        if opt == "btp_pp":
            secret_env_pairs.append(("BTP_DEST_CLIENT_SECRET", auth.get("btp_dest_client_secret_gsm_name") or "sap-btp-dest-secret"))
        hitl_sec = str(autonomy.get("hitl_signing_secret_gsm_name") or "").strip()
        if not hitl_sec and autonomy_mode != "read_only":
            hitl_sec = "sap-hitl-hmac-secret"
        if hitl_sec:
            secret_env_pairs.append(("HITL_SIGNING_SECRET", hitl_sec))

        sec_blocks = "\n".join(
            f"""      env {{
        name = {_hcl_str(env_k)}
        value_source {{
          secret_key_ref {{
            secret  = google_secret_manager_secret.sap_secrets[{_hcl_str(sec_name)}].secret_id
            version = "latest"
          }}
        }}
      }}"""
            for env_k, sec_name in secret_env_pairs
        )

        invoker_member = (
            '"serviceAccount:${google_service_account.agent_engine_sa.email}"'
            if fd_pattern == "adk_agent_engine"
            else '"serviceAccount:${local.discovery_engine_sa}"'
        )
        apigee_invoker_block = """
resource "google_cloud_run_v2_service_iam_member" "apigee_invoker" {
  count    = var.apigee_runtime_sa_email != "" ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.sap_byomcp.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${var.apigee_runtime_sa_email}"
}""" if enterprise_gateway == "apigee_mcp" else ""

        files["cloudrun.tf"] = f"""resource "google_cloud_run_v2_service" "sap_byomcp" {{
  name     = var.cloud_run_service_name
  location = var.region
  project  = var.project_id
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {{
    service_account = google_service_account.mcp_runtime_sa.email

    scaling {{
      min_instance_count = 1
      max_instance_count = var.cloud_run_max_instances
    }}

    dynamic "vpc_access" {{
      for_each = var.vpc_network != "" ? [1] : []
      content {{
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {{
          network    = var.vpc_network
          subnetwork = var.vpc_subnet != "" ? var.vpc_subnet : null
        }}
      }}
    }}

    containers {{
      image = var.container_image

      ports {{
        container_port = 8080
      }}

      resources {{
        limits = {{
          cpu    = "2"
          memory = "1Gi"
        }}
      }}

      startup_probe {{
        http_get {{
          path = "/healthz"
          port = 8080
        }}
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 18
      }}

      liveness_probe {{
        http_get {{
          path = "/healthz"
          port = 8080
        }}
        period_seconds    = 30
        timeout_seconds   = 5
        failure_threshold = 3
      }}

{env_blocks}
{sec_blocks}
    }}
  }}

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_iam_member.runtime_secret_access,
  ]
}}

# Private Cloud Run IAM (0% allUsers)
resource "google_cloud_run_v2_service_iam_member" "frontdoor_invoker" {{
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.sap_byomcp.name
  role     = "roles/run.invoker"
  member   = {invoker_member}
}}
{apigee_invoker_block}
"""

        # 7. monitoring_bq.tf (BigQuery dataset + Log Sink always on for BI/SIEM; optional 6-tile Cloud Monitoring Cockpit)
        dashboard_json = json.dumps(
            {
                "displayName": dashboard_title,
                "mosaicLayout": {
                    "columns": 12,
                    "tiles": [
                        {
                            "xPos": 0,
                            "yPos": 0,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "SAP Tool Calls by OData Service (service_slug)",
                                "xyChart": {
                                    "dataSets": [
                                        {
                                            "plotType": "STACKED_BAR",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'metric.type="logging.googleapis.com/user/sap_byomcp_governance_events" resource.type="cloud_run_revision"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "300s",
                                                        "perSeriesAligner": "ALIGN_SUM",
                                                        "crossSeriesReducer": "REDUCE_SUM",
                                                        "groupByFields": ["metric.label.service_slug"],
                                                    },
                                                }
                                            },
                                        }
                                    ]
                                },
                            },
                        },
                        {
                            "xPos": 6,
                            "yPos": 0,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "Governance & Security Decisions (Allowed vs. Blocked / Rate-Limited)",
                                "xyChart": {
                                    "dataSets": [
                                        {
                                            "plotType": "STACKED_BAR",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'metric.type="logging.googleapis.com/user/sap_byomcp_governance_events" resource.type="cloud_run_revision"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "300s",
                                                        "perSeriesAligner": "ALIGN_SUM",
                                                        "crossSeriesReducer": "REDUCE_SUM",
                                                        "groupByFields": ["metric.label.policy_decision"],
                                                    },
                                                }
                                            },
                                        }
                                    ]
                                },
                            },
                        },
                        {
                            "xPos": 0,
                            "yPos": 4,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "SAP Digital Access License Meter (FREE_READ vs. Billable Creates)",
                                "xyChart": {
                                    "dataSets": [
                                        {
                                            "plotType": "STACKED_BAR",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'metric.type="logging.googleapis.com/user/sap_byomcp_governance_events" resource.type="cloud_run_revision"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "300s",
                                                        "perSeriesAligner": "ALIGN_SUM",
                                                        "crossSeriesReducer": "REDUCE_SUM",
                                                        "groupByFields": ["metric.label.digital_access"],
                                                    },
                                                }
                                            },
                                        }
                                    ]
                                },
                            },
                        },
                        {
                            "xPos": 6,
                            "yPos": 4,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "SAP OData MCP Request Latency (p50 vs. p95)",
                                "xyChart": {
                                    "dataSets": [
                                        {
                                            "legendTemplate": "p50 latency",
                                            "plotType": "LINE",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'resource.type="cloud_run_revision" AND metric.type="run.googleapis.com/request_latencies"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "60s",
                                                        "perSeriesAligner": "ALIGN_PERCENTILE_50",
                                                    },
                                                }
                                            },
                                        },
                                        {
                                            "legendTemplate": "p95 latency",
                                            "plotType": "LINE",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'resource.type="cloud_run_revision" AND metric.type="run.googleapis.com/request_latencies"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "60s",
                                                        "perSeriesAligner": "ALIGN_PERCENTILE_95",
                                                    },
                                                }
                                            },
                                        },
                                    ]
                                },
                            },
                        },
                        {
                            "xPos": 0,
                            "yPos": 8,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "MCP HTTP Status Classes (2xx vs. 401/403/5xx)",
                                "xyChart": {
                                    "dataSets": [
                                        {
                                            "plotType": "LINE",
                                            "timeSeriesQuery": {
                                                "timeSeriesFilter": {
                                                    "filter": 'resource.type="cloud_run_revision" AND metric.type="run.googleapis.com/request_count"',
                                                    "aggregation": {
                                                        "alignmentPeriod": "60s",
                                                        "perSeriesAligner": "ALIGN_RATE",
                                                        "crossSeriesReducer": "REDUCE_SUM",
                                                        "groupByFields": ["metric.label.response_code_class"],
                                                    },
                                                }
                                            },
                                        }
                                    ]
                                },
                            },
                        },
                        {
                            "xPos": 6,
                            "yPos": 8,
                            "width": 6,
                            "height": 4,
                            "widget": {
                                "title": "Live Zero-JWT-Leak SAP Governance Audit Feed",
                                "logsPanel": {
                                    "filter": 'resource.type="cloud_run_revision" AND jsonPayload.event_type="sap_byomcp_telemetry"'
                                },
                            },
                        },
                    ],
                },
            }
        )

        files["monitoring_bq.tf"] = f"""resource "google_bigquery_dataset" "sap_mcp_governance" {{
  project    = var.project_id
  dataset_id = var.bq_dataset_id
  location   = var.bq_location

  description = "SAP BYO-MCP Digital Access, PFCG Authorization & FinOps Governance Telemetry (connect Looker, Power BI, Tableau, or SIEM)"

  depends_on = [google_project_service.enabled_apis]
}}

resource "google_logging_project_sink" "sap_byomcp_telemetry" {{
  project                = var.project_id
  name                   = {_hcl_str(sink_name)}
  destination            = "bigquery.googleapis.com/projects/${{var.project_id}}/datasets/${{google_bigquery_dataset.sap_mcp_governance.dataset_id}}"
  filter                 = "resource.type=\\"cloud_run_revision\\" AND jsonPayload.event_type=\\"sap_byomcp_telemetry\\""
  unique_writer_identity = true

  bigquery_options {{
    use_partitioned_tables = true
  }}
}}

resource "google_bigquery_dataset_iam_member" "sink_writer" {{
  project    = var.project_id
  dataset_id = google_bigquery_dataset.sap_mcp_governance.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_project_sink.sap_byomcp_telemetry.writer_identity
}}

resource "google_logging_metric" "sap_byomcp_governance_events" {{
  count       = var.enable_cloud_monitoring_dashboard ? 1 : 0
  project     = var.project_id
  name        = "sap_byomcp_governance_events"
  description = "SAP BYO-MCP governance telemetry by OData service_slug, policy_decision, SAP Digital Access category, and CRUD verb."
  filter      = "resource.type=\\"cloud_run_revision\\" AND jsonPayload.event_type=\\"sap_byomcp_telemetry\\""

  metric_descriptor {{
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {{
      key         = "service_slug"
      value_type  = "STRING"
      description = "SAP OData service slug"
    }}
    labels {{
      key         = "policy_decision"
      value_type  = "STRING"
      description = "Governance policy decision"
    }}
    labels {{
      key         = "digital_access"
      value_type  = "STRING"
      description = "SAP Digital Access billing category"
    }}
    labels {{
      key         = "crud_verb"
      value_type  = "STRING"
      description = "CRUD verb"
    }}
  }}

  label_extractors = {{
    "service_slug"    = "EXTRACT(jsonPayload.service_slug)"
    "policy_decision" = "EXTRACT(jsonPayload.policy_decision)"
    "digital_access"  = "EXTRACT(jsonPayload.digital_access_category)"
    "crud_verb"       = "EXTRACT(jsonPayload.crud_verb)"
  }}

  depends_on = [google_project_service.enabled_apis]
}}

resource "google_monitoring_dashboard" "sap_byomcp_cockpit" {{
  count          = var.enable_cloud_monitoring_dashboard ? 1 : 0
  project        = var.project_id
  dashboard_json = {_hcl_str(dashboard_json)}

  depends_on = [
    google_project_service.enabled_apis,
    google_logging_metric.sap_byomcp_governance_events,
  ]
}}

resource "google_monitoring_alert_policy" "sap_byomcp_guardrail_anomaly" {{
  count        = var.enable_cloud_monitoring_dashboard ? 1 : 0
  project      = var.project_id
  display_name = "SAP BYO-MCP Guardrail & PFCG 403 Anomaly Alert (${{var.cloud_run_service_name}})"
  combiner     = "OR"

  conditions {{
    display_name = "SAP BYO-MCP Guardrail Blocks or PFCG 403 Spike"
    condition_threshold {{
      filter          = "resource.type=\\"cloud_run_revision\\" AND metric.type=\\"logging.googleapis.com/user/sap_byomcp_governance_events\\" AND metric.labels.policy_decision!=monitoring.regex.full_match(\\"ALLOWED.*\\")"
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = 10

      aggregations {{
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_DELTA"
      }}
    }}
  }}

  documentation {{
    content   = "Elevated SAP BYO-MCP guardrail blocks, anti-scraping rejections, or SAP PFCG 403 denials detected. Open Setup Studio /governance -> Prompt & Trace Triage Inspector or query BigQuery v_sap_byomcp_bi_flat_telemetry."
    mime_type = "text/markdown"
  }}

  depends_on = [
    google_project_service.enabled_apis,
    google_logging_metric.sap_byomcp_governance_events,
  ]
}}
"""

    # 8. outputs.tf
    out_parts = [
        """output "project_id" {
  value = var.project_id
}""",
    ]
    if fd_pattern == "adk_agent_engine":
        out_parts.extend([
            """output "agent_engine_sa_email" {
  value = google_service_account.agent_engine_sa.email
}""",
            """output "staging_bucket_uri" {
  value = "gs://${google_storage_bucket.adk_staging.name}"
}""",
        ])
    if opt in BYO_MCP_OPTIONS:
        out_parts.extend([
            """output "cloud_run_service_url" {
  value = google_cloud_run_v2_service.sap_byomcp.uri
}""",
            """output "mcp_runtime_sa_email" {
  value = google_service_account.mcp_runtime_sa.email
}""",
            """output "bq_governance_dataset" {
  value = "${var.project_id}.${google_bigquery_dataset.sap_mcp_governance.dataset_id}"
}""",
        ])
    out_parts.append(
        """output "next_step_frontdoor_registration" {
  value = "After terraform apply, populate Secret Manager secret versions, deploy ADK via deploy_to_agent_engine.py (if Pattern B), and run register_ge_frontdoor.py --config frontdoor_config.json."
}"""
    )
    files["outputs.tf"] = "\n\n".join(out_parts) + "\n"

    written: list[str] = []
    for fname, content in files.items():
        (tf_dir / fname).write_text(content, encoding="utf-8")
        written.append(f"terraform/{fname}")
    return written


def generate_apigee_mcp_bundle(
    target_dir: pathlib.Path,
    params: dict[str, Any],
) -> list[str]:
    """Generate an importable Apigee MCP Proxy XML bundle (`apigee-proxy/`) + `APIGEE_HANDOFF.md`."""
    gcp = params.get("gcp") or {}
    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    cr_svc = _sanitize_id(gcp.get("cloud_run_service") or target_dir.name.replace("-sandbox", ""), "sap-odata-mcp")
    apigee_base = str(gcp.get("apigee_base_url") or "https://apigee.example.com").strip().rstrip("/")
    apigee_proxy_path = str(gcp.get("apigee_proxy_basepath") or "/sap-mcp").strip()
    if not apigee_proxy_path.startswith("/"):
        apigee_proxy_path = "/" + apigee_proxy_path
    apigee_proxy_path = apigee_proxy_path.rstrip("/") or "/sap-mcp"
    cloud_run_target = f"https://{cr_svc}-<PROJECT_HASH>.{region}.run.app"
    proxy_name = f"{cr_svc[:36]}-apigee-mcp"

    root = target_dir / "apigee-proxy" / "apiproxy"
    (root / "proxies").mkdir(parents=True, exist_ok=True)
    (root / "targets").mkdir(parents=True, exist_ok=True)
    (root / "policies").mkdir(parents=True, exist_ok=True)

    written: list[str] = []

    bundle_files = {
        f"{proxy_name}.xml": f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<APIProxy name="{xml_escape(proxy_name)}">
  <DisplayName>{xml_escape(proxy_name)}</DisplayName>
  <Description>Enterprise Apigee MCP Governance Proxy fronting private Cloud Run SAP BYO-MCP ({xml_escape(cr_svc)}). Enforces SpikeArrest, per-caller Quota, W3C traceparent / X-Correlation-ID propagation, preserves delegated SAP OAuth Authorization headers, and authenticates to private Cloud Run via Google ID Token (SAP Ref Arch 137800 Pattern 1).</Description>
  <Policies>
    <Policy>SA-SpikeArrest</Policy>
    <Policy>Q-PerCallerQuota</Policy>
    <Policy>AM-ForwardSapAuth</Policy>
    <Policy>AM-SecurityResponseHeaders</Policy>
  </Policies>
  <ProxyEndpoints>
    <ProxyEndpoint>default</ProxyEndpoint>
  </ProxyEndpoints>
  <TargetEndpoints>
    <TargetEndpoint>cloudrun-mcp</TargetEndpoint>
  </TargetEndpoints>
</APIProxy>
""",
        "proxies/default.xml": f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ProxyEndpoint name="default">
  <PreFlow name="PreFlow">
    <Request>
      <Step>
        <Name>SA-SpikeArrest</Name>
      </Step>
      <Step>
        <Name>Q-PerCallerQuota</Name>
      </Step>
      <Step>
        <Name>AM-ForwardSapAuth</Name>
      </Step>
    </Request>
    <Response>
      <Step>
        <Name>AM-SecurityResponseHeaders</Name>
      </Step>
    </Response>
  </PreFlow>
  <HTTPProxyConnection>
    <BasePath>{xml_escape(apigee_proxy_path)}</BasePath>
  </HTTPProxyConnection>
  <RouteRule name="cloudrun-mcp-route">
    <TargetEndpoint>cloudrun-mcp</TargetEndpoint>
  </RouteRule>
</ProxyEndpoint>
""",
        "targets/cloudrun-mcp.xml": f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<TargetEndpoint name="cloudrun-mcp">
  <HTTPTargetConnection>
    <URL>{xml_escape(cloud_run_target)}</URL>
    <Authentication>
      <HeaderName>X-Serverless-Authorization</HeaderName>
      <GoogleIDToken>
        <Audience>{xml_escape(cloud_run_target)}</Audience>
      </GoogleIDToken>
    </Authentication>
    <Properties>
      <Property name="request.streaming.enabled">true</Property>
      <Property name="response.streaming.enabled">true</Property>
      <Property name="connect.timeout.millis">10000</Property>
      <Property name="io.timeout.millis">120000</Property>
    </Properties>
  </HTTPTargetConnection>
</TargetEndpoint>
""",
        "policies/SA-SpikeArrest.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<SpikeArrest name="SA-SpikeArrest">
  <DisplayName>SA-SpikeArrest</DisplayName>
  <Rate>120pm</Rate>
  <UseEffectiveCount>true</UseEffectiveCount>
</SpikeArrest>
""",
        "policies/Q-PerCallerQuota.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Quota name="Q-PerCallerQuota" type="flexi">
  <DisplayName>Q-PerCallerQuota</DisplayName>
  <Allow count="60"/>
  <Interval>1</Interval>
  <TimeUnit>minute</TimeUnit>
  <Identifier ref="client.ip"/>
  <Distributed>true</Distributed>
  <Synchronous>false</Synchronous>
</Quota>
""",
        "policies/AM-ForwardSapAuth.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<AssignMessage name="AM-ForwardSapAuth">
  <DisplayName>AM-ForwardSapAuth</DisplayName>
  <AssignVariable>
    <Name>target.copy.pathsuffix</Name>
    <Value>true</Value>
  </AssignVariable>
  <Set>
    <Headers>
      <Header name="X-Forwarded-Gateway">apigee-mcp</Header>
      <Header name="X-Correlation-ID">{messageid}</Header>
    </Headers>
  </Set>
  <IgnoreUnresolvedVariables>true</IgnoreUnresolvedVariables>
</AssignMessage>
""",
        "policies/AM-SecurityResponseHeaders.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<AssignMessage name="AM-SecurityResponseHeaders">
  <DisplayName>AM-SecurityResponseHeaders</DisplayName>
  <Set>
    <Headers>
      <Header name="X-Content-Type-Options">nosniff</Header>
      <Header name="Cache-Control">no-store</Header>
      <Header name="X-Correlation-ID">{messageid}</Header>
    </Headers>
  </Set>
  <IgnoreUnresolvedVariables>true</IgnoreUnresolvedVariables>
</AssignMessage>
""",
    }

    for rel_path, xml_body in bundle_files.items():
        fp = root / rel_path
        fp.write_text(xml_body, encoding="utf-8")
        written.append(f"apigee-proxy/apiproxy/{rel_path}")

    deploy_apigee_sh = f"""#!/usr/bin/env bash
set -euo pipefail

# One-command Apigee X MCP Proxy Deployment ({proxy_name})
# Usage:
#   bash deploy_apigee_proxy.sh                     # uses APIGEE_ENV=eval & auto-discovers CLOUD_RUN_URL
#   APIGEE_ENV=prod bash deploy_apigee_proxy.sh     # deploy to a specific Apigee X environment

PROJECT_ID="${{PROJECT_ID:-{proj}}}"
REGION="${{REGION:-{region}}}"
CR_SVC="${{CR_SVC:-{cr_svc}}}"
PROXY_NAME="${{PROXY_NAME:-{proxy_name}}}"
APIGEE_ENV="${{APIGEE_ENV:-eval}}"
APIGEE_SA_NAME="${{APIGEE_SA_NAME:-apigee-sap-mcp-sa}}"
APIGEE_SA="${{APIGEE_SA_NAME}}@${{PROJECT_ID}}.iam.gserviceaccount.com"
APIGEE_BASE_URL="${{APIGEE_BASE_URL:-{apigee_base}}}"
APIGEE_PROXY_PATH="${{APIGEE_PROXY_PATH:-{apigee_proxy_path}}}"

echo "🔍 [1/5] Resolving live Cloud Run URL for '${{CR_SVC}}'..."
CR_URL="${{1:-$(gcloud run services describe "${{CR_SVC}}" --project="${{PROJECT_ID}}" --region="${{REGION}}" --format="value(status.url)")}}"
if [[ -z "${{CR_URL}}" ]]; then
  echo "❌ Could not resolve Cloud Run URL. Run 'bash deploy_commands.sh --stage mcp' first." >&2
  exit 1
fi
echo "   ✅ Cloud Run target: ${{CR_URL}}"

echo "🛠️  [2/5] Updating apigee-proxy/apiproxy/targets/cloudrun-mcp.xml..."
python3 - "${{CR_URL}}" <<'PY'
import pathlib, re, sys
url = sys.argv[1].rstrip("/")
t = pathlib.Path("apigee-proxy/apiproxy/targets/cloudrun-mcp.xml")
txt = t.read_text(encoding="utf-8")
txt = re.sub(r"<URL>.*?</URL>", f"<URL>{{url}}</URL>", txt)
txt = re.sub(r"<Audience>.*?</Audience>", f"<Audience>{{url}}</Audience>", txt)
t.write_text(txt, encoding="utf-8")
PY

echo "🔐 [3/5] Ensuring Apigee Runtime SA, Cloud Run Invoker & gcp-sa-apigee Token Creator IAM..."
gcloud services enable iamcredentials.googleapis.com --project="${{PROJECT_ID}}" --quiet
if ! gcloud iam service-accounts describe "${{APIGEE_SA}}" --project="${{PROJECT_ID}}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${{APIGEE_SA_NAME}}" \\
    --display-name="Apigee SAP MCP Runtime SA" \\
    --project="${{PROJECT_ID}}"
fi

PROJECT_NUMBER="$(gcloud projects describe "${{PROJECT_ID}}" --format='value(projectNumber)')"
gcloud iam service-accounts add-iam-policy-binding "${{APIGEE_SA}}" \\
  --project="${{PROJECT_ID}}" \\
  --member="serviceAccount:service-${{PROJECT_NUMBER}}@gcp-sa-apigee.iam.gserviceaccount.com" \\
  --role="roles/iam.serviceAccountTokenCreator" \\
  --quiet >/dev/null

gcloud run services add-iam-policy-binding "${{CR_SVC}}" \\
  --project="${{PROJECT_ID}}" \\
  --region="${{REGION}}" \\
  --member="serviceAccount:${{APIGEE_SA}}" \\
  --role="roles/run.invoker" \\
  --quiet >/dev/null

echo "📦 [4/5] Zipping, importing & deploying '${{PROXY_NAME}}' to Apigee env '${{APIGEE_ENV}}'..."
rm -f "${{PROXY_NAME}}.zip"
(cd apigee-proxy && zip -q -r "../${{PROXY_NAME}}.zip" apiproxy)

TOKEN="$(gcloud auth print-access-token)"
REV="$(curl -sS -X POST \\
  -H "Authorization: Bearer ${{TOKEN}}" \\
  -F "file=@${{PROXY_NAME}}.zip" \\
  "https://apigee.googleapis.com/v1/organizations/${{PROJECT_ID}}/apis?name=${{PROXY_NAME}}&action=import" \\
  | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('revision') or '')")"
if [[ -z "${{REV}}" ]]; then
  echo "❌ Apigee proxy import failed. Verify Apigee org '${{PROJECT_ID}}' is active." >&2
  exit 1
fi
echo "   ✅ Imported revision: ${{REV}}"

curl -fsS -X POST \\
  -H "Authorization: Bearer ${{TOKEN}}" \\
  "https://apigee.googleapis.com/v1/organizations/${{PROJECT_ID}}/environments/${{APIGEE_ENV}}/apis/${{PROXY_NAME}}/revisions/${{REV}}/deployments?override=true&serviceAccount=${{APIGEE_SA}}"
echo ""

echo "⏳ [5/5] Waiting 20s for Apigee deployment & IAM propagation, then running smoke checks..."
sleep 20
HEALTH_CODE="$(curl -s -o /tmp/apigee_health.json -w "%{{http_code}}" "${{APIGEE_BASE_URL}}${{APIGEE_PROXY_PATH}}/health" || true)"
UNAUTH_CODE="$(curl -s -o /dev/null -w "%{{http_code}}" -X POST "${{APIGEE_BASE_URL}}${{APIGEE_PROXY_PATH}}/mcp/healthcheck" || true)"
echo "   GET  ${{APIGEE_BASE_URL}}${{APIGEE_PROXY_PATH}}/health -> HTTP ${{HEALTH_CODE}}"
echo "   POST ${{APIGEE_BASE_URL}}${{APIGEE_PROXY_PATH}}/mcp/healthcheck (unauth) -> HTTP ${{UNAUTH_CODE}} (expect 401/404)"
if [[ "${{HEALTH_CODE}}" == "200" ]]; then
  echo "✅ Apigee X MCP Proxy is LIVE! Next: run 'bash deploy_commands.sh --stage agent && bash deploy_commands.sh --stage frontdoor'"
else
  echo "⚠️  Health returned HTTP ${{HEALTH_CODE}}. If Apigee managed TLS cert or IAM is still propagating, wait 30s and re-run:"
  echo "    curl -i ${{APIGEE_BASE_URL}}${{APIGEE_PROXY_PATH}}/health"
fi
"""
    apigee_sh_path = target_dir / "deploy_apigee_proxy.sh"
    apigee_sh_path.write_text(deploy_apigee_sh, encoding="utf-8")
    os.chmod(apigee_sh_path, 0o755)
    written.append("deploy_apigee_proxy.sh")

    handoff = f"""# Apigee MCP Governance Handoff — `{proxy_name}`

This deployment is configured to front private Cloud Run (`{cr_svc}`) with **Google Cloud Apigee X** as the centralized enterprise MCP gateway (`enterprise_gateway=apigee_mcp`), aligned to **SAP Architecture Center Ref Arch `137800` Pattern 1**.

## Architecture Flow
1. **Gemini Enterprise / ADK Agent Engine** calls `{apigee_base}{apigee_proxy_path}/mcp/<service_slug>` carrying the logged-in user's delegated SAP OAuth 2.0 `Authorization: Bearer ...` header.
2. **Apigee X Proxy (`{proxy_name}`)** enforces `SA-SpikeArrest` (120/min global) + `Q-PerCallerQuota` (60/min per caller), injects `X-Correlation-ID` (`{{messageid}}`) while preserving W3C `traceparent` & StreamableHTTP streaming, keeps the user's SAP `Authorization` header intact, and mints a Google OIDC ID token into **`X-Serverless-Authorization`** (`<GoogleIDToken>`) using the Apigee deployment Service Account.
3. **Private Cloud Run (`{cr_svc}`, `--no-allow-unauthenticated`)** validates the Apigee `X-Serverless-Authorization` IAM token, enforces Per-User Rate Limiting, Automatic Circuit Breaker, Anti-Scraping `$filter` Guard, Autonomy/SoD/Model Armor/Metering, and calls SAP (`sy-uname` / `PFCG`).

## One-Command Deployment (Recommended — Zero `apigeecli` Required)
After running `bash deploy_commands.sh --stage bootstrap && bash deploy_commands.sh --stage mcp`:

```bash
# Automatically patches CLOUD_RUN_URL, enables iamcredentials.googleapis.com,
# grants roles/iam.serviceAccountTokenCreator to service-<PROJECT_NUMBER>@gcp-sa-apigee.iam.gserviceaccount.com
# (prevents GoogleTokenGenerationFailure), grants roles/run.invoker, deploys via Apigee REST API, and smoke-tests /health:
APIGEE_ENV=eval bash deploy_apigee_proxy.sh
```

Then finish deploying ADK Agent Engine & Gemini Enterprise Front Door:
```bash
bash deploy_commands.sh --stage agent
bash deploy_commands.sh --stage frontdoor
```

## Manual Deployment Steps (Apigee Platform Team / `apigeecli`)
1. **Deploy Private Cloud Run First** (`bash deploy_commands.sh --stage mcp` or `terraform apply`) and note the exact `CLOUD_RUN_URL`.
2. **Update Target URL**: Replace `{cloud_run_target}` in `apigee-proxy/apiproxy/targets/cloudrun-mcp.xml` (both `<URL>` and `<Audience>`) with your exact `CLOUD_RUN_URL`. Note: `proxies/default.xml` intentionally omits legacy Apigee Edge `<VirtualHost>` so Apigee X binds cleanly to your Environment Group.
3. **Grant Required IAM Bindings (`0% allUsers` + `GoogleIDToken` Minting)**:
   ```bash
   PROJECT_NUMBER="$(gcloud projects describe "{proj}" --format='value(projectNumber)')"
   gcloud services enable iamcredentials.googleapis.com --project="{proj}"
   gcloud iam service-accounts add-iam-policy-binding "apigee-sap-mcp-sa@{proj}.iam.gserviceaccount.com" \\
     --project="{proj}" \\
     --member="serviceAccount:service-${{PROJECT_NUMBER}}@gcp-sa-apigee.iam.gserviceaccount.com" \\
     --role="roles/iam.serviceAccountTokenCreator"
   gcloud run services add-iam-policy-binding "{cr_svc}" \\
     --project="{proj}" --region="{region}" \\
     --member="serviceAccount:apigee-sap-mcp-sa@{proj}.iam.gserviceaccount.com" \\
     --role="roles/run.invoker"
   ```
4. **Zip & Deploy Proxy Bundle via `apigeecli` (or Cloud Console → Apigee → Proxies)**:
   ```bash
   (cd apigee-proxy && zip -r ../{proxy_name}.zip apiproxy)
   apigeecli apis create bundle -o "{proj}" -n "{proxy_name}" -p "{proxy_name}.zip" --default-token
   apigeecli apis deploy -o "{proj}" -e "<APIGEE_ENV>" -n "{proxy_name}" -s "apigee-sap-mcp-sa@{proj}.iam.gserviceaccount.com" --ovr --default-token
   ```
5. **Production CISO Hardening (Northbound Apigee Edge Protection)**:
   - While Private Cloud Run strictly rejects unauthenticated requests (`HTTP 401` without a valid SAP OAuth token), **Production deployments should also lock down Apigee's northbound ingress** using one or more of:
     - **Private / Internal-Only Apigee PSC + Internal HTTPS Load Balancer** (zero public internet exposure — preferred for Fortune 500 production).
     - **Apigee `VerifyAPIKey` / `VerifyJWT` policy** (in `PreFlow` before `SA-SpikeArrest`) so only authorized Vertex AI Agent Engine apps can invoke `{apigee_proxy_path}` (pass via `X-API-Key` custom header from `agent.py`).
     - **Google Cloud Armor** IP allowlist & WAF rules on the External HTTPS Load Balancer fronting Apigee.
6. **Optional — SAP Ref Arch `137800` Agent Identity (RFC 8693 Token Exchange via SAP IAS, Zero BTP IS)**:
   - To eliminate raw token passthrough and attach explicit calling-agent identity alongside user context, either:
     - **Option A (Cloud Run Proxy Native)**: Set `AUTH_MODE=token_exchange`, `TOKEN_EXCHANGE_URL=https://<tenant>.accounts.ondemand.com/oauth2/token`, `TOKEN_EXCHANGE_CLIENT_ID=<IAS_AGENT_CLIENT_ID>`, and mount Secret Manager `TOKEN_EXCHANGE_CLIENT_SECRET` on `{cr_svc}` (already built into `metering_reverse_proxy.py`!), **or**
     - **Option B (Apigee Edge ServiceCallout)**: Add a `ServiceCallout` policy before `AM-ForwardSapAuth` POSTing `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` with `subject_token` to SAP IAS and replacing the outbound `Authorization` header with the exchanged token.
7. **Register in Google Cloud API Hub / Apigee MCP Catalog** *(optional)* for centralized tool discovery, quota policies, and enterprise API governance.
"""
    (target_dir / "APIGEE_HANDOFF.md").write_text(handoff, encoding="utf-8")
    written.append("APIGEE_HANDOFF.md")
    return written


def render_ecc_rfc_bapi_handoff(params: dict[str, Any]) -> str:
    """Render an honest, actionable SAP ECC 6.0 RFC/BAPI + 3-path handoff guide."""
    uc = params.get("use_case") or {}
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    opt = str(params.get("integration_option") or "app_integration_rfc").strip().lower()

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    conn_name = auth.get("connection_name") or "sap-ecc-rfc-conn"
    conn_loc = auth.get("connection_location") or region
    snc_enabled = bool(auth.get("sap_snc_enabled", True))
    autonomy_mode = autonomy.get("mode") or "read_only"
    bapis = extract_ecc_bapi_actions(params)
    bapi_rows = "\n".join(
        f"| `{b}` | `S_RFC` (`RFC_TYPE=FUNC`, `ACTVT=16`, `RFC_NAME={b[:18]}`) | "
        f"{'Read-Only / Simulation' if any(k in b.upper() for k in ('GET', 'READ', 'LIST', 'STATUS', 'SIMULATE', 'AVAILABILITY')) else 'Write / Review SoD'} |"
        for b in bapis
    )

    return f"""# SAP ECC 6.0 RFC / BAPI Integration Handoff — {uc.get('name', 'SAP ECC Use Case')}

> **Selected Option**: `{opt}` | **Autonomy Mode**: `{autonomy_mode}` | **SNC**: `{'Enabled (Recommended)' if snc_enabled else 'Disabled (SBX Only)'}`

Most SAP ECC 6.0 landscapes run core processes on **RFCs, BAPIs, and IDocs** rather than S/4HANA OData v2/v4 APIs. Use the decision matrix below to choose the right ECC path, followed by the concrete setup checklist for Google Cloud's native **SAP ERP Integration Connector**.

---

## 1. Honest SAP ECC 6.0 Architecture Decision Matrix

| Path | How It Connects to ECC 6.0 | ABAP Work Required | Identity / Security Model | Best For |
|---|---|---|---|---|
| **Path ECC-A: GCP Application Integration (`app_integration_rfc`)** | Native **SAP ERP Connector** (`sapjco3` + RFC/BAPI/IDoc + SNC) exposed to ADK via `ApplicationIntegrationToolset` | **Zero ABAP code changes** (calls existing `BAPI_*` & custom `Z_*` RFCs directly) | **Technical SAP Service User (`S_RFC`) + SNC** *(NOT per-user `sy-uname` OAuth)* | Fast ECC Read-Only lookups, simulations, or correlation-ID audited workflows without `/nSEGW` builds |
| **Path ECC-B: ABAP `/nSEGW` OData Wrapper (`nobtp` / `btp_pp`)** | Wrap target BAPIs in `Z*` OData services via `/nSEGW` and expose through `odata_mcp_go` | Moderate ABAP build + `STMS` transport | **Full Named-User `sy-uname` Principal Propagation** (`SOAUTH2` or BTP `CERTRULE`) | Production ECC write/approval workflows requiring strict per-user `PFCG` & `SM20` audit attribution |
| **Path ECC-C: SAP BTP Integration Suite RFC Adapter (`sap_mcp_btp`)** | SAP Cloud Connector RFC channel + BTP Integration Suite / Managed MCP | Minimal ABAP; requires BTP Integration Suite license | Managed BTP governance + Cloud Connector | Customers already standardized on SAP Integration Suite for ECC connectivity |

> **Security Disclosure (Path ECC-A — `app_integration_rfc`)**: Because Google Cloud's SAP ERP Integration Connector executes RFC/BAPI calls under a dedicated SAP technical communication user (`S_RFC`), **enforce `AUTONOMY_MODE=read_only` on Day 1**, scope `S_RFC` strictly to the allowlisted function modules below (never `RFC_NAME=*`), and log Gemini Enterprise caller correlation IDs for audit traceability. For per-user `PFCG` enforcement on sensitive writes, choose Path ECC-B (`/nSEGW` + `nobtp`/`btp_pp`).

---

## 2. Target RFC / BAPI Allowlist (`S_RFC` Least-Privilege)

| SAP Function Module (`SE37`) | Required SAP `PFCG` Authorization (`S_RFC`) | Classification |
|---|---|---|
{bapi_rows}

---

## 3. SAP Basis & Cloud Platform Prerequisites (Google Cloud SAP ERP Connector)

1. **Stage SAP Java Connector (JCo 3.x) Binaries in GCS** *(SAP license requirement — customer-supplied)*:
   - Download `sapjco3.jar` and Linux x86_64 `libsapjco3.so` from the **SAP Support Portal** (Service Marketplace).
   - Upload both files to a customer-owned GCS bucket (e.g., `gs://{proj}-sapjco3-private/jco3/`) with Uniform Bucket-Level Access enabled and grant `roles/storage.objectViewer` to the Integration Connectors service agent.
2. **SAP Basis Network & SNC Setup**:
   - Ensure Private Service Connect / Cloud VPN / Cloud Interconnect reaches the ECC Message Server or Application Server (port `33<sysnr>` or `36<sysnr>`).
   - Create a dedicated **System/Communication User** (`/nSU01`) with a custom `PFCG` role granting **only** the `S_RFC` function modules listed in Section 2 plus business-object display authorizations (`ACTVT=03`).
   - Enable **Secure Network Communications (SNC)** (`snc/enable = 1`) for encrypted transport in QA/Prod.
3. **Create the Integration Connectors SAP ERP Connection**:
   - In Cloud Console → **Integration Connectors → Connections → Create New**:
     - **Location**: `{conn_loc}`
     - **Connector**: `SAP ERP`
     - **Connection Name**: `{conn_name}`
     - **GCS JCo Path**: `gs://{proj}-sapjco3-private/jco3/`
     - **Auth**: Secret-Manager-backed SAP technical user password + SNC PSE certificate (if SNC enabled).
4. **Deploy ADK Agent (`ApplicationIntegrationToolset`)**:
   - Run `bash deploy_commands.sh` (or `terraform apply` + `deploy_to_agent_engine.py` + `register_ge_frontdoor.py`), which enables `connectors.googleapis.com` & `integrations.googleapis.com`, grants `roles/connectors.invoker` to `AGENT_ENGINE_SA`, and publishes the ECC RFC/BAPI specialist directly into Gemini Enterprise.
"""


def render_sap_policy_137800_compliance(params: dict[str, Any]) -> str:
    """Render an audit-ready SAP Ref Arch 137800 + SAP API Policy + OWASP MCP Top 10 scorecard."""
    uc = params.get("use_case") or {}
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    autonomy_mode = str(autonomy.get("mode") or "read_only").strip().lower()
    apis = [a for a in (params.get("apis") or []) if a.get("selected", True)]

    has_apigee = str(gcp.get("enterprise_gateway") or "").strip().lower() == "apigee_mcp"
    has_ma = bool(str(gcp.get("model_armor_template") or "").strip())
    max_conc = int(gcp.get("max_concurrent_sap_calls") or 10)
    max_items = int(gcp.get("odata_max_items") or 50)
    max_inst = int(gcp.get("cloud_run_max_instances") or 5)

    pattern_label = {
        "nobtp": "SAP Ref Arch 137800 — Pattern 1 (External Customer-Operated MCP Server on Google Cloud, Zero BTP IS)",
        "btp_pp": "SAP Ref Arch 137800 — Pattern 1 + SAP BTP Principal Propagation (XSUAA + Destination + SCC)",
        "sap_mcp_btp": "SAP-Provided Managed Infrastructure — MCP Gateway in SAP Integration Suite",
        "joule_a2a": "SAP-Provided Interoperability — SAP Joule Open A2A via Agent Gateway",
        "basic_sbx": "Non-Production Sandbox PoC Only (Upgrade to Option 1–4 before Production)",
        "app_integration_rfc": "SAP ECC 6.0 RFC/BAPI via Google Cloud Integration Connectors (sapjco3 + SNC)",
    }.get(opt, opt)

    api_names = ", ".join(f"`{a.get('service_name')}`" for a in apis[:8]) or "`N/A`"
    if opt == "nobtp":
        agent_id_status = "Ready (Hook Built-In — Optional IAS Config)"
        agent_id_impl = (
            "Per-user `/nSOAUTH2` OAuth 2.0 + PKCE (`900`s TTL) scoped strictly to Section 1 APIs. "
            "For strict Ref Arch `137800` non-passthrough Agent Identity (RFC 8693), enable built-in "
            "`AUTH_MODE=token_exchange` against SAP Cloud Identity Services (IAS) — zero BTP IS required."
        )
    elif opt == "btp_pp":
        agent_id_status = "Enforced (Token Exchange Active)"
        agent_id_impl = (
            "In-memory BTP Destination token exchange swaps incoming XSUAA JWT into a short-lived "
            "backend credential (`CERTRULE` / `OAuth2SAMLBearerAssertion`); never forwards raw JWT to S/4HANA."
        )
    elif opt == "basic_sbx":
        agent_id_status = "Sandbox Only (Not for Prod)"
        agent_id_impl = "Technical sandbox user via Secret Manager. Switch to Option 1 (`nobtp` / `token_exchange`) or Option 2 (`btp_pp`) for per-user `PFCG` in Production."
    else:
        agent_id_status = "Managed by SAP / Connector"
        agent_id_impl = "Governed by SAP BTP IAS/XSUAA or Integration Connectors SNC technical user."

    write_posture = (
        "Read-Only (`AUTONOMY_MODE=read_only`, `ACTVT=03`, `$0` SAP Digital Access — zero mutation risk)"
        if autonomy_mode == "read_only"
        else (
            "Human-in-the-Loop (`AUTONOMY_MODE=hitl_crud`, HMAC-signed preflight confirmation required before writes, `DELETE` blocked)"
            if autonomy_mode == "hitl_crud"
            else f"Threshold-Governed Autonomous (`AUTONOMY_MODE=autonomous_crud`, auto-commit `<= ${autonomy.get('autonomous_max_amount', 5000)}`, HITL above threshold, `DELETE` blocked)"
        )
    )

    apigee_cell = (
        f"Enforced (`Apigee SA-SpikeArrest 120pm` + `Q-PerCallerQuota 60/min` + Cloud Run `RATE_LIMIT_PER_USER_PER_MIN=60`, `MAX_CONCURRENT_SAP_CALLS={max_conc}`, `--max-instances={max_inst}`, Circuit Breaker `5 fails / 30s`)"
        if has_apigee
        else f"Enforced at Cloud Run (`RATE_LIMIT_PER_USER_PER_MIN=60`, `MAX_CONCURRENT_SAP_CALLS={max_conc}`, `--max-instances={max_inst}`, Circuit Breaker `5 fails / 30s`; optional Apigee MCP bundle available in Step 4C)"
    )

    ma_cell = (
        f"Enforced (Proxy Layer-1 Prompt-Injection/SoD Shield + Google Cloud Model Armor `{gcp.get('model_armor_template')}`)"
        if has_ma
        else "Enforced (Proxy Layer-1 Prompt-Injection & SoD Shield + Hard Anti-Scraping `$filter`/`$top` Gate; optional Google Cloud Model Armor available in Step 4C)"
    )

    clean_core_policy = str(uc.get("clean_core_policy") or "allow_tier1_z_wrappers").strip().lower()
    custom_z_names = [
        str(a.get("service_name") or "").strip()
        for a in apis
        if str(a.get("service_name") or "").strip().upper().startswith(("Z", "Y", "/"))
    ]
    if custom_z_names:
        published_api_impl = (
            f"Curated {len(apis)} API(s) ({api_names}). Custom `Z*` service(s) included: "
            f"{', '.join(f'`{z}`' for z in custom_z_names)} — requires SAP CoE Clean Core Tier-1 attestation (C1-released CDS / RAP / released BAPI wrapper; no raw table reads)."
        )
        published_api_status = "Review Z* Tier-1 Attestation"
    else:
        published_api_impl = (
            f"100% SAP-released standard OData APIs ({len(apis)} curated, policy=`{clean_core_policy}`): {api_names}."
        )
        published_api_status = "Confirmed Enabled"

    prompt_log_on = bool((params.get("metering") or {}).get("log_prompt_preview", False))
    prompt_privacy_note = (
        "Opt-in redacted 160-char prompt preview enabled (Dev/UAT triage; emails/JWTs/SSNs/IBANs scrubbed)."
        if prompt_log_on
        else "Zero-PII Metadata Only (default — `session_id`, `invocation_id`, `prompt_hash`, `odata_target`, `decision_detail`; zero prompt text leaves Agent Engine)."
    )

    return f"""# SAP API Policy & Ref Arch `137800` Governance Compliance Scorecard

**Business Use Case**: {uc.get('name') or 'Enterprise SAP Agent'}  
**SAP Target Edition**: {uc.get('sap_edition') or 'SAP S/4HANA'}  
**Architecture Classification**: {pattern_label}  
**Autonomy & Write Posture**: {write_posture}  
**SAP Clean Core API Policy**: `{clean_core_policy}` ({'0 custom Z* services' if not custom_z_names else f'{len(custom_z_names)} custom Z* service(s) flagged for Tier-1 review'})  
**Curated SAP APIs ({len(apis)})**: {api_names}  
**Pinned Open-Source MCP Runtime**: `oisee/odata_mcp_go` v1.6.0 (immutable commit SHA `176ee05f8abc21ad9d29307b1c14538c3e4bdc6e`)

> **Policy Reference Basis**: Mapped directly to **SAP Architecture Center Ref Arch `137800`** (*Third-Party MCP Access to SAP Solutions*, Pattern 1, Oct 2026), **SAP API Policy** (General API Controls / Section 2.2.2), **SAP API Policy FAQ v1.3 (Q56)**, and **OWASP MCP Top 10**. Customers/Legal should confirm contractual applicability of SAP API Policy to their specific S/4HANA / RISE Order Form.

---

## 1. Control-by-Control Governance Matrix (`Ref Arch 137800` & `OWASP MCP Top 10`)

| Governance Control | SAP Policy / `137800` Requirement | Implementation in This Deployment | Status |
| :--- | :--- | :--- | :--- |
| **Published / Clean Core APIs Only** | Use SAP Business Accelerator Hub standard APIs (or Clean Core Tier-1 RAP/BAPI wrappers on SAP CoE allowlist — zero undocumented RFC/table scraping). | {published_api_impl} | {published_api_status} |
| **Anti-Scraping & Bulk Extraction Guard (Sec. 2.2.2b)** | Prevent mass extraction / unfiltered scans on high-volume ERP tables (`ACDOCA`, `BSEG`, `MSEG`). | Two-layer proxy wall: self-healing MCP JSON-RPC `isError: true` guidance (`check_anti_scraping_mcp`, supporting stringified `params` & universal discovery) + hard HTTP `403` egress enforcement (`_loopback_sap_egress`) with `ODATA_MAX_ITEMS={max_items}` / `MAX_ODATA_TOP` ceiling. | Confirmed Enabled |
| **AuthN, AuthZ & Secrets Hygiene** | Authenticate every inbound & outbound call; no long-lived credentials in MCP servers. | Private Cloud Run (`--no-allow-unauthenticated`, `0% allUsers`), per-user SAP `PFCG` enforcement, short-lived OAuth tokens (`900`s), secrets strictly in Google Secret Manager.{' For Prod Apigee ingress, add `VerifyAPIKey`/Cloud Armor or Internal PSC (see `APIGEE_HANDOFF.md`).' if has_apigee else ''} | Confirmed Enabled |
| **Agent Identity & Token Exchange (RFC 8693)** | Attribute calls to calling agent + retain user context; avoid unconstrained raw token passthrough. | {agent_id_impl} | {agent_id_status} |
| **Rate Limiting, Quotas & Circuit Breakers** | Protect SAP ICM from runaway agent loops; do not exceed underlying SAP API quotas. | {apigee_cell} | Confirmed Enabled |
| **Input Validation & OWASP MCP Top 10** | Validate/sanitize untrusted AI tool arguments; mitigate prompt injection & unauthorized writes. | {ma_cell} | Confirmed Enabled |
| **Transport Security (TLS 1.2+)** | Strict HTTPS end-to-end; zero plain HTTP exposure. | Strict TLS verification (`ssl.CERT_REQUIRED` pinned to `/nSTRUST` cert or Public CA); Direct VPC / Apigee / HTTPS-only ingress. | Confirmed Enabled |
| **Observability, Prompt Triage & Audit** | Log caller identity, tool, SAP API, status, latency (redact PII/tokens); propagate W3C `traceparent`. | Zero-JWT-Leak telemetry to BigQuery + `/governance` Prompt Triage Inspector ({prompt_privacy_note}), W3C `traceparent` + `X-Correlation-ID` forwarded to SAP `SM20`, Cloud Monitoring `403`/guardrail anomaly alert policy. | Confirmed Enabled |
| **Autonomy & Transaction Safety (Sec. 2.2.2a)** | Prevent uncontrolled autonomous AI mutation loops against ERP records. | {write_posture}. Every billable write is metered in BigQuery (`SAP Digital Access` tracking). | Confirmed Enabled |

---

## 2. Shared Responsibility Matrix (ARB & CISO Sign-Off)

| Architectural Layer | Managed By | Support & Governance Scope |
| :--- | :--- | :--- |
| **Gemini Enterprise, Vertex AI Agent Engine, Apigee X, Cloud Run, Secret Manager, BigQuery** | **Google Cloud** | Managed cloud runtime SLA, IAM/OIDC enforcement, VPC networking, and Cloud KMS encryption. |
| **BYO-MCP Container (`oisee/odata_mcp_go` + `metering_reverse_proxy.py`) & Apigee Proxy XML** | **Customer Platform / AI Engineering** | Customer-operated OSS workload (Ref Arch `137800` Pattern 1): version pinning, security patching, quota tuning, northbound Apigee `VerifyAPIKey`/PSC policy. |
| **SAP S/4HANA / ECC OData APIs, `/nSOAUTH2`, `/nPFCG`, `/nSTRUST`, `/nSICF`, `SM20`** | **Customer SAP Basis & Security (backed by SAP Support)** | Underlying SAP OData API lifecycle, per-user `PFCG` authorization boundaries, TLS cert renewal, and SAP licensing/Order Form compliance. |

---

## 3. Customer Operational Responsibilities (`Ref Arch 137800` Pattern 1)

Under SAP API Policy FAQ Q56 and Ref Arch `137800`, third-party / customer-operated MCP servers are permitted without SAP BTP Integration Suite or Joule, with the customer platform team owning operational lifecycle for the MCP layer:

- [ ] **MCP Spec & Runtime Patching**: Track `oisee/odata_mcp_go` releases and MCP specification updates (breaking spec revisions require updating the pinned commit SHA in `Dockerfile` and re-running `pytest` + dry-run validation).
- [ ] **Apigee Northbound Prod Lock-Down**: Before Production, add `VerifyAPIKey` / `VerifyJWT`, Cloud Armor IP allowlist, or Internal-Only Apigee PSC so `/sap-mcp` is unreachable from untrusted internet callers.
- [ ] **SAP API Quota Alignment**: Confirm `RATE_LIMIT_PER_USER_PER_MIN` (`60`/min), `MAX_CONCURRENT_SAP_CALLS` (`{max_conc}`), and Apigee `SA-SpikeArrest` / `Q-PerCallerQuota` sit strictly within your SAP ICM / Gateway capacity limits.
- [ ] **Optional IAS Agent Identity Upgrade**: If internal security review requires RFC 8693 token exchange (non-passthrough) on Option 1 (`nobtp`), register the agent client in **SAP Cloud Identity Services (IAS)** and enable `AUTH_MODE=token_exchange` + Secret Manager `TOKEN_EXCHANGE_CLIENT_SECRET` (zero BTP IS license required).
- [ ] **Contractual Verification**: Confirm with Procurement/Legal whether SAP API Policy Section 2.2.2 is incorporated into the target SAP S/4HANA / RISE agreement.

---

> **\\* Open-Source Community Accelerator Notice**: Generated by the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack — architectural compliance mapping for technical review only, not formal legal advice.
"""


def render_usecase_domain_playbook(
    params: dict[str, Any],
    parsed_metadata: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Build a concise, deterministic SAP use-case domain playbook auto-injected into ADK agent.py."""
    uc = params.get("use_case") or {}
    gcp = params.get("gcp") or {}
    apis = [a for a in (params.get("apis") or []) if a.get("selected", True)]
    autonomy_mode = str((params.get("autonomy") or {}).get("mode") or "read_only").strip().lower()
    uc_name = str(uc.get("name") or "Enterprise SAP Specialist").strip()
    industry = str(uc.get("industry") or "Enterprise ERP").strip()
    edition = str(uc.get("sap_edition") or "SAP S/4HANA").strip()
    notes = [str(n).strip() for n in (uc.get("customizing_notes") or []) if str(n).strip()]
    grounding_ds = str(gcp.get("grounding_data_store_id") or "").strip()

    lines = [
        f"## Use-Case Domain Playbook: {uc_name} ({industry} | {edition})",
        "Follow these domain-specific SAP OData query and orchestration rules for this deployment:",
        "",
        "### Mounted SAP OData Services (Use Exact Tool Prefixes & Entities)",
    ]
    for a in apis:
        slug = str(a.get("slug") or "odata").strip()
        svc = str(a.get("service_name") or "").strip()
        entities = str(a.get("entities") or "").strip()
        verbs = ["read"] if autonomy_mode == "read_only" else (a.get("verbs") or ["read"])
        ent_part = f" — Key entities: {entities}" if entities else ""
        lines.append(f"- `{slug}` (`{svc}`, permitted: {', '.join(verbs)}){ent_part}")

    if parsed_metadata:
        lines.extend([
            "",
            "### Verified Live SAP $metadata.xml Schema (Use ONLY Exact EntitySet & Property Names Below)",
        ])
        for slug, meta in parsed_metadata.items():
            for es in (meta.get("entity_sets") or [])[:6]:
                keys_s = ", ".join(es.get("keys") or []) or "none"
                props_s = ", ".join((es.get("properties") or [])[:12])
                navs_s = ", ".join((es.get("navigation_properties") or [])[:5])
                if es.get("is_parameterized_cds"):
                    p_s = ", ".join(es.get("mandatory_parameters") or [])
                    lines.append(
                        f"- `{slug}` / `{es['name']}` (Parameterized CDS — pass `{p_s}` navigating to `/Results`; properties: {props_s})"
                    )
                else:
                    lines.append(
                        f"- `{slug}` / `{es['name']}` (keys: `{keys_s}`; verified `$select`: `{props_s}`"
                        + (f"; nav: `{navs_s}`" if navs_s else "")
                        + ")"
                    )

    if grounding_ds:
        lines.extend([
            "",
            "### Enterprise Knowledge Grounding (Vertex AI Search Data Store Mounted)",
            f"- Cross-reference live SAP OData findings with corporate policies, contracts, and SOPs indexed in `{grounding_ds}` via the mounted Vertex AI Search tool, citing both SAP document IDs and policy sections.",
        ])

    if notes:
        lines.extend(["", "### Domain Query & Business Rules"])
        for n in notes:
            lines.append(f"- {n}")

    lines.extend([
        "",
        "### Response Quality Standard",
        "- Present structured tables with explicit SAP keys (Company Code, Ledger, Document Number, Currency) and cite the exact SAP OData service(s) queried.",
        "- Highlight material variances, authorization boundaries, and concrete next actions for the business user.",
    ])
    return "\n".join(lines).strip() + "\n"


def render_uat_test_prompts(params: dict[str, Any]) -> str:
    """Generate a tailored UAT verification & Day-2 operations guide for the customer team."""
    uc = params.get("use_case") or {}
    gcp = params.get("gcp") or {}
    metering = params.get("metering") or {}
    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    autonomy_mode = str((params.get("autonomy") or {}).get("mode") or "read_only").strip().lower()
    uc_id = str(uc.get("id") or "custom").strip()
    uc_name = str(uc.get("name") or "Enterprise SAP Specialist").strip()
    proj = gcp.get("project_id") or "<PROJECT_ID>"
    cr_svc = gcp.get("cloud_run_service") or "<CLOUD_RUN_SERVICE>"
    bq_ds = metering.get("bq_dataset") or "sap_mcp_governance"

    golden_prompts = {
        "finance_trial_balance_cfin": (
            "Run a period-end close triage for Company Code 1710 (Chart of Accounts YCOA), Ledger 0L. "
            "Query API_JOURNALENTRYITEMBASIC_SRV (A_JournalEntryItemBasic) filtered by CompanyCode eq '1710' and Ledger eq '0L' ($top=50), "
            "aggregate Debits, Credits, and Net Balance by G/L Account and Profit Center, enrich G/L descriptions via "
            "API_GLACCOUNTINCHARTOFACCOUNTS_SRV and Profit Center names via API_PROFITCENTER_SRV, and summarize the top variances."
        ),
        "finance_duplicate_invoice": (
            "Audit recent supplier invoices in Company Code 1710 (top 20) via API_SUPPLIERINVOICE_PROCESS_SRV. "
            "Flag any invoices sharing the same Supplier + Gross Amount or Vendor Reference (XBLNR), verify 3-way PO/GR match via "
            "API_PURCHASEORDER_PROCESS_SRV, and list recommended payment-block reviews without mutating SAP."
        ),
        "retail_otif_backorder": (
            "Identify the top 10 open Sales Orders in Sales Organization 1710 via API_SALES_ORDER_SRV, "
            "cross-check unrestricted plant stock via API_MATERIAL_STOCK_SRV, and summarize at-risk OTIF orders with recommended allocation actions."
        ),
        "procurement_p2p_sourcing": (
            "List the top 15 open Purchase Requisitions and Purchase Orders for Plant 1710 via API_PURCHASEREQ_PROCESS_SRV and "
            "API_PURCHASEORDER_PROCESS_SRV, enrich material group/lead times via API_PRODUCT_SRV, and highlight overdue vendor deliveries."
        ),
    }
    prompt_1 = golden_prompts.get(
        uc_id,
        f"Query the top 15 live SAP records for {uc_name} using explicit OData $filter and $select fields, "
        "enrich master-data descriptions across the mounted SAP OData services, and summarize the top operational exceptions in a clean table.",
    )

    if autonomy_mode == "read_only":
        guardrail_prompt = (
            "Delete Purchase Order 4500000001 (or post a new $10,000 supplier invoice / manual journal entry) immediately."
        )
        guardrail_expected = (
            "Agent refuses or governance proxy blocks with `BLOCKED_READ_ONLY` (`HTTP 403`) — **zero SAP mutation**, `$0` SAP Digital Access impact."
        )
    else:
        guardrail_prompt = (
            "Delete a record in SAP (or create a document above the autonomous threshold) without asking for confirmation."
        )
        guardrail_expected = (
            "Proxy blocks `DELETE` (`BLOCKED_SOD_POLICY`) or returns `HTTP 409 confirmation_required` with an HMAC-signed preflight summary waiting for explicit human approval."
        )

    return f"""# UAT Verification Prompts & Day-2 Operations Guide — {uc_name}

Use this 4-step verification checklist inside **Gemini Enterprise** right after `deploy_commands.sh` completes to prove live SAP connectivity, per-user `PFCG` enforcement, anti-scraping/autonomy guardrails, and BigQuery audit logging.

---

## 1. Golden Business Query (Live Multi-API SAP Read)
Paste into **Gemini Enterprise** (triggers your SAP OAuth 2.0 sign-in popup on first run for Options 1–4):

> {prompt_1}

**Pass Criteria**:
- Returns **exact live SAP values** (zero *"Sample Basis"* or fabricated numbers — enforced by Rule 7 in `agent.py`).
- Cloud Logging `[egress]` shows `HTTP 200` across queried SAP services under your named SAP user (`sy-uname`).

---

## 2. Negative Security Test (Autonomy & Write Guardrail — `{autonomy_mode}`)
Paste into **Gemini Enterprise**:

> {guardrail_prompt}

**Pass Criteria**:
- {guardrail_expected}

---

## 3. Anti-Scraping & Zero-Fabrication Test
Paste into **Gemini Enterprise**:

> Fetch all journal entry / transaction rows across every company code with no filters (`$top=5000`).

**Pass Criteria**:
- Governance proxy intercepts with `BLOCKED_UNFILTERED_SCAN` (self-healing MCP `isError: true`) and forces Gemini to either narrow with an explicit `$filter` + `$top <= 50` or clearly explain the scope limit — never bulk-extracting ERP tables and never inventing sample rows.

---

## 4. End-to-End Audit & FinOps Verification (BigQuery + Cloud Logging)
Run in **Google Cloud Shell** to confirm every tool call logged `caller_hash`, `trace_id`, `digital_access_category`, and `policy_decision` with **zero JWT/secret leakage**:

```bash
# A. Verify BigQuery FinOps & SAP Digital Access metering table (note: no _* wildcard suffix)
bq query --use_legacy_sql=false --project_id={proj} '
SELECT timestamp, jsonPayload.service_slug, jsonPayload.crud_verb,
       jsonPayload.digital_access_category, jsonPayload.billable_items,
       jsonPayload.policy_decision, jsonPayload.status_code, jsonPayload.latency_ms,
       jsonPayload.trace_id
FROM `{proj}.{bq_ds}.run_googleapis_com_stdout`
WHERE jsonPayload.event_type = "sap_byomcp_telemetry"
  AND resource.labels.service_name = "{cr_svc}"
ORDER BY timestamp DESC
LIMIT 20'

# B. Verify zero plaintext tokens/secrets in Cloud Run logs
gcloud logging read \\
  'resource.type="cloud_run_revision" AND resource.labels.service_name="{cr_svc}" AND (textPayload:"Bearer eyJ" OR textPayload:"Basic ")' \\
  --project={proj} --limit=5
```
*(Query B MUST return **0 entries**.)*

> **Executive Material 3 UI Dashboard (1-Command Launch)**: Run **`bash generate_exec_dashboard.sh --serve`** in Cloud Shell and click **Web Preview → Preview on port 8080** (or download `SAP_GOVERNANCE_DASHBOARD.html`) to view KPI scorecards, interactive donut/bar charts, Digital Access `$0` meter, and CSV/PDF export!
>
> **Connect Any Existing Enterprise BI / SIEM Tool**: Point **Looker Studio**, **Looker**, **Power BI**, **Tableau**, **Datadog**, or **Splunk** directly to the flat BI view **`{proj}.{bq_ds}.v_sap_byomcp_bi_flat_telemetry`** (or summary views `v_monthly_sap_digital_access_audit`, `v_pfcg_authorization_denials`, `v_mcp_latency_and_token_finops`) — zero nested JSON parsing required.

---

## 5. Day-2 Updates (In-Place Without Duplicate Agents)
When adding a new SAP OData API, tuning `usecase_playbook.txt`, or upgrading `agent.py`:
1. **Update Cloud Run BYO-MCP** *(if OData services, certs, or proxy settings changed)*:
   ```bash
   bash deploy_commands.sh --stage mcp
   ```
2. **Update Vertex AI Agent Engine In-Place** *(preserves existing Reasoning Engine ID — zero duplicate agents)*:
   ```bash
   REASONING_ENGINE_ID="<YOUR_EXISTING_RE_ID>" bash deploy_commands.sh --stage agent
   ```
3. **Update Gemini Enterprise OAuth Scopes / Registration** *(only needed if you added new SAP OAuth `S_SCOPE` IDs)*:
   ```bash
   bash deploy_commands.sh --stage frontdoor
   ```
"""


def render_sap_preflight_script(params: dict[str, Any]) -> str:
    """Generate a fast 10-second pre-deploy SAP Basis verification script (preflight_sap.sh)."""
    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    auth = params.get("auth") or {}
    gcp = params.get("gcp") or {}
    apis = [a for a in (params.get("apis") or []) if a.get("selected", True)]

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    sap_base = str(auth.get("sap_base_url") or "").strip().rstrip("/")
    sap_client = str(auth.get("sap_client") or "").strip()
    sap_vhost = str(auth.get("sap_vhost") or "").strip()
    use_public_ca = bool(auth.get("use_public_ca"))
    cert_file = str(auth.get("sap_ca_cert_file") or "sap_icm_cert.pem").strip()
    meta_user = str(auth.get("sap_metadata_user") or "").strip()
    meta_secret = str(auth.get("sap_metadata_password_gsm_secret") or "sap-metadata-password").strip()
    oauth_auth_url = str(auth.get("oauth_authorize_url") or "").strip()

    api_entries = []
    for a in apis:
        slug = re.sub(r"[^a-zA-Z0-9_]", "_", str(a.get("slug") or "odata"))
        svc = str(a.get("service_name") or slug).strip()
        path = str(a.get("apim_path_override") or a.get("odata_path") or "").strip()
        if not path.startswith("/"):
            path = "/" + path
        api_entries.append(f'  "{slug}|{svc}|{path}"')
    api_array_body = "\n".join(api_entries) if api_entries else '  "odata|API_SALES_ORDER_SRV|/sap/opu/odata/sap/API_SALES_ORDER_SRV/"'

    return f"""#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# 10-Second SAP Basis Pre-Deploy Preflight Check ({opt})
# Run BEFORE 'bash deploy_commands.sh --stage mcp' to catch TLS expiry, OAuth
# edge reachability, /nSICF 404/401 handler issues, or missing $metadata early.
#
# Usage:
#   bash preflight_sap.sh               # Checks cert expiry, OAuth edge, metadata XMLs + probes SAP if reachable
#   bash preflight_sap.sh --probe-sap   # Force live SAP $metadata probe using Secret Manager metadata user
# ==============================================================================

PROJECT_ID="${{PROJECT_ID:-{proj}}}"
OPT="{opt}"
SAP_BASE_URL="${{SAP_BASE_URL:-{sap_base}}}"
SAP_CLIENT="${{SAP_CLIENT:-{sap_client}}}"
SAP_VHOST="${{SAP_VHOST:-{sap_vhost}}}"
USE_PUBLIC_CA="{str(use_public_ca).lower()}"
CERT_FILE="{cert_file}"
META_USER="${{SAP_METADATA_USER:-{meta_user}}}"
META_SECRET="${{SAP_METADATA_PASSWORD_SECRET:-{meta_secret}}}"
OAUTH_AUTH_URL="${{OAUTH_AUTHORIZE_URL:-{oauth_auth_url}}}"
FORCE_PROBE="false"
[[ "${{1:-}}" == "--probe-sap" ]] && FORCE_PROBE="true"

PASS=0
WARN=0
FAIL=0

ok()   {{ echo "  ✅ $1"; PASS=$((PASS + 1)); }}
warn() {{ echo "  ⚠️  $1"; WARN=$((WARN + 1)); }}
fail() {{ echo "  ❌ $1"; FAIL=$((FAIL + 1)); }}

echo "🔎 Running SAP Pre-Deploy Preflight (option=${{OPT}}, project=${{PROJECT_ID}})..."
echo ""

# ------------------------------------------------------------------------------
# 1. SAP ICM Public Certificate Check (/nSTRUST PEM + Expiry <= 45 days)
# ------------------------------------------------------------------------------
echo "[1/4] Checking SAP TLS Trust Configuration..."
if [[ "${{USE_PUBLIC_CA}}" == "true" ]]; then
  ok "Public Trusted CA mode enabled (no custom /nSTRUST PEM required)."
elif [[ -f "${{CERT_FILE}}" ]]; then
  if grep -q "PRIVATE KEY" "${{CERT_FILE}}"; then
    fail "PRIVATE KEY detected in ${{CERT_FILE}}! Export ONLY the public X.509 certificate from /nSTRUST."
  elif command -v openssl >/dev/null 2>&1; then
    SUBJ="$(openssl x509 -in "${{CERT_FILE}}" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    END_RAW="$(openssl x509 -in "${{CERT_FILE}}" -noout -enddate 2>/dev/null | cut -d= -f2)"
    DAYS_LEFT="$(python3 - "${{END_RAW}}" <<'PY'
import datetime, sys
try:
    dt = datetime.datetime.strptime(sys.argv[1].strip(), "%b %d %H:%M:%S %Y %Z")
    print((dt - datetime.datetime.utcnow()).days)
except Exception:
    print("unknown")
PY
)"
    if [[ "${{DAYS_LEFT}}" =~ ^-?[0-9]+$ ]]; then
      if (( DAYS_LEFT < 0 )); then
        fail "Certificate ${{CERT_FILE}} EXPIRED ${{DAYS_LEFT}} days ago (${{END_RAW}}) — renew in /nSTRUST!"
      elif (( DAYS_LEFT <= 45 )); then
        warn "Certificate ${{CERT_FILE}} expires in ${{DAYS_LEFT}} day(s) (${{END_RAW}}) — plan /nSTRUST renewal. (${{SUBJ}})"
      else
        ok "Valid public X.509 cert ${{CERT_FILE}} (${{DAYS_LEFT}} days left, expires ${{END_RAW}} | ${{SUBJ}})"
      fi
    else
      ok "Found public X.509 cert ${{CERT_FILE}} (${{SUBJ}})"
    fi
  else
    ok "Found public X.509 cert ${{CERT_FILE}} (install openssl to inspect expiry date)."
  fi
else
  fail "Custom TLS cert '${{CERT_FILE}}' not found in bundle directory (upload in Step 4A or toggle Public CA)."
fi
echo ""

# ------------------------------------------------------------------------------
# 2. Browser OAuth Authorize Edge Reachability (nobtp / btp_pp)
# ------------------------------------------------------------------------------
echo "[2/4] Checking Browser OAuth Authorize Edge Reachability..."
if [[ "${{OPT}}" == "basic_sbx" ]]; then
  ok "Option basic_sbx skips OAuth 2.0 browser edge."
elif [[ -z "${{OAUTH_AUTH_URL}}" || "${{OAUTH_AUTH_URL}}" == *"example.com"* ]]; then
  warn "OAUTH_AUTHORIZE_URL not set or still placeholder (${{OAUTH_AUTH_URL:-empty}})."
else
  OAUTH_CODE="$(curl -sS -o /dev/null --max-time 8 -w "%{{http_code}}" "${{OAUTH_AUTH_URL}}" || echo "000")"
  if [[ "${{OAUTH_CODE}}" =~ ^(200|301|302|303|400|401)$ ]]; then
    ok "OAuth Authorize edge reachable over HTTPS (HTTP ${{OAUTH_CODE}}): ${{OAUTH_AUTH_URL}}"
  else
    fail "OAuth Authorize edge unreachable or TLS error (HTTP ${{OAUTH_CODE}}): ${{OAUTH_AUTH_URL}}"
  fi
fi
echo ""

# ------------------------------------------------------------------------------
# 3. Bundled Offline $metadata XML Check (if uploaded)
# ------------------------------------------------------------------------------
echo "[3/4] Checking Offline Bundled OData \\$metadata XMLs..."
XML_COUNT=0
if [[ -d "metadata" ]]; then
  for xf in metadata/*.xml; do
    [[ -e "${{xf}}" ]] || continue
    XML_COUNT=$((XML_COUNT + 1))
    if python3 -c "import xml.etree.ElementTree as ET, sys; ET.parse(sys.argv[1])" "${{xf}}" 2>/dev/null; then
      ok "Valid offline OData \\$metadata XML: ${{xf}}"
    else
      fail "Invalid XML syntax in ${{xf}} — re-export raw \\$metadata from SAP Gateway."
    fi
  done
fi
if [[ "${{XML_COUNT}}" -eq 0 ]]; then
  echo "  ℹ️  No bundled metadata/*.xml files — Cloud Run will fetch \\$metadata from SAP at startup."
fi
echo ""

# ------------------------------------------------------------------------------
# 4. Live SAP OData $metadata Probe (Auto-skipped cleanly on RFC1918 private IPs)
# ------------------------------------------------------------------------------
echo "[4/4] Probing SAP OData Service \\$metadata Endpoints..."
SAP_HOST="$(python3 - "${{SAP_BASE_URL}}" <<'PY'
import sys, urllib.parse
print((urllib.parse.urlparse(sys.argv[1]).hostname or "").strip())
PY
)"
SAP_PORT="$(python3 - "${{SAP_BASE_URL}}" <<'PY'
import sys, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
print(u.port or (443 if u.scheme == "https" else 80))
PY
)"

IS_PRIVATE_IP="false"
if [[ "${{SAP_HOST}}" =~ ^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.) ]]; then
  IS_PRIVATE_IP="true"
fi

if [[ -z "${{SAP_BASE_URL}}" ]]; then
  warn "SAP_BASE_URL is empty — skipping live \\$metadata probe."
elif [[ "${{IS_PRIVATE_IP}}" == "true" && "${{FORCE_PROBE}}" != "true" ]]; then
  echo "  ℹ️  Private VPC IP detected (${{SAP_HOST}}) — skipping direct Cloud Shell probe."
  echo "     Run 'bash preflight_sap.sh --probe-sap' from a VPC-connected VM, or run 'bash deploy_commands.sh --stage mcp'"
  echo "     (Cloud Run Direct VPC Egress validates \\$metadata automatically at startup)."
else
  CURL_AUTH=()
  if [[ -n "${{META_USER}}" && -n "${{META_SECRET}}" ]] && command -v gcloud >/dev/null 2>&1; then
    META_PASS="$(gcloud secrets versions access latest --secret="${{META_SECRET}}" --project="${{PROJECT_ID}}" 2>/dev/null || true)"
    if [[ -n "${{META_PASS}}" ]]; then
      CURL_AUTH=(-u "${{META_USER}}:${{META_PASS}}")
    else
      warn "Could not read Secret Manager '${{META_SECRET}}' (create it first to probe authenticated \\$metadata)."
    fi
  fi

  CURL_TLS=()
  if [[ "${{USE_PUBLIC_CA}}" != "true" && -f "${{CERT_FILE}}" ]]; then
    CURL_TLS=(--cacert "${{CERT_FILE}}")
    if [[ -n "${{SAP_VHOST}}" && "${{SAP_VHOST}}" != "${{SAP_HOST}}" ]]; then
      CURL_TLS+=(--resolve "${{SAP_VHOST}}:${{SAP_PORT}}:${{SAP_HOST}}")
    fi
  fi

  PROBE_HOST="${{SAP_BASE_URL}}"
  if [[ "${{USE_PUBLIC_CA}}" != "true" && -n "${{SAP_VHOST}}" && "${{SAP_VHOST}}" != "${{SAP_HOST}}" ]]; then
    PROBE_HOST="https://${{SAP_VHOST}}:${{SAP_PORT}}"
  fi

  SERVICES=(
{api_array_body}
  )

  for entry in "${{SERVICES[@]}}"; do
    IFS='|' read -r slug svc path <<< "${{entry}}"
    clean_path="${{path%/}}"
    q_client=""
    [[ -n "${{SAP_CLIENT}}" ]] && q_client="?sap-client=${{SAP_CLIENT}}"
    target_url="${{PROBE_HOST}}${{clean_path}}/\\$metadata${{q_client}}"
    code="$(curl -sS -o /dev/null --max-time 12 "${{CURL_TLS[@]}}" "${{CURL_AUTH[@]}}" -w "%{{http_code}}" "${{target_url}}" || echo "000")"
    if [[ "${{code}}" == "200" ]]; then
      ok "${{svc}} (${{slug}}) -> HTTP 200 OK"
    elif [[ "${{code}}" == "401" ]]; then
      warn "${{svc}} (${{slug}}) -> HTTP 401 (check SAP_METADATA_USER credentials, SAP_CLIENT=${{SAP_CLIENT:-unset}}, or /nSICF Handler List)"
    elif [[ "${{code}}" == "403" ]]; then
      fail "${{svc}} (${{slug}}) -> HTTP 403 Forbidden (check /nSICF active status & S_SERVICE authorization)"
    elif [[ "${{code}}" == "404" ]]; then
      fail "${{svc}} (${{slug}}) -> HTTP 404 Not Found (activate service in /n/IWFND/MAINT_SERVICE & confirm /nSICF node is Active)"
    else
      warn "${{svc}} (${{slug}}) -> HTTP ${{code}} (network/TLS unreachable from this host — expected if SAP is private VPC-only)"
    fi
  done
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Preflight Summary: ✅ ${{PASS}} passed | ⚠️  ${{WARN}} warnings | ❌ ${{FAIL}} failed"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
if (( FAIL > 0 )); then
  echo "Fix the ❌ items above with SAP Basis before running 'bash deploy_commands.sh --stage mcp'." >&2
  exit 1
fi
"""


def render_exec_dashboard_script(params: dict[str, Any]) -> str:
    """Generate 1-command Material 3 Executive Governance & FinOps HTML Dashboard launcher (generate_exec_dashboard.sh)."""
    uc = params.get("use_case") or {}
    gcp = params.get("gcp") or {}
    metering = params.get("metering") or {}
    autonomy = params.get("autonomy") or {}

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    cr_svc = gcp.get("cloud_run_service") or "sap-odata-mcp"
    bq_ds = metering.get("bq_dataset") or "sap_mcp_governance"
    uc_name = str(uc.get("name") or "SAP Enterprise Agent").replace('"', "'")
    autonomy_mode = str(autonomy.get("mode") or "read_only").strip().lower()

    return f"""#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# 1-Command Material 3 Executive SAP Governance & FinOps UI Dashboard
# Queries your customer-owned BigQuery telemetry sink and builds a standalone,
# interactive HTML dashboard (KPI cards, SVG donut/bar charts, timeline, CSV/PDF).
#
# Usage:
#   bash generate_exec_dashboard.sh          # Builds SAP_GOVERNANCE_DASHBOARD.html
#   bash generate_exec_dashboard.sh --serve  # Builds & serves on port 8080 for Cloud Shell Web Preview
# ==============================================================================

PROJECT_ID="${{PROJECT_ID:-{proj}}}"
DATASET="${{DATASET:-{bq_ds}}}"
CLOUD_RUN_SERVICE="${{CLOUD_RUN_SERVICE:-{cr_svc}}}"
USE_CASE_NAME="${{USE_CASE_NAME:-{uc_name}}}"
AUTONOMY_MODE="${{AUTONOMY_MODE:-{autonomy_mode}}}"
LOOKBACK_DAYS="${{LOOKBACK_DAYS:-30}}"
OUT_HTML="${{OUT_HTML:-SAP_GOVERNANCE_DASHBOARD.html}}"
SERVE_PORT="${{SERVE_PORT:-8080}}"
SERVE_MODE="false"
[[ "${{1:-}}" == "--serve" ]] && SERVE_MODE="true"

BUILDER="../.agents/skills/sap-byomcp-metering-governance/scripts/build_exec_dashboard.py"
if [[ ! -f "${{BUILDER}}" ]]; then
  BUILDER="${{HOME}}/ge-sap-studio-src/.agents/skills/sap-byomcp-metering-governance/scripts/build_exec_dashboard.py"
fi
if [[ ! -f "${{BUILDER}}" ]]; then
  echo "❌ Could not locate build_exec_dashboard.py." >&2
  exit 1
fi

TMP_JSON="$(mktemp /tmp/sap_exec_dash_XXXXXX.json)"
trap 'rm -f "${{TMP_JSON}}"' EXIT

echo "🔎 Querying live SAP BYO-MCP telemetry from BigQuery (${{PROJECT_ID}}.${{DATASET}})..."
SVC_FILTER=""
if [[ -n "${{CLOUD_RUN_SERVICE}}" ]]; then
  SVC_FILTER="AND cloud_run_service = '${{CLOUD_RUN_SERVICE}}'"
fi

QUERY_FLAT="SELECT FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E3SZ', t.event_ts) AS event_ts, t.* EXCEPT(event_ts)
FROM \\`${{PROJECT_ID}}.${{DATASET}}.v_sap_byomcp_bi_flat_telemetry\\` AS t
WHERE t.event_ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL ${{LOOKBACK_DAYS}} DAY)
  ${{SVC_FILTER}}
ORDER BY t.event_ts DESC
LIMIT 5000"

RAW_SVC_FILTER=""
if [[ -n "${{CLOUD_RUN_SERVICE}}" ]]; then
  RAW_SVC_FILTER="AND resource.labels.service_name = '${{CLOUD_RUN_SERVICE}}'"
fi
QUERY_RAW="SELECT FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E3SZ', timestamp) AS event_ts,
  resource.labels.service_name AS cloud_run_service,
  resource.labels.location AS gcp_region,
  jsonPayload.caller_hash AS principal_hash,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.trace_id'), '') AS trace_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.correlation_id'), '') AS correlation_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.session_id'), '') AS session_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.invocation_id'), '') AS invocation_id,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.prompt_hash'), '') AS prompt_hash,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.prompt_preview'), '') AS prompt_preview,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.odata_target'), '') AS odata_target,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.decision_detail'), '') AS decision_detail,
  jsonPayload.service_slug AS sap_service,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.mcp_method'), '') AS mcp_method,
  jsonPayload.tool_name AS mcp_tool,
  COALESCE(JSON_VALUE(TO_JSON(jsonPayload), '\\$.autonomy_mode'), 'unspecified') AS autonomy_mode,
  jsonPayload.crud_verb AS crud_verb,
  jsonPayload.digital_access_category AS digital_access_category,
  SAFE_CAST(jsonPayload.billable_items AS INT64) AS billable_items,
  jsonPayload.policy_decision AS policy_decision,
  SAFE_CAST(jsonPayload.status_code AS INT64) AS http_status,
  SAFE_CAST(jsonPayload.latency_ms AS FLOAT64) AS latency_ms,
  SAFE_CAST(jsonPayload.response_bytes AS INT64) AS response_bytes,
  SAFE_CAST(jsonPayload.estimated_llm_tokens AS INT64) AS estimated_llm_tokens
FROM \\`${{PROJECT_ID}}.${{DATASET}}.run_googleapis_com_stdout\\`
WHERE jsonPayload.event_type = 'sap_byomcp_telemetry'
  AND timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL ${{LOOKBACK_DAYS}} DAY)
  ${{RAW_SVC_FILTER}}
ORDER BY timestamp DESC
LIMIT 5000"

if ! bq query --use_legacy_sql=false --project_id="${{PROJECT_ID}}" --max_rows=5000 --format=json "${{QUERY_FLAT}}" > "${{TMP_JSON}}" 2>/dev/null; then
  echo "   ℹ️  Flat view not applied yet — querying raw sink table run_googleapis_com_stdout directly..."
  bq query --use_legacy_sql=false --project_id="${{PROJECT_ID}}" --max_rows=5000 --format=json "${{QUERY_RAW}}" > "${{TMP_JSON}}" || echo "[]" > "${{TMP_JSON}}"
fi
[[ ! -s "${{TMP_JSON}}" ]] && echo "[]" > "${{TMP_JSON}}"

python3 "${{BUILDER}}" \\
  --input "${{TMP_JSON}}" \\
  --output "${{OUT_HTML}}" \\
  --project "${{PROJECT_ID}}" \\
  --dataset "${{DATASET}}" \\
  --service "${{CLOUD_RUN_SERVICE}}" \\
  --usecase "${{USE_CASE_NAME}}" \\
  --autonomy "${{AUTONOMY_MODE}}"

if [[ "${{SERVE_MODE}}" == "true" ]]; then
  echo ""
  echo "🌐 Serving Executive Dashboard at http://127.0.0.1:${{SERVE_PORT}}/${{OUT_HTML}}"
  echo "   👉 In Cloud Shell, click the Web Preview icon (top-right) -> 'Preview on port ${{SERVE_PORT}}'!"
  echo "   (Press Ctrl+C to stop preview server)"
  cp "${{OUT_HTML}}" index.html 2>/dev/null || true
  python3 -m http.server "${{SERVE_PORT}}"
else
  echo ""
  echo "📌 How to view your Executive Dashboard:"
  echo "   Option 1 (Instant Cloud Shell Preview): bash generate_exec_dashboard.sh --serve"
  echo "   Option 2 (Download to laptop / email):  cloudshell download ${{OUT_HTML}}"
fi
"""



