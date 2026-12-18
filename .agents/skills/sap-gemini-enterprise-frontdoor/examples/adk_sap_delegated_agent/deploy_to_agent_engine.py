#!/usr/bin/env python3
"""
examples/adk_sap_delegated_agent/deploy_to_agent_engine.py
Deploys or updates the customer's ADK SAP Specialist (`agent.py`) onto Vertex AI Agent Engine
(`vertexai.agent_engines`), enables Vertex AI Memory Bank, and writes `reasoning_engine_id`
into `frontdoor_config.json` (if present) ready for `scripts/register_ge_frontdoor.py`.
"""

from __future__ import annotations

import json
import logging
import os
import pathlib
import subprocess
import urllib.request

import google.auth
import google.oauth2.credentials
import vertexai
from vertexai import agent_engines

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("deploy-agent-engine")


def _gcloud_creds() -> google.oauth2.credentials.Credentials:
    tok = (
        subprocess.check_output(["gcloud", "auth", "print-access-token"], stderr=subprocess.DEVNULL)
        .decode("utf-8")
        .strip()
    )
    return google.oauth2.credentials.Credentials(token=tok)


def main() -> None:
    cfg_path = pathlib.Path(os.environ.get("FRONTDOOR_CONFIG_PATH", "frontdoor_config.json"))
    file_cfg: dict = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}

    project_id = os.environ.get("GOOGLE_CLOUD_PROJECT") or file_cfg.get("project_id")
    if not project_id:
        raise RuntimeError("Set GOOGLE_CLOUD_PROJECT or configure project_id in frontdoor_config.json")
    region = os.environ.get("GOOGLE_CLOUD_REGION") or file_cfg.get("region", "us-central1")
    staging_bucket = os.environ["STAGING_BUCKET"]  # e.g., gs://my-customer-agent-staging
    service_account = os.environ["AGENT_ENGINE_SA"]  # Must hold roles/run.invoker on Cloud Run MCP

    integration_opt = str(file_cfg.get("integration_option") or os.environ.get("INTEGRATION_OPTION") or "").strip().lower()
    is_ecc_rfc = integration_opt == "app_integration_rfc"
    is_apigee_gw = str(file_cfg.get("enterprise_gateway") or "").strip().lower() == "apigee_mcp"

    default_mcp_urls: list[str] = []
    if not is_ecc_rfc and file_cfg.get("mcp_cloud_run_url") and file_cfg.get("mcp_paths"):
        base_url = file_cfg["mcp_cloud_run_url"].rstrip("/")
        default_mcp_urls = [base_url + p for p in file_cfg["mcp_paths"] if str(p).strip()]
    mcp_urls_raw = (
        ""
        if is_ecc_rfc
        else (
            os.environ.get("SAP_MCP_SERVER_URLS")
            or os.environ.get("SAP_MCP_SERVER_URL")
            or ",".join(default_mcp_urls)
        )
    )
    if not is_ecc_rfc and not mcp_urls_raw:
        raise RuntimeError("Set SAP_MCP_SERVER_URLS (or SAP_MCP_SERVER_URL) or configure mcp_cloud_run_url + mcp_paths in frontdoor_config.json")

    first_url = mcp_urls_raw.split(",")[0].split("=", 1)[-1].strip() if mcp_urls_raw else ""
    mcp_audience = os.environ.get("SAP_MCP_CLOUD_RUN_AUDIENCE", "")
    skip_cr_iam = (
        os.environ.get("SAP_MCP_SKIP_CLOUD_RUN_IAM", "").strip().lower()
        or ("true" if (integration_opt == "sap_mcp_btp" or is_apigee_gw or is_ecc_rfc) else "false")
    )
    ge_auth_id = os.environ.get("GE_AUTHORIZATION_ID") or file_cfg.get("ge_authorization_id", "sap-enterprise-oauth")
    agent_model = os.environ.get("AGENT_MODEL", "gemini-3-flash-preview")
    agent_model_location = os.environ.get("AGENT_MODEL_LOCATION", "global")
    agent_name = os.environ.get("AGENT_NAME", "sap_ecc_rfc_bapi_specialist" if is_ecc_rfc else "sap_enterprise_frontdoor_specialist")
    display_name = os.environ.get("AGENT_DISPLAY_NAME") or file_cfg.get("agent_display_name", "SAP Enterprise Specialist")
    agent_description = os.environ.get("AGENT_DESCRIPTION") or file_cfg.get("agent_description", "")
    autonomy_mode = os.environ.get("AUTONOMY_MODE", "read_only").strip().lower()
    autonomous_max_amount = os.environ.get("AUTONOMOUS_MAX_AMOUNT", "5000").strip()
    log_prompt_preview = "true" if os.environ.get("LOG_PROMPT_PREVIEW", "false").strip().lower() == "true" else "false"
    strict_grounded_only = "true" if os.environ.get("STRICT_GROUNDED_ONLY", "false").strip().lower() == "true" else "false"
    agent_temperature = os.environ.get("AGENT_TEMPERATURE", "").strip()
    grounding_ds = str(os.environ.get("GROUNDING_DATA_STORE_ID") or file_cfg.get("grounding_data_store_id") or "").strip()
    enable_memory_bank = os.environ.get("ENABLE_MEMORY_BANK", "true").strip().lower() != "false"
    vertex_api_version = os.environ.get("VERTEX_API_VERSION", "v1beta1")

    conn_project = os.environ.get("CONNECTION_PROJECT") or file_cfg.get("connection_project") or project_id
    conn_location = os.environ.get("CONNECTION_LOCATION") or file_cfg.get("connection_location") or region
    conn_name = os.environ.get("CONNECTION_NAME") or file_cfg.get("connection_name") or "sap-ecc-rfc-conn"
    ecc_bapi_actions = os.environ.get("SAP_ECC_BAPI_ACTIONS") or ",".join(file_cfg.get("ecc_bapi_actions") or [])

    if is_ecc_rfc:
        os.environ["CONNECTION_PROJECT"] = conn_project
        os.environ["CONNECTION_LOCATION"] = conn_location
        os.environ["CONNECTION_NAME"] = conn_name
        if ecc_bapi_actions:
            os.environ["SAP_ECC_BAPI_ACTIONS"] = ecc_bapi_actions
    else:
        os.environ["SAP_MCP_SERVER_URLS"] = mcp_urls_raw
        os.environ["SAP_MCP_SERVER_URL"] = first_url
        os.environ["SAP_MCP_SKIP_CLOUD_RUN_IAM"] = skip_cr_iam
        if mcp_audience:
            os.environ["SAP_MCP_CLOUD_RUN_AUDIENCE"] = mcp_audience
    os.environ["GE_AUTHORIZATION_ID"] = ge_auth_id
    os.environ["AGENT_MODEL"] = agent_model
    os.environ["AGENT_MODEL_LOCATION"] = agent_model_location
    os.environ["AGENT_NAME"] = agent_name
    os.environ["AUTONOMY_MODE"] = autonomy_mode
    os.environ["AUTONOMOUS_MAX_AMOUNT"] = autonomous_max_amount
    os.environ["LOG_PROMPT_PREVIEW"] = log_prompt_preview
    os.environ["STRICT_GROUNDED_ONLY"] = strict_grounded_only
    if agent_temperature:
        os.environ["AGENT_TEMPERATURE"] = agent_temperature
    if grounding_ds:
        os.environ["GROUNDING_DATA_STORE_ID"] = grounding_ds
    if agent_description:
        os.environ["AGENT_DESCRIPTION"] = agent_description
    playbook_file = pathlib.Path("usecase_playbook.txt")
    domain_playbook = os.environ.get("AGENT_DOMAIN_PLAYBOOK", "").strip()
    if not domain_playbook and playbook_file.is_file():
        domain_playbook = playbook_file.read_text(encoding="utf-8").strip()
        if domain_playbook:
            os.environ["AGENT_DOMAIN_PLAYBOOK"] = domain_playbook
            log.info("Loaded use-case domain playbook from %s (%d chars)", playbook_file, len(domain_playbook))

    creds = _gcloud_creds()
    google.auth.default = lambda *args, **kwargs: (creds, project_id)  # type: ignore[assignment]
    vertexai.init(project=project_id, location=region, staging_bucket=staging_bucket, credentials=creds)

    from agent import root_agent

    existing_re_id = os.environ.get("REASONING_ENGINE_ID", "").strip()
    if not existing_re_id and file_cfg:
        cand = str(file_cfg.get("reasoning_engine_id") or "").strip()
        if cand.isdigit():
            existing_re_id = cand

    runtime_env = {
        "AGENT_MODEL": agent_model,
        "AGENT_MODEL_LOCATION": agent_model_location,
        "AGENT_NAME": agent_name,
        "AUTONOMY_MODE": autonomy_mode,
        "AUTONOMOUS_MAX_AMOUNT": autonomous_max_amount,
        "LOG_PROMPT_PREVIEW": log_prompt_preview,
        "STRICT_GROUNDED_ONLY": strict_grounded_only,
        "GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY": os.environ.get("ENABLE_TELEMETRY", "true"),
    }
    if agent_temperature:
        runtime_env["AGENT_TEMPERATURE"] = agent_temperature
    if is_ecc_rfc:
        runtime_env.update({
            "CONNECTION_PROJECT": conn_project,
            "CONNECTION_LOCATION": conn_location,
            "CONNECTION_NAME": conn_name,
            "SAP_ECC_BAPI_ACTIONS": ecc_bapi_actions,
        })
    else:
        runtime_env.update({
            "SAP_MCP_SERVER_URLS": mcp_urls_raw,
            "SAP_MCP_SERVER_URL": first_url,
            "SAP_MCP_SKIP_CLOUD_RUN_IAM": skip_cr_iam,
            "GE_AUTHORIZATION_ID": ge_auth_id,
        })
        if mcp_audience:
            runtime_env["SAP_MCP_CLOUD_RUN_AUDIENCE"] = mcp_audience
    if agent_description:
        runtime_env["AGENT_DESCRIPTION"] = agent_description
    if os.environ.get("AGENT_SYSTEM_INSTRUCTION"):
        runtime_env["AGENT_SYSTEM_INSTRUCTION"] = os.environ["AGENT_SYSTEM_INSTRUCTION"]
    if domain_playbook:
        runtime_env["AGENT_DOMAIN_PLAYBOOK"] = domain_playbook
    if grounding_ds:
        runtime_env["GROUNDING_DATA_STORE_ID"] = grounding_ds

    extra_pkgs = ["agent.py"]
    if playbook_file.is_file():
        extra_pkgs.append("usecase_playbook.txt")

    common_kwargs = dict(
        display_name=display_name,
        requirements=[
            "google-cloud-aiplatform[adk,agent_engines]>=1.110.0",
            "google-adk>=2.6.0",
            "mcp>=1.20.0",
            "httpx>=0.27.0,<1.0.0",
            "cloudpickle>=3.0.0",
            "pydantic>=2.10.0",
        ],
        extra_packages=extra_pkgs,
        env_vars=runtime_env,
        service_account=service_account,
    )

    remote_app = agent_engines.AdkApp(agent=root_agent, enable_tracing=True)
    if existing_re_id:
        proj_num = (
            subprocess.check_output(
                ["gcloud", "projects", "describe", project_id, "--format=value(projectNumber)"],
                stderr=subprocess.DEVNULL,
            )
            .decode("utf-8")
            .strip()
        )
        target_res = f"projects/{proj_num}/locations/{region}/reasoningEngines/{existing_re_id}"
        log.info("Updating existing Reasoning Engine in place: %s...", target_res)
        deployed = agent_engines.update(
            resource_name=target_res,
            agent_engine=remote_app,
            **common_kwargs,
        )
    else:
        log.info("Deploying '%s' to Vertex AI Agent Engine (%s / %s)...", display_name, project_id, region)
        deployed = agent_engines.create(
            remote_app,
            **common_kwargs,
        )

    re_resource = deployed.resource_name
    re_id = re_resource.split("/")[-1]
    log.info("✅ Ready Reasoning Engine ID: %s (%s)", re_id, re_resource)

    if enable_memory_bank:
        try:
            fresh_tok = _gcloud_creds().token
            patch_url = (
                f"https://{region}-aiplatform.googleapis.com/{vertex_api_version}/{re_resource}"
                f"?updateMask=contextSpec.memoryBankConfig"
            )
            req = urllib.request.Request(
                patch_url,
                data=json.dumps({"contextSpec": {"memoryBankConfig": {}}}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {fresh_tok}",
                    "Content-Type": "application/json",
                    "X-Goog-User-Project": project_id,
                },
                method="PATCH",
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                log.info("✅ Enabled Vertex AI Memory Bank on %s (HTTP %s)", re_id, resp.status)
        except Exception as exc:
            log.warning("Memory Bank patch note (non-fatal): %s", exc)

    if cfg_path.exists():
        file_cfg["reasoning_engine_id"] = re_id
        cfg_path.write_text(json.dumps(file_cfg, indent=2) + "\n", encoding="utf-8")
        log.info("✅ Updated %s with reasoning_engine_id=%s", cfg_path, re_id)
    else:
        log.info(
            "Next: Put '\"reasoning_engine_id\": \"%s\"' into frontdoor_config.json and run scripts/register_ge_frontdoor.py!",
            re_id,
        )


if __name__ == "__main__":
    main()
