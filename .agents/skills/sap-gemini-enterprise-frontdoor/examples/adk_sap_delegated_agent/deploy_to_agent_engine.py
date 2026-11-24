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
    project_id = os.environ["GOOGLE_CLOUD_PROJECT"]
    region = os.environ.get("GOOGLE_CLOUD_REGION", "us-central1")
    staging_bucket = os.environ["STAGING_BUCKET"]  # e.g., gs://my-customer-agent-staging
    service_account = os.environ["AGENT_ENGINE_SA"]  # Must hold roles/run.invoker on Cloud Run MCP
    mcp_url = os.environ["SAP_MCP_SERVER_URL"]
    mcp_audience = os.environ.get("SAP_MCP_CLOUD_RUN_AUDIENCE", mcp_url.split("/mcp/")[0])
    ge_auth_id = os.environ.get("GE_AUTHORIZATION_ID", "sap-enterprise-oauth")
    agent_model = os.environ.get("AGENT_MODEL", "gemini-3-flash-preview")
    agent_model_location = os.environ.get("AGENT_MODEL_LOCATION", "global")
    display_name = os.environ.get("AGENT_DISPLAY_NAME", "SAP Enterprise Specialist")

    creds = _gcloud_creds()
    google.auth.default = lambda *args, **kwargs: (creds, project_id)  # type: ignore[assignment]
    vertexai.init(project=project_id, location=region, staging_bucket=staging_bucket, credentials=creds)

    from agent import root_agent

    cfg_path = pathlib.Path(os.environ.get("FRONTDOOR_CONFIG_PATH", "frontdoor_config.json"))
    existing_re_id = os.environ.get("REASONING_ENGINE_ID", "").strip()
    if not existing_re_id and cfg_path.exists():
        existing_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cand = str(existing_cfg.get("reasoning_engine_id") or "").strip()
        if cand.isdigit():
            existing_re_id = cand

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
        extra_packages=["agent.py"],
        env_vars={
            "SAP_MCP_SERVER_URL": mcp_url,
            "SAP_MCP_CLOUD_RUN_AUDIENCE": mcp_audience,
            "GE_AUTHORIZATION_ID": ge_auth_id,
            "AGENT_MODEL": agent_model,
            "AGENT_MODEL_LOCATION": agent_model_location,
            "GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY": "true",
        },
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

    # Enable Vertex AI Memory Bank on the Reasoning Engine
    try:
        fresh_tok = _gcloud_creds().token
        patch_url = (
            f"https://{region}-aiplatform.googleapis.com/v1beta1/{re_resource}"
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
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["reasoning_engine_id"] = re_id
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        log.info("✅ Updated %s with reasoning_engine_id=%s", cfg_path, re_id)
    else:
        log.info(
            "Next: Put '\"reasoning_engine_id\": \"%s\"' into frontdoor_config.json and run scripts/register_ge_frontdoor.py!",
            re_id,
        )


if __name__ == "__main__":
    main()
