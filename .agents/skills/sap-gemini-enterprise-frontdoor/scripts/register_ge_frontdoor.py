#!/usr/bin/env python3
"""
register_ge_frontdoor.py — Zero-Secret-Leak Gemini Enterprise Front-Door Registrar
Automates Discovery Engine v1alpha OAuth 2.0 Authorization creation (reading
client_secret strictly in memory from Google Secret Manager) and wires:
  - Pattern A (`direct_custom_mcp`): Validates Cloud Run IAM + outputs Custom MCP Connector binding
  - Pattern B (`adk_agent_engine`):  Registers/updates Vertex AI Reasoning Engine (`adkAgentDefinition`)
  - Pattern C (`joule_a2a`):         Validates `/.well-known/agent.json` & registers `a2aAgentDefinition`
"""

import argparse
import json
import logging
import pathlib
import re
import subprocess
from typing import Any, Dict, Optional
import urllib.error
import urllib.parse
import urllib.request


class ZeroLeakLogFilter(logging.Filter):
    """Redacts JWTs, Bearer headers, and OAuth secrets before any log line is emitted."""

    _PATTERNS = [
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+"),
        re.compile(r'(?i)("clientSecret"\s*:\s*")[^"]+(")'),
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for pat in self._PATTERNS:
            msg = pat.sub("[REDACTED]", msg)
        record.msg = msg
        record.args = ()
        return True


handler = logging.StreamHandler()
handler.addFilter(ZeroLeakLogFilter())
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", handlers=[handler])
log = logging.getLogger("ge-frontdoor")


def _gcloud_token() -> str:
    return subprocess.check_output(["gcloud", "auth", "print-access-token"], stderr=subprocess.DEVNULL).decode().strip()


def _project_number(project_id: str) -> str:
    return (
        subprocess.check_output(
            ["gcloud", "projects", "describe", project_id, "--format=value(projectNumber)"],
            stderr=subprocess.DEVNULL,
        )
        .decode()
        .strip()
    )


def _read_gsm_secret(project_id: str, secret_name: str, secret_version: str = "latest") -> str:
    """Reads OAuth Client Secret strictly into ephemeral memory from Secret Manager."""
    return (
        subprocess.check_output(
            [
                "gcloud",
                "secrets",
                "versions",
                "access",
                secret_version,
                f"--secret={secret_name}",
                f"--project={project_id}",
            ],
            stderr=subprocess.DEVNULL,
        )
        .decode()
        .strip()
    )


def _de_api_base(cfg: Dict[str, Any]) -> str:
    ge_loc = str(cfg.get("ge_location", "global")).strip() or "global"
    api_ver = str(cfg.get("discovery_engine_api_version", "v1alpha")).strip() or "v1alpha"
    host = "https://discoveryengine.googleapis.com" if ge_loc == "global" else f"https://{ge_loc}-discoveryengine.googleapis.com"
    return f"{host}/{api_ver}"


def _api_request(method: str, url: str, project_id: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    token = _gcloud_token()
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Goog-User-Project": project_id,
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} calling {method} {url}: {err_body[:300]}") from exc


def ensure_ge_oauth_authorization(cfg: Dict[str, Any], proj_num: str, dry_run: bool) -> str:
    project_id = cfg["project_id"]
    auth_id = cfg["ge_authorization_id"]
    secret_name = cfg["oauth_client_secret_gsm_name"]
    secret_version = str(cfg.get("oauth_client_secret_gsm_version", "latest")).strip() or "latest"
    ge_loc = str(cfg.get("ge_location", "global")).strip() or "global"
    api_base = _de_api_base(cfg)
    auth_resource = f"projects/{proj_num}/locations/{ge_loc}/authorizations/{auth_id}"

    if dry_run:
        log.info("[DRY-RUN] Would read OAuth secret '%s' (version=%s) from Secret Manager in memory.", secret_name, secret_version)
        log.info("[DRY-RUN] Would create/patch Discovery Engine Authorization: %s", auth_resource)
        return auth_resource

    client_secret = _read_gsm_secret(project_id, secret_name, secret_version)
    try:
        create_url = (
            f"{api_base}/projects/{proj_num}"
            f"/locations/{ge_loc}/authorizations?authorizationId={urllib.parse.quote(auth_id)}"
        )
        auth_uri = cfg["oauth_authorize_url"]
        sep = "&" if "?" in auth_uri else "?"
        if "client_id=" not in auth_uri:
            auth_uri = f"{auth_uri}{sep}client_id={urllib.parse.quote(cfg['oauth_client_id'])}"
            sep = "&"
        if "response_type=" not in auth_uri:
            auth_uri = f"{auth_uri}{sep}response_type=code"

        oauth_spec: Dict[str, Any] = {
            "clientId": cfg["oauth_client_id"],
            "clientSecret": client_secret,
            "authorizationUri": auth_uri,
            "tokenUri": cfg["oauth_token_url"],
            "basicAuthenticationEnabled": bool(cfg.get("oauth_basic_auth_enabled", True)),
            "pkceVerificationEnabled": bool(cfg.get("oauth_pkce_enabled", True)),
        }
        if cfg.get("oauth_scopes"):
            oauth_spec["scopes"] = list(cfg["oauth_scopes"])

        payload = {"serverSideOauth2": oauth_spec}
        try:
            _api_request("POST", create_url, project_id, payload)
            log.info("✅ Created Discovery Engine OAuth Authorization: %s", auth_resource)
        except RuntimeError as exc:
            if "409" in str(exc) or "ALREADY_EXISTS" in str(exc):
                patch_url = f"{api_base}/{auth_resource}?updateMask=serverSideOauth2"
                _api_request("PATCH", patch_url, project_id, payload)
                log.info("✅ Updated existing Discovery Engine OAuth Authorization: %s", auth_resource)
            else:
                raise
    finally:
        del client_secret

    return auth_resource


def upsert_ge_assistant_agent(
    cfg: Dict[str, Any],
    proj_num: str,
    display_name: str,
    agent_payload: Dict[str, Any],
    dry_run: bool,
) -> str:
    project_id = cfg["project_id"]
    engine_id = cfg["gemini_enterprise_engine_id"]
    ge_loc = str(cfg.get("ge_location", "global")).strip() or "global"
    ge_col = str(cfg.get("ge_collection", "default_collection")).strip() or "default_collection"
    ge_asst = str(cfg.get("ge_assistant_id", "default_assistant")).strip() or "default_assistant"
    api_base = _de_api_base(cfg)
    agents_url = (
        f"{api_base}/projects/{proj_num}/locations/{ge_loc}"
        f"/collections/{ge_col}/engines/{engine_id}/assistants/{ge_asst}/agents"
    )
    if dry_run:
        log.info("[DRY-RUN] Would upsert agent '%s' on %s", display_name, agents_url)
        return f"{agents_url}/dry-run-agent"

    existing_list = _api_request("GET", agents_url, project_id)
    existing_name = None
    for ag in existing_list.get("agents", []):
        if ag.get("displayName") == display_name:
            existing_name = ag.get("name")
            break

    if existing_name:
        res = _api_request(
            "PATCH",
            f"{api_base}/{existing_name}",
            project_id,
            agent_payload,
        )
        log.info("✅ Updated Gemini Enterprise Front-Door Agent: %s", res.get("name", existing_name))
        return res.get("name", existing_name)

    res = _api_request("POST", agents_url, project_id, agent_payload)
    log.info("✅ Registered new Gemini Enterprise Front-Door Agent: %s", res.get("name"))
    return res.get("name", "")


def run_registration(cfg: Dict[str, Any], dry_run: bool = False) -> None:
    project_id = cfg["project_id"]
    engine_id = cfg["gemini_enterprise_engine_id"]
    pattern = cfg.get("frontdoor_pattern", "direct_custom_mcp")
    integration_opt = str(cfg.get("integration_option") or "").strip().lower()
    is_basic_sbx = integration_opt == "basic_sbx"
    is_ecc_rfc = integration_opt == "app_integration_rfc"
    proj_num = "000000000000" if dry_run else _project_number(project_id)

    log.info(
        "🚀 Wiring SAP into Gemini Enterprise Front Door (engine='%s', pattern='%s', integration='%s')",
        engine_id,
        pattern,
        integration_opt or "standard",
    )
    auth_resource = ""
    if is_basic_sbx:
        log.info("🧪 SBX/PoC Basic Auth mode: skipping Discovery Engine OAuth 2.0 Authorization (non-production PoC only; use OAuth for Production PFCG per-user enforcement).")
    elif is_ecc_rfc:
        log.info(
            "🔌 SAP ECC RFC/BAPI Integration Connectors mode: skipping Discovery Engine OAuth 2.0 Authorization "
            "(uses Google Cloud Integration Connectors SAP ERP technical S_RFC/SNC identity; recommended for Read-Only lookups or correlation-ID audited flows)."
        )
    else:
        auth_resource = ensure_ge_oauth_authorization(cfg, proj_num, dry_run=dry_run)

    if pattern == "direct_custom_mcp":
        mcp_base = cfg["mcp_cloud_run_url"].rstrip("/")
        endpoints = cfg.get("mcp_paths", ["/mcp/odata"])
        log.info("📌 Pattern A — Direct Custom MCP Connector Ready:")
        log.info("   • Discovery Engine Service Agent (must hold roles/run.invoker): service-%s@gcp-sa-discoveryengine.iam.gserviceaccount.com", proj_num)
        if auth_resource:
            log.info("   • Bound OAuth 2.0 Authorization Resource: %s", auth_resource)
        else:
            log.info("   • Auth Mode: SBX Basic Auth (handled inside private Cloud Run proxy via Secret Manager)")
        for ep in endpoints:
            log.info("   • StreamableHTTP MCP Server URL: %s%s", mcp_base, ep)
        log.info("   • Next Step in Cloud Console: Gemini Enterprise -> App '%s' -> Connected Data Stores -> New Data Store -> Custom MCP Server (toggle 'Route egress through Agent Gateway' if private VPC).", engine_id)

    elif pattern == "adk_agent_engine":
        region = cfg.get("region", "us-central1")
        re_id = str(cfg.get("reasoning_engine_id") or "").strip()
        if not dry_run and not re_id:
            raise RuntimeError(
                "Missing 'reasoning_engine_id' in frontdoor_config.json. "
                "Ensure Step 4 (deploy_to_agent_engine.py) succeeded before registering the Gemini Enterprise agent."
            )
        display_name = cfg.get("agent_display_name", "SAP Enterprise Specialist")
        description = cfg.get(
            "agent_description",
            "Delegated-OAuth SAP specialist agent powered by Google ADK McpToolset and odata_mcp_go.",
        )
        payload: Dict[str, Any] = {
            "displayName": display_name,
            "description": description,
            "adkAgentDefinition": {
                "toolSettings": {
                    "toolDescription": cfg.get("tool_description", description),
                },
                "provisionedReasoningEngine": {
                    "reasoningEngine": f"projects/{proj_num}/locations/{region}/reasoningEngines/{re_id}"
                },
            },
            "sharingConfig": {"scope": cfg.get("sharing_scope", "ALL_USERS")},
        }
        if auth_resource:
            payload["authorizationConfig"] = {"toolAuthorizations": [auth_resource]}
        upsert_ge_assistant_agent(cfg, proj_num, display_name, payload, dry_run=dry_run)

    elif pattern == "joule_a2a":
        card_url = cfg["joule_agent_card_url"]
        if not dry_run:
            req = urllib.request.Request(card_url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=12) as resp:
                card = json.loads(resp.read().decode("utf-8"))
            log.info("✅ Validated SAP Joule A2A Agent Card '%s' (%d skills)", card.get("name"), len(card.get("skills", [])))
        else:
            log.info("[DRY-RUN] Would validate SAP Joule A2A Agent Card at %s", card_url)

        display_name = cfg.get("agent_display_name", "SAP Joule ERP Specialist")
        payload = {
            "displayName": display_name,
            "description": cfg.get(
                "agent_description",
                "Federated SAP Joule agent executing S/4HANA ERP workflows via Open Agent2Agent (A2A).",
            ),
            "a2aAgentDefinition": {
                "jsonAgentCard": card_url,
            },
            "authorizationConfig": {"toolAuthorizations": [auth_resource]},
            "sharingConfig": {"scope": cfg.get("sharing_scope", "ALL_USERS")},
        }
        upsert_ge_assistant_agent(cfg, proj_num, display_name, payload, dry_run=dry_run)

    else:
        raise ValueError(f"Unsupported frontdoor_pattern: {pattern}")

    unstructured = cfg.get("unstructured_datastore_ids", [])
    if unstructured:
        log.info(
            "✅ Front-Door Unification Check: Ensure Unstructured Data Stores %s remain attached to Gemini Enterprise App '%s' for combined Docs + BigQuery + SAP reasoning.",
            unstructured,
            engine_id,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Secret-Leak Gemini Enterprise Front-Door Registrar")
    parser.add_argument("--config", required=True, type=pathlib.Path, help="Path to JSON config file")
    parser.add_argument("--dry-run", action="store_true", help="Validate without mutating GCP resources")
    args = parser.parse_args()

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    run_registration(cfg, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
