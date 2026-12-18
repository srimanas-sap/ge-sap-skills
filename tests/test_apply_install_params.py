"""Offline end-to-end tests for apply_install_params.py & enterprise_generators.py."""

from __future__ import annotations

import json
import pathlib
import sys
import xml.etree.ElementTree as ET

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WIZARD_DIR = REPO_ROOT / "setup-wizard"
if str(WIZARD_DIR) not in sys.path:
    sys.path.insert(0, str(WIZARD_DIR))

import apply_install_params as aip  # noqa: E402


def _base_params(opt: str = "nobtp", **overrides) -> dict:
    params = {
        "schema_version": "1.0",
        "use_case": {
            "id": "retail_otif_backorder",
            "industry": "Retail & Supply Chain",
            "name": "OTIF Backorder & ATP Triage",
            "sap_edition": "SAP ECC 6.0" if opt == "app_integration_rfc" else "SAP S/4HANA",
            "ecc_equivalent": "Wrap BAPI_SALESORDER_GETLIST, BAPI_SALESORDER_SIMULATE, and BAPI_MATERIAL_AVAILABILITY via /nSEGW.",
            "customizing_notes": ["Verify VKORG and WERKS org restrictions."],
        },
        "apis": [
            {
                "slug": "sales_order",
                "service_name": "API_SALES_ORDER_SRV",
                "odata_path": "/sap/opu/odata/sap/API_SALES_ORDER_SRV/",
                "oauth_scope": "ZAPI_SALES_ORDER_SRV_0001",
                "pfcg_objects": "V_VBAK_VKO, V_VBAK_AAT",
                "verbs": ["read", "create"],
                "selected": True,
                "enabled_in_sap": True,
            }
        ],
        "all_apis_enabled": True,
        "autonomy": {
            "mode": "read_only",
            "autonomous_max_amount": 5000,
            "hitl_signing_secret_gsm_name": "",
        },
        "integration_option": opt,
        "auth": {
            "sap_base_url": "https://s4h.corp.internal:44300",
            "sap_client": "100",
            "use_public_ca": True,
            "sap_metadata_user": "SAP_META_RO",
            "sap_metadata_password_gsm_secret": "sap-metadata-password",
            "oauth_client_id": "GE_SAP_OAUTH_CLIENT",
            "oauth_client_secret_gsm_name": "sap-oauth-client-secret",
            "oauth_authorize_url": "https://sap-oauth.corp.com/sap/bc/sec/oauth2/authorize",
            "oauth_token_url": "https://sap-oauth.corp.com/sap/bc/sec/oauth2/token",
            "btp_dest_token_url": "https://sub.authentication.us30.hana.ondemand.com/oauth/token",
            "btp_dest_api_url": "https://destination-configuration.cfapps.us30.hana.ondemand.com",
            "btp_destination_name": "S4HANA_PP",
            "btp_dest_client_id": "sb-dest-cid",
            "btp_dest_client_secret_gsm_name": "sap-btp-dest-secret",
            "btp_mcp_server_urls": "https://sap-mcp.cfapps.us30.hana.ondemand.com/mcp",
            "joule_agent_card_url": "https://joule.btp.corp.com/.well-known/agent.json",
            "connection_name": "sap-ecc-rfc-conn",
            "connection_location": "us-central1",
            "ecc_bapi_actions": "BAPI_SALESORDER_GETLIST,BAPI_MATERIAL_AVAILABILITY",
            "sap_snc_enabled": True,
        },
        "gcp": {
            "project_id": "demo-sap-proj",
            "region": "us-central1",
            "ge_location": "global",
            "gemini_enterprise_engine_id": "ge-sap-app",
            "ge_authorization_id": "sap-oauth-auth",
            "cloud_run_service": "sap-otif-mcp",
            "cloud_run_max_instances": 6,
            "vpc_network": "sap-vpc",
            "agent_display_name": "SAP OTIF Specialist",
            "frontdoor_pattern": "adk_agent_engine",
        },
        "metering": {
            "bq_dataset": "sap_mcp_governance",
            "bq_location": "US",
            "sink_name": "sap-byomcp-telemetry-sink",
        },
    }
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(params.get(k), dict):
            params[k].update(v)
        else:
            params[k] = v
    return params


@pytest.mark.parametrize("opt", ["nobtp", "btp_pp", "sap_mcp_btp", "joule_a2a", "basic_sbx"])
def test_scaffold_and_validate_all_options(tmp_path: pathlib.Path, opt: str):
    target = tmp_path / f"test-{opt}-sandbox"
    params = _base_params(opt)
    res = aip.scaffold_from_params(params, target_dir=target, allow_outside_repo=True)
    val = aip.validate_scaffold(target, params)

    assert val["overall_pass"] is True, json.dumps(val, indent=2)
    assert (target / "install_params.json").is_file()
    assert (target / "SAP_BASIS_HANDOFF.md").is_file()
    assert (target / "CLOUD_PLATFORM_HANDOFF.md").is_file()
    assert (target / "UAT_TEST_PROMPTS.md").is_file()
    assert (target / "deploy_commands.sh").is_file()
    assert (target / "terraform" / "versions.tf").is_file()
    assert (target / "terraform" / "main.tf").is_file()
    assert (target / "terraform" / "variables.tf").is_file()
    assert (target / "terraform" / "outputs.tf").is_file()
    assert not (target / "ECC_RFC_BAPI_HANDOFF.md").exists()

    if opt in aip.BYO_MCP_OPTIONS:
        dockerfile = (target / "Dockerfile").read_text(encoding="utf-8")
        assert "176ee05f8abc21ad9d29307b1c14538c3e4bdc6e" in dockerfile
        assert "--branch main" not in dockerfile
        assert (target / "preflight_sap.sh").is_file()
        assert (target / "terraform" / "cloudrun.tf").is_file()
        assert (target / "terraform" / "monitoring_bq.tf").is_file()
    else:
        assert not (target / "Dockerfile").exists()
        assert not (target / "preflight_sap.sh").exists()

    if opt != "joule_a2a":
        assert (target / "usecase_playbook.txt").is_file()


def test_removed_paths_rejected_or_locked(tmp_path: pathlib.Path):
    # Removed non-137800 Option 6 (app_integration_rfc) must be rejected
    with pytest.raises(ValueError, match="integration_option"):
        aip.scaffold_from_params(_base_params("app_integration_rfc"), target_dir=tmp_path / "bad-opt", allow_outside_repo=True)

    # Legacy direct_custom_mcp Pattern A is cleanly coerced to adk_agent_engine
    fd_cfg = aip.build_frontdoor_config(_base_params("nobtp", gcp={"frontdoor_pattern": "direct_custom_mcp"}))
    assert fd_cfg["frontdoor_pattern"] == "adk_agent_engine"


def test_enterprise_hardening_apigee_model_armor_and_hitl(tmp_path: pathlib.Path):
    target = tmp_path / "enterprise-hardened-sandbox"
    params = _base_params(
        "nobtp",
        autonomy={"mode": "hitl_crud", "autonomous_max_amount": 2500, "hitl_signing_secret_gsm_name": ""},
        gcp={
            "cloud_run_max_instances": 4,
            "model_armor_template": "projects/demo-sap-proj/locations/us-central1/templates/sap-guard",
            "model_armor_scope": "all",
            "model_armor_fail_closed": True,
            "enterprise_gateway": "apigee_mcp",
            "apigee_base_url": "https://api.enterprise.example.com",
            "apigee_proxy_basepath": "/sap-mcp",
        },
    )
    res = aip.scaffold_from_params(params, target_dir=target, allow_outside_repo=True)
    val = aip.validate_scaffold(target, params)
    assert val["overall_pass"] is True, json.dumps(val, indent=2)

    deploy_sh = (target / "deploy_commands.sh").read_text(encoding="utf-8")
    assert "--max-instances=4" in deploy_sh
    assert "MODEL_ARMOR_TEMPLATE=projects/demo-sap-proj/locations/us-central1/templates/sap-guard" in deploy_sh
    assert "MODEL_ARMOR_FAIL_CLOSED=true" in deploy_sh
    assert "roles/modelarmor.user" in deploy_sh
    assert "sap-hitl-hmac-secret" in deploy_sh
    assert 'SAP_MCP_SKIP_CLOUD_RUN_IAM="true"' in deploy_sh

    # Apigee X routing preserved in frontdoor_config.json & valid XML policies generated (incl. Q-PerCallerQuota)
    assert res["frontdoor_config"]["mcp_cloud_run_url"] == "https://api.enterprise.example.com/sap-mcp"
    assert (target / "APIGEE_HANDOFF.md").is_file()
    assert (target / "deploy_apigee_proxy.sh").is_file()
    assert (target / "SAP_POLICY_137800_COMPLIANCE.md").is_file()
    assert (target / "apigee-proxy" / "apiproxy" / "policies" / "Q-PerCallerQuota.xml").is_file()

    # Apigee X proxies/default.xml must omit legacy Apigee Edge <VirtualHost>
    default_proxy_xml = (target / "apigee-proxy" / "apiproxy" / "proxies" / "default.xml").read_text(encoding="utf-8")
    assert "<VirtualHost>" not in default_proxy_xml

    # Auto-generated deploy_apigee_proxy.sh must pass bash -n and bind gcp-sa-apigee Token Creator IAM
    import subprocess
    apigee_sh = (target / "deploy_apigee_proxy.sh").read_text(encoding="utf-8")
    assert "gcp-sa-apigee.iam.gserviceaccount.com" in apigee_sh
    assert "roles/iam.serviceAccountTokenCreator" in apigee_sh
    assert "iamcredentials.googleapis.com" in apigee_sh
    subprocess.run(["bash", "-n", str(target / "deploy_apigee_proxy.sh")], check=True)
    subprocess.run(["bash", "-n", str(target / "preflight_sap.sh")], check=True)

    apigee_handoff = (target / "APIGEE_HANDOFF.md").read_text(encoding="utf-8")
    assert "VerifyAPIKey" in apigee_handoff
    assert "Internal-Only Apigee PSC" in apigee_handoff

    compliance_md = (target / "SAP_POLICY_137800_COMPLIANCE.md").read_text(encoding="utf-8")
    assert "Ref Arch `137800`" in compliance_md
    assert "RFC 8693" in compliance_md
    assert "Q-PerCallerQuota" in compliance_md
    assert "Shared Responsibility Matrix" in compliance_md

    agent_src = (target / "agent.py").read_text(encoding="utf-8")
    assert "EXTENSION POINT" in agent_src
    assert "EXTRA_TOOLS" in agent_src
    assert "STRICT ZERO-FABRICATION" in agent_src
    assert "NEVER fabricate" in agent_src
    assert "_load_domain_playbook" in agent_src

    playbook_txt = (target / "usecase_playbook.txt").read_text(encoding="utf-8")
    assert "API_SALES_ORDER_SRV" in playbook_txt
    assert "VKORG" in playbook_txt

    uat_md = (target / "UAT_TEST_PROMPTS.md").read_text(encoding="utf-8")
    assert "run_googleapis_com_stdout" in uat_md
    assert "REASONING_ENGINE_ID" in uat_md

    xml_files = list((target / "apigee-proxy").rglob("*.xml"))
    assert len(xml_files) >= 7
    for xf in xml_files:
        ET.fromstring(xf.read_text(encoding="utf-8"))

    # Terraform & deploy_commands.sh include Model Armor IAM, Apigee invoker, and 137800 resilience envs
    iam_tf = (target / "terraform" / "iam.tf").read_text(encoding="utf-8")
    cr_tf = (target / "terraform" / "cloudrun.tf").read_text(encoding="utf-8")
    assert "roles/modelarmor.user" in iam_tf
    assert "apigee_invoker" in cr_tf
    assert "HITL_SIGNING_SECRET" in cr_tf
    assert "RATE_LIMIT_PER_USER_PER_MIN" in cr_tf
    assert "CIRCUIT_BREAKER_FAIL_THRESHOLD" in deploy_sh


def test_reject_plaintext_secrets():
    bad_jwt = _base_params("nobtp", auth={"oauth_client_id": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"})
    with pytest.raises(ValueError, match="Plaintext credential"):
        aip.reject_plaintext_secrets(bad_jwt)

    bad_gsm = _base_params("nobtp", auth={"oauth_client_secret_gsm_name": "my secret with spaces!"})
    with pytest.raises(ValueError, match="Google Secret Manager secret name"):
        aip.reject_plaintext_secrets(bad_gsm)

    bad_key = _base_params("nobtp", auth={"sap_vhost": "-----BEGIN PRIVATE KEY-----abc"})
    with pytest.raises(ValueError, match="Plaintext credential"):
        aip.reject_plaintext_secrets(bad_key)


def test_basis_handoff_completeness_across_options():
    # Option 1: Direct SAP NetWeaver OAuth 2.0 (hitl_crud with mixed write & display-only services)
    p_nobtp = _base_params(
        "nobtp",
        autonomy={"mode": "hitl_crud", "autonomous_max_amount": 5000, "hitl_signing_secret_gsm_name": ""},
        apis=[
            {
                "slug": "supplier_invoice",
                "service_name": "API_SUPPLIERINVOICE_PROCESS_SRV",
                "odata_path": "/sap/opu/odata/sap/API_SUPPLIERINVOICE_PROCESS_SRV/",
                "oauth_scope": "ZAPI_SUPPLIERINVOICE_PROCESS_SRV_0001",
                "pfcg_objects": "M_RECH_BUK, M_RECH_WRK",
                "verbs": ["read", "create", "update"],
                "selected": True,
                "enabled_in_sap": True,
            },
            {
                "slug": "fi_items",
                "service_name": "API_OPLACCTGDOCITEMCUBE_SRV",
                "odata_path": "/sap/opu/odata/sap/API_OPLACCTGDOCITEMCUBE_SRV/",
                "oauth_scope": "ZAPI_OPLACCTGDOCITEMCUBE_SRV_0001",
                "pfcg_objects": "F_BKPF_BUK, F_LFA1_BUK",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": True,
            },
        ],
    )
    md_nobtp = aip.render_basis_handoff(p_nobtp)
    for token in (
        "/n/IWFND/MAINT_SERVICE",
        "/nSICF",
        "/IWFND/R_OAUTH_SCOPES",
        "/IWFND/CL_SODATA_HTTP_HANDLER",
        "OA2_SD_SC",
        "/nSAML2",
        "Explicitly DENY `/sap/opu/odata/*`",
        "M_RECH_BUK",
        "F_BKPF_BUK",
        "`ACTVT 01/02/03`",
        "`ACTVT 03`",
        "/nPFCG",
        "`S_SCOPE`",
        "`S_SERVICE`",
        "Minimal Startup `$metadata` Read User",
        "/nSOAUTH2",
        "Grant Type = Authorization Code + PKCE",
        "Non-Secret Outputs SAP Basis Must Return",
    ):
        assert token in md_nobtp, f"Missing expected nobtp Basis token: {token}"

    # Option 2: SAP BTP Principal Propagation (with APIM path override + SU01 email check)
    p_btp = _base_params("btp_pp")
    p_btp["apis"][0]["apim_path_override"] = "/MS_DEMOS_API_SALES_ORDER_SRV/"
    md_btp = aip.render_basis_handoff(p_btp)
    for token in (
        "/MS_DEMOS_API_SALES_ORDER_SRV/",
        "ProxyType = Internet",
        "ProxyType = OnPremise",
        "CERTRULE",
        "E-Mail Address",
        "sap-btp-dest-secret",
    ):
        assert token in md_btp, f"Missing expected btp_pp Basis token: {token}"

    # Option 4: SAP Joule A2A omits OData activation table
    md_joule = aip.render_basis_handoff(_base_params("joule_a2a"))
    assert "SAP Joule Managed Capabilities" in md_joule
    assert "ZAPI_SALES_ORDER_SRV_0001" not in md_joule

    # Option 5: Basic Auth SBX marks OAuth scope N/A
    md_sbx = aip.render_basis_handoff(_base_params("basic_sbx"))
    assert "N/A — SBX Basic Auth" in md_sbx
    assert "ZAPI_SALES_ORDER_SRV_0001" not in md_sbx


def test_trial_balance_cfin_scaffold_and_hints(tmp_path: pathlib.Path):
    target = tmp_path / "finance-trial-balance-cfin-sandbox"
    params = _base_params(
        "nobtp",
        use_case={
            "id": "finance_trial_balance_cfin",
            "industry": "Finance & Record-to-Report (FI-GL / CFIN)",
            "name": "Trial Balance Report & Multi-Ledger Close Triage",
            "sap_edition": "SAP S/4HANA",
            "ecc_equivalent": "Wrap BAPI_GL_GETGLACCPERIODBALANCES via /nSEGW.",
            "customizing_notes": [
                "Always pass P_FromPostingDate + P_ToPostingDate, filter by Ledger + CompanyCode, and specify $select on C_TRIALBALANCE_CDS."
            ],
        },
        apis=[
            {
                "slug": "trial_balance",
                "service_name": "C_TRIALBALANCE_CDS",
                "odata_path": "/sap/opu/odata/sap/C_TRIALBALANCE_CDS/",
                "oauth_scope": "ZC_TRIALBALANCE_CDS_0001",
                "pfcg_objects": "F_BKPF_BUK, F_FAGL_LDR, K_PCA, S_RS_COMP",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": True,
            },
            {
                "slug": "journal_items",
                "service_name": "API_JOURNALENTRYITEMBASIC_SRV",
                "odata_path": "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/",
                "oauth_scope": "ZAPI_JOURNALENTRYITEMBASIC_SRV_0001",
                "pfcg_objects": "F_BKPF_BUK, F_FAGL_LDR",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": True,
            },
        ],
    )
    aip.scaffold_from_params(params, target_dir=target, allow_outside_repo=True)
    val = aip.validate_scaffold(target, params)
    assert val["overall_pass"] is True, json.dumps(val, indent=2)
    hints_text = (target / "hints.json").read_text(encoding="utf-8")
    assert "P_FromPostingDate" in hints_text
    basis_md = (target / "SAP_BASIS_HANDOFF.md").read_text(encoding="utf-8")
    assert "C_TRIALBALANCE_CDS" in basis_md
    assert "S_RS_COMP" in basis_md
    ts_md = (target / "TROUBLESHOOTING.md").read_text(encoding="utf-8")
    assert "/IWFND/CL_SODATA_HTTP_HANDLER" in ts_md
    assert "/IWFND/R_OAUTH_SCOPES" in ts_md
    assert "GoogleTokenGenerationFailure" in ts_md


def test_cloud_monitoring_6tile_cockpit_and_bq_only_mode(tmp_path: pathlib.Path):
    # 1. Verify 6-tile Cloud Monitoring dashboard template & 4 BigQuery BI views
    dash_path = (
        REPO_ROOT / ".agents" / "skills" / "sap-byomcp-metering-governance" / "resources" / "cloud_monitoring_dashboard.json"
    )
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    widgets = dash["gridLayout"]["widgets"]
    assert len(widgets) == 6
    assert any("logsPanel" in w for w in widgets)
    dash_raw = dash_path.read_text(encoding="utf-8")
    for tok in ("sap_byomcp_governance_events", "service_slug", "policy_decision", "digital_access", "ALIGN_PERCENTILE_50"):
        assert tok in dash_raw

    bq_sql = (
        REPO_ROOT / ".agents" / "skills" / "sap-byomcp-metering-governance" / "resources" / "bigquery_metering_schema.sql"
    ).read_text(encoding="utf-8")
    assert "v_sap_byomcp_bi_flat_telemetry" in bq_sql
    assert "v_monthly_sap_digital_access_audit" in bq_sql

    # 2. Verify BigQuery-Sink-Only mode (provision_monitoring_dashboard=False)
    target = tmp_path / "bq-only-sandbox"
    params = _base_params("nobtp", metering={"bq_dataset": "sap_finops", "provision_monitoring_dashboard": False})
    aip.scaffold_from_params(params, target_dir=target, allow_outside_repo=True)

    deploy_sh = (target / "deploy_commands.sh").read_text(encoding="utf-8")
    assert 'PROVISION_MONITORING_DASHBOARD="false"' in deploy_sh

    mon_tf = (target / "terraform" / "monitoring_bq.tf").read_text(encoding="utf-8")
    assert "google_logging_metric" in mon_tf
    assert "var.enable_cloud_monitoring_dashboard" in mon_tf
    tfvars = (target / "terraform" / "terraform.tfvars.example").read_text(encoding="utf-8")
    assert "enable_cloud_monitoring_dashboard = false" in tfvars

    cloud_md = (target / "CLOUD_PLATFORM_HANDOFF.md").read_text(encoding="utf-8")
    assert "v_sap_byomcp_bi_flat_telemetry" in cloud_md
    assert "BigQuery Sink & BI Views Only" in cloud_md

    # 3. Verify Material 3 Executive UI Dashboard generator script & HTML builder (incl. XSS escaping)
    import importlib.util
    import subprocess

    exec_sh = target / "generate_exec_dashboard.sh"
    assert exec_sh.is_file()
    subprocess.run(["bash", "-n", str(exec_sh)], check=True)

    builder_path = (
        REPO_ROOT / ".agents" / "skills" / "sap-byomcp-metering-governance" / "scripts" / "build_exec_dashboard.py"
    )
    spec = importlib.util.spec_from_file_location("build_exec_dashboard", builder_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    sample_rows = [
        {
            "event_ts": "2026-12-17T19:59:12Z",
            "cloud_run_service": "sap-trial-balance-mcp",
            "principal_hash": "principal_93b5a562859c",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            "sap_service": "journal_items",
            "crud_verb": "read",
            "digital_access_category": "FREE_READ",
            "billable_items": 0,
            "policy_decision": "ALLOWED",
            "http_status": 200,
            "latency_ms": 420.5,
            "response_bytes": 4096,
            "estimated_llm_tokens": 1024,
        },
        {
            "event_ts": "2026-12-17T19:59:17Z",
            "sap_service": "journal_items</script><script>alert(1)</script>",
            "policy_decision": "BLOCKED_UNFILTERED_SCAN",
            "digital_access_category": "BLOCKED_READ",
            "http_status": 403,
            "latency_ms": 1.2,
        },
    ]
    rendered_html = mod.build_dashboard_html(
        sample_rows,
        project_id="demo-proj",
        dataset="sap_mcp_governance",
        service_name="sap-trial-balance-mcp",
        use_case_name="Trial Balance Report",
        autonomy_mode="read_only",
    )
    assert "<!DOCTYPE html>" in rendered_html
    assert "SAP AI Governance, Digital Access &amp; FinOps Cockpit" in rendered_html
    assert "principal_93b5a562859c" in rendered_html
    assert "</script><script>alert(1)</script>" not in rendered_html
    assert "\\u003c/script\\u003e" in rendered_html
    assert "triage-backdrop" in rendered_html
    assert 'data-audit-view="turns"' in rendered_html


def test_prompt_preview_opt_in_default_off_and_enabled(tmp_path: pathlib.Path):
    # Default OFF (Zero-PII prod posture)
    t_off = tmp_path / "prompt-off-sandbox"
    aip.scaffold_from_params(_base_params("nobtp"), target_dir=t_off, allow_outside_repo=True)
    deploy_off = (t_off / "deploy_commands.sh").read_text(encoding="utf-8")
    tf_off = (t_off / "terraform" / "cloudrun.tf").read_text(encoding="utf-8")
    assert "ALLOW_PROMPT_PREVIEW_LOGGING=false" in deploy_off
    assert 'LOG_PROMPT_PREVIEW="false"' in deploy_off
    assert '"ALLOW_PROMPT_PREVIEW_LOGGING"' in tf_off
    assert 'value = "false"' in tf_off

    # Explicit opt-in ON (Dev/UAT triage)
    t_on = tmp_path / "prompt-on-sandbox"
    aip.scaffold_from_params(
        _base_params("nobtp", metering={"bq_dataset": "sap_mcp_governance", "log_prompt_preview": True}),
        target_dir=t_on,
        allow_outside_repo=True,
    )
    deploy_on = (t_on / "deploy_commands.sh").read_text(encoding="utf-8")
    tf_on = (t_on / "terraform" / "cloudrun.tf").read_text(encoding="utf-8")
    assert "ALLOW_PROMPT_PREVIEW_LOGGING=true" in deploy_on
    assert 'LOG_PROMPT_PREVIEW="true"' in deploy_on
    assert 'value = "true"' in tf_on


def test_metadata_xml_auto_parser_xxe_guard_and_playbook_injection(tmp_path: pathlib.Path):
    # 1. XXE DOCTYPE/ENTITY must be rejected fail-closed
    try:
        aip.parse_sap_odata_metadata_xml('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><edmx:Edmx/>')
        raise AssertionError("Expected XXE payload to be rejected")
    except ValueError as exc:
        assert "XXE" in str(exc) or "DOCTYPE" in str(exc)

    # 2. Realistic S/4HANA OData v2 $metadata XML with both parameterized CDS & regular EntitySet
    sample_xml = """<?xml version="1.0" encoding="utf-8"?>
    <edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx" xmlns:sap="http://www.sap.com/Protocols/SAPData">
      <edmx:DataServices>
        <Schema Namespace="C_TRIALBALANCE_CDS" xmlns="http://schemas.microsoft.com/ado/2008/09/edm">
          <EntityType Name="C_TRIALBALANCEParameters" sap:semantics="parameters">
            <Key><PropertyRef Name="P_FromPostingDate"/><PropertyRef Name="P_ToPostingDate"/></Key>
            <Property Name="P_FromPostingDate" Type="Edm.DateTime"/>
            <Property Name="P_ToPostingDate" Type="Edm.DateTime"/>
            <NavigationProperty Name="Results" Relationship="C_TRIALBALANCE_CDS.assoc" FromRole="From" ToRole="To"/>
          </EntityType>
          <EntityType Name="C_TRIALBALANCEResult">
            <Key><PropertyRef Name="CompanyCode"/><PropertyRef Name="Ledger"/><PropertyRef Name="GLAccount"/></Key>
            <Property Name="CompanyCode" Type="Edm.String"/>
            <Property Name="Ledger" Type="Edm.String"/>
            <Property Name="GLAccount" Type="Edm.String"/>
            <Property Name="EndingBalanceAmtInCoCodeCrcy" Type="Edm.Decimal"/>
          </EntityType>
          <EntityContainer Name="C_TRIALBALANCE_CDS_Entities">
            <EntitySet Name="C_TRIALBALANCE" EntityType="C_TRIALBALANCE_CDS.C_TRIALBALANCEParameters"/>
            <EntitySet Name="C_TRIALBALANCEResults" EntityType="C_TRIALBALANCE_CDS.C_TRIALBALANCEResult"/>
          </EntityContainer>
        </Schema>
      </edmx:DataServices>
    </edmx:Edmx>"""

    target = tmp_path / "meta-parse-sandbox"
    res = aip.scaffold_from_params(
        _base_params("nobtp"),
        target_dir=target,
        allow_outside_repo=True,
        metadata_xml_overrides={"trial_balance": sample_xml},
    )
    assert res["metadata_parsed_summary"]["trial_balance"]["entity_set_count"] == 2
    hints_txt = (target / "hints.json").read_text(encoding="utf-8")
    playbook_txt = (target / "usecase_playbook.txt").read_text(encoding="utf-8")
    assert "P_FromPostingDate" in hints_txt
    assert "EndingBalanceAmtInCoCodeCrcy" in hints_txt
    assert "Verified Live SAP $metadata.xml Schema" in playbook_txt
    assert "EndingBalanceAmtInCoCodeCrcy" in playbook_txt


def test_clean_core_strict_public_cloud_grounding_and_alert_policy(tmp_path: pathlib.Path):
    # 1. Strict Clean Core blocks custom Z* service during validation
    z_params = _base_params(
        "nobtp",
        use_case={
            "id": "z_test",
            "industry": "Finance",
            "name": "Z Test",
            "sap_edition": "SAP S/4HANA",
            "clean_core_policy": "strict_standard_only",
        },
        apis=[
            {
                "slug": "custom_z",
                "service_name": "ZAPI_CUSTOM_LEDGER_SRV",
                "odata_path": "/sap/opu/odata/sap/ZAPI_CUSTOM_LEDGER_SRV/",
                "oauth_scope": "ZAPI_CUSTOM_LEDGER_SRV_0001",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": True,
            }
        ],
    )
    t_z = tmp_path / "strict-z-sandbox"
    aip.scaffold_from_params(z_params, target_dir=t_z, allow_outside_repo=True)
    val_z = aip.validate_scaffold(t_z, z_params)
    assert val_z["overall_pass"] is False
    assert any("Clean Core" in c["name"] and not c["passed"] for c in val_z["checks"])
    comp_z = (t_z / "SAP_POLICY_137800_COMPLIANCE.md").read_text(encoding="utf-8")
    assert "Review Z* Tier-1 Attestation" in comp_z

    # 2. S/4HANA (Private/On-Prem) + Grounding Data Store + Alert Policy + Live Governance UI cleanup
    ds_id = "projects/demo-proj/locations/global/collections/default_collection/dataStores/corp-policies"
    pce_params = _base_params(
        "btp_pp",
        use_case={
            "id": "pce_close",
            "industry": "Finance",
            "name": "Private Cloud Close",
            "sap_edition": "SAP S/4HANA",
            "clean_core_policy": "strict_standard_only",
        },
        apis=[
            {
                "slug": "journal_items",
                "service_name": "API_JOURNALENTRYITEMBASIC_SRV",
                "odata_path": "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/",
                "oauth_scope": "ZAPI_JOURNALENTRYITEMBASIC_SRV_0001",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": True,
            }
        ],
        gcp={
            "project_id": "demo-proj",
            "region": "us-central1",
            "ge_location": "global",
            "gemini_enterprise_engine_id": "ge-demo",
            "cloud_run_service": "sap-pce-mcp",
            "grounding_data_store_id": ds_id,
        },
    )
    t_pce = tmp_path / "pce-cloud-sandbox"
    aip.scaffold_from_params(pce_params, target_dir=t_pce, allow_outside_repo=True)
    val_pce = aip.validate_scaffold(t_pce, pce_params)
    assert val_pce["overall_pass"] is True, json.dumps(val_pce, indent=2)

    deploy_pce = (t_pce / "deploy_commands.sh").read_text(encoding="utf-8")
    assert f'GROUNDING_DATA_STORE_ID="{ds_id}"' in deploy_pce
    assert "roles/discoveryengine.viewer" in deploy_pce

    iam_tf = (t_pce / "terraform" / "iam.tf").read_text(encoding="utf-8")
    assert "roles/discoveryengine.viewer" in iam_tf
    mon_tf = (t_pce / "terraform" / "monitoring_bq.tf").read_text(encoding="utf-8")
    assert "google_monitoring_alert_policy" in mon_tf
    assert "sap_byomcp_guardrail_anomaly" in mon_tf

    # 3. Option 4 Joule A2A Basis Handoff recommends SAP Agent Gateway & official SAP-samples cookbook for Public Cloud
    t_joule = tmp_path / "joule-a2a-handoff"
    aip.scaffold_from_params(_base_params("joule_a2a"), target_dir=t_joule, allow_outside_repo=True)
    basis_joule = (t_joule / "SAP_BASIS_HANDOFF.md").read_text(encoding="utf-8")
    assert "SAP-samples/agent-interoperability" in basis_joule
    assert "S/4HANA Cloud Public Edition" in basis_joule

    # 4. Decluttered live /governance header hides Upload BQ JSON & shows FinOps Est. Spend
    import importlib.util

    builder_path = (
        REPO_ROOT / ".agents" / "skills" / "sap-byomcp-metering-governance" / "scripts" / "build_exec_dashboard.py"
    )
    spec = importlib.util.spec_from_file_location("build_exec_dashboard_live_chk", builder_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    live_html = mod.build_dashboard_html([], project_id="demo-proj", live_api_url="/api/governance/telemetry", live_bq_enabled=True)
    assert 'id="lbl-upload-json" style="display:none"' in live_html
    assert "FinOps Context &amp; Est. Spend" in live_html


def test_oauth_scope_char40_guardrail_and_basis_quick_runbook(tmp_path: pathlib.Path):
    # 1. Invalid >40-char scope on nobtp fails SAP OAuth Scope CHAR 40 Guardrail
    t_bad = tmp_path / "bad-scope-char40"
    p_bad = _base_params(
        "nobtp",
        apis=[
            {
                "slug": "gl",
                "service_name": "API_GLACCOUNTINCHARTOFACCOUNTS_SRV",
                "odata_path": "/sap/opu/odata/sap/API_GLACCOUNTINCHARTOFACCOUNTS_SRV/",
                "oauth_scope": "ZAPI_GLACCOUNTINCHARTOFACCOUNTS_SRV_EXTRA_0001",  # 46 chars > 40
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": False,
            }
        ],
    )
    aip.scaffold_from_params(p_bad, target_dir=t_bad, allow_outside_repo=True)
    val_bad = aip.validate_scaffold(t_bad, p_bad)
    assert val_bad["overall_pass"] is False
    sc_chk = next(c for c in val_bad["checks"] if "CHAR 40" in c["name"])
    assert sc_chk["passed"] is False
    assert "46 chars" in sc_chk["detail"]

    # 2. Scope containing spaces also fails validation
    t_space = tmp_path / "bad-scope-space"
    p_space = _base_params("nobtp")
    p_space["apis"][0]["oauth_scope"] = "ZAPI SALES ORDER_0001"
    aip.scaffold_from_params(p_space, target_dir=t_space, allow_outside_repo=True)
    val_space = aip.validate_scaffold(t_space, p_space)
    assert val_space["overall_pass"] is False
    sc_chk2 = next(c for c in val_space["checks"] if "CHAR 40" in c["name"])
    assert sc_chk2["passed"] is False
    assert "invalid characters/spaces" in sc_chk2["detail"]

    # 3. Basis Handoff promotes >15-char /nSICF handler check + Basis Admin Quick-Start Runbook + Reply Table
    basis_md = (t_bad / "SAP_BASIS_HANDOFF.md").read_text(encoding="utf-8")
    assert "## 0. SAP Basis Admin Quick-Start Runbook (Execution Order)" in basis_md
    assert "REQUIRED Handler Fix for `>15-char` Services" in basis_md
    assert "`API_GLACCOUNTINCHARTOFACCOUNTS_SRV`" in basis_md
    assert "⚠️ >15 chars: switch `/nSICF` Handler" in basis_md
    assert "| Field Needed by Cloud / AI Team | Expected Format / Notes | Basis Confirmed Value |" in basis_md
