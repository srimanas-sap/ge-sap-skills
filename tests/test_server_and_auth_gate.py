"""Offline tests for Setup Studio auth_gate.py and stateless bundle packaging in server.py."""

from __future__ import annotations

import io
import pathlib
import sys
import tarfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WIZARD_DIR = REPO_ROOT / "setup-wizard"
if str(WIZARD_DIR) not in sys.path:
    sys.path.insert(0, str(WIZARD_DIR))

import auth_gate  # noqa: E402
import server  # noqa: E402


def test_auth_gate_fail_closed_allowlist_and_domains():
    # Empty allowlist must fail closed for all users
    gate_empty = auth_gate.AuthGate(env={"WIZARD_AUTH_MODE": "google_oidc"})
    assert gate_empty.enabled is True
    assert gate_empty.is_email_allowed("anyone@google.com") is False

    # Exact email + domain matching
    gate = auth_gate.AuthGate(
        env={
            "WIZARD_AUTH_MODE": "google_oidc",
            "WIZARD_ALLOWED_EMAILS": "alice@partner.io",
            "WIZARD_ALLOWED_DOMAINS": "@google.com",
            "WIZARD_SESSION_SECRET": "test-session-secret-key",
        }
    )
    assert gate.is_email_allowed("alice@partner.io") is True
    assert gate.is_email_allowed("bob@google.com") is True
    assert gate.is_email_allowed("mallory@evil.com") is False
    assert gate.is_email_allowed("not-an-email") is False


def test_auth_gate_signed_session_cookie_and_tamper_rejection():
    gate = auth_gate.AuthGate(
        env={
            "WIZARD_AUTH_MODE": "google_oidc",
            "WIZARD_ALLOWED_DOMAINS": "google.com",
            "WIZARD_SESSION_SECRET": "deterministic-test-secret",
        }
    )
    cookie_val = gate._sign_token({"sub": "alice@google.com", "exp": 4102444800})
    parsed = gate._verify_token(cookie_val)
    assert parsed is not None
    assert parsed["sub"] == "alice@google.com"

    # Tampered signature must be rejected
    tampered = cookie_val[:-4] + "AAAA"
    assert gate._verify_token(tampered) is None


def test_ephemeral_bundle_contains_terraform_apigee_and_ecc_handoff():
    params = {
        "schema_version": "1.0",
        "use_case": {
            "id": "ecc_otif_check",
            "industry": "Retail",
            "name": "ECC OTIF Check",
            "sap_edition": "SAP ECC 6.0",
            "ecc_equivalent": "BAPI_SALESORDER_GETLIST, BAPI_MATERIAL_AVAILABILITY",
        },
        "apis": [
            {
                "slug": "sales_order",
                "service_name": "API_SALES_ORDER_SRV",
                "odata_path": "/sap/opu/odata/sap/API_SALES_ORDER_SRV/",
                "oauth_scope": "ZAPI_SALES_ORDER_SRV_0001",
                "verbs": ["read"],
                "selected": True,
                "enabled_in_sap": False,
            }
        ],
        "all_apis_enabled": False,
        "autonomy": {"mode": "read_only", "autonomous_max_amount": 5000},
        "integration_option": "nobtp",
        "auth": {"sap_base_url": "https://ecc.corp.internal:44300", "sap_client": "100", "use_public_ca": True},
        "gcp": {
            "project_id": "demo-proj",
            "region": "us-central1",
            "gemini_enterprise_engine_id": "ge-app",
            "cloud_run_service": "ecc-otif-mcp",
            "enterprise_gateway": "apigee_mcp",
            "apigee_base_url": "https://api.corp.com",
        },
        "metering": {"bq_dataset": "sap_mcp_governance"},
    }
    filename, raw_bytes = server.build_ephemeral_bundle_bytes(params)
    assert filename.endswith("-cloudshell-bundle.tar.gz")

    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
        names = set(tf.getnames())

    assert any(n.endswith("/terraform/main.tf") for n in names)
    assert any(n.endswith("/terraform/cloudrun.tf") for n in names)
    assert any(n.endswith("/apigee-proxy/apiproxy/proxies/default.xml") for n in names)
    assert any(n.endswith("/deploy_apigee_proxy.sh") for n in names)
    assert any(n.endswith("/preflight_sap.sh") for n in names)
    assert any(n.endswith("/generate_exec_dashboard.sh") for n in names)
    assert any(n.endswith("/build_exec_dashboard.py") for n in names)
    assert any(n.endswith("/usecase_playbook.txt") for n in names)
    assert any(n.endswith("/UAT_TEST_PROMPTS.md") for n in names)
    assert any(n.endswith("/APIGEE_HANDOFF.md") for n in names)
    assert any(n.endswith("/SAP_POLICY_137800_COMPLIANCE.md") for n in names)
    assert not any(n.endswith("/ECC_RFC_BAPI_HANDOFF.md") for n in names)
    assert any(n.startswith(".agents/skills/") for n in names)
