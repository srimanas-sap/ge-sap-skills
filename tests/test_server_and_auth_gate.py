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
    assert gate_empty.is_email_allowed("anyone@example.com") is False

    # Exact email + domain matching
    gate = auth_gate.AuthGate(
        env={
            "WIZARD_AUTH_MODE": "google_oidc",
            "WIZARD_ALLOWED_EMAILS": "alice@partner.io",
            "WIZARD_ALLOWED_DOMAINS": "@example.com",
            "WIZARD_SESSION_SECRET": "test-session-secret-key",
        }
    )
    assert gate.is_email_allowed("alice@partner.io") is True
    assert gate.is_email_allowed("bob@example.com") is True
    assert gate.is_email_allowed("mallory@evil.com") is False
    assert gate.is_email_allowed("not-an-email") is False


def test_auth_gate_signed_session_cookie_and_tamper_rejection():
    gate = auth_gate.AuthGate(
        env={
            "WIZARD_AUTH_MODE": "google_oidc",
            "WIZARD_ALLOWED_DOMAINS": "example.com",
            "WIZARD_SESSION_SECRET": "deterministic-test-secret",
        }
    )
    cookie_val = gate._sign_token({"sub": "alice@example.com", "exp": 4102444800})
    parsed = gate._verify_token(cookie_val)
    assert parsed is not None
    assert parsed["sub"] == "alice@example.com"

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


def test_governance_dashboard_nonce_and_epoch_normalization():
    dash = server._load_exec_dashboard_module()
    norm = dash._normalize_row(
        {
            "event_ts": "1.766012345E9",
            "cloud_run_service": "sap-trial-balance-mcp",
            "sap_service": "journal_items",
            "policy_decision": "ALLOWED",
            "http_status": "200",
            "latency_ms": "245.5",
            "estimated_llm_tokens": "1200",
        }
    )
    assert norm["event_ts"].endswith("Z") and "T" in norm["event_ts"]
    assert norm["http_status"] == 200
    assert norm["estimated_llm_tokens"] == 1200

    html_out = dash.build_dashboard_html(
        [norm],
        project_id="demo-proj",
        dataset="sap_mcp_governance",
        live_api_url="/api/governance/telemetry",
        studio_back_url="/",
        live_bq_enabled=True,
        script_nonce="testNonce123",
    )
    assert '<script nonce="testNonce123">' in html_out
    assert 'href="/"' in html_out
    assert 'id="btn-refresh-live"' in html_out
    assert "onclick=" not in html_out.lower()
    assert "onchange=" not in html_out.lower()


def test_query_governance_bigquery_unconfigured_validation_and_mocked_rest(monkeypatch):
    import json
    import urllib.request

    # 1. Default 0-IAM mode: unconfigured returns live_bq_enabled=False without network calls
    monkeypatch.delenv("GOVERNANCE_BQ_PROJECT", raising=False)
    res_off = server.query_governance_bigquery(nocache=True)
    assert res_off["ok"] is True
    assert res_off["live_bq_enabled"] is False
    assert res_off["rows"] == []

    # 2. Reject invalid / SQL-injection identifiers fail-closed
    monkeypatch.setenv("GOVERNANCE_BQ_PROJECT", "bad;DROP TABLE")
    res_bad_proj = server.query_governance_bigquery(nocache=True)
    assert res_bad_proj["ok"] is False
    assert "Invalid GOVERNANCE_BQ_PROJECT" in res_bad_proj["error"]

    monkeypatch.setenv("GOVERNANCE_BQ_PROJECT", "demo-sap-proj")
    monkeypatch.setenv("GOVERNANCE_BQ_DATASET", "sap_mcp;DROP")
    res_bad_ds = server.query_governance_bigquery(nocache=True)
    assert res_bad_ds["ok"] is False
    assert "Invalid GOVERNANCE_BQ_DATASET" in res_bad_ds["error"]

    # 3. Mocked BigQuery REST API v2 response parses cleanly & uses parameterized SQL + maxBytesBilled
    monkeypatch.setenv("GOVERNANCE_BQ_DATASET", "sap_mcp_governance")
    monkeypatch.setenv("GOVERNANCE_BQ_VIEW", "v_sap_byomcp_bi_flat_telemetry")
    monkeypatch.setattr(server, "_governance_access_token", lambda: "mock-bq-token")

    captured: dict = {}

    class _FakeResp:
        def __init__(self, body: dict):
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=20):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp(
            {
                "jobComplete": True,
                "schema": {
                    "fields": [
                        {"name": "event_ts"},
                        {"name": "cloud_run_service"},
                        {"name": "sap_service"},
                        {"name": "principal_hash"},
                        {"name": "policy_decision"},
                        {"name": "http_status"},
                        {"name": "latency_ms"},
                        {"name": "billable_items"},
                        {"name": "estimated_llm_tokens"},
                    ]
                },
                "rows": [
                    {
                        "f": [
                            {"v": "2026-12-17T18:03:58.123Z"},
                            {"v": "sap-trial-balance-mcp"},
                            {"v": "journal_items"},
                            {"v": "principal_abc123"},
                            {"v": "ALLOWED"},
                            {"v": "200"},
                            {"v": "312.4"},
                            {"v": "0"},
                            {"v": "1450"},
                        ]
                    }
                ],
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    res_ok = server.query_governance_bigquery(days=7, service="sap-trial-balance-mcp", limit=500, nocache=True)
    assert res_ok["ok"] is True
    assert res_ok["live_bq_enabled"] is True
    assert res_ok["count"] == 1
    assert res_ok["rows"][0]["sap_service"] == "journal_items"
    assert res_ok["rows"][0]["billable_items"] == 0
    assert captured["url"].endswith("/projects/demo-sap-proj/queries")
    assert captured["body"]["useLegacySql"] is False
    assert captured["body"]["parameterMode"] == "NAMED"
    assert captured["body"]["maximumBytesBilled"] == "500000000"


def test_governance_http_routes_csp_nonce_and_auth_enforcement(monkeypatch):
    import functools
    import re
    import threading
    import urllib.error
    import urllib.request

    monkeypatch.delenv("GOVERNANCE_BQ_PROJECT", raising=False)
    monkeypatch.setattr(server, "AUTH_GATE", auth_gate.AuthGate(env={"WIZARD_AUTH_MODE": "none"}))

    handler_cls = functools.partial(server.WizardRequestHandler, directory=str(WIZARD_DIR))
    httpd = server.ReusableThreadingTCPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        # 1. /governance returns 200 with strict nonce CSP matching the <script nonce="..."> tag
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/governance", timeout=5) as resp:
            assert resp.status == 200
            csp = resp.headers.get("Content-Security-Policy", "")
            body = resp.read().decode("utf-8")
        m = re.search(r"script-src 'nonce-([^']+)'", csp)
        assert m is not None, f"Missing script nonce in CSP: {csp}"
        assert f'<script nonce="{m.group(1)}">' in body

        # 2. /api/governance/telemetry returns 200 JSON in 0-IAM mode
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/governance/telemetry", timeout=5) as resp:
            assert resp.status == 200
            import json
            payload = json.loads(resp.read().decode("utf-8"))
        assert payload["ok"] is True
        assert payload["live_bq_enabled"] is False

        # 3. With auth gate enabled, unauthenticated /api/governance/telemetry returns 401
        monkeypatch.setattr(
            server,
            "AUTH_GATE",
            auth_gate.AuthGate(
                env={
                    "WIZARD_AUTH_MODE": "passcode",
                    "WIZARD_ACCESS_CODE": "secret123",
                    "WIZARD_SESSION_SECRET": "session-key-123456",
                }
            ),
        )
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/governance/telemetry", timeout=5)
            raise AssertionError("Expected HTTP 401 for unauthenticated governance telemetry request")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
    finally:
        httpd.shutdown()
        httpd.server_close()

