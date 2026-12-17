"""Offline tests for Skill 0 SAP OData / ECC BAPI discovery engine (api_advisor_engine.py)."""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WIZARD_DIR = REPO_ROOT / "setup-wizard"
if str(WIZARD_DIR) not in sys.path:
    sys.path.insert(0, str(WIZARD_DIR))

import api_advisor_engine as aae  # noqa: E402


def test_discover_s4hana_duplicate_invoice_scenario():
    res = aae.discover_apis_offline(
        "Detect duplicate vendor supplier invoices, blocked three-way match purchase orders, and overdue AP accounts payable items.",
        sap_edition="SAP S/4HANA",
    )
    service_names = {a["service_name"] for a in res["apis"]}
    assert "API_SUPPLIERINVOICE_PROCESS_SRV" in service_names
    assert any("PURCHASEORDER" in s or "JOURNALENTRY" in s for s in service_names)
    assert res["sap_edition"] == "SAP S/4HANA"
    assert len(res["apis"]) >= 2


def test_discover_ecc60_maps_bapi_equivalents():
    res = aae.discover_apis_offline(
        "Check delayed customer sales orders, ATP availability simulation, and warehouse material stock levels.",
        sap_edition="SAP ECC 6.0",
    )
    assert res["sap_edition"] == "SAP ECC 6.0"
    assert "BAPI_" in (res.get("ecc_equivalent") or "")
    service_names = {a["service_name"] for a in res["apis"]}
    assert "API_SALES_ORDER_SRV" in service_names or "API_MATERIAL_STOCK_SRV" in service_names


def test_discover_custom_z_service_hint_is_preserved():
    res = aae.discover_apis_offline(
        "Read our custom warranty claims service Z_WARRANTY_CLAIMS_SRV and correlate with equipment serial numbers.",
        sap_edition="SAP S/4HANA",
    )
    service_names = {a["service_name"] for a in res["apis"]}
    assert "Z_WARRANTY_CLAIMS_SRV" in service_names


def test_discover_s4hana_trial_balance_cfin_scenario():
    res = aae.discover_apis_offline(
        "Build a multi-ledger Trial Balance Report on SAP S/4HANA Central Finance (CFIN) with G/L account balances, profit center segments, and ACDOCA journal entry line-item flux drill-down.",
        sap_edition="SAP S/4HANA",
    )
    service_names = {a["service_name"] for a in res["apis"]}
    assert "C_TRIALBALANCE_CDS" in service_names
    assert "API_JOURNALENTRYITEMBASIC_SRV" in service_names
    assert any(s in service_names for s in ("API_GLACCOUNTINCHARTOFACCOUNTS_SRV", "API_PROFITCENTER_SRV", "API_COMPANYCODE_SRV"))


def test_sap_oauth_scope_char40_formula_across_all_catalogs():
    """Guard against truncated OAuth scopes across Python, JS, and Markdown catalogs (SAP OA2_SD_SC CHAR 40)."""
    import re

    assert aae.derive_sap_oauth_scope("API_GLACCOUNTINCHARTOFACCOUNTS_SRV") == "ZAPI_GLACCOUNTINCHARTOFACCOUNTS_SRV_0001"
    assert len(aae.derive_sap_oauth_scope("API_GLACCOUNTINCHARTOFACCOUNTS_SRV")) == 40
    assert aae.derive_sap_oauth_scope("API_SUPPLIERINVOICE_PROCESS_SRV") == "ZAPI_SUPPLIERINVOICE_PROCESS_SRV_0001"
    assert aae.derive_sap_oauth_scope("API_OUTBOUND_DELIVERY_SRV;v=0002") == "ZAPI_OUTBOUND_DELIVERY_SRV_0002"
    assert aae.derive_sap_oauth_scope("Z_CUSTOM_WARRANTY_SRV") == "Z_CUSTOM_WARRANTY_SRV_0001"
    assert len(aae.derive_sap_oauth_scope("API_" + "X" * 50 + "_SRV")) == 40

    # 1. Python VERIFIED_SAP_API_INDEX
    for item in aae.VERIFIED_SAP_API_INDEX:
        expected = aae.derive_sap_oauth_scope(item["service_name"])
        assert len(item["oauth_scope"]) <= 40, f"Scope exceeds CHAR 40: {item['oauth_scope']}"
        assert item["oauth_scope"] == expected, (
            f"api_advisor_engine.py mismatch for {item['service_name']}: {item['oauth_scope']} != {expected}"
        )

    # 2. Setup Studio JS catalog_data.js
    js_text = (REPO_ROOT / "setup-wizard" / "js" / "catalog_data.js").read_text(encoding="utf-8")
    js_pairs = re.findall(r"service_name:\s*'([^']+)'[\s\S]*?oauth_scope:\s*'([^']+)'", js_text)
    assert len(js_pairs) >= 25
    for svc, scope in js_pairs:
        expected = aae.derive_sap_oauth_scope(svc)
        assert len(scope) <= 40, f"catalog_data.js scope exceeds CHAR 40: {scope}"
        assert scope == expected, f"catalog_data.js mismatch for {svc}: {scope} != {expected}"

    # 3. Skill 0 Markdown reference catalog
    md_text = (
        REPO_ROOT / ".agents" / "skills" / "sap-usecase-api-advisor" / "references" / "sap_usecase_api_catalog.md"
    ).read_text(encoding="utf-8")
    md_rows = re.findall(r"\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`", md_text)
    checked_md = 0
    for _slug, svc, _path, scope in md_rows:
        if scope.endswith(("_0001", "_0002")):
            checked_md += 1
            expected = aae.derive_sap_oauth_scope(svc)
            assert len(scope) <= 40, f"sap_usecase_api_catalog.md scope exceeds CHAR 40: {scope}"
            assert scope == expected, f"sap_usecase_api_catalog.md mismatch for {svc}: {scope} != {expected}"
    assert checked_md >= 10


