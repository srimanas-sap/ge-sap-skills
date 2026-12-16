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

