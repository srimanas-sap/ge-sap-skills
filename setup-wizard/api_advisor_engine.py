#!/usr/bin/env python3
"""
setup-wizard/api_advisor_engine.py
Stateless, zero-IAM-privilege SAP OData API Discovery Engine powered by
Skill 0 (.agents/skills/sap-usecase-api-advisor/).

Security Posture (Option 1 — Zero Server Liability):
- Never uses Cloud Run service account IAM credentials (0 GCP roles required).
- Primary mode ('offline'): deterministic multi-signal scoring grounded directly
  in .agents/skills/sap-usecase-api-advisor/references/sap_usecase_api_catalog.md
  plus a verified SAP S/4HANA & ECC OData service index (26+ standard APIs).
- Optional BYOK mode ('byok'): accepts an ephemeral user-supplied Gemini API key
  for a single request (never stored, never logged, never echoed in errors) to
  run SKILL.md + sap_usecase_api_catalog.md against Gemini 2.5 Flash.
- Cloud Shell handoff: always generates a zero-liability one-liner users can run
  in their own Cloud Shell with their own Vertex AI credentials and paste back.
"""

from __future__ import annotations

import json
import pathlib
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / ".agents" / "skills" / "sap-usecase-api-advisor"
SKILL_MD_PATH = SKILL_DIR / "SKILL.md"
CATALOG_MD_PATH = SKILL_DIR / "references" / "sap_usecase_api_catalog.md"

MAX_DESCRIPTION_CHARS = 1500


def derive_sap_oauth_scope(service_name: str) -> str:
    """Derive deterministic SAP Gateway CHAR 40 OAuth 2.0 Scope ID (`/IWFND/MED_MDL_SRG_IDENTIFIER`).

    Format: `Z<base[:34]>_<ver4>` (or `<base[:35]>_<ver4>` if already Z-prefixed).
    """
    raw = str(service_name or "").strip().upper()
    if not raw:
        return ""
    if ";V=" in raw:
        base_part, ver_part = raw.split(";V=", 1)
    else:
        base_part, ver_part = raw, "0001"
    clean_base = re.sub(r"[^A-Z0-9_]", "", base_part)
    ver_digits = re.sub(r"[^0-9]", "", ver_part) or "0001"
    clean_ver = ver_digits.zfill(4)[-4:]
    prefix = "" if clean_base.startswith("Z") else "Z"
    max_base = 35 - len(prefix)
    return f"{prefix}{clean_base[:max_base]}_{clean_ver}"


# Verified SAP S/4HANA Business Accelerator Hub standard OData v2/v4 services
# aligned with sap-usecase-api-advisor/references/sap_usecase_api_catalog.md
VERIFIED_SAP_API_INDEX: list[dict[str, Any]] = [
    # ── Sales & Distribution / Order-to-Cash (SD / O2C) ──
    {
        "slug": "sales_order",
        "service_name": "API_SALES_ORDER_SRV",
        "odata_path": "/sap/opu/odata/sap/API_SALES_ORDER_SRV/",
        "oauth_scope": "ZAPI_SALES_ORDER_SRV_0001",
        "pfcg_objects": "V_VBAK_VKO, V_VBAK_AAT",
        "entities": "A_SalesOrder, A_SalesOrderItem, A_SalesOrderScheduleLine",
        "domain": "Order-to-Cash (SD)",
        "ecc_bapi": "BAPI_SALESORDER_GETLIST / BAPI_SALESORDER_GETSTATUS",
        "note": "Pad numeric SalesOrder keys to 10 characters (ALPHA) and filter by SalesOrganization or CreationDate.",
        "phrases": ["sales order", "order to cash", "o2c", "otif", "backorder", "credit block", "credit hold", "delivery block", "order status", "order fulfillment", "customer order"],
        "keywords": ["sales", "backorder", "backorders", "otif", "allocation", "atp", "fulfillment", "credit", "vbak", "vbap", "va01", "va02", "va03", "va05", "sd"],
    },
    {
        "slug": "order_sim",
        "service_name": "API_SALES_ORDER_SIMULATION_SRV",
        "odata_path": "/sap/opu/odata/sap/API_SALES_ORDER_SIMULATION_SRV/",
        "oauth_scope": "ZAPI_SALES_ORDER_SIMULATION_SRV_0001",
        "pfcg_objects": "V_VBAK_VKO",
        "entities": "A_SalesOrderSimulation ($0 Digital Access ATP & pricing check)",
        "domain": "Order-to-Cash (SD)",
        "ecc_bapi": "BAPI_SALESORDER_SIMULATE",
        "note": "Use API_SALES_ORDER_SIMULATION_SRV for $0 SAP Digital Access ATP and pricing checks before creating live orders.",
        "phrases": ["atp check", "pricing simulation", "order simulation", "availability check", "simulate order", "quote pricing"],
        "keywords": ["simulate", "simulation", "atp", "availability", "pricing", "price", "backorder", "otif"],
    },
    {
        "slug": "outbound_delivery",
        "service_name": "API_OUTBOUND_DELIVERY_SRV;v=0002",
        "odata_path": "/sap/opu/odata/sap/API_OUTBOUND_DELIVERY_SRV;v=0002/",
        "oauth_scope": "ZAPI_OUTBOUND_DELIVERY_SRV_0002",
        "pfcg_objects": "V_LIKP_VST",
        "entities": "A_OutbDeliveryHeader, A_OutbDeliveryItem",
        "domain": "Logistics Execution (LE-SHP)",
        "ecc_bapi": "BAPI_OUTB_DELIVERY_GETLIST",
        "note": "Include ;v=0002 in the service path and filter outbound deliveries by ShippingPoint or PlannedGoodsIssueDate.",
        "phrases": ["outbound delivery", "shipment delay", "late shipment", "goods issue", "shipping point", "otif", "order fulfillment", "pick pack ship"],
        "keywords": ["delivery", "deliveries", "outbound", "shipment", "shipping", "dispatch", "pgi", "otif", "likp", "lips", "vl01n", "vl03n", "vl06o"],
    },
    {
        "slug": "inbound_delivery",
        "service_name": "API_INBOUND_DELIVERY_SRV;v=0002",
        "odata_path": "/sap/opu/odata/sap/API_INBOUND_DELIVERY_SRV;v=0002/",
        "oauth_scope": "ZAPI_INBOUND_DELIVERY_SRV_0002",
        "pfcg_objects": "V_LIKP_VST, M_MSEG_WWA",
        "entities": "A_InbDeliveryHeader, A_InbDeliveryItem",
        "domain": "Logistics Execution (LE-SHP)",
        "ecc_bapi": "BAPI_INB_DELIVERY_GETLIST",
        "note": "Use API_INBOUND_DELIVERY_SRV;v=0002 to track supplier ASNs, dock receiving queues, and putaway status.",
        "phrases": ["inbound delivery", "advance shipping notice", "asn", "receiving dock", "supplier shipment", "supplier delivery", "supplier deliveries", "vendor delivery", "late supplier", "putaway"],
        "keywords": ["inbound", "asn", "receiving", "dock", "putaway", "vl31n", "vl33n", "vl32n"],
    },
    {
        "slug": "billing",
        "service_name": "API_BILLING_DOCUMENT_SRV",
        "odata_path": "/sap/opu/odata/sap/API_BILLING_DOCUMENT_SRV/",
        "oauth_scope": "ZAPI_BILLING_DOCUMENT_SRV_0001",
        "pfcg_objects": "V_VBRK_FKA, V_VBRK_VKO",
        "entities": "A_BillingDocument, A_BillingDocumentItem",
        "domain": "Billing & Accounts Receivable (SD-BIL)",
        "ecc_bapi": "BAPI_BILLINGDOC_GETLIST / BAPI_BILLINGDOC_GETDETAIL",
        "note": "Filter A_BillingDocument by SalesOrganization, BillingDocumentDate, or PayerParty to avoid full-table reads.",
        "phrases": ["billing document", "customer invoice", "customer dispute", "ar dispute", "credit memo", "invoice block", "revenue billing"],
        "keywords": ["billing", "billed", "ar", "receivable", "receivables", "dispute", "dso", "vbrk", "vbrp", "vf01", "vf03", "vf04"],
    },
    {
        "slug": "customer_return",
        "service_name": "API_CUSTOMER_RETURN_SRV",
        "odata_path": "/sap/opu/odata/sap/API_CUSTOMER_RETURN_SRV/",
        "oauth_scope": "ZAPI_CUSTOMER_RETURN_SRV_0001",
        "pfcg_objects": "V_VBAK_VKO, V_VBAK_AAT",
        "entities": "A_CustomerReturn, A_CustomerReturnItem",
        "domain": "Returns & Claims (SD-SLS)",
        "ecc_bapi": "BAPI_CUSTOMERRETURN_GETLIST",
        "note": "Filter CustomerReturn by SalesOrganization and ReturnReason; keep Day-1 writes disabled until return approval policies are verified.",
        "phrases": ["customer return", "rma", "return merchandise", "returns processing", "product return", "claims audit"],
        "keywords": ["return", "returns", "rma", "claim", "claims", "refund", "damaged"],
    },
    {
        "slug": "credit_memo_req",
        "service_name": "API_CREDIT_MEMO_REQUEST_SRV",
        "odata_path": "/sap/opu/odata/sap/API_CREDIT_MEMO_REQUEST_SRV/",
        "oauth_scope": "ZAPI_CREDIT_MEMO_REQUEST_SRV_0001",
        "pfcg_objects": "V_VBAK_VKO, V_VBAK_AAT",
        "entities": "A_CreditMemoRequest, A_CreditMemoRequestItem",
        "domain": "Returns & AR Claims (SD-SLS)",
        "ecc_bapi": "BAPI_CREDITMEMOREQ_GETDETAIL",
        "note": "Pair CreditMemoRequest checks with BillingDocument and AR Open Items to prevent duplicate customer credits.",
        "phrases": ["credit memo", "credit note", "customer credit", "rebate claim", "billing adjustment", "price adjustment"],
        "keywords": ["credit", "memo", "rebate", "deduction", "deductions", "dispute", "refund", "claim", "claims"],
    },
    {
        "slug": "sales_quotation",
        "service_name": "API_SALES_QUOTATION_SRV",
        "odata_path": "/sap/opu/odata/sap/API_SALES_QUOTATION_SRV/",
        "oauth_scope": "ZAPI_SALES_QUOTATION_SRV_0001",
        "pfcg_objects": "V_VBAK_VKO, V_VBAK_AAT",
        "entities": "A_SalesQuotation, A_SalesQuotationItem",
        "domain": "Pre-Sales & CPQ (SD-SLS)",
        "ecc_bapi": "BAPI_QUOTATION_GETLIST",
        "note": "Filter A_SalesQuotation by SalesOrganization and BindingPeriodValidityEndDate to track expiring customer quotes.",
        "phrases": ["sales quote", "sales quotation", "cpq", "expiring quote", "quote to cash", "customer quote", "bid proposal"],
        "keywords": ["quote", "quotes", "quotation", "quotations", "cpq", "proposal", "va21", "va23"],
    },
    # ── Procurement & Inventory (MM / P2P) ──
    {
        "slug": "purchase_order",
        "service_name": "API_PURCHASEORDER_PROCESS_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PURCHASEORDER_PROCESS_SRV/",
        "oauth_scope": "ZAPI_PURCHASEORDER_PROCESS_SRV_0001",
        "pfcg_objects": "M_BEST_BUK, M_BEST_EKG, M_BEST_EKO",
        "entities": "A_PurchaseOrder, A_PurchaseOrderItem, A_PurchaseOrderScheduleLine",
        "domain": "Procure-to-Pay (MM-PUR)",
        "ecc_bapi": "BAPI_PO_GETDETAIL1 / BAPI_PO_GETITEMS",
        "note": "Pad PurchaseOrder to 10 characters (ALPHA); enforce PurchasingOrganization and PurchasingGroup in PFCG.",
        "phrases": ["purchase order", "procure to pay", "p2p", "3-way match", "three way match", "subcontracting po", "supplier order", "supplier po", "po delay", "po delays", "po backlog", "open po", "spend analysis"],
        "keywords": ["po", "pos", "purchase", "purchasing", "procurement", "sourcing", "p2p", "subcontract", "subcontracting", "ekko", "ekpo", "me21n", "me22n", "me23n", "me2n", "mm"],
    },
    {
        "slug": "purchase_req",
        "service_name": "API_PURCHASEREQ_PROCESS_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PURCHASEREQ_PROCESS_SRV/",
        "oauth_scope": "ZAPI_PURCHASEREQ_PROCESS_SRV_0001",
        "pfcg_objects": "M_BANF_BSA, M_BANF_EKO, M_BANF_WRK",
        "entities": "A_PurchaseRequisitionHeader, A_PurchaseRequisitionItem",
        "domain": "Procure-to-Pay (MM-PUR)",
        "ecc_bapi": "BAPI_PR_GETDETAIL / BAPI_REQUISITION_GETDETAIL",
        "note": "Keep Purchase Requisition creation behind Day-1 read_only or HITL approval gates until budget thresholds are validated.",
        "phrases": ["purchase requisition", "requisition approval", "pr to po", "open requisition", "procure to pay", "indirect spend"],
        "keywords": ["requisition", "requisitions", "pr", "prs", "p2p", "sourcing", "procurement", "eban", "me51n", "me53n", "me5a"],
    },
    {
        "slug": "purchase_contract",
        "service_name": "API_PURCHASECONTRACT_PROCESS_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PURCHASECONTRACT_PROCESS_SRV/",
        "oauth_scope": "ZAPI_PURCHASECONTRACT_PROCESS_SRV_0001",
        "pfcg_objects": "M_BEST_EKO, M_BEST_EKG",
        "entities": "A_PurchaseContract, A_PurchaseContractItem",
        "domain": "Strategic Sourcing (MM-PUR)",
        "ecc_bapi": "BAPI_CONTRACT_GETDETAIL",
        "note": "Filter A_PurchaseContract by ValidityEndDate and PurchasingOrganization to flag expiring supplier agreements.",
        "phrases": ["purchase contract", "supplier contract", "outline agreement", "contract renewal", "expiring contract", "contract compliance", "maverick spend"],
        "keywords": ["contract", "contracts", "agreement", "agreements", "sourcing", "renewal", "me31k", "me33k"],
    },
    {
        "slug": "supplier_invoice",
        "service_name": "API_SUPPLIERINVOICE_PROCESS_SRV",
        "odata_path": "/sap/opu/odata/sap/API_SUPPLIERINVOICE_PROCESS_SRV/",
        "oauth_scope": "ZAPI_SUPPLIERINVOICE_PROCESS_SRV_0001",
        "pfcg_objects": "M_RECH_BUK, M_RECH_WRK",
        "entities": "A_SupplierInvoice, A_SuplrInvcItemPurOrdRef",
        "domain": "Accounts Payable (MM-IV / FI-AP)",
        "ecc_bapi": "BAPI_INCOMINGINVOICE_GETLIST / BAPI_INCOMINGINVOICE_GETDETAIL",
        "note": "Verify vendor master Double-Invoice Check (LFB1-REPRF) and SAP message M8-108/462 settings for duplicate invoice prevention.",
        "phrases": ["supplier invoice", "vendor invoice", "duplicate invoice", "3-way match", "three way match", "accounts payable", "blocked invoice", "invoice exception", "ap automation"],
        "keywords": ["invoice", "invoices", "ap", "payable", "payables", "duplicate", "miro", "rbkp", "rseg", "mir4", "mrbr"],
    },
    {
        "slug": "goods_receipt",
        "service_name": "API_MATERIAL_DOCUMENT_SRV",
        "odata_path": "/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV/",
        "oauth_scope": "ZAPI_MATERIAL_DOCUMENT_SRV_0001",
        "pfcg_objects": "M_MSEG_BWA, M_MSEG_WWA",
        "entities": "A_MaterialDocumentHeader, A_MaterialDocumentItem",
        "domain": "Inventory & Goods Movements (MM-IM)",
        "ecc_bapi": "BAPI_GOODSMVT_GETITEMS / BAPI_GOODSMVT_GETDETAIL",
        "note": "Always filter A_MaterialDocumentItem by PostingDate, Plant, or PurchaseOrder — never scan full MATDOC/MSEG history.",
        "phrases": ["goods receipt", "goods movement", "material document", "3-way match", "batch genealogy", "inventory movement", "gr ir", "scrap movement"],
        "keywords": ["receipt", "receipts", "movement", "movements", "gr", "migo", "mb51", "mseg", "matdoc", "genealogy", "scrap"],
    },
    {
        "slug": "material_stock",
        "service_name": "API_MATERIAL_STOCK_SRV",
        "odata_path": "/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/",
        "oauth_scope": "ZAPI_MATERIAL_STOCK_SRV_0001",
        "pfcg_objects": "M_MATE_WRK",
        "entities": "A_MatlStkInAcctMod (Unrestricted, Quality 02, Blocked 07, Subcontract O)",
        "domain": "Inventory Management (MM-IM)",
        "ecc_bapi": "BAPI_MATERIAL_AVAILABILITY / BAPI_MATERIAL_STOCK_REQ_LIST",
        "note": "Filter A_MatlStkInAcctMod by Material, Plant, and InventoryStockType (01 unrestricted, 02 quality, 07 blocked, special stock 'O' subcontractor).",
        "phrases": ["material stock", "inventory level", "stockout", "safety stock", "spare parts", "component shortage", "blocked stock", "quarantine stock", "subcontractor stock", "available inventory"],
        "keywords": ["stock", "stocks", "inventory", "stockout", "stockouts", "shortage", "shortages", "spare", "spares", "mro", "warehouse", "mmbe", "md04", "mard", "atp"],
    },
    {
        "slug": "physical_inventory",
        "service_name": "API_PHYSICAL_INVENTORY_DOC_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PHYSICAL_INVENTORY_DOC_SRV/",
        "oauth_scope": "ZAPI_PHYSICAL_INVENTORY_DOC_SRV_0001",
        "pfcg_objects": "M_ISEG_WDB, M_ISEG_WZL",
        "entities": "A_PhysInventoryDocHeader, A_PhysInventoryDocItem",
        "domain": "Warehouse & Cycle Counting (MM-IM)",
        "ecc_bapi": "BAPI_MATPHYSINV_GETITEMS",
        "note": "Filter PhysicalInventoryDocument by Plant, FiscalYear, and StorageLocation to audit cycle-count variances.",
        "phrases": ["physical inventory", "cycle count", "inventory count", "stock variance", "shrinkage", "stock count"],
        "keywords": ["cycle", "count", "counting", "shrinkage", "mi01", "mi04", "mi07", "mi20", "iseg"],
    },
    {
        "slug": "product",
        "service_name": "API_PRODUCT_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PRODUCT_SRV/",
        "oauth_scope": "ZAPI_PRODUCT_SRV_0001",
        "pfcg_objects": "M_MATE_MAN, M_MATE_WRK",
        "entities": "A_Product, A_ProductDescription, A_ProductPlant, A_ProductStorage",
        "domain": "Master Data (LO-MD-MM)",
        "ecc_bapi": "BAPI_MATERIAL_GET_DETAIL / BAPI_MATERIAL_GETLIST",
        "note": "Select explicit $select fields on A_ProductPlant and A_ProductStorage to keep payloads compact and fast.",
        "phrases": ["material master", "product master", "sku catalog", "item master", "shelf life", "lead time", "product storage"],
        "keywords": ["material", "materials", "product", "products", "sku", "skus", "catalog", "mara", "marc", "mm03"],
    },
    # ── Finance, Accounting & Controlling (FI / AP / AR / CO) ──
    {
        "slug": "fi_items",
        "service_name": "API_OPLACCTGDOCITEMCUBE_SRV",
        "odata_path": "/sap/opu/odata/sap/API_OPLACCTGDOCITEMCUBE_SRV/",
        "oauth_scope": "ZAPI_OPLACCTGDOCITEMCUBE_SRV_0001",
        "pfcg_objects": "F_BKPF_BUK, F_LFA1_BUK, F_KNA1_BUK",
        "entities": "A_OperationalAcctgDocItemCube (AP 'K', AR 'D', GL open & cleared items)",
        "domain": "Finance (FI-GL / FI-AP / FI-AR)",
        "ecc_bapi": "BAPI_AP_ACC_GETOPENITEMS / BAPI_AR_ACC_GETOPENITEMS",
        "note": "MANDATORY: Always filter A_OperationalAcctgDocItemCube by CompanyCode + FiscalYear + (Supplier, Customer, or AccountingDocument) — never scan ACDOCA unfiltered.",
        "phrases": ["accounts receivable", "accounts payable", "overdue invoice", "overdue invoices", "overdue ar", "ar invoice", "ar invoices", "open items", "open ar", "open ap", "aging report", "dso", "dpo", "payment run", "duplicate invoice", "credit risk", "credit hold", "credit block", "cash collection", "ar dispute", "financial close", "gl reconciliation"],
        "keywords": ["ar", "ap", "fi", "dso", "dpo", "overdue", "aging", "collections", "receivable", "receivables", "payable", "payables", "acdoca", "bseg", "bkpf", "fb60", "fbl1n", "fbl5n", "f110", "cash"],
    },
    {
        "slug": "trial_balance",
        "service_name": "C_TRIALBALANCE_CDS",
        "odata_path": "/sap/opu/odata/sap/C_TRIALBALANCE_CDS/",
        "oauth_scope": "ZC_TRIALBALANCE_CDS_0001",
        "pfcg_objects": "F_BKPF_BUK, F_BKPF_GSB, F_FAGL_LDR, K_PCA, S_RS_COMP",
        "entities": "C_TRIALBALANCE(P_FromPostingDate, P_ToPostingDate)/Results (StartingBalance, Debit, Credit, EndingBalance in HSL/KSL)",
        "domain": "Record-to-Report & Central Finance (FI-GL / CFIN)",
        "ecc_bapi": "BAPI_GL_GETGLACCPERIODBALANCES / BAPI_GL_GETGLACCBALANCE",
        "note": "Pass P_FromPostingDate + P_ToPostingDate, mandatory Ledger ('0L') + CompanyCode filters, and explicit $select columns on C_TRIALBALANCE_CDS; verify S_RS_COMP (ACTVT 03, 16) and balance carryforward (FAGLGVTR).",
        "phrases": ["trial balance", "trial balance report", "central finance", "cfin", "ending balance", "opening balance", "starting balance", "gl balance", "account balance", "financial statement", "multi ledger", "period end close", "month end close", "quarter end close", "flux analysis", "balance sheet variance"],
        "keywords": ["trial", "balance", "balances", "cfin", "f.08", "f0996", "f0996a", "faglb03", "faglgvtr", "ledger", "multi-ledger", "gaap", "ifrs", "flux", "acdoca", "consolidation", "reconciliation", "fsv", "close", "r2r"],
    },
    {
        "slug": "journal_items",
        "service_name": "API_JOURNALENTRYITEMBASIC_SRV",
        "odata_path": "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/",
        "oauth_scope": "ZAPI_JOURNALENTRYITEMBASIC_SRV_0001",
        "pfcg_objects": "F_BKPF_BUK, F_BKPF_KOA, F_FAGL_LDR, K_PCA",
        "entities": "A_JournalEntryItemBasic (ACDOCA Ledger View: CompanyCode, FiscalYear, GLAccount, CostCenter, ProfitCenter, Segment)",
        "domain": "Record-to-Report & Controlling (FI-GL / CO / CFIN)",
        "ecc_bapi": "BAPI_GL_GETGLACCPERIODBALANCES",
        "note": "Always scope A_JournalEntryItemBasic with Ledger='0L', CompanyCode, FiscalYear, and explicit $select/$top <= 50; use ACDOCA Ledger View for live multi-ledger balance aggregation and line-item flux drill-down.",
        "phrases": ["journal entry", "trial balance", "central finance", "cfin", "period end close", "month end close", "financial close", "record to report", "r2r", "general ledger", "cost variance", "budget variance", "accrual", "intercompany", "flux analysis", "line item drill down"],
        "keywords": ["journal", "ledger", "gl", "r2r", "close", "closing", "accrual", "accruals", "variance", "intercompany", "fagll03", "fb03", "f.01", "trial", "balance", "cfin", "acdoca", "flux"],
    },
    {
        "slug": "gl_accounts",
        "service_name": "API_GLACCOUNTINCHARTOFACCOUNTS_SRV",
        "odata_path": "/sap/opu/odata/sap/API_GLACCOUNTINCHARTOFACCOUNTS_SRV/",
        "oauth_scope": "ZAPI_GLACCOUNTINCHARTOFACCOUNTS_SRV_0001",
        "pfcg_objects": "F_SKA1_BUK, F_SKA1_KTP",
        "entities": "A_GLAccountInChartOfAccounts, A_GLAccountText, A_GLAccountInCompanyCode",
        "domain": "General Ledger Master Data (FI-GL)",
        "ecc_bapi": "BAPI_GL_ACC_GETDETAIL / BAPI_GL_ACC_GETLIST",
        "note": "Pad numeric GLAccount keys to 10 characters (ALPHA) and filter by ChartOfAccounts.",
        "phrases": ["chart of accounts", "gl account", "general ledger account", "trial balance", "account group", "account master", "financial statement version"],
        "keywords": ["coa", "ska1", "skb1", "fs00", "glaccount", "trial", "balance", "ledger", "accounts", "fsv"],
    },
    {
        "slug": "company_code",
        "service_name": "API_COMPANYCODE_SRV",
        "odata_path": "/sap/opu/odata/sap/API_COMPANYCODE_SRV/",
        "oauth_scope": "ZAPI_COMPANYCODE_SRV_0001",
        "pfcg_objects": "F_BKPF_BUK",
        "entities": "A_CompanyCode (CompanyCode, Currency, ChartOfAccounts, FiscalYearVariant, Country)",
        "domain": "Enterprise Structure (FI)",
        "ecc_bapi": "BAPI_COMPANYCODE_GETLIST / BAPI_COMPANYCODE_GETDETAIL",
        "note": "Use A_CompanyCode to resolve local reporting currency, chart of accounts, and fiscal year variant per legal entity.",
        "phrases": ["company code", "legal entity", "trial balance", "multi currency", "central finance", "fiscal year variant"],
        "keywords": ["bukrs", "t001", "entity", "entities", "currency", "cfin", "trial", "balance"],
    },
    {
        "slug": "profit_center",
        "service_name": "API_PROFITCENTER_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PROFITCENTER_SRV/",
        "oauth_scope": "ZAPI_PROFITCENTER_SRV_0001",
        "pfcg_objects": "K_PCA",
        "entities": "A_ProfitCenter, A_ProfitCenterText (ControllingArea, ProfitCenter, Segment)",
        "domain": "Profit Center & Segment Accounting (EC-PCA / FI-GL)",
        "ecc_bapi": "BAPI_PROFITCENTER_GETLIST / BAPI_PROFITCENTER_GETDETAIL",
        "note": "Pad numeric ProfitCenter keys to 10 characters (ALPHA) and filter by ControllingArea and ValidityEndDate >= today.",
        "phrases": ["profit center", "profit centre", "operating segment", "segment reporting", "trial balance", "business unit profitability", "division reporting"],
        "keywords": ["prctr", "segment", "segments", "pca", "cepc", "ke53", "division", "profit", "trial", "balance"],
    },
    {
        "slug": "cost_center",
        "service_name": "API_COSTCENTER_SRV",
        "odata_path": "/sap/opu/odata/sap/API_COSTCENTER_SRV/",
        "oauth_scope": "ZAPI_COSTCENTER_SRV_0001",
        "pfcg_objects": "K_CSKS, K_CCA",
        "entities": "A_CostCenter, A_CostCenterText",
        "domain": "Controlling (CO-OM-CCA)",
        "ecc_bapi": "BAPI_COSTCENTER_GETLIST1",
        "note": "Filter A_CostCenter by ControllingArea and ValidityEndDate >= today to avoid expired cost center hierarchies.",
        "phrases": ["cost center", "cost centre", "department budget", "opex variance", "controlling area", "overhead cost"],
        "keywords": ["cost", "opex", "budget", "controlling", "co", "csks", "ks03", "ksb1"],
    },
    {
        "slug": "business_partner",
        "service_name": "API_BUSINESS_PARTNER",
        "odata_path": "/sap/opu/odata/sap/API_BUSINESS_PARTNER/",
        "oauth_scope": "ZAPI_BUSINESS_PARTNER_0001",
        "pfcg_objects": "B_BUPA_RLT, F_LFA1_BUK, F_KNA1_BUK",
        "entities": "A_BusinessPartner, A_Supplier, A_Customer, A_BusinessPartnerBank",
        "domain": "Master Data (BP / Vendor / Customer)",
        "ecc_bapi": "BAPI_VENDOR_GETDETAIL / BAPI_CUSTOMER_GETDETAIL2",
        "note": "Restrict A_BusinessPartnerBank access strictly via PFCG (sensitive IBAN/bank account audit data); pad Supplier/Customer keys to 10 chars (ALPHA).",
        "phrases": ["business partner", "vendor master", "supplier master", "customer master", "bank account change", "vendor onboarding", "supplier risk", "sanctions", "payment terms"],
        "keywords": ["vendor", "vendors", "supplier", "suppliers", "customer", "customers", "partner", "bp", "bank", "iban", "lfa1", "lfb1", "kna1", "xk03", "xd03", "onboarding"],
    },
    # ── Manufacturing & Production Planning (PP) ──
    {
        "slug": "prod_order",
        "service_name": "API_PRODUCTION_ORDER_2_SRV",
        "odata_path": "/sap/opu/odata/sap/API_PRODUCTION_ORDER_2_SRV/",
        "oauth_scope": "ZAPI_PRODUCTION_ORDER_2_SRV_0001",
        "pfcg_objects": "C_AFKO_AWA, C_AFKO_ATY",
        "entities": "A_ProductionOrder_2, A_ProductionOrderComponent_2, A_ProductionOrderOperation_2",
        "domain": "Manufacturing (PP-SFC)",
        "ecc_bapi": "BAPI_PRODORD_GET_DETAIL / BAPI_PRODORD_GET_LIST",
        "note": "Pad ManufacturingOrder to 12 characters (ALPHA) and filter by ProductionPlant and MfgOrderScheduledStartDate.",
        "phrases": ["production order", "shop floor", "manufacturing bottleneck", "work center", "component shortage", "yield variance", "production schedule", "factory floor"],
        "keywords": ["production", "manufacturing", "shop", "factory", "yield", "bottleneck", "afko", "afpo", "co01", "co03", "coois", "pp"],
    },
    {
        "slug": "bom",
        "service_name": "API_BILL_OF_MATERIAL_SRV;v=0002",
        "odata_path": "/sap/opu/odata/sap/API_BILL_OF_MATERIAL_SRV;v=0002/",
        "oauth_scope": "ZAPI_BILL_OF_MATERIAL_SRV_0002",
        "pfcg_objects": "C_STUE_BER, C_STUE_WRK",
        "entities": "MaterialBOM, MaterialBOMItem",
        "domain": "Engineering & Manufacturing (PP-BD-BOM)",
        "ecc_bapi": "CSAP_MAT_BOM_READ",
        "note": "Include ;v=0002 and filter MaterialBOM by Plant, Material, and BillOfMaterialVariantUsage.",
        "phrases": ["bill of material", "bill of materials", "where used", "component explosion", "subcontracting component", "engineering change"],
        "keywords": ["bom", "boms", "component", "components", "assembly", "subassembly", "cs03", "cs15", "stko", "stpo"],
    },
    # ── Quality Management, Recall & Life Sciences (QM / Batch) ──
    {
        "slug": "batch",
        "service_name": "API_BATCH_SRV",
        "odata_path": "/sap/opu/odata/sap/API_BATCH_SRV/",
        "oauth_scope": "ZAPI_BATCH_SRV_0001",
        "pfcg_objects": "M_MATE_CHG, M_MATE_WRK",
        "entities": "Batch, BatchPlant, BatchCharcValue (ShelfLifeExpirationDate, BatchRestrictedUseStatus)",
        "domain": "Quality & Batch Traceability (LO-BM / GxP)",
        "ecc_bapi": "BAPI_BATCH_GET_DETAIL",
        "note": "Filter Batch by Material, Plant, and ShelfLifeExpirationDate for GxP quarantine, cold-chain, or recall lot tracing.",
        "phrases": ["batch traceability", "lot trace", "batch release", "batch quarantine", "shelf life", "sled", "cold chain", "expiry date", "vehicle recall", "product recall", "gxp"],
        "keywords": ["batch", "batches", "lot", "lots", "expiry", "expiration", "sled", "quarantine", "gxp", "pharma", "recall", "msc3n", "mch1"],
    },
    {
        "slug": "inspection",
        "service_name": "API_INSPECTIONLOT_SRV",
        "odata_path": "/sap/opu/odata/sap/API_INSPECTIONLOT_SRV/",
        "oauth_scope": "ZAPI_INSPECTIONLOT_SRV_0001",
        "pfcg_objects": "Q_INSPLOT, Q_UD_CODE",
        "entities": "A_InspectionLot, A_InspLotUsageDecision",
        "domain": "Quality Management (QM-IM)",
        "ecc_bapi": "BAPI_INSPLOT_GETLIST / BAPI_INSPLOT_GETDETAIL",
        "note": "Pad InspectionLot to 12 characters; keep Usage Decisions strictly read_only or HITL in regulated GxP/automotive environments.",
        "phrases": ["inspection lot", "usage decision", "quality inspection", "qa release", "quality hold", "incoming inspection", "batch release"],
        "keywords": ["inspection", "inspections", "quality", "qm", "qa", "gxp", "quarantine", "qa03", "qa32", "qals"],
    },
    {
        "slug": "defect",
        "service_name": "API_DEFECT_SRV",
        "odata_path": "/sap/opu/odata/sap/API_DEFECT_SRV/",
        "oauth_scope": "ZAPI_DEFECT_SRV_0001",
        "pfcg_objects": "Q_QMEL, Q_MATERIAL",
        "entities": "A_Defect (DefectInternalID, Material, Batch, Equipment, DefectCode)",
        "domain": "Quality & Recall Triage (QM-QN)",
        "ecc_bapi": "BAPI_QUALNOT_GETDETAIL",
        "note": "Correlate A_Defect by Material + Batch or Equipment to trace supplier defects across affected lots and serialized units.",
        "phrases": ["quality defect", "supplier defect", "field failure", "recall", "non conformance", "ncr", "capa", "rma defect"],
        "keywords": ["defect", "defects", "ncr", "capa", "nonconformance", "recall", "warranty", "qm01", "qm03", "qmel"],
    },
    # ── Enterprise Asset Management & Field Service (PM / EAM / CS) ──
    {
        "slug": "equipment",
        "service_name": "API_EQUIPMENT",
        "odata_path": "/sap/opu/odata/sap/API_EQUIPMENT/",
        "oauth_scope": "ZAPI_EQUIPMENT_0001",
        "pfcg_objects": "I_BEGRP, I_SWERK, I_INGRP",
        "entities": "Equipment (Equipment 18-char ALPHA, SerialNumber, Material, Customer)",
        "domain": "Asset Management & Recall (PM-EQM)",
        "ecc_bapi": "BAPI_EQUI_GETDETAIL / BAPI_EQUI_GETLIST",
        "note": "Pad numeric Equipment (EQUNR) keys to 18 characters (ALPHA); filter by MaintenancePlant or SerialNumber.",
        "phrases": ["serialized equipment", "serial number", "serial numbers", "equipment breakdown", "vin lookup", "installed base", "asset health", "asset downtime", "vehicle recall", "warranty claim", "fleet asset"],
        "keywords": ["equipment", "asset", "assets", "serial", "serialized", "vin", "breakdown", "machine", "machinery", "fleet", "warranty", "equnr", "ie03", "eam", "pm"],
    },
    {
        "slug": "maint_order",
        "service_name": "API_MAINTENANCEORDER",
        "odata_path": "/sap/opu/odata/sap/API_MAINTENANCEORDER/",
        "oauth_scope": "ZAPI_MAINTENANCEORDER_0001",
        "pfcg_objects": "I_AUART, I_IWERK",
        "entities": "MaintenanceOrder, MaintenanceOrderOperation, MaintenanceOrderComponent",
        "domain": "Plant Maintenance (PM-WOC)",
        "ecc_bapi": "BAPI_ALM_ORDER_GET_DETAIL",
        "note": "Pad MaintenanceOrder to 12 characters (ALPHA) and filter by MaintenancePlanningPlant and OrderType.",
        "phrases": ["maintenance order", "work order", "preventive maintenance", "unplanned downtime", "asset repair", "mro backlog", "plant maintenance"],
        "keywords": ["maintenance", "workorder", "downtime", "repair", "repairs", "mro", "outage", "reliability", "iw31", "iw32", "iw33", "iw38", "eam", "pm"],
    },
    {
        "slug": "maint_notif",
        "service_name": "API_MAINTNOTIFICATION",
        "odata_path": "/sap/opu/odata/sap/API_MAINTNOTIFICATION/",
        "oauth_scope": "ZAPI_MAINTNOTIFICATION_0001",
        "pfcg_objects": "I_QMEL, I_SWERK",
        "entities": "MaintenanceNotification, MaintenanceNotificationItem",
        "domain": "Plant Maintenance (PM-WOC-MN)",
        "ecc_bapi": "BAPI_ALM_NOTIF_GET_DETAIL",
        "note": "Filter MaintenanceNotification by MaintenancePlant and NotificationPhase to surface open breakdown alerts first.",
        "phrases": ["maintenance notification", "breakdown alert", "equipment failure", "malfunction report", "unplanned downtime"],
        "keywords": ["notification", "notifications", "breakdown", "malfunction", "fault", "outage", "downtime", "iw21", "iw23", "iw28"],
    },
    {
        "slug": "func_loc",
        "service_name": "API_FUNCTIONALLOCATION",
        "odata_path": "/sap/opu/odata/sap/API_FUNCTIONALLOCATION/",
        "oauth_scope": "ZAPI_FUNCTIONALLOCATION_0001",
        "pfcg_objects": "I_ILOA, I_SWERK",
        "entities": "FunctionalLocation",
        "domain": "Plant Maintenance (PM-EQM-FL)",
        "ecc_bapi": "BAPI_FUNCLOC_GETDETAIL",
        "note": "Use FunctionalLocation hierarchy filtering by MaintenancePlant to map substations, production lines, or facilities.",
        "phrases": ["functional location", "substation", "production line", "plant hierarchy", "site asset", "facility maintenance"],
        "keywords": ["substation", "facility", "grid", "pipeline", "turbine", "il03", "iflot"],
    },
    {
        "slug": "service_order",
        "service_name": "API_SERVICE_ORDER_SRV",
        "odata_path": "/sap/opu/odata/sap/API_SERVICE_ORDER_SRV/",
        "oauth_scope": "ZAPI_SERVICE_ORDER_SRV_0001",
        "pfcg_objects": "CRM_ORD_OP, CRM_ORD_PR",
        "entities": "A_ServiceOrder, A_ServiceOrderItem",
        "domain": "Customer & Field Service (S/4HANA Service)",
        "ecc_bapi": "BAPI_ALM_ORDER_GET_DETAIL (ECC CS Service Order)",
        "note": "Use API_SERVICE_ORDER_SRV for S/4HANA Service (or API_MAINTENANCEORDER for classic CS/PM service orders).",
        "phrases": ["field service", "service order", "technician dispatch", "service ticket", "customer service order", "sla breach"],
        "keywords": ["technician", "field", "dispatch", "sla", "ticket", "tickets"],
    },
]

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "over", "across",
    "sap", "s4hana", "hana", "ecc", "odata", "api", "apis", "agent", "gemini",
    "enterprise", "need", "want", "help", "track", "manage", "monitor", "check",
    "using", "build", "create", "custom", "use", "case", "business", "system",
    "our", "their", "your", "users", "team", "teams", "data", "all", "new",
}


# Out-of-catalog SAP modules where the built-in offline catalog does not have verified
# standard OData mappings. Rather than guessing misleading APIs, discover_apis_offline
# abstains cleanly (apis=[]) and returns concrete verification steps & SAP T-codes.
OUT_OF_CATALOG_SAP_MODULES: list[dict[str, Any]] = [
    {
        "module": "SAP Treasury & Risk Management (TRM / FIN-FSCM-TRM)",
        "phrases": ["treasury", "fx hedge", "hedge accounting", "mark to market", "money market", "foreign exchange", "derivatives", "cash management", "trm", "fscm"],
        "api_hub_query": "SAP S/4HANA Treasury Risk Management OData",
        "tcodes": "/nFTR_EDIT, /nTPM13, /nFF7AN",
    },
    {
        "module": "SAP Utilities (IS-U / Meter-to-Cash)",
        "phrases": ["is-u", "isu", "meter to cash", "meter reading", "utility billing", "device management", "grid usage"],
        "api_hub_query": "SAP S/4HANA Utilities IS-U OData",
        "tcodes": "/nES32, /nEL31, /nEA22",
    },
    {
        "module": "SAP Flexible Real Estate Management (RE-FX / IFRS 16)",
        "phrases": ["re-fx", "refx", "real estate", "ifrs 16", "ifrs16", "lease contract", "lease accounting", "asc 842"],
        "api_hub_query": "SAP S/4HANA Contract and Lease Management RE-FX",
        "tcodes": "/nRECN, /nRECEEP, /nRERAPP",
    },
    {
        "module": "SAP Extended Warehouse Management (EWM)",
        "phrases": ["ewm", "extended warehouse", "warehouse task", "wave picking", "handling unit", "storage bin", "rf queue"],
        "api_hub_query": "SAP S/4HANA Warehouse Management EWM OData",
        "tcodes": "/n/SCWM/MON, /n/SCWM/PRDO, /n/SCWM/LS03",
    },
    {
        "module": "SAP Transportation Management (TM)",
        "phrases": ["transportation management", "freight order", "freight unit", "freight settlement", "carrier tendering", "sap tm"],
        "api_hub_query": "SAP S/4HANA Transportation Management OData",
        "tcodes": "/n/SCMTMS/FRE_ORDER, /n/SCMTMS/TEND",
    },
    {
        "module": "SAP Global Trade Services (GTS)",
        "phrases": ["global trade", "sap gts", "sanctioned party", "export control", "customs declaration", "embargo check"],
        "api_hub_query": "SAP Global Trade Services compliance",
        "tcodes": "/n/SAPSLL/MENU_LEGAL",
    },
    {
        "module": "SAP Human Capital Management / Payroll / SuccessFactors (HCM)",
        "phrases": ["payroll", "successfactors", "employee central", "hr master", "time sheet", "hcm", "benefits enrollment", "compensation"],
        "api_hub_query": "SAP SuccessFactors Employee Central OData",
        "tcodes": "/nPA20, /nPC00_M99_CALC, /nCAT2",
    },
    {
        "module": "SAP Fixed Assets Accounting (FI-AA)",
        "phrases": ["fixed asset", "fixed assets", "asset depreciation", "depreciation run", "asset retirement", "fi-aa", "fiaa", "sub-ledger asset"],
        "api_hub_query": "SAP S/4HANA Fixed Asset OData",
        "tcodes": "/nAW01N, /nAS03, /nAFAB",
    },
    {
        "module": "SAP Project Systems (PS / WBS Elements)",
        "phrases": ["project system", "project systems", "wbs element", "wbs elements", "project settlement", "network activity", "sap ps"],
        "api_hub_query": "SAP S/4HANA Enterprise Project WBS OData",
        "tcodes": "/nCJ20N, /nCJI3, /nCN41N",
    },
]


def _detect_out_of_catalog_modules(lowered: str) -> list[dict[str, Any]]:
    hay = re.sub(r"[-]+", " ", lowered)
    found: list[dict[str, Any]] = []
    for mod in OUT_OF_CATALOG_SAP_MODULES:
        for p in mod["phrases"]:
            norm_p = re.sub(r"[-]+", " ", p)
            if re.search(rf"\b{re.escape(norm_p)}(?:s|es)?\b", hay):
                found.append(mod)
                break
    return found


def _build_verification_guidance(
    description: str,
    sap_edition: str,
    out_of_catalog: list[dict[str, Any]],
) -> dict[str, Any]:
    is_ecc = "ECC" in str(sap_edition or "").upper()
    if out_of_catalog:
        mod_names = [m["module"] for m in out_of_catalog]
        tcodes = ", ".join(m["tcodes"] for m in out_of_catalog[:2])
        search_q = out_of_catalog[0]["api_hub_query"]
        msg = (
            f"I don't have verified built-in offline API mappings for {', '.join(mod_names)}. "
            "Rather than guessing potentially wrong SAP OData services, the service table was left empty."
        )
    else:
        mod_names = []
        tcodes = "/n/IWFND/MAINT_SERVICE"
        clean_q = re.sub(r"\s+", " ", (description or "").strip())[:70]
        search_q = f"SAP S/4HANA {clean_q}" if clean_q else "SAP S/4HANA OData"
        msg = (
            "No verified standard SAP OData APIs in the built-in offline catalog confidently matched your description. "
            "Rather than guessing potentially wrong APIs, the service table was left empty."
        )

    api_hub_url = "https://api.sap.com/search?searchterm=" + urllib.parse.quote(search_q)
    steps = [
        f"Search SAP Business Accelerator Hub (api.sap.com) for released {'SAP S/4HANA' if not is_ecc else 'SAP'} OData v2/v4 APIs matching your scenario.",
        (
            f"Verify which OData services or BAPIs are already active in your SAP backend via `/n/IWFND/MAINT_SERVICE` (or `/nSEGW` / `/nSE37` on ECC 6.0)"
            + (f" and confirm functional T-codes ({tcodes}) with your SAP Basis/Functional team." if out_of_catalog else ".")
        ),
        "Optional: Expand 'Deep AI Discovery' below to query Gemini using your own Cloud Shell Vertex AI or BYO Gemini API key, or add verified SAP services manually via '+ Add' below.",
    ]
    return {
        "message": msg,
        "detected_out_of_catalog_modules": mod_names,
        "api_hub_url": api_hub_url,
        "sap_tcodes": tcodes,
        "steps": steps,
    }


def _slugify(raw: str, fallback: str = "custom_sap") -> str:
    clean = re.sub(r"[^a-z0-9]+", "_", (raw or "").lower()).strip("_")
    return clean[:32] or fallback


def _tokenize(text: str) -> set[str]:
    return {
        tok
        for tok in re.findall(r"[a-z0-9][a-z0-9_.-]{1,}", (text or "").lower())
        if tok not in _STOPWORDS
    }


def _derive_name_and_industry(
    description: str,
    use_case_name: str,
    industry: str,
    matched_apis: list[dict[str, Any]],
) -> tuple[str, str]:
    clean_name = (use_case_name or "").strip()
    if not clean_name or clean_name.lower().startswith("custom sap use case"):
        # Build a concise, clean title from the first clause (never ending on dangling prepositions)
        first_clause = re.split(r"[.!?\n;]", description.strip())[0]
        words = [w for w in first_clause.split() if len(w) > 0][:7]
        dangling = {"in", "on", "of", "for", "and", "or", "to", "with", "by", "from", "the", "a", "an", "open", "against"}
        while len(words) > 3 and words[-1].strip(" ,:-").lower() in dangling:
            words.pop()
        clean_name = " ".join(words).strip(" ,:-")
        if clean_name:
            clean_name = clean_name[0].upper() + clean_name[1:]
        else:
            clean_name = "Custom SAP Business Assistant"

    clean_ind = (industry or "").strip()
    if not clean_ind or clean_ind.lower() == "custom":
        domains = []
        for api in matched_apis:
            dom = str(api.get("domain") or "").strip()
            if dom and dom not in domains:
                domains.append(dom)
        if not domains:
            clean_ind = "Cross-Industry SAP"
        elif len(domains) >= 2 and len(f"{domains[0]} / {domains[1]}") <= 64:
            clean_ind = f"{domains[0]} / {domains[1]}"
        else:
            clean_ind = domains[0]
    return clean_name[:72], clean_ind[:64]


def build_cloud_shell_discovery_command(description: str, sap_edition: str = "SAP S/4HANA") -> str:
    """
    Generate a zero-liability Cloud Shell one-liner that runs Skill 0 (sap-usecase-api-advisor)
    using the user's OWN gcloud / Vertex AI credentials and prints clean JSON to paste back.
    """
    safe_desc = description.replace("'", "'\"'\"'").strip()[:800]
    safe_ed = sap_edition.replace("'", "")
    return (
        "# Runs in YOUR Cloud Shell using YOUR Vertex AI credentials (0 server liability)\n"
        "export PROJECT_ID=\"$(gcloud config get-value project)\"\n"
        f"export SAP_EDITION='{safe_ed}'\n"
        f"export USE_CASE_DESC='{safe_desc}'\n"
        "python3 - <<'PY'\n"
        "import json, os, subprocess, urllib.request\n"
        "proj = os.environ['PROJECT_ID']\n"
        "tok = subprocess.check_output(['gcloud', 'auth', 'print-access-token'], text=True).strip()\n"
        "prompt = (\n"
        "  'You are an SAP OData API Advisor. Recommend ONLY real, standard SAP Business Accelerator Hub OData v2/v4 APIs '\n"
        "  f'for {os.environ[\"SAP_EDITION\"]}. Business scenario: {os.environ[\"USE_CASE_DESC\"]}. '\n"
        "  'STRICT ANTI-HALLUCINATION RULE: NEVER invent or guess an API_* service name. If you are not 100% certain a '\n"
        "  'released SAP OData API exists for this scenario, return \"apis\": [] and put exact SAP verification steps '\n"
        "  '(api.sap.com search keywords + SAP T-codes) in customizing_notes. '\n"
        "  'Return ONLY strict JSON with keys: suggested_name, suggested_industry, ecc_equivalent, '\n"
        "  'customizing_notes (list of strings), apis (list of objects with slug, service_name, '\n"
        "  'odata_path, oauth_scope, pfcg_objects, entities, reason).'\n"
        ")\n"
        "url = f'https://us-central1-aiplatform.googleapis.com/v1/projects/{proj}/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent'\n"
        "body = json.dumps({'contents':[{'role':'user','parts':[{'text':prompt}]}],'generationConfig':{'responseMimeType':'application/json','temperature':0.0,'maxOutputTokens':2048}}).encode()\n"
        "req = urllib.request.Request(url, data=body, headers={'Authorization':f'Bearer {tok}','Content-Type':'application/json'})\n"
        "with urllib.request.urlopen(req, timeout=30) as r:\n"
        "  out = json.loads(r.read().decode())\n"
        "print(out['candidates'][0]['content']['parts'][0]['text'])\n"
        "PY"
    )


def normalize_api_entry(raw: dict[str, Any], default_reason: str = "") -> dict[str, Any] | None:
    """Validate and normalize a single discovered SAP OData API entry."""
    svc = str(raw.get("service_name") or "").strip()
    if not svc or len(svc) > 120:
        return None
    # Strip unsafe characters while preserving SAP version suffixes like ;v=0002
    svc = re.sub(r"[^A-Za-z0-9_;=-]", "", svc)
    if not svc:
        return None

    raw_path = str(raw.get("odata_path") or "").strip()
    if not raw_path or not raw_path.startswith("/sap/opu/"):
        raw_path = f"/sap/opu/odata/sap/{svc}/"
    if not raw_path.endswith("/"):
        raw_path += "/"

    raw_slug = str(raw.get("slug") or "").strip()
    if not raw_slug:
        raw_slug = re.sub(r"^z?api_", "", svc.lower())
        raw_slug = re.sub(r"_srv.*$", "", raw_slug)
        raw_slug = re.sub(r";v=\d+$", "", raw_slug)
    slug = _slugify(raw_slug, fallback="sap_odata")

    raw_scope = str(raw.get("oauth_scope") or "").strip()
    if not raw_scope:
        raw_scope = derive_sap_oauth_scope(svc)

    return {
        "slug": slug,
        "service_name": svc,
        "odata_path": raw_path,
        "oauth_scope": raw_scope,
        "pfcg_objects": str(raw.get("pfcg_objects") or "S_SERVICE, S_SCOPE").strip()[:160],
        "entities": str(raw.get("entities") or "Standard OData Entity Sets").strip()[:220],
        "domain": str(raw.get("domain") or "SAP S/4HANA OData").strip()[:80],
        "reason": str(raw.get("reason") or default_reason or "Recommended by sap-usecase-api-advisor").strip()[:220],
        "ecc_bapi": str(raw.get("ecc_bapi") or "").strip()[:160],
        "selected": True,
        "enabled_in_sap": False,
        "verbs": ["read"],
        "isCustom": False,
        "discovered": True,
    }


def normalize_discovered_payload(
    raw_payload: dict[str, Any],
    *,
    description: str = "",
    sap_edition: str = "SAP S/4HANA",
    source: str = "imported_ai_json",
) -> dict[str, Any]:
    """Validate and normalize a JSON payload from BYOK Gemini or pasted Cloud Shell discovery."""
    raw_apis = raw_payload.get("apis")
    if not isinstance(raw_apis, list):
        raise ValueError("Discovered JSON must contain an 'apis' array (may be empty if no verified SAP API exists).")

    apis: list[dict[str, Any]] = []
    seen_svcs: set[str] = set()
    for item in raw_apis[:8]:
        if not isinstance(item, dict):
            continue
        norm = normalize_api_entry(item)
        if norm and norm["service_name"].upper() not in seen_svcs:
            seen_svcs.add(norm["service_name"].upper())
            apis.append(norm)

    low_confidence = len(apis) == 0
    out_of_cat = _detect_out_of_catalog_modules((description or "").lower())
    guidance = _build_verification_guidance(description, sap_edition, out_of_cat) if low_confidence else None

    suggested_name = str(raw_payload.get("suggested_name") or "").strip()
    suggested_industry = str(raw_payload.get("suggested_industry") or "").strip()
    if not suggested_name or not suggested_industry:
        d_name, d_ind = _derive_name_and_industry(description, suggested_name, suggested_industry, apis)
        suggested_name = suggested_name or d_name
        suggested_industry = suggested_industry or d_ind

    notes = raw_payload.get("customizing_notes")
    if isinstance(notes, list):
        clean_notes = [str(n).strip()[:280] for n in notes if str(n).strip()][:6]
    else:
        clean_notes = []
    if not clean_notes:
        clean_notes = (
            list(guidance["steps"])
            if guidance
            else ["Ensure each recommended OData service is activated in /n/IWFND/MAINT_SERVICE with OAuth enabled (when using OAuth)."]
        )

    ecc_eq = str(raw_payload.get("ecc_equivalent") or "").strip()
    if not ecc_eq:
        bapis = [a["ecc_bapi"] for a in apis if a.get("ecc_bapi")]
        ecc_eq = (
            f"On SAP ECC 6.0, wrap {' + '.join(bapis[:3])} via /nSEGW OData v2 services."
            if bapis
            else "On SAP ECC 6.0, wrap the corresponding BAPIs or CDS views via /nSEGW OData v2 services."
        )

    return {
        "ok": True,
        "source": source,
        "low_confidence": low_confidence,
        "verification_guidance": guidance,
        "sap_edition": sap_edition,
        "suggested_name": suggested_name[:72],
        "suggested_industry": suggested_industry[:64],
        "suggested_slug": _slugify(suggested_name, fallback="custom_sap"),
        "matched_domains": sorted({a["domain"] for a in apis if a.get("domain")}),
        "apis": apis,
        "customizing_notes": clean_notes,
        "ecc_equivalent": ecc_eq[:300],
        "cloud_shell_discovery_command": build_cloud_shell_discovery_command(description or suggested_name, sap_edition),
    }


def discover_apis_offline(
    description: str,
    *,
    sap_edition: str = "SAP S/4HANA",
    industry: str = "",
    use_case_name: str = "",
) -> dict[str, Any]:
    """
    Deterministic, zero-IAM, $0-cost SAP OData API discovery grounded in
    .agents/skills/sap-usecase-api-advisor/ (Skill 0).
    """
    raw_desc = (description or "").strip()
    combined = " ".join(part for part in (use_case_name, industry, raw_desc) if part).strip()
    if len(combined) < 4:
        raise ValueError("Describe your SAP business problem (at least a few words) to discover matching SAP OData APIs.")
    if len(combined) > MAX_DESCRIPTION_CHARS:
        raise ValueError(f"Description exceeds maximum length ({MAX_DESCRIPTION_CHARS} characters).")

    lowered = combined.lower()
    tokens = _tokenize(combined)

    scored: list[tuple[float, list[str], dict[str, Any]]] = []
    for entry in VERIFIED_SAP_API_INDEX:
        score = 0.0
        reasons: list[str] = []

        # Exact service name mention gets top weight
        if entry["service_name"].lower().split(";")[0] in lowered:
            score += 12.0
            reasons.append(f"explicitly mentions {entry['service_name']}")

        # Multi-word / acronym phrase matches (word-boundary precision — avoids 'otif' in 'notifications'
        # while cleanly matching plurals like 'purchase orders' and hyphenated forms like 'three-way match')
        phrase_hay = re.sub(r"[-]+", " ", lowered)
        for phrase in entry["phrases"]:
            norm_phrase = re.sub(r"[-]+", " ", phrase)
            if re.search(rf"\b{re.escape(norm_phrase)}(?:s|es)?\b", phrase_hay):
                score += 4.5
                reasons.append(f"matches '{phrase}'")

        # Token & T-code/table matches
        matched_kw = [kw for kw in entry["keywords"] if kw in tokens]
        if matched_kw:
            score += min(len(matched_kw) * 1.8, 7.2)
            reasons.append("keywords: " + ", ".join(matched_kw[:4]))

        if score > 0:
            scored.append((score, reasons, entry))

    scored.sort(key=lambda item: (-item[0], item[2]["service_name"]))

    # Select top 2 to 5 APIs (avoid noisy weak tail matches)
    selected_scored: list[tuple[float, list[str], dict[str, Any]]] = []
    top_score = scored[0][0] if scored else 0.0
    out_of_catalog = _detect_out_of_catalog_modules(lowered)

    # Honest Abstention Guardrail:
    # If an out-of-catalog SAP module (e.g., Treasury/TRM, IS-U, RE-FX, EWM, HR/Payroll, FI-AA)
    # is requested without a strong verified core match (top_score < 6.0), NEVER guess a misleading
    # generic API — abstain honestly (apis=[]) and provide SAP Business Accelerator Hub + T-code guidance.
    if scored and not (out_of_catalog and top_score < 6.0):
        threshold = max(1.8, top_score * 0.22)
        for item in scored:
            if len(selected_scored) >= 5:
                break
            if item[0] >= threshold or len(selected_scored) < 2:
                selected_scored.append(item)

    apis: list[dict[str, Any]] = []
    notes: list[str] = []
    bapis: list[str] = []
    seen_services: set[str] = set()

    # Preserve explicitly mentioned custom SAP Z* / Y* OData services (e.g., Z_WARRANTY_CLAIMS_SRV)
    for custom_svc in dict.fromkeys(re.findall(r"\b[ZY][A-Z0-9_]{2,}_SRV\b", combined, flags=re.IGNORECASE)):
        svc_upper = custom_svc.upper()
        if svc_upper in seen_services:
            continue
        seen_services.add(svc_upper)
        slug = _slugify(svc_upper.removeprefix("Z_").removeprefix("Y_").removesuffix("_SRV"), fallback="custom_z_srv")
        norm_custom = normalize_api_entry(
            {
                "slug": slug,
                "service_name": svc_upper,
                "odata_path": f"/sap/opu/odata/sap/{svc_upper}/",
                "oauth_scope": derive_sap_oauth_scope(svc_upper),
                "pfcg_objects": "S_SERVICE, S_SCOPE",
                "domain": "Custom Z* / ABAP",
                "verbs": ["read"],
            },
            default_reason=f"Explicitly mentioned custom SAP service {svc_upper}",
        )
        if norm_custom:
            apis.append(norm_custom)

    for _, reasons, entry in selected_scored:
        reason_str = "; ".join(reasons[:2]).capitalize()
        norm = normalize_api_entry(entry, default_reason=reason_str)
        if norm and norm["service_name"].upper() not in seen_services:
            seen_services.add(norm["service_name"].upper())
            apis.append(norm)
        if entry.get("note") and entry["note"] not in notes:
            notes.append(entry["note"])
        if entry.get("ecc_bapi") and entry["ecc_bapi"] not in bapis:
            bapis.append(entry["ecc_bapi"])

    low_confidence = len(apis) == 0
    guidance = _build_verification_guidance(raw_desc or combined, sap_edition, out_of_catalog) if low_confidence else None

    if sap_edition == "SAP ECC 6.0":
        notes.insert(
            0,
            "SAP ECC 6.0 mode: wrap the listed BAPIs via /nSEGW OData v2 (or CDS views) for full per-user sy-uname OAuth principal propagation.",
        )
    if guidance:
        notes = [guidance["message"], *guidance["steps"]]

    suggested_name, suggested_industry = _derive_name_and_industry(
        raw_desc or combined, use_case_name, industry, apis
    )
    if out_of_catalog and not apis and not (industry or "").strip():
        suggested_industry = out_of_catalog[0]["module"][:64]
    ecc_eq = (
        f"On SAP ECC 6.0, expose {' + '.join(bapis[:4])} via /nSEGW OData v2 services."
        if bapis
        else "On SAP ECC 6.0, wrap the corresponding BAPIs via /nSEGW OData v2 services."
    )

    return {
        "ok": True,
        "source": "offline_skill_catalog",
        "low_confidence": low_confidence,
        "verification_guidance": guidance,
        "sap_edition": sap_edition,
        "suggested_name": suggested_name,
        "suggested_industry": suggested_industry,
        "suggested_slug": _slugify(suggested_name, fallback="custom_sap"),
        "matched_domains": sorted({a["domain"] for a in apis if a.get("domain")}),
        "apis": apis,
        "customizing_notes": notes[:5],
        "ecc_equivalent": ecc_eq,
        "cloud_shell_discovery_command": build_cloud_shell_discovery_command(raw_desc or combined, sap_edition),
    }


def _load_skill_grounding_excerpt() -> str:
    parts: list[str] = []
    if SKILL_MD_PATH.is_file():
        parts.append(SKILL_MD_PATH.read_text(encoding="utf-8", errors="ignore")[:3500])
    if CATALOG_MD_PATH.is_file():
        parts.append(CATALOG_MD_PATH.read_text(encoding="utf-8", errors="ignore")[:8500])
    return "\n\n---\n\n".join(parts)


def discover_apis_byok(
    description: str,
    byok_api_key: str,
    *,
    sap_edition: str = "SAP S/4HANA",
    industry: str = "",
    use_case_name: str = "",
) -> dict[str, Any]:
    """
    Optional ephemeral BYO Gemini API Key discovery grounded directly in Skill 0
    (SKILL.md + sap_usecase_api_catalog.md). Zero server IAM credentials used;
    API key is never logged, stored, or returned in any error message.
    """
    raw_desc = (description or "").strip()
    if len(raw_desc) < 4:
        raise ValueError("Describe your SAP business problem before running AI Discovery.")
    if len(raw_desc) > MAX_DESCRIPTION_CHARS:
        raise ValueError(f"Description exceeds maximum length ({MAX_DESCRIPTION_CHARS} characters).")

    key = (byok_api_key or "").strip()
    if len(key) < 20 or len(key) > 200 or not re.match(r"^[A-Za-z0-9_-]+$", key):
        raise ValueError("Invalid BYO Gemini API key format.")

    grounding = _load_skill_grounding_excerpt()
    system_text = (
        "You are an SAP OData API Advisor. "
        "Recommend ONLY real, verified SAP S/4HANA Business Accelerator Hub OData v2/v4 APIs "
        "(or realistic Z* SEGW wrappers ONLY when SAP ECC 6.0 or custom Z-tables are explicitly requested). "
        "STRICT ANTI-HALLUCINATION RULE: NEVER invent, guess, or extrapolate an SAP API_* service name. "
        "If you are NOT 100% certain a released SAP Business Accelerator Hub OData API exists for the user's module, "
        "return an EMPTY list \"apis\": [] and put clear verification guidance (SAP Business Accelerator Hub search keywords "
        "and relevant SAP GUI T-codes) in \"customizing_notes\". "
        "Return STRICT JSON matching this schema:\n"
        "{\n"
        '  "suggested_name": "Concise Use-Case Title",\n'
        '  "suggested_industry": "Industry / SAP Module",\n'
        '  "ecc_equivalent": "ECC 6.0 /nSEGW BAPI mapping summary",\n'
        '  "customizing_notes": ["Important SAP functional / verification watchout"],\n'
        '  "apis": [\n'
        "    {\n"
        '      "slug": "short_snake_slug",\n'
        '      "service_name": "API_EXAMPLE_SRV",\n'
        '      "odata_path": "/sap/opu/odata/sap/API_EXAMPLE_SRV/",\n'
        '      "oauth_scope": "ZAPI_EXAMPLE_SRV_0001",\n'
        '      "pfcg_objects": "M_BEST_BUK, ...",\n'
        '      "entities": "A_ExampleHeader, A_ExampleItem",\n'
        '      "domain": "SAP Module Name",\n'
        '      "reason": "1-sentence rationale tied to user scenario"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "GROUNDING REFERENCE:\n"
        + grounding
    )
    user_text = (
        f"SAP Edition: {sap_edition}\n"
        f"Optional Name Hint: {use_case_name or '(auto)'}\n"
        f"Optional Industry Hint: {industry or '(auto)'}\n"
        f"Business Problem / Goal:\n{raw_desc}\n\n"
        "Return up to 5 verified SAP OData services (read-only Day-1 priority) in strict JSON, OR \"apis\": [] with verification steps if uncertain."
    )

    # Pass API key via x-goog-api-key header (never in URL query string!)
    endpoint = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": system_text}]},
        "contents": [{"role": "user", "parts": [{"text": user_text}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.0,
            "maxOutputTokens": 2048,
        },
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            resp_json = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Never leak request headers or key in error messages
        raise ValueError(
            f"Gemini API returned HTTP {exc.code}. Verify your BYO Gemini API key or switch to Offline Catalog Discovery."
        ) from None
    except Exception:
        raise ValueError(
            "Unable to reach Gemini API with your BYO key. Try Offline Catalog Discovery or run the Cloud Shell command instead."
        ) from None

    try:
        raw_text = resp_json["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(raw_text)
    except Exception:
        raise ValueError("Gemini API returned an unexpected response format. Please retry or use Offline Catalog Discovery.") from None

    return normalize_discovered_payload(
        parsed,
        description=raw_desc,
        sap_edition=sap_edition,
        source="byok_gemini_skill",
    )
