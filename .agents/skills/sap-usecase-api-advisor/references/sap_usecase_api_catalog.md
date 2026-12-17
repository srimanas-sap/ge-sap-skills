# Industry-Indexed SAP Use-Case → OData API Reference Catalog

This reference maps common industry and cross-enterprise SAP business scenarios to verified **SAP S/4HANA standard OData (v2/v4) APIs**, **SAP ECC 6.0 `SEGW`/BAPI equivalents**, **`PFCG` authorization objects**, and **future-release modular plug-in seams**.

> **Scope Principle**: Every blueprint below isolates **Core SAP OData Scope (Release 1)** so teams can deploy and govern the SAP agent standalone first, while documenting clean **Future-Release Plug-In Seams** (non-SAP apps, legacy DBs, unstructured PDFs, public BigQuery datasets) that attach later without modifying the SAP MCP layer.

---

## 1. Automotive & Industrial Manufacturing

### 1A. Vehicle / Product Recall, Defect & Warranty Traceability
- **Business Goal**: Trace defective supplier/internal component batches to affected serialized vehicles/equipment (`VIN` / `EQUNR`), inspect field defect & RMA return quality lots, check customer installation/warranty status, and prepare recall repair or replacement-part actions.
- **Core SAP S/4HANA OData APIs**:
  | MCP Slug | Technical Service Name | OData Path | Default OAuth Scope | Key Entity Sets & Keys | Primary `PFCG` Objects |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | `equipment` | `API_EQUIPMENT` | `/sap/opu/odata/sap/API_EQUIPMENT/` | `ZAPI_EQUIPMENT_0001` | `Equipment` (`Equipment` 18-char `ALPHA`, `SerialNumber`, `Material`, `Customer`) | `I_BEGRP`, `I_SWERK`, `I_INGRP` |
  | `batch` | `API_BATCH_SRV` | `/sap/opu/odata/sap/API_BATCH_SRV/` | `ZAPI_BATCH_SRV_0001` | `Batch`, `BatchPlant`, `BatchCharcValue` (`Material`, `Batch`, `Plant`) | `M_MATE_CHG`, `M_MATE_WRK` |
  | `defect` | `API_DEFECT_SRV` | `/sap/opu/odata/sap/API_DEFECT_SRV/` | `ZAPI_DEFECT_SRV_0001` | `A_Defect` (`DefectInternalID`, `Material`, `Batch`, `Equipment`, `DefectCode`) | `Q_QMEL`, `Q_MATERIAL` |
  | `inspection` | `API_INSPECTIONLOT_SRV` | `/sap/opu/odata/sap/API_INSPECTIONLOT_SRV/` | `ZAPI_INSPECTIONLOT_SRV_0001` | `A_InspectionLot`, `A_InspLotUsageDecision` (`InspectionLot` 12-char) | `Q_INSPLOT`, `Q_UD_CODE` |
  | `service_order` | `API_MAINTENANCEORDER` | `/sap/opu/odata/sap/API_MAINTENANCEORDER/` | `ZAPI_MAINTENANCEORDER_0001` | `MaintenanceOrder` (`MaintenanceOrder` 12-char `ALPHA`, `Equipment`) | `I_AUART`, `I_IWERK` |
- **SAP Customizing / Automotive Watchouts**:
  - Pad `Equipment` (`EQUNR`) to 18 characters (`ALPHA`) and `InspectionLot` / `MaintenanceOrder` to 12 characters when numeric.
  - If the customer uses **SAP Automotive Warranty Claim Management (`LO-WTY` / `WTYRCL`)** or **Vehicle Management System (`IS-A-VMS` `VELO`)**, expose a thin read-only CDS view (`@OData.publish: true`, e.g., `ZAPI_WTY_RECALL_CDS`) over `PNWTYH` / `PNWTYV` / `VLCVEHICLE` alongside the standard APIs above.
- **SAP ECC 6.0 Equivalent**: Wrap `BAPI_EQUI_GETDETAIL`, `BAPI_BATCH_GET_DETAIL`, `BAPI_QUALNOT_GETDETAIL`, and `BAPI_ALM_ORDER_GET_DETAIL` in `/nSEGW`.
- **Future-Release Modular Plug-In Seams**: NHTSA public recall/complaint BigQuery datasets, supplier 8D quality PDF reports in GCS/Drive, connected-vehicle telematics DBs.

### 1B. Production Bottleneck, Component Shortage & Shop-Floor Quality Triage
- **Core SAP S/4HANA OData APIs**:
  - `prod_order`: `API_PRODUCTION_ORDER_2_SRV` (`A_ProductionOrder_2`, `A_ProductionOrderComponent_2` — `C_AFKO_AWA`)
  - `stock`: `API_MATERIAL_STOCK_SRV` (`A_MatlStkInAcctMod` — `M_MATE_WRK`)
  - `bom`: `API_BILL_OF_MATERIAL_SRV;v=0002` (`MaterialBOM`, `MaterialBOMItem` — `C_STUE_BER`)
  - `inspection`: `API_INSPECTIONLOT_SRV` (`A_InspectionLot` — `Q_INSPLOT`)
- **SAP ECC 6.0 Equivalent**: `/nSEGW` wrapper over `BAPI_PRODORD_GET_DETAIL` and `BAPI_MATERIAL_AVAILABILITY`.

---

## 2. Finance & Procurement — Cross-Industry (`FI / AP / AR / MM`)

### 2A. AP / AR Duplicate Invoice Detection & 3-Way Match Audit
- **Business Goal**: Detect potential duplicate supplier invoices (including cross-channel duplicates posted directly in `FI` `FB60` vs. `MM` `MIRO`), verify 3-way match against Purchase Orders and Goods Receipts, and audit vendor master duplicate-check controls before payment runs (`F110`).
- **Core SAP S/4HANA OData APIs**:
  | MCP Slug | Technical Service Name | OData Path | Default OAuth Scope | Key Entity Sets & Keys | Primary `PFCG` Objects |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | `supplier_invoice` | `API_SUPPLIERINVOICE_PROCESS_SRV` | `/sap/opu/odata/sap/API_SUPPLIERINVOICE_PROCESS_SRV/` | `ZAPI_SUPPLIERINVOICE_PROCESS_SRV_0001` | `A_SupplierInvoice`, `A_SuplrInvcItemPurOrdRef` (`SupplierInvoice`, `FiscalYear`, `InvoicingParty`, `ReferenceDocument`) | `M_RECH_BUK`, `M_RECH_WRK` |
  | `fi_items` | `API_OPLACCTGDOCITEMCUBE_SRV` | `/sap/opu/odata/sap/API_OPLACCTGDOCITEMCUBE_SRV/` | `ZAPI_OPLACCTGDOCITEMCUBE_SRV_0001` | `A_OperationalAcctgDocItemCube` (`CompanyCode`, `AccountingDocument`, `Supplier`, `Customer`, `DocumentReferenceID`, `AmountInCompanyCodeCurrency`) | `F_BKPF_BUK`, `F_LFA1_BUK`, `F_KNA1_BUK` |
  | `purchase_order` | `API_PURCHASEORDER_PROCESS_SRV` | `/sap/opu/odata/sap/API_PURCHASEORDER_PROCESS_SRV/` | `ZAPI_PURCHASEORDER_PROCESS_SRV_0001` | `A_PurchaseOrder`, `A_PurchaseOrderItem` (`PurchaseOrder` 10-char `ALPHA`) | `M_BEST_BUK`, `M_BEST_EKG`, `M_BEST_EKO` |
  | `goods_receipt` | `API_MATERIAL_DOCUMENT_SRV` | `/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV/` | `ZAPI_MATERIAL_DOCUMENT_SRV_0001` | `A_MaterialDocumentHeader`, `A_MaterialDocumentItem` (`MaterialDocument`, `MaterialDocumentYear`, `PurchaseOrder`) | `M_MSEG_BWA`, `M_MSEG_WWA` |
  | `business_partner` | `API_BUSINESS_PARTNER` | `/sap/opu/odata/sap/API_BUSINESS_PARTNER/` | `ZAPI_BUSINESS_PARTNER_0001` | `A_Supplier`, `A_SupplierCompany`, `A_BusinessPartnerBank` (`Supplier` 10-char `ALPHA`, `IsToBeCheckedForDuplicates`) | `F_LFA1_BUK`, `B_BUPA_RLT` |
- **SAP Functional / Customizing Watchouts**:
  - **Always filter `A_OperationalAcctgDocItemCube` by `CompanyCode` + `FiscalYear` + (`Supplier` or `Customer` or `DocumentReferenceID`)** — never run unfiltered scans on `ACDOCA`/`BSEG`.
  - Verify Supplier Master (`BP` role `FLVN00` → Company Code Payment Transactions) has **"Check Double Invoice" (`LFB1-REPRF` / `IsToBeCheckedForDuplicates`)** enabled, and SAP Message Area `M8` (`108`, `462`, `804`, `805`) is set to `Error (E)` rather than `Warning (W)` if write APIs are ever enabled in Phase 2.
  - Note: `DocumentReferenceID` (`XBLNR`) fuzzy variations (e.g., `INV-1001` vs `INV1001` or same gross amount ±3 days) should be checked in `AGENT_SYSTEM_INSTRUCTION` by querying supplier open/cleared items over a date window!
- **SAP ECC 6.0 Equivalent**: `/nSEGW` wrapper over `BAPI_INCOMINGINVOICE_GETLIST`, `BAPI_AP_ACC_GETOPENITEMS` / `BAPI_AP_ACC_GETBALANCEDITEMS`, and `BAPI_PO_GETDETAIL1`.
- **Future-Release Modular Plug-In Seams**: Incoming vendor invoice PDFs in Gmail/GCS/DocAI, Concur/Coupa non-SAP spend MCPs, sanctions/bank-account verification APIs.

### 2B. Accounts Receivable (`AR`) Credit-Block, Overdue DSO & Customer Dispute Triage
- **Core SAP S/4HANA OData APIs**:
  - `ar_items`: `API_OPLACCTGDOCITEMCUBE_SRV` (`A_OperationalAcctgDocItemCube` filtered by `FinancialAccountType eq 'D'` — `F_KNA1_BUK`)
  - `sales_order`: `API_SALES_ORDER_SRV` (`A_SalesOrder` checking `TotalCreditCheckStatus` — `V_VBAK_VKO`)
  - `billing`: `API_BILLING_DOCUMENT_SRV` (`A_BillingDocument`, `A_BillingDocumentItem` — `V_VBRK_FKA`)
  - `business_partner`: `API_BUSINESS_PARTNER` (`A_Customer`, `A_CustomerCompany` — `F_KNA1_BUK`)

### 2C. Record-to-Report (`FI/CO`) Cost-Center Variance & Period-End Close Triage
- **Core SAP S/4HANA OData APIs**:
  - `journal_items`: `API_JOURNALENTRYITEMBASIC_SRV` (`A_JournalEntryItemBasic` — `F_BKPF_BUK`, `K_CCA`)
  - `acctg_cube`: `API_OPLACCTGDOCITEMCUBE_SRV` (`A_OperationalAcctgDocItemCube` — `F_BKPF_BUK`)
  - `cost_center`: `API_COSTCENTER_SRV` (`A_CostCenter`, `A_CostCenterText` — `K_CSKS`)

### 2D. Enterprise Trial Balance Report & Multi-Ledger Close Triage (`FI-GL` / Central Finance `CFIN`)
- **Business Goal**: Generate real-time Trial Balances (Opening Balance, Period Debits/Credits, Ending Balance) across Ledgers (`0L` / `2L`), Company Codes, Profit Centers, Segments, and Currencies (`HSL` / `KSL`) directly from SAP S/4HANA / Central Finance (`ACDOCA`), flag material period-over-period flux or clearing/suspense anomalies, and drill into Universal Journal line items.
- **Core SAP S/4HANA OData APIs**:
  | MCP Slug | Technical Service Name | OData Path | Default OAuth Scope | Key Entity Sets & Keys | Primary `PFCG` Objects |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | `trial_balance` | `C_TRIALBALANCE_CDS` | `/sap/opu/odata/sap/C_TRIALBALANCE_CDS/` | `ZC_TRIALBALANCE_CDS_0001` | `C_TRIALBALANCE(P_FromPostingDate, P_ToPostingDate)/Results` (`Ledger`, `CompanyCode`, `GLAccount`, `ProfitCenter`, `Segment`, `StartingBalanceAmtInCoCodeCrcy`, `DebitAmountInCoCodeCrcy`, `CreditAmountInCoCodeCrcy`, `EndingBalanceAmtInCoCodeCrcy`, `*InGlobalCrcy`, `LogicalSystem`) | `F_BKPF_BUK`, `F_BKPF_GSB`, `F_FAGL_LDR`, `K_PCA`, `S_RS_COMP` |
  | `journal_items` | `API_JOURNALENTRYITEMBASIC_SRV` | `/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/` | `ZAPI_JOURNALENTRYITEMBASIC_SRV_0001` | `A_JournalEntryItemBasic` (`ACDOCA` Ledger View — `Ledger`, `CompanyCode`, `FiscalYear`, `FiscalPeriod`, `GLAccount`) | `F_BKPF_BUK`, `F_BKPF_KOA`, `F_FAGL_LDR`, `K_PCA` |
  | `gl_accounts` | `API_GLACCOUNTINCHARTOFACCOUNTS_SRV` | `/sap/opu/odata/sap/API_GLACCOUNTINCHARTOFACCOUNTS_SRV/` | `ZAPI_GLACCOUNTINCHARTOFACCOUNTS_SRV_0001` | `A_GLAccountInChartOfAccounts`, `A_GLAccountText`, `A_GLAccountInCompanyCode` (`ChartOfAccounts`, `GLAccount` 10-char `ALPHA`) | `F_SKA1_BUK`, `F_SKA1_KTP` |
  | `company_code` | `API_COMPANYCODE_SRV` | `/sap/opu/odata/sap/API_COMPANYCODE_SRV/` | `ZAPI_COMPANYCODE_SRV_0001` | `A_CompanyCode` (`CompanyCode`, `Currency`, `ChartOfAccounts`, `FiscalYearVariant`) | `F_BKPF_BUK` |
  | `profit_center` | `API_PROFITCENTER_SRV` | `/sap/opu/odata/sap/API_PROFITCENTER_SRV/` | `ZAPI_PROFITCENTER_SRV_0001` | `A_ProfitCenter`, `A_ProfitCenterText` (`ControllingArea`, `ProfitCenter` 10-char `ALPHA`, `Segment`) | `K_PCA` |
- **SAP Functional / Customizing Watchouts**:
  - **Prefer `API_JOURNALENTRYITEMBASIC_SRV` (`A_JournalEntryItemBasic`, `ACDOCA` Ledger View)** filtered by `CompanyCode` + `Ledger` (`'0L'`) + explicit `$select` and `$top <= 50` for live multi-ledger balance aggregation, line-item flux drill-down, and Profit Center close triage.
  - **Pre-activated CDS OAuth scope (`C_TRIALBALANCE_CDS`)**: If `ZC_TRIALBALANCE_CDS_0001` is missing in `/nSOAUTH2` (`OA2_SD_SC`), run `/nSA38` → `/IWFND/R_OAUTH_SCOPES` (`Service Doc. Identifier = ZC_TRIALBALANCE_CDS_0001`, Create OAuth scope). Grant `S_RS_COMP` (`ACTVT = 03, 16`), verify balance carryforward (`FAGLGVTR`), and zero-pad numeric `GLAccount` & `ProfitCenter` to 10 chars (`ALPHA`).
- **SAP ECC 6.0 Equivalent**: `/nSEGW` or Application Integration RFC wrapper over `BAPI_GL_GETGLACCPERIODBALANCES`, `BAPI_GL_GETGLACCBALANCE`, `BAPI_GL_ACC_GETDETAIL`, and `BAPI_COMPANYCODE_GETLIST`.
- **Future-Release Modular Plug-In Seams**: Account reconciliation platforms (e.g., BlackLine), SEC/disclosure reporting suites (e.g., Workiva), planning/profitability/tax engines (SAP Analytics Cloud, PaPM, OneSource), and cloud data lakehouses (Snowflake, Databricks, BigQuery).

---

## 3. Retail, Wholesale & Consumer Goods (`CPG`)

### 3A. Order-to-Cash (`O2C`) OTIF Backorder, ATP & Allocation Triage
- **Core SAP S/4HANA OData APIs**:
  - `sales_order`: `API_SALES_ORDER_SRV` (`A_SalesOrder`, `A_SalesOrderItem`, `A_SalesOrderScheduleLine` — `V_VBAK_VKO`)
  - `order_sim`: `API_SALES_ORDER_SIMULATION_SRV` (`A_SalesOrderSimulation` — `$0` SAP Digital Access ATP & pricing check)
  - `stock`: `API_MATERIAL_STOCK_SRV` (`A_MatlStkInAcctMod` — `M_MATE_WRK`)
  - `delivery`: `API_OUTBOUND_DELIVERY_SRV;v=0002` (`A_OutbDeliveryHeader`, `A_OutbDeliveryItem` — `V_LIKP_VST`)
  - `business_partner`: `API_BUSINESS_PARTNER` (`A_CustomerSalesArea` — `V_KNA1_VKO`)

### 3B. Customer Returns, Claims & Credit-Memo Audit
- **Core SAP S/4HANA OData APIs**:
  - `customer_return`: `API_CUSTOMER_RETURN_SRV` (`A_CustomerReturn`, `A_CustomerReturnItem` — `V_VBAK_VKO`)
  - `credit_memo_req`: `API_CREDIT_MEMO_REQUEST_SRV` (`A_CreditMemoRequest` — `V_VBAK_VKO`)
  - `billing`: `API_BILLING_DOCUMENT_SRV` (`A_BillingDocument` — `V_VBRK_FKA`)

---

## 4. Life Sciences, Pharma, Food & Chemicals

### 4A. GxP Batch Release, Cold-Chain Deviation & Shelf-Life (`SLED`) Quarantine
- **Core SAP S/4HANA OData APIs**:
  - `batch`: `API_BATCH_SRV` (`Batch` including `ShelfLifeExpirationDate`, `ManufactureDate`, `BatchRestrictedUseStatus` — `M_MATE_CHG`)
  - `inspection`: `API_INSPECTIONLOT_SRV` (`A_InspectionLot`, `A_InspLotUsageDecision` — `Q_INSPLOT`)
  - `stock`: `API_MATERIAL_STOCK_SRV` (`A_MatlStkInAcctMod` checking unrestricted vs. quality-inspection `02` vs. blocked `07` stock — `M_MATE_WRK`)
  - `mat_doc`: `API_MATERIAL_DOCUMENT_SRV` (`A_MaterialDocumentItem` batch movement genealogy — `M_MSEG_WWA`)
  - `product`: `API_PRODUCT_SRV` (`A_Product`, `A_ProductStorage` — `M_MATE_MAN`)

---

## 5. Energy, Utilities, Mining & Heavy Asset Industries (`EAM / PM`)

### 5A. Unplanned Asset Downtime, Work-Order Backlog & MRO Spare-Parts Readiness
- **Core SAP S/4HANA OData APIs**:
  - `maint_notif`: `API_MAINTNOTIFICATION` (`MaintenanceNotification`, `MaintenanceNotificationItem` — `I_QMEL`)
  - `maint_order`: `API_MAINTENANCEORDER` (`MaintenanceOrder`, `MaintenanceOrderOperation`, `MaintenanceOrderComponent` — `I_AUART`, `I_IWERK`)
  - `equipment`: `API_EQUIPMENT` (`Equipment` — `I_SWERK`)
  - `func_loc`: `API_FUNCTIONALLOCATION` (`FunctionalLocation` — `I_ILOA`)
  - `stock`: `API_MATERIAL_STOCK_SRV` (`A_MatlStkInAcctMod` for MRO spare parts availability — `M_MATE_WRK`)

---

## 6. High Tech, Electronics & Aerospace

### 6A. Contract Manufacturer (`CM`) Subcontracting PO & Component Shortage Triage
- **Core SAP S/4HANA OData APIs**:
  - `purchase_order`: `API_PURCHASEORDER_PROCESS_SRV` (`A_PurchaseOrderItem`, `A_PurchaseOrderScheduleLine`, `A_PurOrdAccountAssignment` — `M_BEST_EKO`)
  - `purchase_req`: `API_PURCHASEREQ_PROCESS_SRV` (`A_PurchaseRequisitionItem` — `M_BANF_EKO`)
  - `stock`: `API_MATERIAL_STOCK_SRV` (`A_MatlStkInAcctMod` including subcontractor special stock `InventorySpecialStockType eq 'O'` — `M_MATE_WRK`)
  - `bom`: `API_BILL_OF_MATERIAL_SRV;v=0002` (`MaterialBOMItem` — `C_STUE_BER`)

---

## 7. SAP ECC 6.0 & Custom `Z*` Service Guidance

When a customer runs **SAP ECC 6.0** (where many S/4HANA `API_*` CDS services do not exist) or has custom `Z*` tables:
1. Check `/n/IWFND/MAINT_SERVICE` first for existing SAP Fiori / Gateway `CB_*`, `SRA*`, or `Z*` OData v2 services.
2. On **SAP ECC 6.0 on HANA / NetWeaver 7.50+**, create a read-only ABAP CDS view with `@OData.publish: true` (exposes `<CDS_NAME>_CDS` automatically) or wrap existing Remote-Enabled Function Modules (`BAPI_*`) in **`/nSEGW`** (`Map to Data Source` → RFC).
3. Activate the resulting `Z*` service with **"Enable OAuth for Service"** checked—`odata_mcp_go` introspects custom `Z*` `$metadata` identically to standard SAP APIs.

---

## 8. Modular Plug-In Seams for Future Releases (Zero Changes to SAP Core)

Keep Release 1 strictly focused on the SAP OData MCP stack above. When ready to expand in Release 2+, plug external sources into the **same** Gemini Enterprise App or ADK `root_agent.tools` list:
- **Unstructured Documents (PDFs, Contracts, Quality Bulletins, Invoices)**: Attach GCS / Google Drive / SharePoint Data Stores to the same `gemini_enterprise_engine_id`.
- **Legacy SQL Databases (Oracle, SQL Server, Db2, AlloyDB, Cloud SQL)**: Add a separate **Google MCP Toolbox for Databases** Cloud Run toolset into `root_agent.tools` alongside `sap_odata_toolsets`.
- **Public & Enterprise Analytics Datasets**: Attach BigQuery Data Stores / Cortex views (e.g., NHTSA recalls, weather, commodity indices) in Gemini Enterprise.
- **Non-SAP SaaS Apps (Salesforce, ServiceNow, Jira, Workday)**: Register peer MCP connectors or A2A agents onto the same Gemini Enterprise Assistant.
