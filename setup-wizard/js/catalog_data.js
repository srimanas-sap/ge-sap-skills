/**
 * Industry-Indexed SAP Use-Case -> OData API Catalog & Integration Options
 * Synchronized with .agents/skills/sap-usecase-api-advisor/references/sap_usecase_api_catalog.md
 */

/**
 * Derive the deterministic SAP Gateway CHAR 40 OAuth 2.0 Scope ID (`/IWFND/MED_MDL_SRG_IDENTIFIER`).
 * Format: `Z<base[:34]>_<ver4>` (or `<base[:35]>_<ver4>` if already Z-prefixed).
 */
export function deriveSapOAuthScope(serviceName) {
  const raw = String(serviceName || '').trim().toUpperCase();
  if (!raw) return '';
  const [basePart, verPart = '0001'] = raw.split(';V=');
  const cleanBase = basePart.replace(/[^A-Z0-9_]/g, '');
  const cleanVer = (verPart.replace(/[^0-9]/g, '') || '0001').padStart(4, '0').slice(-4);
  const prefix = cleanBase.startsWith('Z') ? '' : 'Z';
  const maxBase = 35 - prefix.length;
  return `${prefix}${cleanBase.slice(0, maxBase)}_${cleanVer}`;
}

export const INTEGRATION_OPTIONS = [
  {
    id: 'nobtp',
    label: 'OAuth 2.0 Direct (No SAP BTP)',
    shortLabel: 'OAuth No BTP',
    maturity: 'verified',
    maturityLabel: 'Live-Verified (S/4HANA + Apigee)',
    badge: 'Cloud Run BYO-MCP · Native ABAP SOAUTH2 · $0 BTP',
    icon: 'bolt',
    defaultPattern: 'adk_agent_engine',
    supportsDirectMcp: true,
    usesCloudRun: true,
    usesAdk: true,
    flow: [
      'Gemini Enterprise',
      'ADK Agent Engine (Dual Header)',
      'Private Cloud Run (odata_mcp_go + Proxy)',
      'Private VPC / Interconnect',
      'SAP NetWeaver SOAUTH2 + PFCG'
    ],
    summary:
      'Best when SAP S/4HANA or ECC is reachable via Cloud Interconnect, HA VPN, or RISE/GCP VPC and you want $0 SAP BTP middleware cost with full named-user PFCG principal propagation.'
  },
  {
    id: 'btp_pp',
    label: 'SAP BTP Principal Propagation (XSUAA + Destination + Cloud Connector)',
    shortLabel: 'BTP Principal Propagation',
    maturity: 'verified',
    maturityLabel: 'Live-Verified (BTP PP)',
    badge: 'Cloud Run BYO-MCP · AUTH_MODE=btp_pp · SCC CERTRULE',
    icon: 'verified_user',
    defaultPattern: 'adk_agent_engine',
    supportsDirectMcp: true,
    usesCloudRun: true,
    usesAdk: true,
    flow: [
      'Gemini Enterprise (XSUAA OAuth)',
      'ADK Agent Engine',
      'Cloud Run Metering Proxy (OAuth2SAMLBearerAssertion)',
      'SAP BTP Destination + Cloud Connector',
      'SAP CERTRULE + PFCG'
    ],
    summary:
      'Best when corporate security permits only outbound SAP Cloud Connector tunnels and standardizes on SAP BTP XSUAA + Destination Service for short-lived certificate principal propagation.'
  },
  {
    id: 'sap_mcp_btp',
    label: 'Managed SAP MCP Gateway on SAP BTP',
    shortLabel: 'SAP MCP on BTP',
    maturity: 'preview',
    maturityLabel: 'Preview · Template',
    badge: 'BTP-Hosted MCP · Skips Cloud Run · ADK or Direct Connector',
    icon: 'hub',
    defaultPattern: 'adk_agent_engine',
    supportsDirectMcp: true,
    usesCloudRun: false,
    usesAdk: true,
    flow: [
      'Gemini Enterprise (XSUAA / IAS OAuth)',
      'ADK Agent Engine (Delegated Bearer)',
      'Managed SAP MCP Gateway on BTP',
      'SAP Cloud Connector',
      'SAP S/4HANA / ECC PFCG'
    ],
    summary:
      'Best when your central SAP BTP CoE already hosts and governs a managed MCP Gateway on BTP. Skips Cloud Run BYO-MCP deployment completely and connects Gemini Enterprise directly to BTP MCP endpoints.'
  },
  {
    id: 'joule_a2a',
    label: 'Open Agent2Agent (A2A) Federation with SAP Joule',
    shortLabel: 'SAP Joule A2A',
    maturity: 'preview',
    maturityLabel: 'Preview · Template',
    badge: 'Open A2A (/.well-known/agent.json) · Skips Cloud Run & ADK',
    icon: 'swap_horiz',
    defaultPattern: 'joule_a2a',
    supportsDirectMcp: false,
    usesCloudRun: false,
    usesAdk: false,
    usesOAuth: true,
    flow: [
      'Gemini Enterprise Front Door',
      'Federated IAS / XSUAA OAuth',
      'Open A2A Protocol (/.well-known/agent.json)',
      'SAP Joule (BTP AI Core)',
      'SAP S/4HANA'
    ],
    summary:
      'Best when SAP Joule is already licensed and deployed. Registers SAP Joule directly as a federated A2A specialist in Gemini Enterprise alongside Google Workspace, GCS, and BigQuery.'
  },
  {
    id: 'basic_sbx',
    label: 'SAP Basic Auth — Sandbox / PoC Only (No SOAUTH2 / No BTP)',
    shortLabel: 'Basic Auth (SBX PoC)',
    maturity: 'verified',
    maturityLabel: 'Live-Verified (SBX Only)',
    badge: 'SBX / PoC Only · Non-Prod · Fastest 15-Min Demo',
    icon: 'science',
    defaultPattern: 'adk_agent_engine',
    supportsDirectMcp: true,
    usesCloudRun: true,
    usesAdk: true,
    usesOAuth: false,
    isNonProd: true,
    flow: [
      'Gemini Enterprise (No OAuth Pop-Up)',
      'ADK Agent Engine (Google IAM OIDC)',
      'Private Cloud Run (Secret Manager Basic Auth)',
      'Private VPC or HTTPS',
      'SAP SBX Technical User (/nSU01)'
    ],
    summary:
      'Fastest path for non-production Sandbox (SBX) PoCs before SAP Security provisions /nSOAUTH2 or BTP. Credentials stay strictly in Google Secret Manager and Cloud Run stays private (--no-allow-unauthenticated). Upgrade to Option 1–4 for per-user PFCG (sy-uname) in Production.'
  },
  {
    id: 'app_integration_rfc',
    label: 'Google Cloud Application Integration (SAP ECC 6.0 RFC / BAPI)',
    shortLabel: 'ECC RFC / BAPI (App Int.)',
    maturity: 'preview',
    maturityLabel: 'Preview · Template',
    badge: 'Zero ABAP /nSEGW · sapjco3 + SNC · Skips Cloud Run',
    icon: 'cable',
    defaultPattern: 'adk_agent_engine',
    supportsDirectMcp: false,
    usesCloudRun: false,
    usesAdk: true,
    usesOAuth: false,
    flow: [
      'Gemini Enterprise',
      'ADK Agent Engine (ApplicationIntegrationToolset)',
      'GCP Integration Connectors (SAP ERP / sapjco3)',
      'Private VPC / SNC',
      'SAP ECC 6.0 BAPI / RFC (S_RFC)'
    ],
    summary:
      'Best for SAP ECC 6.0 landscapes without OData v2/v4 services where you want zero ABAP /nSEGW development. Calls existing BAPI_* & Z_* RFCs natively via Google Cloud SAP ERP Connector + SNC (uses technical S_RFC service user; Day-1 Read-Only recommended).'
  }
];

export const STEP_DOCS = {
  1: {
    title: 'Guide: How SAP OData API Discovery Works (S/4HANA vs. ECC 6.0 & Custom Z* APIs)',
    sections: [
      {
        heading: 'Standard S/4HANA vs. SAP ECC 6.0',
        bullets: [
          'Pick a pre-built industry blueprint—or choose Custom SAP Use Case, describe your business scenario in plain English, and click "Discover SAP APIs Automatically" to invoke Skill 0 (sap-usecase-api-advisor) at $0 cost / 0 server IAM.',
          'On SAP ECC 6.0, switch the edition toggle above — SAP_BASIS_HANDOFF.md automatically maps each discovered API to its /nSEGW or BAPI wrapper equivalent.',
          'Need niche SAP modules or custom ABAP Z* OData services? Expand "Deep AI Discovery" (Cloud Shell Vertex AI or ephemeral BYO Gemini key) or use "+ Add" at the bottom of the table.'
        ]
      },
      {
        heading: 'Multi-Agent Consistency Tip',
        bullets: [
          'Blueprints marked with a green or blue "Recorded" badge already exist in your Agent Deployment Registry (top-right button).',
          'You can still create another instance (e.g., for QA/Prod or another division) — Step 4C will automatically warn you if any Cloud Run service or OAuth ID collides.'
        ]
      }
    ]
  },
  2: {
    title: 'Guide: Basis Activation Gate, Offline Dry-Run & 3-Tier Autonomy Governance',
    sections: [
      {
        heading: 'No Prior SAP Setup? Start With Offline Dry-Run',
        bullets: [
          'If SAP Basis has not activated the OData services yet, leave the confirmation checkbox UNCHECKED and download SAP_BASIS_HANDOFF.md to send to your SAP Basis team.',
          'Your Cloud Platform team can still run Step 5 and execute "--stage bootstrap --skip-secret-check" in parallel while waiting on SAP Basis.'
        ]
      },
      {
        heading: 'Autonomy Modes & SAP Digital Access Licensing',
        bullets: [
          'read_only (Day-1 Default): Runs workers with --read-only and blocks writes with HTTP 403 — $0 SAP Digital Access document impact.',
          'hitl_crud: Enables writes only on explicitly selected services (DELETE blocked by default) with Prompt-Injection Screening + HMAC HTTP 409 human confirmation.',
          'autonomous_crud: Auto-commits verified low-risk writes under AUTONOMOUS_MAX_AMOUNT while escalating high-value writes and DELETE to human approval.'
        ]
      }
    ]
  },
  3: {
    title: 'Guide: Choosing the Right SAP ↔ Gemini Enterprise Integration Pattern',
    sections: [
      {
        heading: '5 Integration Options at a Glance',
        bullets: [
          'Option 1 (OAuth No BTP): Production-grade per-user PFCG (sy-uname) over Direct VPC/Interconnect with $0 SAP BTP middleware cost.',
          'Option 2 (BTP Principal Propagation): Best when SAP Cloud Connector is mandatory (exchanges user XSUAA JWT via BTP Destination Service in memory).',
          'Option 3 (SAP MCP on BTP) & Option 4 (SAP Joule A2A): Skips Cloud Run BYO-MCP when your SAP BTP CoE already operates managed MCP or Joule.',
          'Option 5 (Basic Auth — SBX PoC Only): Fastest non-production Sandbox PoC without /nSOAUTH2 or BTP; password stays strictly in Google Secret Manager.'
        ]
      },
      {
        heading: 'Front-Door Pattern A vs. Pattern B',
        bullets: [
          'Pattern B (ADK Agent Engine — Recommended): Adds private IAM dual-header auth, Vertex AI Memory Bank, and multi-API orchestration.',
          'Pattern A (Direct Custom MCP Connector): Wires Discovery Engine directly to Cloud Run (requires Org Policy disableCustomMcpServerConnector = false).'
        ]
      }
    ]
  },
  4: {
    title: 'Guide: Where to Find Endpoints, Export /nSTRUST Public Certs, BTP OPProxy XML & Secrets Safely',
    sections: [
      {
        heading: 'SAP TLS (/nSTRUST) & BTP API Management / OPProxy',
        bullets: [
          'For No-BTP / Basic SBX: run /nSTRUST → SSL Server Standard → Export Certificate (Base64 .pem/.crt — public cert only, private keys are rejected) and enter its CN/SAN in SAP_VHOST if SAP Base URL uses a private IP.',
          'For SAP BTP Principal Propagation (btp_pp): check "Public Trusted CA" for *.hana.ondemand.com, override Outbound API Management Proxy Path if your proxy uses a short alias (e.g. /API_SALES_ORDER_SRV/), and optionally upload an exported OData $metadata .xml to skip technical Basic Auth on OPProxy.'
        ]
      },
      {
        heading: 'Zero Plaintext Secrets & Blank Day-0 GCP Projects',
        bullets: [
          'Never paste raw passwords or client secrets here — enter only Google Secret Manager secret names (e.g. sap-oauth-client-secret) and replace <PASTE_REAL_SECRET> when running the CLI command.',
          'Every text box starts cleanly blank with grey e.g. examples. Optional boilerplate fields (BigQuery dataset, Logging sink, GCS bucket, Agent Engine SA, Gemini model) auto-apply standard conventions if left blank.'
        ]
      }
    ]
  },
  5: {
    title: 'Guide: Multi-Team Separation of Duties, Google Cloud Shell, Troubleshooting & Safe Rollback',
    sections: [
      {
        heading: 'Working Across Separate SAP, Cloud Platform & AI Teams',
        bullets: [
          'Hand SAP_BASIS_HANDOFF.md to SAP Basis/Security and CLOUD_PLATFORM_HANDOFF.md to your Cloud Platform/IAM team.',
          'Toggle "Multi-Team Modular Stages" in the Cloud Shell panel to run --stage bootstrap, --stage mcp, --stage agent, and --stage frontdoor independently.',
          'Every Cloud Shell bundle also includes TROUBLESHOOTING.md (tailored gcloud [egress] & BigQuery run_googleapis_com_stdout queries) and teardown_commands.sh (--confirm required) for safe rollback.'
        ]
      },
      {
        heading: 'Recording Agents & Instant Error Lookup',
        bullets: [
          'Click "Troubleshooting" in the top bar anytime for copyable diagnostic commands covering SAP 401 Anmeldung fehlgeschlagen, 502 SAP_UPSTREAM_ERROR, APIM 404, 504 cold POST timeouts, and OAuth redirect checks.',
          'Click "Record Deployment in Registry" after deploying so your team sees the use case marked on Step 1 and gets automatic naming-collision warnings on Step 4C.'
        ]
      }
    ]
  }
};

export const AUTONOMY_MODES = [
  {
    id: 'read_only',
    title: 'Read-Only Pilot (Recommended Day 1)',
    pill: '$0 Digital Access · ACTVT=03',
    pillClass: 'green',
    desc: 'Runs all odata-mcp workers with --read-only and blocks every mutating verb with HTTP 403. Zero ERP write risk for CISO sign-off.'
  },
  {
    id: 'hitl_crud',
    title: 'Governed CRUD (Mandatory HITL)',
    pill: 'SoD Matrix · HTTP 409 HMAC Confirm',
    pillClass: 'blue',
    desc: 'Allows writes only on selected services (DELETE off by default), screens for prompt injection, and enforces stateless HMAC confirmation before committing.'
  },
  {
    id: 'autonomous_crud',
    title: 'Threshold-Governed Autonomous CRUD',
    pill: 'Auto <= Threshold · Escalate Above',
    pillClass: 'purple',
    desc: 'Auto-commits verified low-risk creates/updates under AUTONOMOUS_MAX_AMOUNT while escalating high-value writes and DELETE to HITL approval.'
  }
];

export const INDUSTRY_USE_CASES = [
  {
    id: 'automotive_vehicle_recall',
    industry: 'Automotive & Manufacturing',
    name: 'Vehicle / Product Recall & Warranty Traceability',
    icon: 'directions_car',
    summary:
      'Trace defective component batches to affected serialized vehicles/VINs (EQUNR), inspect field defects and RMA lots, and stage recall service orders.',
    ecc_equivalent:
      'Wrap BAPI_EQUI_GETDETAIL, BAPI_BATCH_GET_DETAIL, BAPI_QUALNOT_GETDETAIL, and BAPI_ALM_ORDER_GET_DETAIL via /nSEGW.',
    customizing_notes: [
      'Pad Equipment (EQUNR) to 18 chars (ALPHA) and InspectionLot / MaintenanceOrder to 12 chars.',
      'If using SAP Automotive LO-WTY (WTYRCL) or IS-A-VMS (VELO), add a thin read-only CDS view (@OData.publish: true) over PNWTYH / VLCVEHICLE.'
    ],
    future_plugins: [
      'NHTSA public recall/complaint BigQuery dataset',
      'Supplier 8D quality bulletins in Google Drive / GCS',
      'Connected-vehicle telematics database via MCP Toolbox'
    ],
    apis: [
      {
        slug: 'equipment',
        service_name: 'API_EQUIPMENT',
        odata_path: '/sap/opu/odata/sap/API_EQUIPMENT/',
        oauth_scope: 'ZAPI_EQUIPMENT_0001',
        pfcg_objects: 'I_BEGRP, I_SWERK, I_INGRP',
        entities: 'Equipment (VIN, SerialNumber, Customer, Warranty)',
        default_verbs: ['read']
      },
      {
        slug: 'batch',
        service_name: 'API_BATCH_SRV',
        odata_path: '/sap/opu/odata/sap/API_BATCH_SRV/',
        oauth_scope: 'ZAPI_BATCH_SRV_0001',
        pfcg_objects: 'M_MATE_CHG, M_MATE_WRK',
        entities: 'Batch, BatchPlant, BatchCharcValue',
        default_verbs: ['read']
      },
      {
        slug: 'defect',
        service_name: 'API_DEFECT_SRV',
        odata_path: '/sap/opu/odata/sap/API_DEFECT_SRV/',
        oauth_scope: 'ZAPI_DEFECT_SRV_0001',
        pfcg_objects: 'Q_QMEL, Q_MATERIAL',
        entities: 'A_Defect (DefectInternalID, DefectCode)',
        default_verbs: ['read', 'create']
      },
      {
        slug: 'inspection',
        service_name: 'API_INSPECTIONLOT_SRV',
        odata_path: '/sap/opu/odata/sap/API_INSPECTIONLOT_SRV/',
        oauth_scope: 'ZAPI_INSPECTIONLOT_SRV_0001',
        pfcg_objects: 'Q_INSPLOT, Q_UD_CODE',
        entities: 'A_InspectionLot, A_InspLotUsageDecision',
        default_verbs: ['read']
      },
      {
        slug: 'service_order',
        service_name: 'API_MAINTENANCEORDER',
        odata_path: '/sap/opu/odata/sap/API_MAINTENANCEORDER/',
        oauth_scope: 'ZAPI_MAINTENANCEORDER_0001',
        pfcg_objects: 'I_AUART, I_IWERK',
        entities: 'MaintenanceOrder (Recall Repair Orders)',
        default_verbs: ['read', 'create', 'update']
      }
    ]
  },
  {
    id: 'finance_duplicate_invoice',
    industry: 'Finance & Procurement (AP / AR)',
    name: 'Duplicate Invoice Detection & 3-Way Match Audit',
    maturity: 'verified',
    icon: 'receipt_long',
    summary:
      'Detect potential duplicate supplier invoices across MM (MIRO) and FI (FB60), verify 3-way PO/GR match, and check supplier Double-Invoice flags before F110 payment runs.',
    ecc_equivalent:
      'Wrap BAPI_INCOMINGINVOICE_GETLIST, BAPI_AP_ACC_GETOPENITEMS, and BAPI_PO_GETDETAIL1 via /nSEGW.',
    customizing_notes: [
      'Always filter A_OperationalAcctgDocItemCube by CompanyCode + FiscalYear + Supplier/DocumentReferenceID (never full-scan ACDOCA).',
      'Verify Supplier Master BP role FLVN00 has Check Double Invoice (LFB1-REPRF) enabled and Message Area M8 (108, 462, 804, 805) set to Error (E).'
    ],
    future_plugins: [
      'Vendor invoice PDFs in Gmail / GCS / Document AI',
      'Coupa / Concur external spend MCP server',
      'Sanctions & vendor bank verification API'
    ],
    apis: [
      {
        slug: 'supplier_invoice',
        service_name: 'API_SUPPLIERINVOICE_PROCESS_SRV',
        odata_path: '/sap/opu/odata/sap/API_SUPPLIERINVOICE_PROCESS_SRV/',
        oauth_scope: 'ZAPI_SUPPLIERINVOICE_PROCESS_SRV_0001',
        pfcg_objects: 'M_RECH_BUK, M_RECH_WRK',
        entities: 'A_SupplierInvoice, A_SuplrInvcItemPurOrdRef',
        default_verbs: ['read', 'create', 'update']
      },
      {
        slug: 'fi_items',
        service_name: 'API_OPLACCTGDOCITEMCUBE_SRV',
        odata_path: '/sap/opu/odata/sap/API_OPLACCTGDOCITEMCUBE_SRV/',
        oauth_scope: 'ZAPI_OPLACCTGDOCITEMCUBE_SRV_0001',
        pfcg_objects: 'F_BKPF_BUK, F_LFA1_BUK, F_KNA1_BUK',
        entities: 'A_OperationalAcctgDocItemCube (ACDOCA/BSEG)',
        default_verbs: ['read']
      },
      {
        slug: 'purchase_order',
        service_name: 'API_PURCHASEORDER_PROCESS_SRV',
        odata_path: '/sap/opu/odata/sap/API_PURCHASEORDER_PROCESS_SRV/',
        oauth_scope: 'ZAPI_PURCHASEORDER_PROCESS_SRV_0001',
        pfcg_objects: 'M_BEST_BUK, M_BEST_EKG, M_BEST_EKO',
        entities: 'A_PurchaseOrder, A_PurchaseOrderItem',
        default_verbs: ['read']
      },
      {
        slug: 'goods_receipt',
        service_name: 'API_MATERIAL_DOCUMENT_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_DOCUMENT_SRV_0001',
        pfcg_objects: 'M_MSEG_BWA, M_MSEG_WWA',
        entities: 'A_MaterialDocumentHeader, A_MaterialDocumentItem',
        default_verbs: ['read']
      },
      {
        slug: 'business_partner',
        service_name: 'API_BUSINESS_PARTNER',
        odata_path: '/sap/opu/odata/sap/API_BUSINESS_PARTNER/',
        oauth_scope: 'ZAPI_BUSINESS_PARTNER_0001',
        pfcg_objects: 'F_LFA1_BUK, B_BUPA_RLT',
        entities: 'A_Supplier, A_SupplierCompany (LFB1-REPRF)',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'finance_trial_balance_cfin',
    industry: 'Finance & Record-to-Report (FI-GL / CFIN)',
    name: 'Trial Balance Report & Multi-Ledger Close Triage',
    maturity: 'verified',
    icon: 'account_balance',
    summary:
      'Generate real-time Trial Balances (Opening, Debits, Credits, Ending) across ledgers, company codes, profit centers, and currencies on SAP S/4HANA / Central Finance (ACDOCA), with line-item flux drill-down.',
    ecc_equivalent:
      'Wrap BAPI_GL_GETGLACCPERIODBALANCES, BAPI_GL_GETGLACCBALANCE, BAPI_GL_ACC_GETDETAIL, and BAPI_COMPANYCODE_GETLIST via /nSEGW or Application Integration RFC.',
    customizing_notes: [
      "Prefer API_JOURNALENTRYITEMBASIC_SRV (A_JournalEntryItemBasic — ACDOCA Ledger View) filtered by CompanyCode + Ledger (e.g. '0L') + explicit $select and $top <= 50 for live multi-ledger balance aggregation, line-item flux drill-down, and Profit Center close triage.",
      'Enrich G/L Account names via API_GLACCOUNTINCHARTOFACCOUNTS_SRV (YCOA / ChartOfAccounts), Company Code metadata via API_COMPANYCODE_SRV, and Profit Center ownership via API_PROFITCENTER_SRV.',
      'For pre-activated CDS views like C_TRIALBALANCE_CDS (Fiori F0996A), run /nSA38 -> /IWFND/R_OAUTH_SCOPES if ZC_TRIALBALANCE_CDS_0001 is missing in /nSOAUTH2, grant S_RS_COMP (ACTVT 03, 16), and pad numeric GLAccount/ProfitCenter keys to 10 chars (ALPHA).'
    ],
    future_plugins: [
      'Account reconciliation & close-task platforms (e.g. BlackLine)',
      'SEC / statutory narrative & disclosure reporting (e.g. Workiva / GCS close memos)',
      'Enterprise data lakehouse, planning & tax engines (Snowflake, Databricks, SAC, PaPM, OneSource)'
    ],
    apis: [
      {
        slug: 'trial_balance',
        service_name: 'C_TRIALBALANCE_CDS',
        odata_path: '/sap/opu/odata/sap/C_TRIALBALANCE_CDS/',
        oauth_scope: 'ZC_TRIALBALANCE_CDS_0001',
        pfcg_objects: 'F_BKPF_BUK, F_BKPF_GSB, F_FAGL_LDR, K_PCA, S_RS_COMP',
        entities: 'C_TRIALBALANCE(P_FromPostingDate, P_ToPostingDate)/Results (HSL/KSL Balances, LogicalSystem)',
        default_verbs: ['read']
      },
      {
        slug: 'journal_items',
        service_name: 'API_JOURNALENTRYITEMBASIC_SRV',
        odata_path: '/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/',
        oauth_scope: 'ZAPI_JOURNALENTRYITEMBASIC_SRV_0001',
        pfcg_objects: 'F_BKPF_BUK, F_BKPF_KOA, F_FAGL_LDR, K_PCA',
        entities: 'A_JournalEntryItemBasic (ACDOCA Ledger View Drill-Down)',
        default_verbs: ['read']
      },
      {
        slug: 'gl_accounts',
        service_name: 'API_GLACCOUNTINCHARTOFACCOUNTS_SRV',
        odata_path: '/sap/opu/odata/sap/API_GLACCOUNTINCHARTOFACCOUNTS_SRV/',
        oauth_scope: 'ZAPI_GLACCOUNTINCHARTOFACCOUNTS_SRV_0001',
        pfcg_objects: 'F_SKA1_BUK, F_SKA1_KTP',
        entities: 'A_GLAccountInChartOfAccounts, A_GLAccountText, A_GLAccountInCompanyCode',
        default_verbs: ['read']
      },
      {
        slug: 'company_code',
        service_name: 'API_COMPANYCODE_SRV',
        odata_path: '/sap/opu/odata/sap/API_COMPANYCODE_SRV/',
        oauth_scope: 'ZAPI_COMPANYCODE_SRV_0001',
        pfcg_objects: 'F_BKPF_BUK',
        entities: 'A_CompanyCode (Currency, ChartOfAccounts, FiscalYearVariant)',
        default_verbs: ['read']
      },
      {
        slug: 'profit_center',
        service_name: 'API_PROFITCENTER_SRV',
        odata_path: '/sap/opu/odata/sap/API_PROFITCENTER_SRV/',
        oauth_scope: 'ZAPI_PROFITCENTER_SRV_0001',
        pfcg_objects: 'K_PCA',
        entities: 'A_ProfitCenter, A_ProfitCenterText (Segment, Operating Unit)',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'retail_otif_backorder',
    industry: 'Retail & Consumer Goods (CPG)',
    name: 'OTIF Backorder, ATP & Sales Allocation Triage',
    maturity: 'verified',
    icon: 'inventory_2',
    summary:
      'Identify at-risk sales orders, check real-time plant unrestricted stock, run $0 Digital Access ATP/pricing simulations, and inspect outbound deliveries.',
    ecc_equivalent:
      'Wrap BAPI_SALESORDER_GETLIST, BAPI_SALESORDER_SIMULATE, and BAPI_MATERIAL_AVAILABILITY via /nSEGW.',
    customizing_notes: [
      'Use $expand=to_Item,to_ScheduleLine to prevent N+1 calls on A_SalesOrder.',
      'Prefer API_SALES_ORDER_SIMULATION_SRV for zero-commit ATP and pricing checks ($0 SAP Digital Access).'
    ],
    future_plugins: [
      'Customer PO dispute emails in Gmail & contracts in Drive',
      'BigQuery Cortex OTIF & carrier delay analytics'
    ],
    apis: [
      {
        slug: 'sales_order',
        service_name: 'API_SALES_ORDER_SRV',
        odata_path: '/sap/opu/odata/sap/API_SALES_ORDER_SRV/',
        oauth_scope: 'ZAPI_SALES_ORDER_SRV_0001',
        pfcg_objects: 'V_VBAK_VKO, V_VBAK_AAT',
        entities: 'A_SalesOrder, A_SalesOrderItem, A_SalesOrderScheduleLine',
        default_verbs: ['read', 'create', 'update']
      },
      {
        slug: 'order_sim',
        service_name: 'API_SALES_ORDER_SIMULATION_SRV',
        odata_path: '/sap/opu/odata/sap/API_SALES_ORDER_SIMULATION_SRV/',
        oauth_scope: 'ZAPI_SALES_ORDER_SIMULATION_SRV_0001',
        pfcg_objects: 'V_VBAK_VKO',
        entities: 'A_SalesOrderSimulation ($0 ATP Check)',
        default_verbs: ['read', 'create']
      },
      {
        slug: 'stock',
        service_name: 'API_MATERIAL_STOCK_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_STOCK_SRV_0001',
        pfcg_objects: 'M_MATE_WRK',
        entities: 'A_MatlStkInAcctMod',
        default_verbs: ['read']
      },
      {
        slug: 'delivery',
        service_name: 'API_OUTBOUND_DELIVERY_SRV;v=0002',
        odata_path: '/sap/opu/odata/sap/API_OUTBOUND_DELIVERY_SRV;v=0002/',
        oauth_scope: 'ZAPI_OUTBOUND_DELIVERY_SRV_0002',
        pfcg_objects: 'V_LIKP_VST',
        entities: 'A_OutbDeliveryHeader, A_OutbDeliveryItem',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'procurement_p2p_sourcing',
    industry: 'Procurement & Supply Chain (P2P)',
    name: 'Purchase Requisition, PO & Product Sourcing Specialist',
    maturity: 'verified',
    icon: 'shopping_cart_checkout',
    summary:
      'Track pending Purchase Requisitions (BANF), inspect open Purchase Orders and delivery schedules, and cross-check Product Master plant lead times and material groups.',
    ecc_equivalent:
      'Wrap BAPI_PR_GETDETAIL, BAPI_PO_GETDETAIL1, and BAPI_MATERIAL_GET_ALL via /nSEGW.',
    customizing_notes: [
      'Pad numeric PurchaseOrder and PurchaseRequisition IDs to 10 characters (ALPHA) when filtering A_PurchaseOrder or A_PurchaseRequisitionHeader.',
      'Use $expand=to_PurchaseOrderItem and explicit $select fields to avoid large payload scans on EKPO/EBAN.'
    ],
    future_plugins: [
      'Supplier quotes & ASN PDFs in Google Drive / Gmail',
      'BigQuery supplier lead-time & tariff risk analytics'
    ],
    apis: [
      {
        slug: 'purchase_order',
        service_name: 'API_PURCHASEORDER_PROCESS_SRV',
        odata_path: '/sap/opu/odata/sap/API_PURCHASEORDER_PROCESS_SRV/',
        oauth_scope: 'ZAPI_PURCHASEORDER_PROCESS_SRV_0001',
        pfcg_objects: 'M_BEST_BUK, M_BEST_EKG, M_BEST_EKO',
        entities: 'A_PurchaseOrder, A_PurchaseOrderItem, A_PurOrdScheduleLine',
        default_verbs: ['read', 'create', 'update']
      },
      {
        slug: 'purchase_req',
        service_name: 'API_PURCHASEREQ_PROCESS_SRV',
        odata_path: '/sap/opu/odata/sap/API_PURCHASEREQ_PROCESS_SRV/',
        oauth_scope: 'ZAPI_PURCHASEREQ_PROCESS_SRV_0001',
        pfcg_objects: 'M_BANF_BSA, M_BANF_EKO, M_BANF_WRK',
        entities: 'A_PurchaseRequisitionHeader, A_PurchaseRequisitionItem',
        default_verbs: ['read', 'create', 'update']
      },
      {
        slug: 'product',
        service_name: 'API_PRODUCT_SRV',
        odata_path: '/sap/opu/odata/sap/API_PRODUCT_SRV/',
        oauth_scope: 'ZAPI_PRODUCT_SRV_0001',
        pfcg_objects: 'M_MATE_MAN, M_MATE_WRK',
        entities: 'A_Product, A_ProductDescription, A_ProductPlant',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'pharma_batch_quarantine',
    industry: 'Life Sciences, Pharma & Chemicals',
    name: 'GxP Batch Release, Cold-Chain & Shelf-Life Quarantine',
    icon: 'biotech',
    summary:
      'Monitor approaching Shelf-Life Expiration Dates (SLED), audit QM inspection usage decisions, and trace batch genealogy across plant stock statuses.',
    ecc_equivalent:
      'Wrap BAPI_BATCH_GET_DETAIL, BAPI_INSPLOT_GETDETAIL, and BAPI_GOODSMVT_GETITEMS via /nSEGW.',
    customizing_notes: [
      'Filter A_MatlStkInAcctMod by InventoryStockType (01 Unrestricted, 02 Quality Inspection, 07 Blocked).'
    ],
    future_plugins: [
      'IoT cold-chain excursion logs in BigQuery',
      'FDA / EMA GxP SOP documents in GCS'
    ],
    apis: [
      {
        slug: 'batch',
        service_name: 'API_BATCH_SRV',
        odata_path: '/sap/opu/odata/sap/API_BATCH_SRV/',
        oauth_scope: 'ZAPI_BATCH_SRV_0001',
        pfcg_objects: 'M_MATE_CHG',
        entities: 'Batch (ShelfLifeExpirationDate, BatchRestrictedUseStatus)',
        default_verbs: ['read', 'update']
      },
      {
        slug: 'inspection',
        service_name: 'API_INSPECTIONLOT_SRV',
        odata_path: '/sap/opu/odata/sap/API_INSPECTIONLOT_SRV/',
        oauth_scope: 'ZAPI_INSPECTIONLOT_SRV_0001',
        pfcg_objects: 'Q_INSPLOT',
        entities: 'A_InspectionLot, A_InspLotUsageDecision',
        default_verbs: ['read']
      },
      {
        slug: 'stock',
        service_name: 'API_MATERIAL_STOCK_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_STOCK_SRV_0001',
        pfcg_objects: 'M_MATE_WRK',
        entities: 'A_MatlStkInAcctMod',
        default_verbs: ['read']
      },
      {
        slug: 'mat_doc',
        service_name: 'API_MATERIAL_DOCUMENT_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_DOCUMENT_SRV_0001',
        pfcg_objects: 'M_MSEG_WWA',
        entities: 'A_MaterialDocumentItem (Batch Genealogy)',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'utilities_plant_maintenance',
    industry: 'Energy, Utilities & Heavy Assets (EAM)',
    name: 'Unplanned Asset Downtime & MRO Spare-Parts Triage',
    icon: 'precision_manufacturing',
    summary:
      'Correlate breakdown maintenance notifications, open work orders, functional locations, and MRO spare-part stock availability.',
    ecc_equivalent:
      'Wrap BAPI_ALM_NOTIF_GET_DETAIL and BAPI_ALM_ORDER_GET_DETAIL via /nSEGW.',
    customizing_notes: [
      'Filter MaintenanceOrder by MaintenancePlanningPlant (I_IWERK) and OrderType (I_AUART).'
    ],
    future_plugins: [
      'SCADA / IoT sensor telemetry in BigQuery',
      'OEM repair manuals & safety lock-out PDFs in GCS'
    ],
    apis: [
      {
        slug: 'maint_notif',
        service_name: 'API_MAINTNOTIFICATION',
        odata_path: '/sap/opu/odata/sap/API_MAINTNOTIFICATION/',
        oauth_scope: 'ZAPI_MAINTNOTIFICATION_0001',
        pfcg_objects: 'I_QMEL',
        entities: 'MaintenanceNotification, MaintenanceNotificationItem',
        default_verbs: ['read', 'create']
      },
      {
        slug: 'maint_order',
        service_name: 'API_MAINTENANCEORDER',
        odata_path: '/sap/opu/odata/sap/API_MAINTENANCEORDER/',
        oauth_scope: 'ZAPI_MAINTENANCEORDER_0001',
        pfcg_objects: 'I_AUART, I_IWERK',
        entities: 'MaintenanceOrder, MaintenanceOrderComponent',
        default_verbs: ['read', 'create', 'update']
      },
      {
        slug: 'equipment',
        service_name: 'API_EQUIPMENT',
        odata_path: '/sap/opu/odata/sap/API_EQUIPMENT/',
        oauth_scope: 'ZAPI_EQUIPMENT_0001',
        pfcg_objects: 'I_SWERK',
        entities: 'Equipment',
        default_verbs: ['read']
      },
      {
        slug: 'stock',
        service_name: 'API_MATERIAL_STOCK_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_STOCK_SRV_0001',
        pfcg_objects: 'M_MATE_WRK',
        entities: 'A_MatlStkInAcctMod (MRO Spare Parts)',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'hightech_subcontracting',
    industry: 'High Tech, Electronics & Aerospace',
    name: 'Contract Mfg Subcontracting & Component Shortage',
    icon: 'memory',
    summary:
      'Track open subcontracting purchase orders, bill-of-material component demand, and subcontractor special stock (InventorySpecialStockType = O).',
    ecc_equivalent:
      'Wrap BAPI_PO_GETITEMS, CSAP_MAT_BOM_READ, and BAPI_MATERIAL_AVAILABILITY via /nSEGW.',
    customizing_notes: [
      'Filter A_MatlStkInAcctMod with InventorySpecialStockType eq \'O\' for subcontractor-provided stock.'
    ],
    future_plugins: [
      'Supplier EDI/ASN portal MCP',
      'Lead-time & tariff risk datasets in BigQuery'
    ],
    apis: [
      {
        slug: 'purchase_order',
        service_name: 'API_PURCHASEORDER_PROCESS_SRV',
        odata_path: '/sap/opu/odata/sap/API_PURCHASEORDER_PROCESS_SRV/',
        oauth_scope: 'ZAPI_PURCHASEORDER_PROCESS_SRV_0001',
        pfcg_objects: 'M_BEST_EKO',
        entities: 'A_PurchaseOrderItem, A_PurchaseOrderScheduleLine',
        default_verbs: ['read', 'update']
      },
      {
        slug: 'stock',
        service_name: 'API_MATERIAL_STOCK_SRV',
        odata_path: '/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/',
        oauth_scope: 'ZAPI_MATERIAL_STOCK_SRV_0001',
        pfcg_objects: 'M_MATE_WRK',
        entities: 'A_MatlStkInAcctMod (Special Stock O)',
        default_verbs: ['read']
      },
      {
        slug: 'bom',
        service_name: 'API_BILL_OF_MATERIAL_SRV;v=0002',
        odata_path: '/sap/opu/odata/sap/API_BILL_OF_MATERIAL_SRV;v=0002/',
        oauth_scope: 'ZAPI_BILL_OF_MATERIAL_SRV_0002',
        pfcg_objects: 'C_STUE_BER',
        entities: 'MaterialBOM, MaterialBOMItem',
        default_verbs: ['read']
      }
    ]
  },
  {
    id: 'custom_sap_usecase',
    industry: 'Custom SAP / Z* / ECC Use Case',
    name: 'Custom SAP OData v2 / v4 or Z* Service Blueprint',
    icon: 'tune',
    summary:
      'Define your own business scenario and add any standard SAP S/4HANA API_* or custom ABAP Z* / Y* OData v2/v4 services.',
    ecc_equivalent:
      'Expose custom ABAP CDS views (@OData.publish: true) or SEGW RFC/BAPI wrappers as Z* OData services.',
    customizing_notes: [
      'Ensure each custom Z* service has Enable OAuth for Service checked in /n/IWFND/MAINT_SERVICE.'
    ],
    future_plugins: [
      'Attach additional non-SAP MCPs, legacy DBs, or GCS Data Stores in Release 2+'
    ],
    apis: []
  }
];
