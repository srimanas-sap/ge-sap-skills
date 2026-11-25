# Gemini Enterprise ↔ SAP Modular Skill Pack — Onboarding & Execution Rules

This repository provides a modular, **SAP-focused** 4-skill pipeline for connecting **SAP S/4HANA** or **SAP ECC** to **Google Cloud Gemini Enterprise** (`Discovery Engine`), designed so additional non-SAP systems of record, legacy databases, unstructured repositories, and public datasets can be plugged in modularly in future releases without modifying the SAP core.

## Skill Routing & Onboarding Order

1. **Always Start With `sap-usecase-api-advisor` (Step 0) for New Use Cases or Newcomers**:
   - Whenever the user describes a **business problem or industry use case** (e.g., *Vehicle Recall*, *Duplicate Invoice Processing*, *OTIF Backorders*, *Asset Downtime*), asks *"Where do I start?"*, or wants to **dry-run a new use case** without already specifying technical SAP OData service paths (`API_*` or `Z*`), **activate `sap-usecase-api-advisor` first**.
   - Do **not** ask a newcomer to guess SAP `/IWFND/MAINT_SERVICE` technical names—recommend the exact SAP OData APIs, `ZAPI_*` OAuth scopes, `PFCG` objects, and generate `SAP_BASIS_HANDOFF.md` for them.
2. **Support Offline / Pre-Basis Dry-Run Mode Cleanly**:
   - If the user wants to test or dry-run a new use case before their SAP Basis team has activated the OData APIs on SAP, run Step 0 (`sap-usecase-api-advisor`) and scaffold the deployment into an isolated `*-dryrun/` or `*-sandbox/` folder, validating locally via `verify_odata_mcp_local.sh` and `register_ge_frontdoor.py --dry-run` without requiring live SAP connectivity.
3. **Preserve Strict Modular Scope & Security Guardrails**:
   - Keep generated MCP servers, governance proxies, and OAuth registrations strictly focused on the **SAP** layer unless the user explicitly asks to attach additional tools or data stores.
   - Never hardcode GCP project IDs, SAP IPs, SAP clients, dataset/sink names, or plaintext credentials/PATs into tracked files.
   - Default all Day-1 deployments and dry runs to **Read-Only** (`--read-only` and `READ_ONLY_MODE=true`) and **`--no-allow-unauthenticated`** (`0%` `allUsers`).
