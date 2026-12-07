# Gemini Enterprise ↔ SAP Modular Skill Pack — Onboarding & Execution Rules

This repository provides a modular, **SAP-focused** 4-skill pipeline for connecting **SAP S/4HANA** or **SAP ECC** to **Google Cloud Gemini Enterprise** (`Discovery Engine`), designed so additional non-SAP systems of record, legacy databases, unstructured repositories, and public datasets can be plugged in modularly in future releases without modifying the SAP core.

## Skill Routing & Onboarding Order

1. **Always Start With `sap-usecase-api-advisor` (Step 0) and STOP After `SAP_BASIS_HANDOFF.md`**:
   - Whenever the user describes a **business problem or industry use case** (e.g., *Vehicle Recall*, *Duplicate Invoice Processing*, *OTIF Backorders*, *Asset Downtime*) or asks *"Where do I start?"* without already specifying technical SAP OData service paths (`API_*` or `Z*`), **activate `sap-usecase-api-advisor` first**.
   - Do **not** ask a newcomer to guess SAP `/IWFND/MAINT_SERVICE` technical names—recommend the exact SAP OData APIs, `ZAPI_*` OAuth scopes, `PFCG` objects, and generate `SAP_BASIS_HANDOFF.md` for them.
   - **Mandatory Pause Gate**: **STOP** after presenting the API recommendation and `SAP_BASIS_HANDOFF.md`. Do **not** auto-scaffold Dockerfiles, reverse proxies, ADK agents, or front-door configs until the user explicitly confirms they want to run an **Offline Dry-Run Scaffold** or proceed to **Live Deployment** (unless they explicitly requested skipping the review pause).
2. **Support Parameter-Driven Setup Wizard (`setup-wizard/`) & `install_params.json`**:
   - Users can launch the interactive Google Material 3 Setup Studio (`python3 setup-wizard/server.py --open`) to visually select their industry use case, confirm SAP API enablement checkboxes, choose one of the 4 integration options (`nobtp`, `btp_pp`, `sap_mcp_btp`, `joule_a2a`), set `AUTONOMY_MODE`, and export `install_params.json`.
   - Whenever the user supplies an `install_params.json` file (or asks to execute from the Setup Wizard), run `python3 setup-wizard/apply_install_params.py --params <path>` to scaffold and validate deterministically without repeating discovery questions—respecting `all_apis_enabled: false` as Offline Dry-Run mode.
3. **Support Offline / Pre-Basis Dry-Run Mode Only Upon Explicit Confirmation**:
   - Once the user reviews `SAP_BASIS_HANDOFF.md` and asks to dry-run before SAP Basis finishes activating the APIs, scaffold the deployment into an isolated `*-dryrun/` or `*-sandbox/` folder and validate locally via `verify_odata_mcp_local.sh` and `register_ge_frontdoor.py --dry-run` without requiring live SAP connectivity.
4. **Preserve Strict Modular Scope & Security Guardrails**:
   - Keep generated MCP servers, governance proxies, and OAuth registrations strictly focused on the **SAP** layer unless the user explicitly asks to attach additional tools or data stores.
   - Never hardcode GCP project IDs, SAP IPs, SAP clients, dataset/sink names, or plaintext credentials/PATs into tracked files.
   - Default all Day-1 deployments and dry runs to **Read-Only** (`AUTONOMY_MODE=read_only`, `--read-only`, `READ_ONLY_MODE=true`) and **`--no-allow-unauthenticated`** (`0%` `allUsers`).

