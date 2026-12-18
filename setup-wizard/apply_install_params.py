#!/usr/bin/env python3
"""
setup-wizard/apply_install_params.py
Deterministic parameter-driven scaffolder & local validator for the
Gemini Enterprise <-> SAP 4-Skill Pack.

Consumes `install_params.json` produced by the GM3 Setup Wizard UI (or authored
manually) and scaffolds an isolated `<usecase>-sandbox/` directory tailored to
one of the 4 SAP integration options:
  1. nobtp       — BYO-MCP on Cloud Run + Direct SAP NetWeaver SOAUTH2 (No BTP)
  2. btp_pp      — BYO-MCP on Cloud Run + SAP BTP XSUAA & Destination Principal Propagation
  3. sap_mcp_btp — Managed SAP MCP Gateway hosted on SAP BTP (skips Cloud Run BYO-MCP)
  4. joule_a2a   — Federated SAP Joule Agent via Open A2A (skips Cloud Run & ADK)
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SKILLS_ROOT = REPO_ROOT / ".agents" / "skills"
_WIZARD_DIR = pathlib.Path(__file__).resolve().parent
if str(_WIZARD_DIR) not in sys.path:
    sys.path.insert(0, str(_WIZARD_DIR))

from enterprise_generators import (  # noqa: E402
    extract_ecc_bapi_actions,
    generate_apigee_mcp_bundle,
    generate_terraform_module,
    render_ecc_rfc_bapi_handoff,
    render_exec_dashboard_script,
    render_sap_policy_137800_compliance,
    render_sap_preflight_script,
    render_uat_test_prompts,
    render_usecase_domain_playbook,
)

SECRET_VALUE_PATTERNS = [
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"github_" + r"pat_[A-Za-z0-9_]+"),
    re.compile(r"ghp_[A-Za-z0-9]+"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

VALID_OPTIONS = ("nobtp", "btp_pp", "sap_mcp_btp", "joule_a2a", "basic_sbx")
BYO_MCP_OPTIONS = ("nobtp", "btp_pp", "basic_sbx")
NO_OAUTH_OPTIONS = ("basic_sbx",)
VALID_AUTONOMY = ("read_only", "hitl_crud", "autonomous_crud")
WIZARD_CERTS_DIR = REPO_ROOT / ".wizard_certs"


def inspect_public_cert_pem(pem_text: str) -> dict[str, str]:
    """Validate an X.509 public certificate PEM (hard-rejecting private keys) and extract CN & expiry."""
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", pem_text):
        raise ValueError(
            "Private key detected! Never upload private keys here — export ONLY the SAP public X.509 certificate from /nSTRUST."
        )
    if "-----BEGIN CERTIFICATE-----" not in pem_text or "-----END CERTIFICATE-----" not in pem_text:
        raise ValueError("Invalid PEM certificate. Expected a public X.509 certificate containing '-----BEGIN CERTIFICATE-----'.")

    info = {"cn": "", "subject": "", "not_after": ""}
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-enddate"],
            input=pem_text,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            raise ValueError(f"Certificate failed OpenSSL validation: {(proc.stderr or proc.stdout).strip()}")
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.lower().startswith("subject="):
                info["subject"] = line.split("=", 1)[1].strip()
                m = re.search(r"(?:^|[,/\s])CN\s*=\s*([^,/\n]+)", info["subject"])
                if m:
                    info["cn"] = m.group(1).strip()
            elif line.lower().startswith("notafter="):
                info["not_after"] = line.split("=", 1)[1].strip()
    except FileNotFoundError:
        pass
    return info


def resolve_workspace_cert(cert_ref: str) -> pathlib.Path | None:
    """Resolve a public cert path safely inside the repository root or .wizard_certs/."""
    raw = (cert_ref or "").strip()
    if not raw:
        return None
    candidates = [
        (REPO_ROOT / raw).resolve(),
        (WIZARD_CERTS_DIR / pathlib.Path(raw).name).resolve(),
    ]
    for cand in candidates:
        try:
            cand.relative_to(REPO_ROOT)
        except ValueError:
            continue
        if cand.is_file():
            return cand
    return None


def sanitize_slug(raw: str, fallback: str = "sap_usecase") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "-", (raw or "").strip().lower())
    cleaned = re.sub(r"-+", "-", cleaned).strip("-_")
    return cleaned or fallback


def reject_plaintext_secrets(params: dict[str, Any]) -> None:
    """Block obviously pasted JWTs, PATs, or private keys before touching disk."""
    serialized = json.dumps(params)
    for pat in SECRET_VALUE_PATTERNS:
        if pat.search(serialized):
            raise ValueError(
                "Plaintext credential/JWT/key detected in parameters. "
                "Store secret values in Google Secret Manager and enter only the Secret Manager secret name."
            )
    # Secret Manager secret names must match [a-zA-Z0-9_-]+
    gsm_fields = [
        ("auth", "oauth_client_secret_gsm_name"),
        ("auth", "sap_metadata_password_gsm_secret"),
        ("auth", "btp_dest_client_secret_gsm_name"),
        ("autonomy", "hitl_signing_secret_gsm_name"),
    ]
    for section, key in gsm_fields:
        val = str((params.get(section) or {}).get(key) or "").strip()
        if val and not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", val):
            raise ValueError(
                f"Field '{section}.{key}' must be a Google Secret Manager secret name "
                "(letters, digits, hyphens, underscores only — never a raw password or URL)."
            )


def is_custom_z_service(service_name: str) -> bool:
    """Return True if an SAP OData technical service is a customer-namespace Z*/Y* service."""
    s = (service_name or "").strip().upper()
    return s.startswith(("Z", "Y", "/"))


def validate_metadata_xml(xml_text: str) -> None:
    """Validate an exported SAP OData $metadata EDMX schema XML (schema-only, zero secrets, XXE-safe)."""
    raw = (xml_text or "").strip()
    if not raw:
        raise ValueError("Empty OData $metadata XML.")
    if len(raw) > 3_000_000:
        raise ValueError("OData $metadata XML exceeds 3 MB limit.")
    low_head = raw[:4000].lower()
    if "<!entity" in low_head or "<!doctype" in low_head:
        raise ValueError("XML DOCTYPE/ENTITY declarations are rejected for XXE security.")
    for pat in SECRET_VALUE_PATTERNS:
        if pat.search(raw):
            raise ValueError("Secret/credential pattern detected inside uploaded $metadata XML.")
    low = raw[:2000].lower()
    if "<edmx:edmx" not in low and "<edmx" not in low and "<schema" not in low:
        raise ValueError(
            "Uploaded file does not look like an SAP OData $metadata EDMX XML "
            "(expected <edmx:Edmx> or <Schema> root element)."
        )


def parse_sap_odata_metadata_xml(xml_text: str, service_slug: str = "") -> dict[str, Any]:
    """Parse SAP OData v2/v4 $metadata XML using stdlib ElementTree to extract exact EntitySets, Keys, P_* params & properties."""
    validate_metadata_xml(xml_text)

    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    root = ET.fromstring(xml_text.strip())
    entity_types: dict[str, dict[str, Any]] = {}
    entity_sets: list[dict[str, Any]] = []

    for elem in root.iter():
        lname = _local(elem.tag)
        if lname == "EntityType":
            et_name = (elem.attrib.get("Name") or "").strip()
            if not et_name:
                continue
            semantics = ""
            for ak, av in elem.attrib.items():
                if _local(ak) == "semantics":
                    semantics = av.strip().lower()
            keys: list[str] = []
            props: list[str] = []
            navs: list[str] = []
            for child in elem:
                cl = _local(child.tag)
                if cl == "Key":
                    for pref in child:
                        if _local(pref.tag) == "PropertyRef" and pref.attrib.get("Name"):
                            keys.append(pref.attrib["Name"].strip())
                elif cl == "Property" and child.attrib.get("Name"):
                    props.append(child.attrib["Name"].strip())
                elif cl == "NavigationProperty" and child.attrib.get("Name"):
                    navs.append(child.attrib["Name"].strip())
            entity_types[et_name] = {
                "keys": keys,
                "properties": props,
                "navigation_properties": navs,
                "semantics": semantics,
            }

    for elem in root.iter():
        if _local(elem.tag) == "EntitySet":
            es_name = (elem.attrib.get("Name") or "").strip()
            et_full = (elem.attrib.get("EntityType") or "").strip()
            et_short = et_full.rsplit(".", 1)[-1] if et_full else ""
            et_info = entity_types.get(et_short) or {}
            keys = list(et_info.get("keys") or [])
            props = list(et_info.get("properties") or [])
            navs = list(et_info.get("navigation_properties") or [])
            p_params = [k for k in keys if k.startswith("P_")] or [p for p in props if p.startswith("P_")]
            is_param_entity = et_info.get("semantics") == "parameters" or (
                bool(p_params) and any(n in ("Results", "Set") for n in navs)
            )
            if es_name:
                entity_sets.append({
                    "name": es_name,
                    "entity_type": et_short,
                    "keys": keys[:10],
                    "properties": props[:25],
                    "total_properties": len(props),
                    "navigation_properties": navs[:12],
                    "is_parameterized_cds": is_param_entity,
                    "mandatory_parameters": p_params[:10],
                })

    return {
        "service_slug": service_slug,
        "entity_sets": entity_sets[:30],
        "entity_set_count": len(entity_sets),
        "entity_type_count": len(entity_types),
    }


def _selected_apis(params: dict[str, Any]) -> list[dict[str, Any]]:
    apis = [a for a in (params.get("apis") or []) if a.get("selected", True)]
    if not apis and params.get("integration_option") in BYO_MCP_OPTIONS:
        raise ValueError("Select at least one SAP OData API before scaffolding BYO-MCP.")
    return apis


def _build_odata_services_map(apis: list[dict[str, Any]], *, opt: str = "nobtp") -> str:
    pairs = []
    for api in apis:
        slug = re.sub(r"[^a-zA-Z0-9_]", "_", str(api.get("slug") or "odata")).strip("_") or "odata"
        override = str(api.get("apim_path_override") or "").strip() if opt == "btp_pp" else ""
        path = override or str(api.get("odata_path") or "").strip()
        if path and not path.startswith("/"):
            path = "/" + path
        if path and not path.endswith("/"):
            path += "/"
        if path:
            pairs.append(f"{slug}={path}")
    return ",".join(pairs)


def _build_permissions_map(apis: list[dict[str, Any]], autonomy_mode: str) -> str:
    if autonomy_mode == "read_only":
        return ""
    entries = []
    for api in apis:
        slug = re.sub(r"[^a-zA-Z0-9_]", "_", str(api.get("slug") or "odata")).strip("_") or "odata"
        verbs = [str(v).strip().lower() for v in (api.get("verbs") or ["read"]) if str(v).strip()]
        if "read" not in verbs:
            verbs.insert(0, "read")
        entries.append(f"{slug}={','.join(verbs)}")
    return ";".join(entries)


def render_basis_handoff(params: dict[str, Any]) -> str:
    opt = params.get("integration_option", "nobtp")
    opt_labels = {
        "nobtp": "Option 1 — BYO-MCP + Direct SAP NetWeaver OAuth 2.0 (No BTP)",
        "btp_pp": "Option 2 — BYO-MCP + SAP BTP Principal Propagation (XSUAA + Destination + SCC)",
        "sap_mcp_btp": "Option 3 — Managed SAP MCP Gateway on SAP BTP",
        "joule_a2a": "Option 4 — Open Agent2Agent (A2A) Federation with SAP Joule",
        "basic_sbx": "Option 5 — SAP Basic Auth (Sandbox / PoC Only — Non-Production)",
        "app_integration_rfc": "Option 6 — Google Cloud Application Integration (SAP ECC RFC / BAPI via sapjco3)",
    }
    uc = params.get("use_case") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    gcp = params.get("gcp") or {}
    autonomy_mode = autonomy.get("mode", "read_only")
    apis = _selected_apis(params)

    actvt_text = {
        "read_only": "Read-Only (`ACTVT = 03` Display on all services — `$0` SAP Digital Access Document Impact)",
        "hitl_crud": "Governed CRUD (`ACTVT = 03` Display on read-only services; `ACTVT = 01/02/03` ONLY on write-flagged services below — Cloud Run proxy enforces mandatory HMAC HITL confirmation before writes)",
        "autonomous_crud": (
            f"Threshold-Governed Autonomous CRUD (`ACTVT = 01/02/03` on write-flagged services; "
            f"auto-commit `<= ${autonomy.get('autonomous_max_amount', 5000)}`, mandatory HITL escalation above threshold; `DELETE` blocked by default)"
        ),
    }.get(autonomy_mode, "Read-Only (`ACTVT = 03`)")

    api_rows = []
    pfcg_objects: list[str] = []
    read_only_slugs: list[str] = []
    write_slugs: list[str] = []
    sicf_odata_paths: list[str] = []
    long_sicf_services: list[str] = []
    cds_services: list[str] = []
    for api in apis:
        svc_name = str(api.get("service_name") or "").strip()
        if len(svc_name) > 15 and svc_name not in long_sicf_services:
            long_sicf_services.append(svc_name)
        if svc_name.upper().endswith("_CDS") and svc_name not in cds_services:
            cds_services.append(svc_name)
        enabled_mark = "Confirmed Enabled" if api.get("enabled_in_sap") else "Pending Basis Activation"
        verbs_list = ["read"] if autonomy_mode == "read_only" else [str(v).strip().lower() for v in (api.get("verbs") or ["read"]) if str(v).strip()]
        has_write = any(v in ("create", "update", "delete", "call") for v in verbs_list)
        actvt_col = "`ACTVT 01/02/03`" if has_write else "`ACTVT 03`"
        if has_write:
            write_slugs.append(f"`{svc_name or api.get('slug')}` ({', '.join(verbs_list)})")
        else:
            read_only_slugs.append(f"`{svc_name or api.get('slug')}`")

        pfcg_cell = str(api.get("pfcg_objects") or "S_SERVICE, S_SCOPE").strip()
        odata_path = str(api.get("odata_path") or "").strip()
        apim_override = str(api.get("apim_path_override") or "").strip()
        path_cell = f"`{odata_path}`" + (f" *(APIM: `{apim_override}`)*" if (opt == "btp_pp" and apim_override and apim_override != odata_path) else "")
        if odata_path and odata_path not in sicf_odata_paths:
            sicf_odata_paths.append(odata_path)

        scope_cell = (
            "*(N/A — SBX Basic Auth)*"
            if opt == "basic_sbx"
            else f"`{api.get('oauth_scope', '')}`"
        )
        sicf_flag = " *(⚠️ >15 chars: switch `/nSICF` Handler)*" if (opt == "nobtp" and len(svc_name) > 15) else ""
        api_rows.append(
            f"| `{api.get('slug', '')}` | `{svc_name}`{sicf_flag} | "
            f"{path_cell} | {scope_cell} | `{pfcg_cell}` | "
            f"{', '.join(verbs_list)} ({actvt_col}) | {enabled_mark} |"
        )
        for obj in pfcg_cell.split(","):
            o = obj.strip()
            if o and o not in pfcg_objects:
                pfcg_objects.append(o)

    api_table = "\n".join(api_rows) if api_rows else "| *(N/A — Managed by SAP Joule / BTP)* | - | - | - | - | - | - |"
    pfcg_summary = ", ".join(f"`{o}`" for o in pfcg_objects) or "`S_SERVICE`, `S_SCOPE`"
    customizing_notes = "\n".join(f"- {n}" for n in (uc.get("customizing_notes") or [])) or "- Verify org-level PFCG restrictions (`BUKRS`, `VKORG`, `WERKS`)."
    ecc_note = uc.get("ecc_equivalent") or "Wrap corresponding `BAPI_*` / RFC function modules in `/nSEGW` or `@OData.publish: true` CDS views."
    edition = uc.get("sap_edition", "S/4HANA")

    clean_core_policy = str(uc.get("clean_core_policy") or "allow_tier1_z_wrappers").strip().lower()
    custom_z_apis = [a.get("service_name", "") for a in apis if is_custom_z_service(str(a.get("service_name") or ""))]

    if opt == "nobtp":
        long_list = (
            ", ".join(f"`{s}`" for s in long_sicf_services)
            if long_sicf_services
            else "*None >15 chars in this selection — confirm `/nSICF` nodes are Active*"
        )
        if cds_services:
            cds_step = (
                f"3. **`/nSA38` → `/IWFND/R_OAUTH_SCOPES` (Pre-Activated `*_CDS` Views: "
                f"{', '.join(f'`{s}`' for s in cds_services)})**: If any CDS scope is missing in `/nSOAUTH2`, "
                f"run `/IWFND/R_OAUTH_SCOPES` (*Create OAuth scope for service*, Package `$TMP`).\n"
            )
        else:
            cds_step = (
                "3. **`/nSA38` → `/IWFND/R_OAUTH_SCOPES` (If Any `*_CDS` Scope Missing)**: "
                "Run only if a pre-activated CDS view does not appear in `/nSOAUTH2`.\n"
            )
        quick_runbook = f"""## 0. SAP Basis Admin Quick-Start Runbook (Execution Order)

Follow these 5 SAP T-Code steps in order (~15–20 mins total) — then fill in the **Reply Table in Section 5**:

1. **`/n/IWFND/MAINT_SERVICE` (Activate OData + OAuth Scopes)**: Add/activate the **{len(apis)}** service(s) in Section 1 and check **"Enable OAuth for Service"** so SAP registers each `CHAR 40` scope (`Z<Service[:34]>_<ver>`) in `OA2_SD_SC`.
2. **`/nSICF` — REQUIRED Handler Fix for `>15-char` Services** ({long_list}):
   - Newly activated `>15-char` services receive an auto-shortened ICF Service Name (`S4H1000...` with `Altern. Name`), which causes **`HTTP 401 authentication_failed`** under the default `OAT` handler even when all scopes are granted in `OA2_SR_CTX_SC`.
   - **Action**: For each `>15-char` service above, open **`/nSICF`** → navigate to `/sap/opu/odata/sap/<service>` → **Change** → **Handler List** → replace `/IWFND/CL_SODATA_HTTP_HNDL_OAT` with **`/IWFND/CL_SODATA_HTTP_HANDLER`** → **Save**.
{cds_step}4. **`/nSU01` + `/nSOAUTH2` + `/nPFCG`**: Create OAuth Client (`USTYP = B`, Redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect`), assign all Section 1 scopes, grant business user `/nPFCG` role (`S_SERVICE`, `S_SCOPE`, functional objects), and create minimal startup `$metadata` user.
5. **`/nSTRUST` & Ticket Reply**: Export public SSL cert (if internal CA), store secrets directly in Google Secret Manager *(zero passwords in email/tickets)*, and return the non-secret values in **Section 5**."""
    elif opt == "btp_pp":
        quick_runbook = f"""## 0. SAP Basis & BTP Admin Quick-Start Runbook (Execution Order)

1. **`/n/IWFND/MAINT_SERVICE` + `/nSICF`**: Activate all **{len(apis)}** OData service(s) in Section 1 and confirm `/nSICF` nodes are **Active**.
2. **`/nPFCG` + `/nSU01`**: Assign `S_SERVICE` + functional objects to named users and confirm each user's **`/nSU01` E-Mail Address** exactly matches their BTP/IAS login e-mail.
3. **SAP BTP & Cloud Connector**: Configure XSUAA Redirect URI (`https://vertexaisearch.cloud.google.com/oauth-redirect`), BTP Destination (`{auth.get('btp_destination_name') or 'S4HANA_PP'}`), and Cloud Connector `CERTRULE` mapping.
4. **Ticket Reply**: Store XSUAA & Destination secrets in Google Secret Manager and return the non-secret endpoints in **Section 5**."""
    elif opt == "basic_sbx":
        quick_runbook = f"""## 0. SAP Sandbox Quick-Start Runbook (Non-Production PoC Only)

1. **`/n/IWFND/MAINT_SERVICE` + `/nSICF`**: Activate the **{len(apis)}** OData service(s) in Section 1 and verify `/nSICF` nodes are **Active** *(no `/nSOAUTH2` needed)*.
2. **`/nSU01` + `/nPFCG`**: Create read-only SBX user `{auth.get('sap_metadata_user') or '<SAP_SBX_USER>'}` with `ACTVT = 03` (Display) only.
3. **`/nSTRUST` & Reply**: Export public SSL cert (if internal CA), store password in Secret Manager, and fill in **Section 5**."""
    elif opt == "joule_a2a":
        quick_runbook = """## 0. SAP BTP / Joule Admin Quick-Start Runbook

1. **SAP Joule & Agent Gateway**: Confirm SAP Joule is provisioned on SAP BTP and connected to the target S/4HANA tenant (follow [`SAP-samples/agent-interoperability`](https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration)).
2. **IAS / XSUAA Client**: Allowlist Redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect` and verify IAS Subject Name Identifier maps to corporate e-mail / SAP `SU01`.
3. **Ticket Reply**: Store OAuth `client_secret` in Secret Manager and return the Agent Card & IAS endpoints in **Section 5**."""
    else:
        quick_runbook = """## 0. SAP BTP Admin Quick-Start Runbook

1. **SAP Gateway + BTP MCP**: Confirm Section 1 OData services are active and exposed via Managed SAP MCP Server on SAP BTP.
2. **XSUAA / IAS Client**: Allowlist Redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect` and store OAuth `client_secret` in Google Secret Manager.
3. **Ticket Reply**: Return the Managed MCP URL(s) and OAuth endpoints in **Section 5**."""

    if opt == "app_integration_rfc":
        bapis = extract_ecc_bapi_actions(params)
        bapi_rows = "\n".join(
            f"| `{b}` | `S_RFC` (`RFC_TYPE=FUNC`, `ACTVT=16`, `RFC_NAME={b[:18]}`) | "
            f"{'Read-Only / Simulation' if any(k in b.upper() for k in ('GET', 'READ', 'LIST', 'STATUS', 'SIMULATE', 'AVAILABILITY')) else 'Write — Review SoD'} |"
            for b in bapis
        )
        section_1 = f"""## 1. Target SAP ECC RFC / BAPI Function Modules (`/nSE37` & `S_RFC`)

Zero ABAP `/nSEGW` OData development is required for Option 6. Verify each RFC/BAPI below is RFC-enabled in **`/nSE37`** and allowlisted in `S_RFC`:

| SAP Function Module (`SE37`) | Required `S_RFC` Authorization | Classification |
| :--- | :--- | :--- |
{bapi_rows}"""
    elif opt == "joule_a2a":
        section_1 = """## 1. SAP Joule Managed Capabilities & Backend Connectivity (Recommended for S/4HANA Cloud Public Edition)

Option 4 federates directly with **SAP Joule via Open A2A & SAP Agent Gateway** — no customer-hosted Cloud Run OData MCP server or `/nSOAUTH2` OData scopes are required.

- Confirm SAP Joule is provisioned on SAP BTP and connected to the target SAP S/4HANA tenant (Private or Public Cloud) for this use case.
- Verify the Joule A2A Agent Card endpoint (Section 3) is active and advertises the expected skills.
- **Official SAP Cookbook**: Follow [`SAP-samples/agent-interoperability` (Google Cloud Integration)](https://github.com/SAP-samples/agent-interoperability/tree/main/02-gcp-integration) for SAP Agent Gateway & IAS consumer system onboarding."""
    else:
        sicf_sample = ", ".join(f"`{p}`" for p in sicf_odata_paths[:5]) or "`/sap/opu/odata/sap/<service>/`"
        scope_header = (
            "Default OAuth Scope (`S_SCOPE`)"
            if opt == "nobtp"
            else ("OAuth Scope *(if `SOAUTH2`)*" if opt == "btp_pp" else "OAuth Scope")
        )
        if opt == "nobtp":
            scope_note = (
                "> **Important for Basis**: Confirm exact `CHAR 40` scope IDs in `/nSOAUTH2` → *Scope Assignment* (`OA2_SD_SC`). "
                "If your backend uses a different scope ID (e.g. `_0002` or custom namespace), note it in **Section 5** so the AI team can update it via `✎` in Setup Studio Step 1."
            )
        elif opt == "btp_pp":
            scope_note = "> **SAP BTP Principal Propagation Note**: Activate each OData service in `/n/IWFND/MAINT_SERVICE` (v2) or `/n/IWFND/V4_ADMIN` (v4) and confirm `/nSICF` is **Active**. If propagating users via Cloud Connector X.509 (`CERTRULE`), S/4HANA enforces `S_SERVICE` + functional `PFCG` objects (no NetWeaver `/nSOAUTH2` `S_SCOPE` needed). `S_SCOPE` is only required if your BTP Destination uses `OAuth2SAMLBearerAssertion` directly against S/4HANA `/nSOAUTH2`."
        elif opt == "basic_sbx":
            scope_note = "> **Sandbox PoC Note**: Activate each OData service in `/n/IWFND/MAINT_SERVICE` (v2) or `/n/IWFND/V4_ADMIN` (v4) and confirm `/nSICF` is **Active**. No `/nSOAUTH2` setup or `S_SCOPE` assignment is needed for Option 5 Sandbox Basic Auth."
        else:
            scope_note = "> **Gateway Activation Note**: Confirm these OData services are active in SAP Gateway (`/n/IWFND/MAINT_SERVICE` or `/n/IWFND/V4_ADMIN`) and exposed through your Managed SAP MCP Gateway on SAP BTP."
        clean_core_note = (
            f"\n\n> **Clean Core Governance Attestation (`{clean_core_policy}`)**: Custom `Z*` service(s) detected ({', '.join(f'`{z}`' for z in custom_z_apis)}). Confirm each `Z*` service is a Clean Core Tier-1 RAP / C1-released CDS or released BAPI wrapper (no direct reads of internal SAP tables) and explicitly approved on your SAP CoE allowlist."
            if custom_z_apis
            else f"\n\n> **Clean Core Status (`{clean_core_policy}`)**: 100% SAP-released standard OData services (zero custom `Z*` wrappers)."
        )
        section_1 = f"""## 1. SAP OData Services & Gateway Activation (`/n/IWFND/MAINT_SERVICE` or `/n/IWFND/V4_ADMIN`)

Please activate the following OData services and confirm their **`/nSICF`** nodes are **Active** ({sicf_sample}):

| MCP Slug | Technical OData Service | OData Path | {scope_header} | Primary `PFCG` Objects | Permitted Verbs & `ACTVT` | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
{api_table}

{scope_note}{clean_core_note}"""

    # Section 2 — Role & Authorization breakdown
    actvt_breakdown_lines = []
    if write_slugs:
        actvt_breakdown_lines.append(f"   - **Write-Permitted (`ACTVT = 01/02/03`)**: {', '.join(write_slugs)} *(governed by `{autonomy_mode}`; `DELETE` blocked by default at proxy SoD matrix)*.")
    if read_only_slugs:
        actvt_breakdown_lines.append(f"   - **Strictly Display-Only (`ACTVT = 03`)**: {', '.join(read_only_slugs)}.")
    actvt_breakdown = "\n".join(actvt_breakdown_lines) or "   - Assign strictly `ACTVT = 03` (Display) across all services."

    if opt == "app_integration_rfc":
        section_2 = f"""## 2. SAP Role & Authorization Requirements (`/nPFCG` & `/nSU01`)

1. **Dedicated RFC Communication User (`/nSU01` + `/nPFCG`)**:
   - Create a dedicated System/Communication user (`USTYP = C` or `B`) for Google Cloud Integration Connectors.
   - Assign a custom `/nPFCG` role granting **`S_RFC`** (`ACTVT = 16`, `RFC_TYPE = FUNC`) **strictly** for the function modules in Section 1 (never `RFC_NAME = *`), plus functional display authorizations ({pfcg_summary}) scoped to approved org levels (`BUKRS`, `VKORG`, `WERKS`).
2. **Identity Model Disclosure**:
   - Google Cloud's SAP ERP Connector authenticates via this technical `S_RFC` + SNC user rather than per-user `sy-uname` OAuth. Keep `AUTONOMY_MODE=read_only` on Day 1 or see `ECC_RFC_BAPI_HANDOFF.md` for `/nSEGW` per-user OAuth options."""
    elif opt == "joule_a2a":
        section_2 = f"""## 2. SAP Role & Identity Requirements (`IAS` / `/nPFCG`)

1. **Named Business User Access (`IAS` + SAP Joule + `/nPFCG`)**:
   - Confirm business users have SAP Joule access roles in SAP BTP / IAS and matching SAP backend functional roles ({pfcg_summary}) restricted to authorized organizational levels (`BUKRS`, `VKORG`, `WERKS`).
   - Verify IAS **Subject Name Identifier** maps cleanly to each user's corporate e-mail / SAP `SU01` user."""
    else:
        meta_user_line = ""
        if opt in ("nobtp", "basic_sbx") or (opt == "btp_pp" and not str(auth.get("btp_metadata_destination_name") or "").strip()):
            meta_user_label = auth.get("sap_metadata_user") or "<SAP_METADATA_USER>"
            meta_sec_label = auth.get("sap_metadata_password_gsm_secret") or "sap-metadata-password"
            if opt == "basic_sbx":
                meta_user_line = (
                    f"\n2. **Sandbox Technical User (`/nSU01` — Non-Production PoC Only)**:\n"
                    f"   - Create read-only SBX user **`{meta_user_label}`** (`ACTVT = 03` Display on Section 1 services) and store its password strictly in Google Secret Manager secret **`{meta_sec_label}`**."
                )
            else:
                btp_opt_note = " *(optional for `btp_pp` — skip if you upload OData `$metadata` XML in Step 4A or configure `BTP_METADATA_DESTINATION_NAME`)*" if opt == "btp_pp" else ""
                meta_user_line = (
                    f"\n2. **Minimal Startup `$metadata` Read User (`/nSU01`)**{btp_opt_note}:\n"
                    f"   - Create a technical user **`{meta_user_label}`** with *only* OData `$metadata` schema-read authorization (`S_SERVICE`, zero business table read/write roles) and store its password strictly in Google Secret Manager secret **`{meta_sec_label}`**. Used strictly once at container boot to compile OData schemas — never used for business-user queries."
                )
        scope_req = "`S_SCOPE` (all confirmed scopes in Section 1), " if opt == "nobtp" else ""
        btp_email_line = (
            "\n   - **Critical `/nSU01` E-Mail Alignment**: Verify each business user's `/nSU01` **E-Mail Address** exactly matches their SAP BTP / XSUAA / IAS login e-mail (a mismatch causes `HTTP 401 Anmeldung fehlgeschlagen` during Cloud Connector `CERTRULE` propagation)."
            if opt == "btp_pp"
            else ""
        )
        section_2 = f"""## 2. SAP Role & Authorization Requirements (`/nPFCG` & `/nSU01`)

1. **Named Business User Role (`/nPFCG` — Enforces Real `sy-uname` & `SM20` Audit)**:
   - Assign {scope_req}`S_SERVICE` (for every activated service in Section 1), and functional objects {pfcg_summary} restricted to authorized organizational levels (`BUKRS`, `VKORG`, `WERKS`).
{actvt_breakdown}{btp_email_line}{meta_user_line}
- **SAP Release Guidance ({edition})**: {ecc_note if 'ECC' in str(edition).upper() else 'Standard S/4HANA OData services listed in Section 1 apply natively.'}"""

    # Section 3 — Integration-Option-Specific OAuth, Trust & Secret Manager Wiring
    if opt == "nobtp":
        cert_line = (
            "- Public Trusted CA selected (`use_public_ca = true`) — no custom `/nSTRUST` cert export required."
            if auth.get("use_public_ca")
            else f"- Export **SSL Server Standard** public X.509 certificate (PEM/CRT — **public cert only, zero private keys**) as `{auth.get('sap_ca_cert_file') or 'sap_icm_cert.pem'}` and share the cert Subject `CN` / SAN for `SAP_VHOST` (`{auth.get('sap_vhost') or '<CERT_CN>'}`)."
        )
        oauth_section = f"""### Path 1 — Direct SAP NetWeaver OAuth 2.0 (Without SAP BTP)
1. **`/nSU01` + `/nSOAUTH2`**:
   - Create System User (`USTYP = B`) for OAuth Client ID **`{auth.get('oauth_client_id') or '<BASIS_TO_PROVIDE_CLIENT_ID>'}`**.
   - Register Client ID in **`/nSOAUTH2`** with **Grant Type = Authorization Code + PKCE**, **Token Lifetime = `900`s**, **Redirect URI = `https://vertexaisearch.cloud.google.com/oauth-redirect`**, and assign all confirmed OAuth scopes from Section 1.
   - Verify **`/nSICF`** nodes are **Active**: `/sap/bc/sec/oauth2/authorize`, `/sap/bc/sec/oauth2/token`, `/sap/public/bc/icf/logoff`, plus all `/sap/opu/odata/...` service paths.
2. **Browser OAuth Edge Lockdown & Corporate SSO (`/nSAML2`)**:
   - Expose **ONLY** `/sap/bc/sec/oauth2/authorize` and `/sap/bc/sec/oauth2/token` on your external SAP Web Dispatcher / External HTTPS Load Balancer + Cloud Armor edge (`Authorize URL`: `{auth.get('oauth_authorize_url') or '<BASIS_TO_PROVIDE_AUTHORIZE_URL>'}`, `Token URL`: `{auth.get('oauth_token_url') or '<BASIS_TO_PROVIDE_TOKEN_URL>'}`).
   - **Explicitly DENY `/sap/opu/odata/*`** on the external edge — all SAP OData calls travel strictly privately from Cloud Run Direct VPC Egress (`{gcp.get('vpc_network') or '<VPC_NETWORK>'}`) to internal SAP ICM (`{auth.get('sap_base_url') or '<BASIS_TO_PROVIDE_SAP_BASE_URL>'}`).
   - **Corporate SSO (Recommended)**: Enable **SAP SAML 2.0 (`/nSAML2`)** on `/sap/bc/sec/oauth2/authorize` against your corporate IdP (Entra ID / Okta / SAP IAS) so business users get seamless SSO instead of raw SAP NetWeaver password prompts.
3. **`/nSTRUST` TLS Trust**:
   {cert_line}
4. **Google Secret Manager Targets (Zero Plaintext in Email/Git/Chat)**:
   - OAuth Client Secret → Secret Manager secret: **`{auth.get('oauth_client_secret_gsm_name') or 'sap-oauth-client-secret'}`**
   - Startup `$metadata` Password → Secret Manager secret: **`{auth.get('sap_metadata_password_gsm_secret') or 'sap-metadata-password'}`**"""
        return_checklist = f"""Copy-paste this table into your ticket reply *(never paste passwords or `client_secret` — store secrets directly in Google Secret Manager)*:

| Field Needed by Cloud / AI Team | Expected Format / Notes | Basis Confirmed Value |
| :--- | :--- | :--- |
| **SAP Base URL (Internal ICM)** | `https://<sap-icm-host>:<port>` | `{auth.get('sap_base_url') or 'TBD'}` |
| **SAP Client (3-digit)** | e.g. `100` | `{auth.get('sap_client') or 'TBD'}` |
| **TLS Cert CN / SAN (`SAP_VHOST`)** | From `/nSTRUST` public cert *(or Public CA)* | `{'Public Trusted CA' if auth.get('use_public_ca') else (auth.get('sap_vhost') or 'TBD')}` |
| **OAuth 2.0 Client ID** | From `/nSOAUTH2` | `{auth.get('oauth_client_id') or 'TBD'}` |
| **OAuth Authorize URL (Browser Edge)** | `https://<edge-host>/sap/bc/sec/oauth2/authorize` | `{auth.get('oauth_authorize_url') or 'TBD'}` |
| **OAuth Token URL** | `https://<edge-host>/sap/bc/sec/oauth2/token` | `{auth.get('oauth_token_url') or 'TBD'}` |
| **Confirmed `/nSOAUTH2` Scope IDs** | Confirm defaults in Section 1 or list overrides | `TBD` |
| **`>15-char` `/nSICF` Handler Check** | Confirmed `/IWFND/CL_SODATA_HTTP_HANDLER` saved | `[ ] Confirmed` |
| **Secrets Stored in Secret Manager** | `{auth.get('oauth_client_secret_gsm_name') or 'sap-oauth-client-secret'}` + `{auth.get('sap_metadata_password_gsm_secret') or 'sap-metadata-password'}` | `[ ] Stored` |"""
    elif opt == "btp_pp":
        oauth_section = f"""### Path 2 — SAP BTP Principal Propagation (`XSUAA` + Destination + Cloud Connector)
1. **SAP BTP `XSUAA` (`xs-security.json`)**:
   - Allowlist Redirect URI **`https://vertexaisearch.cloud.google.com/oauth-redirect`** (`token-validity: 900`) for Client ID **`{auth.get('oauth_client_id') or '<BTP_XSUAA_CLIENT_ID>'}`**.
   - Store XSUAA `clientsecret` in Google Secret Manager secret: **`{auth.get('oauth_client_secret_gsm_name') or 'sap-xsuaa-client-secret'}`**.
2. **SAP BTP Destination Service (`{auth.get('btp_destination_name') or 'S4HANA_PP'}`)**:
   - **Via SAP API Management / OPProxy (Recommended)**: Configure Destination with `ProxyType = Internet` + `Authentication = OAuth2UserTokenExchange` (or `OAuth2SAMLBearerAssertion`) pointing to your APIM host (`{auth.get('sap_base_url') or 'https://<apim-host>'}`), where APIM routes via OPProxy + Cloud Connector `PrincipalPropagation` to S/4HANA.
   - **Via Direct Cloud Connector**: Configure `ProxyType = OnPremise` with `Authentication = PrincipalPropagation` (for X.509 `CERTRULE`), or `OAuth2SAMLBearerAssertion` (if S/4HANA `/nSAML2` + `/nSOAUTH2` trusts BTP).
   - Store Destination Service (`lite`) `clientsecret` (`{auth.get('btp_dest_client_id') or '<BTP_DEST_CLIENT_ID>'}`) in Google Secret Manager secret: **`{auth.get('btp_dest_client_secret_gsm_name') or 'sap-btp-dest-secret'}`**.
3. **SAP Cloud Connector (`SCC`) & S/4HANA `CERTRULE`**:
   - Expose strictly the OData paths in Section 1 on SCC (Location ID: `{auth.get('scc_location_id') or '<default>'}`), verify **`CERTRULE`** maps short-lived X.509 certificates to named `SU01` accounts, and confirm test users' **`/nSU01` E-Mail** matches their BTP login e-mail.
4. **OData `$metadata` Schema Warmup (OPProxy / API Management)**:
   - If SAP API Management / OPProxy rejects Basic Auth on `/$metadata`, export schema-only `$metadata` XML (zero business data) and upload it in Setup Studio Step 4A (or provide a technical `BTP_METADATA_DESTINATION_NAME`)."""
        return_checklist = """- [ ] Confirmed **SAP API Base URL** (API Management / Cloud Connector virtual host), **SAP Client**, & any short APIM proxy base paths
- [ ] Confirmed **XSUAA Client ID**, **Authorize URL**, **Token URL**, and **BTP Destination Name** + **Destination Service Client ID / API URL**
- [ ] Confirmed **`CERTRULE`** principal propagation + matching **`/nSU01` E-Mail** work for a test business user (`sy-uname`) via SCC
- [ ] Confirmed XSUAA `clientsecret` and Destination `clientsecret` are stored directly in **Google Secret Manager** *(plus optional schema-only `$metadata` XML if OPProxy blocks Basic Auth)*"""
    elif opt == "sap_mcp_btp":
        oauth_section = f"""### Path 3 — Managed SAP MCP Gateway on SAP BTP
1. **BTP Managed MCP Server**:
   - Confirm StreamableHTTP MCP endpoint(s) are live & reachable over HTTPS: `{auth.get('btp_mcp_server_urls') or 'https://<btp-mcp-host>/mcp'}`.
2. **SAP BTP `XSUAA` / `SAP Cloud Identity (IAS)` Client**:
   - Allowlist Redirect URI **`https://vertexaisearch.cloud.google.com/oauth-redirect`** for Client ID **`{auth.get('oauth_client_id') or '<BTP_OAUTH_CLIENT_ID>'}`**.
   - Store OAuth `client_secret` in Google Secret Manager secret: **`{auth.get('oauth_client_secret_gsm_name') or 'sap-btp-mcp-oauth-secret'}`**."""
        return_checklist = """- [ ] Confirmed HTTPS StreamableHTTP **Managed SAP BTP MCP Server URL(s)**
- [ ] Confirmed **XSUAA / IAS Client ID**, **Authorize URL**, and **Token URL** with Redirect URI allowlisted
- [ ] Confirmed OAuth `client_secret` stored directly in **Google Secret Manager**"""
    elif opt == "basic_sbx":
        cert_line = (
            "- Public Trusted CA selected (`use_public_ca = true`) — no custom `/nSTRUST` cert export required."
            if auth.get("use_public_ca")
            else f"- Export **SSL Server Standard** public X.509 cert as `{auth.get('sap_ca_cert_file') or 'sap_icm_cert.pem'}` (share CN/SAN for `SAP_VHOST`: `{auth.get('sap_vhost') or '<CERT_CN>'}`)."
        )
        oauth_section = f"""### Path 5 — SAP Basic Auth (Sandbox / PoC Only — Non-Production)
> **Security Notice**: Designed strictly for rapid **Sandbox (SBX) PoCs** before `/nSOAUTH2` or SAP BTP is provisioned. All runtime queries execute as the single technical user below — upgrade to Option 1–4 for per-user `sy-uname` / `PFCG` enforcement in Production.
1. **`/nSU01` + `/nPFCG`**:
   - Create a dedicated read-only Sandbox technical user **`{auth.get('sap_metadata_user') or '<SAP_SBX_USER>'}`** assigned strictly `ACTVT = 03` (Display) on the OData services in Section 1.
   - Verify **`/nSICF`** is Active on each `/sap/opu/odata/...` path (no `/nSOAUTH2` setup needed for SBX PoC).
2. **`/nSTRUST`**:
   {cert_line}
3. **Google Secret Manager (Zero Plaintext in Email/Git/Chat)**:
   - Store the SBX technical user's password strictly in Google Secret Manager secret: **`{auth.get('sap_metadata_password_gsm_secret') or 'sap-sbx-basic-password'}`**."""
        return_checklist = """- [ ] Confirmed SAP SBX **Base URL** (`https://<host>:<port>`), **SAP Client**, and **Cert CN** (`SAP_VHOST`)
- [ ] Confirmed SBX technical **Username** (`ACTVT = 03` Display only) and exported `/nSTRUST` public `.pem` cert (if internal CA)
- [ ] Confirmed SBX user password is stored directly in **Google Secret Manager**"""
    elif opt == "app_integration_rfc":
        oauth_section = f"""### Path 6 — Google Cloud Application Integration (SAP ECC 6.0 RFC / BAPI Connector)
> **Zero ABAP `/nSEGW` Required**: Invokes existing SAP ECC `BAPI_*` / RFC modules directly via Google Cloud Integration Connectors (`sapjco3` + SNC). See `ECC_RFC_BAPI_HANDOFF.md` for the complete `sapjco3`, `S_RFC`, SNC, and 3-path ECC architecture matrix.
1. **SAP Java Connector (`sapjco3`) Binaries**:
   - Download customer-licensed `sapjco3.jar` and Linux x86_64 `libsapjco3.so` from SAP Support Portal and upload to your private GCS bucket for Integration Connectors.
2. **SNC & Private Connectivity**:
   - Enable SAP Secure Network Communications (`snc/enable = 1`) for QA/Prod RFC encryption and confirm Cloud VPN / Interconnect / PSC routing to ECC Gateway (`33<sysnr>` / `36<sysnr>`).
   - Bind to Integration Connectors SAP ERP Connection **`{auth.get('connection_name') or 'sap-ecc-rfc-conn'}`** (location `{auth.get('connection_location') or gcp.get('region') or 'us-central1'}`)."""
        return_checklist = """- [ ] Confirmed ECC **App/Message Server Host**, **System Number (`SYSNR`)**, **SAP Client**, and RFC port reachability
- [ ] Uploaded licensed **`sapjco3.jar` + `libsapjco3.so`** to customer GCS bucket and shared SNC PSE details
- [ ] Created dedicated `S_RFC` communication user (`USTYP = C/B`) allowlisted strictly to Section 1 BAPIs and stored password in **Secret Manager**"""
    else:
        oauth_section = f"""### Path 4 — Federated SAP Joule (`Open A2A`)
1. **SAP Joule A2A Agent Card**:
   - Verify HTTPS Agent Card returns valid JSON: `{auth.get('joule_agent_card_url') or 'https://<joule-host>/.well-known/agent.json'}`.
2. **SAP Cloud Identity (`IAS`) / `XSUAA` Confidential Client**:
   - Allowlist Redirect URI **`https://vertexaisearch.cloud.google.com/oauth-redirect`** for Client ID **`{auth.get('oauth_client_id') or '<IAS_CLIENT_ID>'}`** (Subject Name Identifier = E-Mail).
   - Store OAuth `client_secret` in Google Secret Manager secret: **`{auth.get('oauth_client_secret_gsm_name') or 'sap-joule-oauth-secret'}`**."""
        return_checklist = """- [ ] Confirmed HTTPS **SAP Joule Agent Card URL** (`/.well-known/agent.json`)
- [ ] Confirmed **IAS / XSUAA Client ID**, **Authorize URL**, and **Token URL** with Redirect URI allowlisted
- [ ] Confirmed OAuth `client_secret` stored directly in **Google Secret Manager**"""

    return f"""# SAP Basis & Security Prerequisite Handoff Checklist

**Business Use Case**: {uc.get('name') or 'Custom SAP Use Case'}  
**Industry / Domain**: {uc.get('industry') or 'Cross-Industry'}  
**Target SAP System**: {edition} (Client `{auth.get('sap_client') or 'TBD — Basis to confirm'}`)  
**Integration Architecture**: {opt_labels.get(opt, opt)}  
**Autonomy & Access Mode**: {actvt_text}  
**API Activation Status**: {'All selected APIs confirmed enabled in SAP (Live Deploy Ready)' if params.get('all_apis_enabled') else 'Pending Basis confirmation (Offline Dry-Run Ready)'}

---

{quick_runbook}

---

{section_1}

---

{section_2}

---

## 3. OAuth 2.0, Connectivity, TLS Trust & Secret Manager Wiring

{oauth_section}

---

## 4. Functional & Customizing Watchouts
{customizing_notes}

---

## 5. Non-Secret Outputs SAP Basis Must Return to the Cloud / AI Team
{return_checklist}

---

> **\\* Open-Source Community Accelerator Notice**: Generated by the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack & MIT-licensed [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) — **not an official Google Cloud product or service**. Provided "AS IS" without warranty or Google Cloud SLA; verify all SAP Basis/PFCG roles, OAuth scopes, and SAP licensing prior to production use.
"""


def render_cloud_platform_handoff(
    params: dict[str, Any],
    target_dir_name: str,
    *,
    has_bundled_metadata: bool = False,
) -> str:
    uc = params.get("use_case") or {}
    opt = params.get("integration_option", "nobtp")
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    metering = params.get("metering") or {}

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    ge_loc = gcp.get("ge_location") or "global"
    engine_id = gcp.get("gemini_enterprise_engine_id") or "<GE_ENGINE_ID>"
    cr_svc = gcp.get("cloud_run_service") or sanitize_slug(target_dir_name.replace("-sandbox", ""), "sap-odata-mcp")
    vpc = gcp.get("vpc_network") or "<VPC_NETWORK>"
    agent_sa = gcp.get("agent_engine_sa") or f"agent-engine-sa@{proj}.iam.gserviceaccount.com"
    raw_bucket = (gcp.get("staging_bucket") or f"gs://{proj}-adk-staging").strip()
    staging_bucket = raw_bucket if raw_bucket.startswith("gs://") else f"gs://{raw_bucket}"
    fd_pattern = "joule_a2a" if opt == "joule_a2a" else (gcp.get("frontdoor_pattern") or "adk_agent_engine")
    runtime_sa_name = f"{sanitize_slug(cr_svc, 'sap-mcp')[:24]}-sa"
    runtime_sa = f"{runtime_sa_name}@{proj}.iam.gserviceaccount.com"

    btp_needs_meta_secret = (
        opt == "btp_pp"
        and not has_bundled_metadata
        and not str(auth.get("btp_metadata_destination_name") or "").strip()
        and bool(str(auth.get("sap_metadata_password_gsm_secret") or "").strip() or str(auth.get("sap_metadata_user") or "").strip())
    )
    needs_meta_secret = opt in ("nobtp", "basic_sbx") or btp_needs_meta_secret

    required_secrets: list[tuple[str, str]] = []
    if opt not in NO_OAUTH_OPTIONS:
        required_secrets.append(
            ("OAuth 2.0 Client Secret (SAP SOAUTH2 or BTP XSUAA)", auth.get("oauth_client_secret_gsm_name") or "sap-oauth-client-secret")
        )
    if needs_meta_secret:
        lbl = (
            "SAP Sandbox PoC Technical User Password (Basic Auth — Non-Prod)"
            if opt == "basic_sbx"
            else "SAP Startup $metadata Technical User Password"
        )
        required_secrets.append((lbl, auth.get("sap_metadata_password_gsm_secret") or "sap-metadata-password"))
    if opt == "btp_pp":
        required_secrets.append(
            ("SAP BTP Destination Service Client Secret", auth.get("btp_dest_client_secret_gsm_name") or "sap-btp-dest-secret")
        )
    autonomy_mode_val = str(autonomy.get("mode") or "read_only").strip().lower()
    hitl_sec_name = str(autonomy.get("hitl_signing_secret_gsm_name") or "").strip()
    if opt in BYO_MCP_OPTIONS and (hitl_sec_name or autonomy_mode_val != "read_only"):
        required_secrets.append(
            ("HITL Preflight HMAC Signing Secret (multi-instance Cloud Run safety)", hitl_sec_name or "sap-hitl-hmac-secret")
        )

    secret_rows = "\n".join(
        f"| `{name}` | {desc} | `printf '%s' '<SECRET_VALUE>' \\| gcloud secrets create {name} --data-file=- --project={proj}` |"
        for desc, name in required_secrets
    ) or "| *(Managed by Integration Connectors SAP ERP Connection)* | Technical RFC user password stored in Integration Connectors Secret Manager ref | See `ECC_RFC_BAPI_HANDOFF.md` |"

    net_note = {
        "nobtp": f"- **Direct Private VPC Connectivity**: Ensure Cloud Run Direct VPC Egress on VPC `{vpc}` (region `{region}`) can reach `{auth.get('sap_base_url') or 'https://<SAP_HOST>:<PORT>'}` over VPC peering, Cloud Interconnect, or Cloud VPN. No public SAP OData exposure required.\n- **Browser OAuth Edge**: Ensure `{auth.get('oauth_authorize_url') or '<OAUTH_AUTHORIZE_URL>'}` is reachable from business-user browsers via your corporate Load Balancer / Cloud Armor / Web Dispatcher.",
        "basic_sbx": f"- **Sandbox Connectivity (SBX / PoC Only)**: Cloud Run reaches `{auth.get('sap_base_url') or 'https://<SAP_SBX_HOST>:<PORT>'}` over Direct VPC Egress (`{vpc}` if private IP) or HTTPS without requiring a browser OAuth edge or SAP BTP.\n- **Zero Plaintext Passwords**: Basic Auth credentials stay strictly inside Google Secret Manager (`{auth.get('sap_metadata_password_gsm_secret') or 'sap-metadata-password'}`) and private Cloud Run remains `--no-allow-unauthenticated`.",
        "btp_pp": "- **SAP Cloud Connector & BTP**: Cloud Run reaches SAP BTP Destination Service over HTTPS (`--no-allow-unauthenticated`), which propagates user identity through SAP Cloud Connector to on-prem SAP without requiring direct GCP-to-SAP VPC peering.",
        "sap_mcp_btp": "- **Managed SAP BTP MCP Gateway**: Skips Cloud Run entirely; Vertex AI Agent Engine connects directly to your BTP StreamableHTTP MCP endpoint(s) with delegated user OAuth.",
        "joule_a2a": "- **Federated SAP Joule A2A**: Skips Cloud Run & Vertex AI Agent Engine; Discovery Engine connects directly to your SAP Joule Agent Card (`/.well-known/agent.json`).",
        "app_integration_rfc": f"- **SAP ECC 6.0 RFC/BAPI via Integration Connectors**: Skips Cloud Run BYO-MCP entirely. Vertex AI Agent Engine invokes Integration Connectors SAP ERP connection `{auth.get('connection_name') or 'sap-ecc-rfc-conn'}` (`{auth.get('connection_location') or region}`) using `sapjco3` + SNC over Private Service Connect / Cloud VPN / Interconnect. See `ECC_RFC_BAPI_HANDOFF.md`.",
    }[opt]

    iam_lines = [
        f"- **Gemini Enterprise App (`{engine_id}`)**: Create once in **Cloud Console → AI Applications → Apps** (location `{ge_loc}`) if not yet provisioned.",
    ]
    if fd_pattern == "adk_agent_engine":
        iam_lines.append(
            f"- **Agent Engine Runtime SA (`{agent_sa}`)**: Auto-created by `--stage bootstrap` with least-privilege roles: `roles/aiplatform.user`, `roles/aiplatform.sessionUser`, `roles/aiplatform.memoryUser`, `roles/logging.logWriter`, `roles/monitoring.metricWriter`, `roles/cloudtrace.agent`, plus `roles/storage.objectViewer` on `{staging_bucket}`."
        )
    if opt in BYO_MCP_OPTIONS:
        ma_note = f" + `roles/modelarmor.user` for Model Armor template `{gcp.get('model_armor_template')}`" if gcp.get("model_armor_template") else ""
        gw_note = " + Apigee Runtime SA (`roles/run.invoker`, see `APIGEE_HANDOFF.md`)" if str(gcp.get("enterprise_gateway") or "") == "apigee_mcp" else ""
        iam_lines.append(
            f"- **Cloud Run Runtime SA (`{runtime_sa}`)**: Auto-created by `--stage bootstrap` with `roles/secretmanager.secretAccessor` scoped strictly to mounted secrets{ma_note} (zero `allUsers` exposure; `--max-instances={gcp.get('cloud_run_max_instances') or 5}`; `roles/run.invoker` granted strictly to `{agent_sa if fd_pattern == 'adk_agent_engine' else 'Discovery Engine Service Agent'}`{gw_note})."
        )
        bq_ds = (params.get("metering") or {}).get("bq_dataset") or "sap_mcp_governance"
        dash_enabled = bool((params.get("metering") or {}).get("provision_monitoring_dashboard", True))
        iam_lines.append(
            f"- **Telemetry & BI/SIEM Integration**: Cloud Logging sink streams structured Zero-JWT-Leak telemetry into BigQuery (`{proj}.{bq_ds}.v_sap_byomcp_bi_flat_telemetry` — connect Looker Studio, Looker, Power BI, Tableau, Datadog, or Splunk). "
            + ("Built-in 6-tile Cloud Monitoring Cockpit is **enabled**." if dash_enabled else "Built-in Cloud Monitoring dashboard is **skipped** (`BigQuery Sink & BI Views Only` mode).")
        )
    iam_lines.append("- **Enterprise IaC Export**: A `terraform/` module (`versions.tf`, `variables.tf`, `main.tf`, `iam.tf`, `cloudrun.tf`, `monitoring_bq.tf`, `outputs.tf`) is included alongside `deploy_commands.sh` for GitOps / Terraform Enterprise promotion.")

    return f"""# Google Cloud Platform, Network & IAM Handoff Checklist

**Business Use Case**: {uc.get("name", "Enterprise SAP Integration")} (`{uc.get("id", "custom")}`)
**Integration Option**: `{opt}` | **Front-Door Pattern**: `{fd_pattern}` | **Autonomy Mode**: `{autonomy.get("mode", "read_only")}`
**Target GCP Project**: `{proj}` | **Region**: `{region}` | **Gemini Enterprise Location**: `{ge_loc}`

> **Modular Separation of Duties**: Your Cloud Platform / Security team can run **`--stage bootstrap --skip-secret-check`** on a blank Day-0 GCP project *in parallel* while the SAP Basis team works through `SAP_BASIS_HANDOFF.md`.

---

## 1. One-Time Manual GCP Prerequisites (Cannot Be Auto-Provisioned)
1. **GCP Project & Billing**: Confirm project `{proj}` exists with active billing.
2. **Gemini Enterprise App**: Create App ID `{engine_id}` in **Cloud Console → AI Applications → Apps** (location `{ge_loc}`).
3. **Secret Manager Entries** *(created directly via CLI/Console — never pasted into code or Git)*:

| Secret Manager Name | Purpose | One-Time CLI Command |
| :--- | :--- | :--- |
{secret_rows}

---

## 2. Network & Connectivity Requirements
{net_note}

---

## 3. Least-Privilege IAM & Auto-Provisioned Resources
{chr(10).join(iam_lines)}
- **Observability & FinOps**: BigQuery dataset `{metering.get("bq_dataset") or "sap_mcp_governance"}` (location `{metering.get("bq_location") or "US"}`), project-wide Cloud Logging sink `{metering.get("sink_name") or "sap-byomcp-telemetry-sink"}`, and Cloud Monitoring Cockpit are auto-provisioned idempotently during `--stage mcp`.

---

## 4. Modular Stage-by-Stage Execution (Team Handoff Runbook)

Run all stages together on a single team, **or** split across Cloud Platform, SAP Integration, and AI Engineering teams:

```bash
# Team A (Cloud Platform / IAM — can run on Day-0 before SAP Basis finishes):
bash deploy_commands.sh --stage bootstrap --skip-secret-check

# Once SAP Basis hands over secrets & stores them in Secret Manager:
bash deploy_commands.sh --stage bootstrap

# Team B (Cloud / SAP Integration — builds private Cloud Run BYO-MCP + BigQuery Metering):
bash deploy_commands.sh --stage mcp

# Team C (AI Engineering — deploys ADK Specialist + Vertex AI Memory Bank):
bash deploy_commands.sh --stage agent

# Team D (Gemini Enterprise Admin — wires OAuth Authorization + registers Front-Door Agent):
bash deploy_commands.sh --stage frontdoor

# Or run everything end-to-end in a single command (Google Cloud Shell recommended):
bash deploy_commands.sh
```

---

> **\\* Open-Source Community Accelerator Notice**: Generated by the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack & MIT-licensed [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) — **not an official Google Cloud product or service**. Provided "AS IS" without warranty or Google Cloud SLA; review all IAM bindings, networking, and security controls prior to production use.
"""


def build_frontdoor_config(params: dict[str, Any]) -> dict[str, Any]:
    opt = params.get("integration_option", "nobtp")
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    uc = params.get("use_case") or {}
    apis = _selected_apis(params)

    pattern = "joule_a2a" if opt == "joule_a2a" else "adk_agent_engine"

    enterprise_gw = str(gcp.get("enterprise_gateway") or "direct_cloud_run").strip().lower()
    scopes = [s.strip() for s in (auth.get("oauth_scopes") or []) if str(s).strip()]
    if not scopes and opt == "nobtp":
        scopes = [a["oauth_scope"] for a in apis if a.get("oauth_scope")]

    if opt == "sap_mcp_btp":
        raw_btp_urls = [u.strip() for u in str(auth.get("btp_mcp_server_urls") or "").split(",") if u.strip()]
        base_url = raw_btp_urls[0].split("/mcp")[0] if raw_btp_urls else "https://btp-mcp.customer.example.com"
        mcp_paths = []
        for u in raw_btp_urls:
            idx = u.find("/mcp")
            mcp_paths.append(u[idx:] if idx >= 0 else "/mcp")
        if not mcp_paths:
            mcp_paths = ["/mcp"]
    elif opt == "app_integration_rfc":
        base_url = ""
        mcp_paths = []
    elif enterprise_gw == "apigee_mcp" and opt in BYO_MCP_OPTIONS:
        apigee_host = str(gcp.get("apigee_base_url") or "https://apigee.customer.example.com").strip().rstrip("/")
        apigee_bp = str(gcp.get("apigee_proxy_basepath") or "/sap-mcp").strip().rstrip("/")
        if apigee_bp and not apigee_bp.startswith("/"):
            apigee_bp = "/" + apigee_bp
        base_url = f"{apigee_host}{apigee_bp}"
        mcp_paths = [f"/mcp/{re.sub(r'[^a-zA-Z0-9_]', '_', a.get('slug', 'odata'))}" for a in apis] or ["/mcp/odata"]
    else:
        base_url = str(gcp.get("mcp_cloud_run_url") or f"https://{gcp.get('cloud_run_service', 'sap-odata-mcp')}-REPLACE.{gcp.get('region', 'us-central1')}.run.app").rstrip("/")
        mcp_paths = [f"/mcp/{re.sub(r'[^a-zA-Z0-9_]', '_', a.get('slug', 'odata'))}" for a in apis] or ["/mcp/odata"]

    cfg: dict[str, Any] = {
        "integration_option": opt,
        "enterprise_gateway": enterprise_gw,
        "project_id": gcp.get("project_id") or "your-customer-gcp-project",
        "region": gcp.get("region") or "us-central1",
        "ge_location": gcp.get("ge_location") or "global",
        "ge_collection": gcp.get("ge_collection") or "default_collection",
        "ge_assistant_id": gcp.get("ge_assistant_id") or "default_assistant",
        "gemini_enterprise_engine_id": gcp.get("gemini_enterprise_engine_id") or "your-gemini-enterprise-app-id",
        "frontdoor_pattern": pattern,
        "ge_authorization_id": gcp.get("ge_authorization_id") or "sap-enterprise-oauth",
        "oauth_client_id": auth.get("oauth_client_id") or "YOUR_SAP_OAUTH_CLIENT_ID",
        "oauth_client_secret_gsm_name": auth.get("oauth_client_secret_gsm_name") or "sap-oauth-client-secret",
        "oauth_client_secret_gsm_version": auth.get("oauth_client_secret_gsm_version") or "latest",
        "oauth_authorize_url": auth.get("oauth_authorize_url") or "https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/authorize",
        "oauth_token_url": auth.get("oauth_token_url") or "https://sap-oauth-edge.customer.example.com/sap/bc/sec/oauth2/token",
        "oauth_basic_auth_enabled": bool(auth.get("oauth_basic_auth_enabled", True)),
        "oauth_pkce_enabled": bool(auth.get("oauth_pkce_enabled", True)),
        "oauth_scopes": scopes,
        "mcp_cloud_run_url": base_url,
        "mcp_paths": mcp_paths,
        "reasoning_engine_id": str(gcp.get("reasoning_engine_id") or ""),
        "agent_display_name": gcp.get("agent_display_name") or f"SAP {uc.get('name') or 'Enterprise'} Specialist",
        "agent_description": gcp.get("agent_description") or (
            f"User-authorized SAP specialist for {uc.get('name') or 'enterprise workflows'} "
            f"({opt}, autonomy={params.get('autonomy', {}).get('mode', 'read_only')})."
        ),
        "tool_description": gcp.get("tool_description") or (
            f"Execute governed SAP ERP workflows for {uc.get('name') or 'SAP ERP'}."
        ),
        "joule_agent_card_url": auth.get("joule_agent_card_url") or "https://joule.btp.customer.example.com/.well-known/agent.json",
        "sharing_scope": gcp.get("sharing_scope") or "ALL_USERS",
        "grounding_data_store_id": str(gcp.get("grounding_data_store_id") or "").strip(),
        "unstructured_datastore_ids": gcp.get("unstructured_datastore_ids") or [],
    }
    if opt == "app_integration_rfc":
        cfg["connection_project"] = gcp.get("project_id") or "your-customer-gcp-project"
        cfg["connection_location"] = auth.get("connection_location") or gcp.get("region") or "us-central1"
        cfg["connection_name"] = auth.get("connection_name") or "sap-ecc-rfc-conn"
        cfg["ecc_bapi_actions"] = extract_ecc_bapi_actions(params)
    return cfg


def render_troubleshooting_guide(params: dict[str, Any], target_dir_name: str) -> str:
    opt = params.get("integration_option", "nobtp")
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    metering = params.get("metering") or {}

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    cr_svc = gcp.get("cloud_run_service") or sanitize_slug(target_dir_name.replace("-sandbox", ""), "sap-odata-mcp")
    bq_ds = metering.get("bq_dataset") or "sap_mcp_governance"
    engine_id = gcp.get("gemini_enterprise_engine_id") or "<GE_ENGINE_ID>"
    dest_name = auth.get("btp_destination_name") or "<BTP_DESTINATION_NAME>"
    sap_client = auth.get("sap_client") or "100"

    return f"""# Troubleshooting & Diagnostics Runbook — `{target_dir_name}`

**Project**: `{proj}` | **Region**: `{region}` | **Integration Option**: `{opt}`  
**Cloud Run BYO-MCP**: `{cr_svc}` | **Gemini Enterprise App**: `{engine_id}` | **BigQuery Dataset**: `{bq_ds}`

> **Built on Open, Inspectable Components**: Powered by the [Antigravity GE ↔ SAP 4-Skill Pack](https://github.com/srimanas-sap/ge-sap-skills) and the unmodified MIT open-source [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) binary. Every runtime error stays **Zero-JWT-Leak** (all tokens/cookies are automatically redacted).

---

## 1. First Command to Run Whenever an Agent Call Fails

Surface the exact redacted HTTP status code and SAP/APIM response body (`[egress]`) plus telemetry decisions:

```bash
gcloud logging read \\
  'resource.type="cloud_run_revision" AND resource.labels.service_name="{cr_svc}" AND (textPayload:"[egress]" OR jsonPayload.event_type="sap_byomcp_telemetry" OR severity>=ERROR)' \\
  --project={proj} --limit=25 \\
  --format="value(timestamp,severity,textPayload,jsonPayload)"
```

If using Vertex AI Agent Engine (ADK), check Reasoning Engine logs too (grab the ID from `frontdoor_config.json`):

```bash
RE_ID="$(python3 -c 'import json; print(json.load(open("frontdoor_config.json")).get("reasoning_engine_id",""))')"
gcloud logging read \\
  "resource.type=\\"aiplatform.googleapis.com/ReasoningEngine\\" AND resource.labels.reasoning_engine_id=\\"${{RE_ID}}\\"" \\
  --project={proj} --limit=20 --format="value(timestamp,severity,textPayload,jsonPayload.message)"
```

---

## 2. Common Error Lookup & Exact Fixes

| Symptom / Log Signature | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| **`[egress] ... -> HTTP 401`** with **`error="authentication_failed"`** on >15-char `API_*` services (while other services return `200`) | Newly activated >15-char OData services get an auto-generated `/nSICF` Service Name (`S4H1000...`) with an `Altern. Name`. Under `/IWFND/CL_SODATA_HTTP_HNDL_OAT`, `IF_OAUTH2_CONSUMER` can fail `TADIR` lookup on the short name even when `OA2_SR_CTX_SC` has all scopes granted. | Open **`/nSICF`** → navigate to `/sap/opu/odata/sap/<service>` → **Change** → **Handler List** tab → change row 1 from `/IWFND/CL_SODATA_HTTP_HNDL_OAT` to **`/IWFND/CL_SODATA_HTTP_HANDLER`** → **Save**. |
| **OAuth Scope Missing in `/nSOAUTH2`** for pre-activated CDS views (`C_*_CDS`) | Pre-activated SAP Fiori/CDS views (e.g. `C_TRIALBALANCE_CDS`) were activated during system install without creating an `OA2_SD_SC` OAuth scope object. | Run **`/nSA38`** → Program **`/IWFND/R_OAUTH_SCOPES`** → enter `Service Doc. Identifier` (e.g. `ZC_TRIALBALANCE_CDS_0001`) + Description → select **Create OAuth scope for service** → Execute, then assign in `/nSOAUTH2`. |
| **Apigee X `HTTP 500 GoogleTokenGenerationFailure`** | Apigee's service agent (`service-<PROJECT_NUMBER>@gcp-sa-apigee.iam.gserviceaccount.com`) lacks `roles/iam.serviceAccountTokenCreator` on your Apigee runtime SA, or `iamcredentials.googleapis.com` is disabled. | Run `bash deploy_apigee_proxy.sh` (automatically enables `iamcredentials.googleapis.com` and binds `roles/iam.serviceAccountTokenCreator` + `roles/run.invoker`). |
| **`[egress] ... -> HTTP 401`** with **`Anmeldung fehlgeschlagen`** / **`Logon failed`** (`text/html`) | Request **reached SAP S/4HANA ABAP ICF**, but logon failed due to: **(1)** your SAP `SU01` user email doesn't match the BTP/IAS email propagated by Cloud Connector (`CERTRULE`), or **(2)** `SAP_CLIENT` (`{sap_client}`) does not match the target SAP client. | 1. Verify your `SU01` email in SAP S/4HANA matches the exact BTP/IAS email you signed in with.<br>2. If BTP Destination already injects `sap-client`, clear `SAP_CLIENT`:<br>`gcloud run services update {cr_svc} --project={proj} --region={region} --update-env-vars="SAP_CLIENT="` |
| **`502 SAP_UPSTREAM_ERROR`** or `odata-mcp` **`Error encoding response: ... MarshalJSON`** | SAP Gateway / APIM returned an HTTP `>=400` or non-JSON body. Upstream `odata-mcp` drops malformed error frames, so the proxy synthesizes a safe `502`. | Run the `[egress]` log command in Section 1 to see the exact HTTP code (`401`/`403`/`404`/`500`/`503`) and redacted SAP error body. |
| **`HTTP 401`** with `SAP upstream auth resolution (btp_pp) failed` | BTP Destination Service (`{dest_name}`) rejected the token exchange — usually because Secret Manager still holds a placeholder value instead of the real BTP `clientsecret`, or the XSUAA service key lacks Destination scope. | Add the real `clientsecret` as a new Secret Manager version (`printf '%s' 'REAL_SECRET' \\| gcloud secrets versions add <SECRET_NAME> --project={proj} --data-file=-`), then redeploy (`bash deploy_commands.sh --stage mcp`). |
| **`HTTP 404 ApplicationNotFound`** on SAP API Management (`*.apimanagement.*.hana.ondemand.com`) | SAP API Management routes services under a short Proxy Base Path (e.g. `/API_SALES_ORDER_SRV/`) instead of `/sap/opu/odata/sap/...`. | Set the **Outbound OData Path** in Setup Studio Step 4A (or update `ODATA_SERVICES_MAP` in `deploy_commands.sh`) and re-run `bash deploy_commands.sh --stage mcp`. |
| **`HTTP 401` on Startup `$metadata` Warmup** (`btp_pp` / OPProxy) | SAP API Management / OPProxy rejects Basic Auth even on `/$metadata`. | Export the OData `$metadata` XML (schema only, 0 business data) into `metadata/<slug>.xml` (or upload it in Step 4A) and re-run `bash deploy_commands.sh --stage mcp`. |
| **`HTTP 504 SAP_UPSTREAM_TIMEOUT`** on first cold `POST` (`Create Sales Order / PO / Invoice`) | First-time cold ABAP `VA01`/`ME21N`/`MIRO` compilation can exceed `30s`, even though SAP may still commit the document. | **Query SAP first before retrying** to avoid duplicate documents. Subsequent warm `POST` calls complete in ~2–5 seconds. |
| **OAuth Popup Fails (`redirect_uri_mismatch` / `invalid_client`)** | `https://vertexaisearch.cloud.google.com/oauth-redirect` is not allowlisted in `/nSOAUTH2` or BTP `xs-security.json`, or the GSM OAuth secret is wrong. | Allowlist `https://vertexaisearch.cloud.google.com/oauth-redirect`, verify the GSM secret version, and re-run `bash deploy_commands.sh --stage frontdoor`. |
| **`403 Forbidden` invoking Cloud Run** from Agent Engine | Missing `roles/run.invoker` for Agent Engine SA on private Cloud Run (`--no-allow-unauthenticated`). | Re-run `bash deploy_commands.sh --stage mcp` to rebind `roles/run.invoker`. |
| **Cloud Shell `No space left on device`** during `pip install` | Cloud Shell `$HOME` has a 5 GB quota. | `deploy_commands.sh` automatically creates the ADK venv in `/tmp/ge-sap-venv-adk` with `--no-cache-dir`. Clear old local caches with `rm -rf ~/.cache/pip`. |

---

## 3. Verify BigQuery SAP Digital Access & Audit Metering

> **Note**: The Cloud Logging sink uses **partitioned tables**, so query `run_googleapis_com_stdout` directly (**no `_*` suffix**).

```bash
bq query --use_legacy_sql=false --project_id={proj} '
SELECT
  timestamp,
  jsonPayload.service_slug,
  jsonPayload.crud_verb,
  jsonPayload.digital_access_category,
  jsonPayload.billable_items,
  jsonPayload.policy_decision,
  jsonPayload.status_code,
  jsonPayload.latency_ms,
  jsonPayload.caller_hash
FROM `{proj}.{bq_ds}.run_googleapis_com_stdout`
WHERE jsonPayload.event_type = "sap_byomcp_telemetry"
  AND resource.labels.service_name = "{cr_svc}"
ORDER BY timestamp DESC
LIMIT 20'
```

Executive Digital Access monthly rollup view:
```bash
bq query --use_legacy_sql=false --project_id={proj} \\
  'SELECT * FROM `{proj}.{bq_ds}.v_monthly_sap_digital_access_audit` LIMIT 25'
```

---

> **\\* Open-Source Community Accelerator Notice**: Built on the open-source [Antigravity GE ↔ SAP Skills](https://github.com/srimanas-sap/ge-sap-skills) pack and MIT-licensed [`oisee/odata_mcp_go`](https://github.com/oisee/odata_mcp_go) — **not an official Google Cloud product or service**. Provided "AS IS" without warranty or Google Cloud SLA.
"""


def render_deploy_commands(
    params: dict[str, Any],
    target_dir_name: str,
    *,
    has_bundled_metadata: bool = False,
) -> str:
    opt = params.get("integration_option", "nobtp")
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    metering = params.get("metering") or {}
    apis = _selected_apis(params)

    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    ge_loc = gcp.get("ge_location") or "global"
    engine_id = gcp.get("gemini_enterprise_engine_id") or "<GE_ENGINE_ID>"
    cr_svc = gcp.get("cloud_run_service") or sanitize_slug(target_dir_name.replace("-sandbox", ""), "sap-odata-mcp")
    vpc = gcp.get("vpc_network") or "<VPC_NETWORK>"
    subnet = gcp.get("vpc_subnet") or ""
    agent_sa = gcp.get("agent_engine_sa") or f"agent-engine-sa@{proj}.iam.gserviceaccount.com"
    raw_bucket = (gcp.get("staging_bucket") or f"gs://{proj}-adk-staging").strip()
    staging_bucket = raw_bucket if raw_bucket.startswith("gs://") else f"gs://{raw_bucket}"
    autonomy_mode = autonomy.get("mode", "read_only")
    max_amt_raw = autonomy.get("autonomous_max_amount")
    max_amt = str(max_amt_raw if max_amt_raw not in (None, "") else 5000)
    odata_map = _build_odata_services_map(apis, opt=opt)
    perms_map = _build_permissions_map(apis, autonomy_mode)

    fd_pattern = "joule_a2a" if opt == "joule_a2a" else "adk_agent_engine"
    runtime_sa_name = f"{sanitize_slug(cr_svc, 'sap-mcp')[:24]}-sa"
    runtime_sa = f"{runtime_sa_name}@{proj}.iam.gserviceaccount.com"
    agent_sa_short = agent_sa.split("@", 1)[0] if "@" in agent_sa else "agent-engine-sa"
    max_instances = max(1, min(50, int(gcp.get("cloud_run_max_instances") or 5)))
    model_armor_tpl = str(gcp.get("model_armor_template") or "").strip()
    model_armor_scope = str(gcp.get("model_armor_scope") or "mutations").strip().lower() or "mutations"
    model_armor_fail_closed = bool(gcp.get("model_armor_fail_closed"))
    enterprise_gw = str(gcp.get("enterprise_gateway") or "direct_cloud_run").strip().lower()

    btp_meta_dest = str(auth.get("btp_metadata_destination_name") or "").strip()
    explicit_meta_secret = str(auth.get("sap_metadata_password_gsm_secret") or "").strip()
    btp_needs_meta_secret = (
        opt == "btp_pp"
        and not has_bundled_metadata
        and not btp_meta_dest
        and bool(explicit_meta_secret or str(auth.get("sap_metadata_user") or "").strip())
    )
    needs_meta_secret = opt in ("nobtp", "basic_sbx") or btp_needs_meta_secret
    hitl_secret_name = str(autonomy.get("hitl_signing_secret_gsm_name") or "").strip()
    auto_hitl_secret = bool(opt in BYO_MCP_OPTIONS and autonomy_mode != "read_only" and not hitl_secret_name)
    effective_hitl_secret = hitl_secret_name or ("sap-hitl-hmac-secret" if auto_hitl_secret else "")

    required_secrets: list[str] = []
    mounted_secrets: list[str] = []
    if opt not in NO_OAUTH_OPTIONS:
        required_secrets.append(auth.get("oauth_client_secret_gsm_name") or "sap-oauth-client-secret")
    if needs_meta_secret:
        meta_sec = explicit_meta_secret or "sap-metadata-password"
        required_secrets.append(meta_sec)
        mounted_secrets.append(meta_sec)
    if opt == "btp_pp":
        btp_sec = auth.get("btp_dest_client_secret_gsm_name") or "sap-btp-dest-secret"
        required_secrets.append(btp_sec)
        mounted_secrets.append(btp_sec)
    if effective_hitl_secret:
        if not auto_hitl_secret:
            required_secrets.append(effective_hitl_secret)
        mounted_secrets.append(effective_hitl_secret)

    apis_to_enable = [
        "cloudresourcemanager.googleapis.com",
        "serviceusage.googleapis.com",
        "iam.googleapis.com",
        "discoveryengine.googleapis.com",
        "secretmanager.googleapis.com",
    ]
    if opt in BYO_MCP_OPTIONS:
        apis_to_enable.extend([
            "run.googleapis.com",
            "cloudbuild.googleapis.com",
            "artifactregistry.googleapis.com",
            "bigquery.googleapis.com",
            "logging.googleapis.com",
            "monitoring.googleapis.com",
        ])
    if model_armor_tpl:
        apis_to_enable.append("modelarmor.googleapis.com")
    if opt == "nobtp" or (opt == "basic_sbx" and vpc and vpc != "<VPC_NETWORK>"):
        apis_to_enable.append("compute.googleapis.com")
    if opt == "app_integration_rfc":
        apis_to_enable.extend(["connectors.googleapis.com", "integrations.googleapis.com"])
    if fd_pattern == "adk_agent_engine":
        apis_to_enable.extend(["aiplatform.googleapis.com", "storage.googleapis.com"])

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"# Parameter-Driven Modular Day-0 Deployment Script ({opt} | frontdoor={fd_pattern} | autonomy={autonomy_mode})",
        f"# Generated from {target_dir_name}/install_params.json — zero prior GCP setup assumed & zero plaintext secrets.",
        "#",
        "# Modular Usage (supports separate Cloud Platform, SAP Integration & AI teams):",
        "#   bash deploy_commands.sh                                        # Run all stages end-to-end",
        "#   bash deploy_commands.sh --stage bootstrap                      # Cloud Platform / IAM: APIs, Secrets check, SAs, IAM, GCS bucket",
        "#   bash deploy_commands.sh --stage bootstrap --skip-secret-check  # Day-0 pre-provisioning before SAP Basis delivers passwords",
        "#   bash deploy_commands.sh --stage mcp                            # Integration Team: local audit, Cloud Run BYO-MCP, BigQuery metering, IAM",
        "#   bash deploy_commands.sh --stage agent                          # AI Team: GE preflight + Vertex AI Agent Engine ADK deploy + Memory Bank",
        "#   bash deploy_commands.sh --stage frontdoor                      # GE Admin: Secret-Manager-backed OAuth Authorization + Agent registration",
        "",
        'STAGE="all"',
        'SKIP_SECRET_CHECK="false"',
        'while [[ $# -gt 0 ]]; do',
        '  case "$1" in',
        '    --stage) STAGE="${2:?Missing stage name}"; shift 2 ;;',
        '    --skip-secret-check) SKIP_SECRET_CHECK="true"; shift ;;',
        '    -h|--help)',
        '      echo "Usage: bash deploy_commands.sh [--stage all|bootstrap|mcp|agent|frontdoor] [--skip-secret-check]"',
        '      exit 0',
        '      ;;',
        '    *) echo "Unknown argument: $1 (use --help)" >&2; exit 1 ;;',
        '  esac',
        'done',
        'case "${STAGE}" in',
        '  all|bootstrap|mcp|agent|frontdoor) ;;',
        '  *) echo "❌ Invalid --stage \'${STAGE}\'. Expected: all, bootstrap, mcp, agent, or frontdoor." >&2; exit 1 ;;',
        'esac',
        'run_stage() { [[ "${STAGE}" == "all" || "${STAGE}" == "$1" ]]; }',
        "",
        f'export PROJECT_ID="{proj}"',
        f'export REGION="{region}"',
        f'export GE_LOCATION="{ge_loc}"',
        f'export ENGINE_ID="{engine_id}"',
        f'export AUTONOMY_MODE="{autonomy_mode}"',
        f'export AUTONOMOUS_MAX_AMOUNT="{max_amt}"',
        f'export AGENT_ENGINE_SA="{agent_sa}"',
        f'export STAGING_BUCKET="{staging_bucket}"',
        "",
        "# Step 00: Verify Active gcloud Auth Session (Day-0 & Cloud Shell friendly fail-fast)",
        'if ! gcloud auth print-access-token >/dev/null 2>&1; then',
        '  echo "❌ No active gcloud login session found. Run: gcloud auth login (or run in Google Cloud Shell)" >&2',
        '  exit 1',
        'fi',
        'export PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")"',
        'export DE_SERVICE_AGENT="service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com"',
        "",
        "# ==============================================================================",
        "# STAGE 1: bootstrap (Cloud Platform / IAM / Security Team — safe on blank Day-0)",
        "# ==============================================================================",
        'if run_stage "bootstrap"; then',
        '  echo "🔧 [0A] Enabling required Google Cloud APIs on ${PROJECT_ID}..."',
        f'  gcloud services enable {" ".join(dict.fromkeys(apis_to_enable))} --project="${{PROJECT_ID}}"',
        '  gcloud beta services identity create --service=discoveryengine.googleapis.com --project="${PROJECT_ID}" >/dev/null 2>&1 || true',
    ]

    if required_secrets:
        lines.extend([
            '  if [[ "${SKIP_SECRET_CHECK}" != "true" ]]; then',
            '    echo "🔐 [0B] Verifying Secret Manager secrets exist (never hardcoded)..."',
            '    MISSING_SECRETS=0',
            f'    for sec in {" ".join(shlex.quote(s) for s in dict.fromkeys(required_secrets))}; do',
            '      if ! gcloud secrets describe "${sec}" --project="${PROJECT_ID}" >/dev/null 2>&1; then',
            '        echo "  ❌ Missing Secret Manager secret: ${sec}" >&2',
            '        echo "     Create it first: printf \'%s\' \'<SECRET_VALUE>\' | gcloud secrets create ${sec} --data-file=- --project=${PROJECT_ID}" >&2',
            '        MISSING_SECRETS=1',
            '      fi',
            '    done',
            '    if [[ "${MISSING_SECRETS}" -ne 0 ]]; then',
            '      echo "Aborting before build — create the missing Secret Manager secret(s) above (or pass --skip-secret-check with --stage bootstrap)." >&2',
            '      exit 1',
            '    fi',
            '  else',
            '    echo "⏭️  [0B] Skipping Secret Manager existence gate (--skip-secret-check enabled)."',
            '  fi',
        ])
    else:
        lines.append('  echo "ℹ️  [0B] No custom OAuth/metadata Secret Manager secrets required for this option (managed via Integration Connectors)."')

    if auto_hitl_secret and effective_hitl_secret:
        lines.extend([
            "",
            f'  echo "🔑 [0B+] Ensuring multi-instance HITL HMAC signing secret ({effective_hitl_secret}) exists in Secret Manager..."',
            f'  if ! gcloud secrets describe "{effective_hitl_secret}" --project="${{PROJECT_ID}}" >/dev/null 2>&1; then',
            f'    python3 -c "import secrets; print(secrets.token_hex(32), end=\'\')" | gcloud secrets create "{effective_hitl_secret}" --data-file=- --replication-policy=automatic --project="${{PROJECT_ID}}"',
            '  fi',
        ])

    if fd_pattern == "adk_agent_engine":
        agent_roles_str = "roles/aiplatform.user roles/aiplatform.sessionUser roles/aiplatform.memoryUser roles/logging.logWriter roles/monitoring.metricWriter roles/cloudtrace.agent"
        if str(gcp.get("grounding_data_store_id") or "").strip():
            agent_roles_str += " roles/discoveryengine.viewer"
        if opt == "app_integration_rfc":
            agent_roles_str += " roles/connectors.invoker roles/integrations.integrationInvoker"
        lines.extend([
            "",
            '  echo "🪪 [0C] Ensuring Agent Engine Service Account, IAM & GCS Staging Bucket exist..."',
            '  if ! gcloud iam service-accounts describe "${AGENT_ENGINE_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then',
            f'    gcloud iam service-accounts create "{agent_sa_short}" \\',
            '      --display-name="Gemini Enterprise SAP ADK Agent SA" \\',
            '      --project="${PROJECT_ID}"',
            '    sleep 5',
            '  fi',
            f'  for role in {agent_roles_str}; do',
            '    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \\',
            '      --member="serviceAccount:${AGENT_ENGINE_SA}" \\',
            '      --role="${role}" --condition=None --quiet >/dev/null',
            '  done',
            '  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \\',
            '    --member="serviceAccount:${DE_SERVICE_AGENT}" \\',
            '    --role="roles/aiplatform.user" --condition=None --quiet >/dev/null || true',
            '  if ! gcloud storage buckets describe "${STAGING_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then',
            '    gcloud storage buckets create "${STAGING_BUCKET}" \\',
            '      --project="${PROJECT_ID}" \\',
            '      --location="${REGION}" \\',
            '      --uniform-bucket-level-access',
            '  fi',
            '  gcloud storage buckets add-iam-policy-binding "${STAGING_BUCKET}" \\',
            '    --member="serviceAccount:${AGENT_ENGINE_SA}" \\',
            '    --role="roles/storage.objectViewer" --quiet >/dev/null || true',
        ])

    if opt in BYO_MCP_OPTIONS:
        lines.extend([
            "",
            f'  export RUNTIME_SA="{runtime_sa}"',
            '  echo "🛡️ [0D] Ensuring dedicated Cloud Run Runtime SA (${RUNTIME_SA}) & Secret IAM..."',
            '  if ! gcloud iam service-accounts describe "${RUNTIME_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then',
            f'    gcloud iam service-accounts create "{runtime_sa_name}" \\',
            '      --display-name="SAP BYO-MCP Cloud Run Runtime SA" \\',
            '      --project="${PROJECT_ID}"',
            '    sleep 5',
            '  fi',
        ])
        if mounted_secrets:
            lines.extend([
                f'  for sec in {" ".join(shlex.quote(s) for s in dict.fromkeys(mounted_secrets))}; do',
                '    if gcloud secrets describe "${sec}" --project="${PROJECT_ID}" >/dev/null 2>&1; then',
                '      gcloud secrets add-iam-policy-binding "${sec}" \\',
                '        --project="${PROJECT_ID}" \\',
                '        --member="serviceAccount:${RUNTIME_SA}" \\',
                '        --role="roles/secretmanager.secretAccessor" \\',
                '        --quiet >/dev/null',
                '    else',
                '      echo "  ℹ️  Deferred secretAccessor IAM for ${sec} (secret not created yet)."',
                '    fi',
                '  done',
            ])
        if model_armor_tpl:
            lines.extend([
                '  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \\',
                '    --member="serviceAccount:${RUNTIME_SA}" \\',
                '    --role="roles/modelarmor.user" --condition=None --quiet >/dev/null',
            ])

    lines.extend([
        '  echo "✅ Stage [bootstrap] complete."',
        'fi',
        "",
    ])

    if opt in BYO_MCP_OPTIONS:
        log_prompt_preview = bool(metering.get("log_prompt_preview", False))
        env_pairs = [
            f"AUTH_MODE={opt}",
            f"AUTONOMY_MODE={autonomy_mode}",
            f"READ_ONLY_MODE={'true' if autonomy_mode == 'read_only' else 'false'}",
            f"AUTONOMOUS_MAX_AMOUNT={max_amt}",
            f"SAP_BASE_URL={auth.get('sap_base_url') or 'https://<SAP_HOST>:<PORT>'}",
            f"ODATA_SERVICES_MAP={odata_map}",
            f"MAX_CONCURRENT_SAP_CALLS={gcp.get('max_concurrent_sap_calls', 10)}",
            f"ODATA_MAX_ITEMS={gcp.get('odata_max_items', 50)}",
            "RATE_LIMIT_PER_USER_PER_MIN=60",
            "CIRCUIT_BREAKER_FAIL_THRESHOLD=5",
            "CIRCUIT_BREAKER_OPEN_S=30",
            f"ALLOW_PROMPT_PREVIEW_LOGGING={'true' if log_prompt_preview else 'false'}",
        ]
        sap_client_val = str(auth.get("sap_client") or "").strip()
        if sap_client_val or opt in ("nobtp", "basic_sbx"):
            env_pairs.append(f"SAP_CLIENT={sap_client_val or '100'}")
        if auth.get("sap_vhost"):
            env_pairs.append(f"SAP_VHOST={auth['sap_vhost']}")
        if auth.get("sap_metadata_user"):
            env_pairs.append(f"SAP_METADATA_USER={auth['sap_metadata_user']}")
            if opt == "basic_sbx":
                env_pairs.append(f"SAP_BASIC_USER={auth['sap_metadata_user']}")
        if perms_map:
            env_pairs.append(f"SERVICE_PERMISSIONS_MAP={perms_map}")
        if opt == "btp_pp":
            env_pairs.extend([
                f"BTP_DEST_TOKEN_URL={auth.get('btp_dest_token_url') or 'https://<subdomain>.authentication.<region>.hana.ondemand.com/oauth/token'}",
                f"BTP_DEST_API_URL={auth.get('btp_dest_api_url') or 'https://destination-configuration.cfapps.<region>.hana.ondemand.com'}",
                f"BTP_DESTINATION_NAME={auth.get('btp_destination_name') or 'S4HANA_PP'}",
                f"BTP_DEST_CLIENT_ID={auth.get('btp_dest_client_id') or '<BTP_DEST_CLIENT_ID>'}",
            ])
            if btp_meta_dest:
                env_pairs.append(f"BTP_METADATA_DESTINATION_NAME={btp_meta_dest}")

        if model_armor_tpl:
            env_pairs.extend([
                f"MODEL_ARMOR_TEMPLATE={model_armor_tpl}",
                f"MODEL_ARMOR_SCOPE={model_armor_scope}",
                f"MODEL_ARMOR_FAIL_CLOSED={'true' if model_armor_fail_closed else 'false'}",
            ])

        secret_pairs: list[str] = []
        if needs_meta_secret:
            meta_secret_name = explicit_meta_secret or "sap-metadata-password"
            secret_pairs.append(f"SAP_METADATA_PASSWORD={meta_secret_name}:latest")
            if opt == "basic_sbx":
                secret_pairs.append(f"SAP_BASIC_PASSWORD={meta_secret_name}:latest")
        if opt == "btp_pp":
            secret_pairs.append(
                f"BTP_DEST_CLIENT_SECRET={auth.get('btp_dest_client_secret_gsm_name') or 'sap-btp-dest-secret'}:latest"
            )
        if effective_hitl_secret:
            secret_pairs.append(f"HITL_SIGNING_SECRET={effective_hitl_secret}:latest")

        env_arg = "^@^" + "@".join(env_pairs)
        sec_arg = ",".join(secret_pairs)

        deploy_cmd = [
            f'  gcloud run deploy "{cr_svc}" \\',
            '    --source . \\',
            '    --project="${PROJECT_ID}" \\',
            '    --region="${REGION}" \\',
            '    --service-account="${RUNTIME_SA}" \\',
            '    --no-allow-unauthenticated \\',
            '    --min-instances=1 \\',
            f'    --max-instances={max_instances} \\',
            f'    --set-env-vars={shlex.quote(env_arg)} \\',
        ]
        if sec_arg:
            deploy_cmd.append(f'    --set-secrets={shlex.quote(sec_arg)} \\')
        if opt == "nobtp" or (opt == "basic_sbx" and vpc and vpc != "<VPC_NETWORK>"):
            deploy_cmd.append(f'    --network="{vpc}" \\')
            if subnet:
                deploy_cmd.append(f'    --subnet="{subnet}" \\')
            deploy_cmd.append('    --vpc-egress=private-ranges-only')
        else:
            deploy_cmd[-1] = deploy_cmd[-1].rstrip(" \\")

        lines.extend([
            "# ==============================================================================",
            "# STAGE 2: mcp (SAP / Cloud Integration Team — Private Cloud Run + Metering)",
            "# ==============================================================================",
            'if run_stage "mcp"; then',
            f'  export RUNTIME_SA="{runtime_sa}"',
            '  echo "🔍 [1A] Running local Zero-JWT-Leak & Autonomy verification..."',
            '  bash ../.agents/skills/sap-odata-mcp-go/scripts/verify_odata_mcp_local.sh',
            "",
            '  echo "☁️ [1B] Building & deploying Private Cloud Run BYO-MCP + Metering Proxy..."',
        ])
        lines.extend(deploy_cmd)
        lines.extend([
            "",
            '  echo "📊 [2] Provisioning BigQuery SAP Digital Access Metering & Cloud Monitoring..."',
            '  PROJECT_ID="${PROJECT_ID}" \\',
            f'  BQ_LOCATION="{metering.get("bq_location") or "US"}" \\',
            f'  DATASET="{metering.get("bq_dataset") or "sap_mcp_governance"}" \\',
            f'  SINK_NAME="{metering.get("sink_name") or "sap-byomcp-telemetry-sink"}" \\',
            f'  CLOUD_RUN_SERVICE="{cr_svc}" \\',
            f'  PROVISION_MONITORING_DASHBOARD="{"true" if metering.get("provision_monitoring_dashboard", True) else "false"}" \\',
            f'  DASHBOARD_DISPLAY_NAME="{metering.get("dashboard_display_name") or "SAP BYO-MCP Governance, Latency & Digital Access Cockpit"}" \\',
            '  bash ../.agents/skills/sap-byomcp-metering-governance/scripts/provision_customer_metering.sh',
            "",
            f'  export CLOUD_RUN_URL="$(gcloud run services describe "{cr_svc}" --project="${{PROJECT_ID}}" --region="${{REGION}}" --format="value(status.url)")"',
        ])
        if enterprise_gw == "apigee_mcp":
            lines.extend([
                '  echo "🛡️ Apigee X MCP Gateway selected: keeping Apigee base URL in frontdoor_config.json."',
                '  echo "   Live Cloud Run URL: ${CLOUD_RUN_URL}"',
                "  echo \"   Run 'APIGEE_ENV=eval bash deploy_apigee_proxy.sh' before '--stage agent' (see APIGEE_HANDOFF.md).\"",
                "",
            ])
        else:
            lines.extend([
                '  python3 -c \'import json, os, pathlib; p = pathlib.Path("frontdoor_config.json"); c = json.loads(p.read_text()); c["mcp_cloud_run_url"] = os.environ["CLOUD_RUN_URL"]; p.write_text(json.dumps(c, indent=2) + "\\n")\'',
                "",
            ])
        if fd_pattern == "adk_agent_engine":
            lines.extend([
                '  # Grant Private Cloud Run IAM strictly to Agent Engine SA (0% allUsers)',
                f'  gcloud run services add-iam-policy-binding "{cr_svc}" \\',
                '    --member="serviceAccount:${AGENT_ENGINE_SA}" \\',
                '    --role="roles/run.invoker" \\',
                '    --region="${REGION}" \\',
                '    --project="${PROJECT_ID}"',
            ])
        else:
            lines.extend([
                '  # Grant Private Cloud Run IAM strictly to Discovery Engine Service Agent (Pattern A, 0% allUsers)',
                f'  gcloud run services add-iam-policy-binding "{cr_svc}" \\',
                '    --member="serviceAccount:${DE_SERVICE_AGENT}" \\',
                '    --role="roles/run.invoker" \\',
                '    --region="${REGION}" \\',
                '    --project="${PROJECT_ID}"',
            ])
        lines.extend([
            '  echo "✅ Stage [mcp] complete."',
            'fi',
            "",
        ])

    # STAGE 3: agent (Preflight + ADK Agent Engine Deploy)
    lines.extend([
        "# ==============================================================================",
        "# STAGE 3: agent (AI Engineering Team — Preflight + Vertex AI Agent Engine)",
        "# ==============================================================================",
        'if run_stage "agent"; then',
    ])
    if opt in BYO_MCP_OPTIONS and enterprise_gw != "apigee_mcp":
        lines.extend([
            f'  if CLOUD_RUN_URL="$(gcloud run services describe "{cr_svc}" --project="${{PROJECT_ID}}" --region="${{REGION}}" --format="value(status.url)" 2>/dev/null)" && [[ -n "${{CLOUD_RUN_URL}}" ]]; then',
            '    export CLOUD_RUN_URL',
            '    python3 -c \'import json, os, pathlib; p = pathlib.Path("frontdoor_config.json"); c = json.loads(p.read_text()); c["mcp_cloud_run_url"] = os.environ["CLOUD_RUN_URL"]; p.write_text(json.dumps(c, indent=2) + "\\n")\'',
            '  fi',
        ])
    lines.append('  echo "🛫 [3] Running Gemini Enterprise Front-Door Preflight..."')
    preflight_cmd = [
        '  bash ../.agents/skills/sap-gemini-enterprise-frontdoor/scripts/preflight_ge_frontdoor.sh \\',
        '    --project "${PROJECT_ID}" \\',
        '    --region "${REGION}" \\',
        '    --ge-location "${GE_LOCATION}" \\',
        '    --engine-id "${ENGINE_ID}" \\',
    ]
    if opt in BYO_MCP_OPTIONS:
        preflight_cmd.append(f'    --mcp-service "{cr_svc}" \\')
        if fd_pattern == "adk_agent_engine":
            preflight_cmd.append('    --agent-sa "${AGENT_ENGINE_SA}"')
        else:
            preflight_cmd[-1] = preflight_cmd[-1].rstrip(" \\")
    else:
        preflight_cmd[-1] = preflight_cmd[-1].rstrip(" \\")
    lines.extend(preflight_cmd)

    if fd_pattern == "adk_agent_engine":
        skip_iam_flag = "true" if (opt in ("sap_mcp_btp", "app_integration_rfc") or enterprise_gw == "apigee_mcp") else "false"
        ecc_env_lines: list[str] = []
        if opt == "app_integration_rfc":
            bapis_csv = ",".join(extract_ecc_bapi_actions(params))
            ecc_env_lines = [
                '  INTEGRATION_OPTION="app_integration_rfc" \\',
                '  CONNECTION_PROJECT="${PROJECT_ID}" \\',
                f'  CONNECTION_LOCATION="{auth.get("connection_location") or region}" \\',
                f'  CONNECTION_NAME="{auth.get("connection_name") or "sap-ecc-rfc-conn"}" \\',
                f'  SAP_ECC_BAPI_ACTIONS="{bapis_csv}" \\',
            ]
        lines.extend([
            "",
            '  echo "🤖 [4] Deploying ADK Specialist to Vertex AI Agent Engine..."',
            '  ADK_VENV="${ADK_VENV:-/tmp/ge-sap-venv-adk}"',
            '  ADK_PYTHON="python3"',
            '  if ! python3 -c "import vertexai, google.adk, mcp" >/dev/null 2>&1; then',
            '    if [[ ! -x "${ADK_VENV}/bin/python3" ]] || ! "${ADK_VENV}/bin/python3" -c "import vertexai, google.adk, mcp" >/dev/null 2>&1; then',
            '      echo "📦 [4] Bootstrapping isolated ${ADK_VENV} (in /tmp to preserve Cloud Shell \\$HOME quota)..."',
            '      python3 -m venv "${ADK_VENV}"',
            '      TMPDIR="/tmp" "${ADK_VENV}/bin/pip" install --no-cache-dir --quiet --upgrade pip \\',
            '        "google-cloud-aiplatform[adk,agent_engines]>=1.110.0" \\',
            '        "google-adk>=2.6.0" "mcp>=1.20.0" "httpx>=0.27.0,<1.0.0" "cloudpickle>=3.0.0" "pydantic>=2.10.0"',
            '    fi',
            '    ADK_PYTHON="${ADK_VENV}/bin/python3"',
            '  fi',
            '  GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" \\',
            '  GOOGLE_CLOUD_REGION="${REGION}" \\',
            '  STAGING_BUCKET="${STAGING_BUCKET}" \\',
            '  AGENT_ENGINE_SA="${AGENT_ENGINE_SA}" \\',
            f'  AGENT_MODEL="{gcp.get("agent_model") or "gemini-3-flash-preview"}" \\',
            f'  AGENT_MODEL_LOCATION="{gcp.get("agent_model_location") or "global"}" \\',
            f'  SAP_MCP_SKIP_CLOUD_RUN_IAM="{skip_iam_flag}" \\',
            *ecc_env_lines,
            *(
                [f'  GROUNDING_DATA_STORE_ID="{str(gcp.get("grounding_data_store_id") or "").strip()}" \\']
                if str(gcp.get("grounding_data_store_id") or "").strip()
                else []
            ),
            f'  LOG_PROMPT_PREVIEW="{"true" if bool(metering.get("log_prompt_preview", False)) else "false"}" \\',
            '  STRICT_GROUNDED_ONLY="${STRICT_GROUNDED_ONLY:-false}" \\',
            '  AUTONOMY_MODE="${AUTONOMY_MODE}" \\',
            '  AUTONOMOUS_MAX_AMOUNT="${AUTONOMOUS_MAX_AMOUNT}" \\',
            '  "${ADK_PYTHON}" deploy_to_agent_engine.py',
        ])
    else:
        lines.append('  echo "ℹ️  [4] Skipping ADK Agent Engine deploy (frontdoor_pattern=' + fd_pattern + ')."')
    lines.extend([
        '  echo "✅ Stage [agent] complete."',
        'fi',
        "",
        "# ==============================================================================",
        "# STAGE 4: frontdoor (Gemini Enterprise Admin — OAuth & Agent Registration)",
        "# ==============================================================================",
        'if run_stage "frontdoor"; then',
        '  echo "🚪 [5] Registering Secret-Manager-Backed OAuth + Agent in Gemini Enterprise..."',
        '  python3 ../.agents/skills/sap-gemini-enterprise-frontdoor/scripts/register_ge_frontdoor.py --config frontdoor_config.json --dry-run',
        '  python3 ../.agents/skills/sap-gemini-enterprise-frontdoor/scripts/register_ge_frontdoor.py --config frontdoor_config.json',
        '  echo "✅ Stage [frontdoor] complete."',
        'fi',
        "",
        'echo "🎉 Parameter-driven deployment complete (stage=${STAGE})!"',
        "",
    ])
    return "\n".join(lines)


def render_teardown_commands(params: dict[str, Any], target_dir_name: str) -> str:
    opt = params.get("integration_option", "nobtp")
    gcp = params.get("gcp") or {}
    proj = gcp.get("project_id") or "<PROJECT_ID>"
    region = gcp.get("region") or "us-central1"
    ge_loc = gcp.get("ge_location") or "global"
    engine_id = gcp.get("gemini_enterprise_engine_id") or "<GE_ENGINE_ID>"
    auth_id = gcp.get("ge_authorization_id") or "sap-enterprise-oauth"
    cr_svc = gcp.get("cloud_run_service") or sanitize_slug(target_dir_name.replace("-sandbox", ""), "sap-odata-mcp")
    display_name = gcp.get("agent_display_name") or "SAP Enterprise Specialist"
    fd_pattern = "joule_a2a" if opt == "joule_a2a" else (gcp.get("frontdoor_pattern") or "adk_agent_engine")

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"# Safe Rollback / Teardown Script for {target_dir_name} ({opt})",
        "# Preserves Secret Manager secrets, BigQuery audit logs, GCS staging buckets & shared SAs.",
        "# Usage: bash teardown_commands.sh --confirm",
        "",
        'if [[ "${1:-}" != "--confirm" ]]; then',
        '  echo "⚠️  Dry-check only. Pass --confirm to delete this sandbox\'s Gemini Enterprise agent, Reasoning Engine, and Cloud Run service:"',
        f'  echo "    • Gemini Enterprise Agent : {display_name} (engine={engine_id})"',
        f'  echo "    • Vertex AI Reasoning Eng : (from frontdoor_config.json reasoning_engine_id)"' if fd_pattern == "adk_agent_engine" else '  echo "    • Vertex AI Reasoning Eng : N/A"',
        f'  echo "    • Cloud Run BYO-MCP       : {cr_svc} ({region})"' if opt in BYO_MCP_OPTIONS else '  echo "    • Cloud Run BYO-MCP       : N/A"',
        '  echo "  Re-run with: bash teardown_commands.sh --confirm"',
        '  exit 0',
        'fi',
        "",
        f'export PROJECT_ID="{proj}"',
        f'export REGION="{region}"',
        f'export GE_LOCATION="{ge_loc}"',
        f'export ENGINE_ID="{engine_id}"',
        f'export AGENT_DISPLAY_NAME={shlex.quote(display_name)}',
        'export TOKEN="$(gcloud auth print-access-token)"',
        'export PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")"',
        'DE_HOST="https://discoveryengine.googleapis.com"',
        '[[ "${GE_LOCATION}" != "global" ]] && DE_HOST="https://${GE_LOCATION}-discoveryengine.googleapis.com"',
        "",
        'echo "🗑️  [1/3] Removing Gemini Enterprise agent (${AGENT_DISPLAY_NAME}) if present..."',
        'AGENTS_URL="${DE_HOST}/v1alpha/projects/${PROJECT_NUMBER}/locations/${GE_LOCATION}/collections/default_collection/engines/${ENGINE_ID}/assistants/default_assistant/agents"',
        'python3 - <<\'PY\'',
        'import json, os, urllib.request',
        'tok, proj, target_name = os.environ["TOKEN"], os.environ["PROJECT_ID"], os.environ["AGENT_DISPLAY_NAME"]',
        'hdrs = {"Authorization": f"Bearer {tok}", "X-Goog-User-Project": proj}',
        'req = urllib.request.Request(os.environ["AGENTS_URL"], headers=hdrs)',
        'with urllib.request.urlopen(req, timeout=20) as r:',
        '    agents = json.loads(r.read().decode()).get("agents", [])',
        'for ag in agents:',
        '    if ag.get("displayName") == target_name:',
        '        del_url = f"{os.environ[\'DE_HOST\']}/v1alpha/{ag[\'name\']}"',
        '        urllib.request.urlopen(urllib.request.Request(del_url, headers=hdrs, method="DELETE"), timeout=20)',
        '        print(f"  ✅ Deleted Gemini Enterprise agent: {ag[\'name\']}")',
        'PY',
        "",
    ]

    if opt != "basic_sbx":
        lines.extend([
            f'echo "ℹ️  Discovery Engine OAuth Authorization \'{auth_id}\' preserved by default (delete manually if unused)."',
        ])

    if fd_pattern == "adk_agent_engine":
        lines.extend([
            'RE_ID="$(python3 -c \'import json, pathlib; print(json.loads(pathlib.Path("frontdoor_config.json").read_text()).get("reasoning_engine_id", ""))\' 2>/dev/null || true)"',
            'if [[ -n "${RE_ID}" ]]; then',
            '  echo "🗑️  [2/3] Deleting Vertex AI Reasoning Engine ${RE_ID}..."',
            '  curl -fsS -X DELETE -H "Authorization: Bearer ${TOKEN}" -H "X-Goog-User-Project: ${PROJECT_ID}" \\',
            '    "https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_NUMBER}/locations/${REGION}/reasoningEngines/${RE_ID}?force=true" >/dev/null || true',
            '  echo "  ✅ Requested deletion of Reasoning Engine ${RE_ID}."',
            'fi',
            "",
        ])

    if opt in BYO_MCP_OPTIONS:
        lines.extend([
            f'echo "🗑️  [3/3] Deleting Cloud Run service {cr_svc}..."',
            f'gcloud run services delete "{cr_svc}" --region="${{REGION}}" --project="${{PROJECT_ID}}" --quiet || true',
            "",
        ])

    lines.append('echo "✅ Teardown complete (BigQuery audit logs & Secret Manager secrets preserved)."')
    lines.append("")
    return "\n".join(lines)


def build_tailored_hints(
    params: dict[str, Any],
    parsed_metadata: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    base_hints_path = SKILLS_ROOT / "sap-odata-mcp-go" / "resources" / "sap-hints.json"
    hints = json.loads(base_hints_path.read_text(encoding="utf-8"))
    uc = params.get("use_case") or {}
    notes = uc.get("customizing_notes") or []
    if notes and hints.get("hints"):
        hints["hints"][0]["workarounds"] = list(dict.fromkeys(hints["hints"][0].get("workarounds", []) + list(notes)))

    # Auto-inject exact schema facts extracted from any customer-uploaded SAP $metadata.xml
    for slug, meta in (parsed_metadata or {}).items():
        es_list = meta.get("entity_sets") or []
        if not es_list:
            continue
        examples: list[str] = []
        workarounds: list[str] = []
        for es in es_list[:8]:
            es_name = es["name"]
            keys_str = ", ".join(es.get("keys") or [])
            props_str = ", ".join((es.get("properties") or [])[:10])
            navs_str = ", ".join((es.get("navigation_properties") or [])[:5])
            if es.get("is_parameterized_cds"):
                p_list = ", ".join(es.get("mandatory_parameters") or [])
                nav_target = "Results" if "Results" in (es.get("navigation_properties") or []) else (es.get("navigation_properties") or ["Set"])[0]
                workarounds.append(
                    f"Parameterized SAP CDS EntitySet '{es_name}' requires key parameters ({p_list}) navigating to /{nav_target}."
                )
            else:
                examples.append(
                    f"EntitySet '{es_name}' (keys: {keys_str or 'see $metadata'}; verified $select fields: {props_str}"
                    + (f"; nav: {navs_str}" if navs_str else "")
                    + ")"
                )
        hints.setdefault("hints", []).append({
            "pattern": f"*{slug}*",
            "priority": 120,
            "service_type": f"Parsed Live SAP $metadata.xml ({slug})",
            "known_issues": [
                "Use ONLY exact EntitySet names, key fields, and $select properties verified from this system's $metadata.xml."
            ],
            "workarounds": workarounds or [f"Verified {len(es_list)} EntitySet(s) directly from SAP $metadata.xml."],
            "examples": examples[:8],
        })
    return hints


def scaffold_from_params(
    params: dict[str, Any],
    target_dir: pathlib.Path | None = None,
    *,
    allow_outside_repo: bool = False,
    cert_pem_override: str | None = None,
    metadata_xml_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    reject_plaintext_secrets(params)

    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    if opt not in VALID_OPTIONS:
        raise ValueError(f"Unsupported integration_option '{opt}'. Expected one of {VALID_OPTIONS}.")
    autonomy_mode = str((params.get("autonomy") or {}).get("mode") or "read_only").strip().lower()
    if autonomy_mode not in VALID_AUTONOMY:
        raise ValueError(f"Unsupported autonomy.mode '{autonomy_mode}'. Expected one of {VALID_AUTONOMY}.")

    uc_slug = sanitize_slug((params.get("use_case") or {}).get("id") or (params.get("use_case") or {}).get("name") or "sap-usecase")
    if target_dir is None:
        dir_name = f"{uc_slug}-sandbox"
        target_dir = REPO_ROOT / dir_name
    else:
        target_dir = target_dir.resolve()
        dir_name = target_dir.name

    # Prevent writing outside the repository root unless explicitly running ephemeral stateless mode
    if not allow_outside_repo:
        try:
            target_dir.relative_to(REPO_ROOT)
        except ValueError as exc:
            raise ValueError("Target scaffold directory must remain inside the workspace root.") from exc

    target_dir.mkdir(parents=True, exist_ok=True)
    generated_files: list[str] = []
    has_bundled_metadata = False

    # 1. Canonical install_params.json
    (target_dir / "install_params.json").write_text(json.dumps(params, indent=2) + "\n", encoding="utf-8")
    generated_files.append("install_params.json")

    # 2. SAP_BASIS_HANDOFF.md + SAP_POLICY_137800_COMPLIANCE.md + TROUBLESHOOTING.md
    handoff_md = render_basis_handoff(params)
    (target_dir / "SAP_BASIS_HANDOFF.md").write_text(handoff_md, encoding="utf-8")
    generated_files.append("SAP_BASIS_HANDOFF.md")

    compliance_md = render_sap_policy_137800_compliance(params)
    (target_dir / "SAP_POLICY_137800_COMPLIANCE.md").write_text(compliance_md, encoding="utf-8")
    generated_files.append("SAP_POLICY_137800_COMPLIANCE.md")

    troubleshooting_md = render_troubleshooting_guide(params, dir_name)
    (target_dir / "TROUBLESHOOTING.md").write_text(troubleshooting_md, encoding="utf-8")
    generated_files.append("TROUBLESHOOTING.md")

    # 3. frontdoor_config.json
    fd_cfg = build_frontdoor_config(params)
    (target_dir / "frontdoor_config.json").write_text(json.dumps(fd_cfg, indent=2) + "\n", encoding="utf-8")
    generated_files.append("frontdoor_config.json")

    # 4. BYO-MCP Cloud Run artifacts (Options 1, 2, 5)
    parsed_metadata_map: dict[str, dict[str, Any]] = {}
    if opt in BYO_MCP_OPTIONS:
        shutil.copy2(SKILLS_ROOT / "sap-odata-mcp-go" / "resources" / "Dockerfile.odata-mcp", target_dir / "Dockerfile")
        shutil.copy2(SKILLS_ROOT / "sap-odata-mcp-go" / "resources" / "entrypoint.sh", target_dir / "entrypoint.sh")
        shutil.copy2(
            SKILLS_ROOT / "sap-byomcp-metering-governance" / "examples" / "metering_reverse_proxy.py",
            target_dir / "metering_reverse_proxy.py",
        )
        (target_dir / "requirements.txt").write_text("httpx>=0.27.0,<1.0.0\nstarlette>=0.37.0\nuvicorn>=0.30.0\n", encoding="utf-8")
        (target_dir / ".dockerignore").write_text(
            ".venv*\n__pycache__/\n*.pyc\n*.tar.gz\nVALIDATION_REPORT.md\nTROUBLESHOOTING.md\n*_HANDOFF.md\ndeploy_commands.sh\nteardown_commands.sh\ninstall_params.json\nterraform/\napigee-proxy/\n",
            encoding="utf-8",
        )
        certs_dir = target_dir / "certs"
        certs_dir.mkdir(exist_ok=True)
        use_public_ca = bool((params.get("auth") or {}).get("use_public_ca"))
        cert_src = None if (use_public_ca or cert_pem_override) else resolve_workspace_cert(str((params.get("auth") or {}).get("sap_ca_cert_file") or "sap_icm_cert.pem"))
        if use_public_ca:
            (certs_dir / "README.txt").write_text(
                "Configured for Public Trusted CA (use_public_ca=true). Container uses system CA store with strict TLSv1.2 CERT_REQUIRED verification.\n",
                encoding="utf-8",
            )
            generated_files.append("certs/README.txt")
        elif cert_pem_override:
            inspect_public_cert_pem(cert_pem_override)
            (certs_dir / "sap_icm_cert.crt").write_text(cert_pem_override.strip() + "\n", encoding="utf-8")
            generated_files.append("certs/sap_icm_cert.crt")
        elif cert_src is not None:
            inspect_public_cert_pem(cert_src.read_text(encoding="utf-8"))
            shutil.copy2(cert_src, certs_dir / "sap_icm_cert.crt")
            generated_files.append("certs/sap_icm_cert.crt")
        else:
            (certs_dir / "README.txt").write_text(
                "Export SAP ICM SSL Server Standard public certificate from /nSTRUST and place it here as sap_icm_cert.crt before running gcloud run deploy.\n",
                encoding="utf-8",
            )
            generated_files.append("certs/README.txt")
        meta_dir = target_dir / "metadata"
        meta_dir.mkdir(exist_ok=True)
        (meta_dir / "README.txt").write_text(
            "Optional: upload exported SAP OData $metadata XML here as <slug>.xml (schema only, zero business data) to auto-parse exact EntitySets, Keys, and $select properties into hints.json & usecase_playbook.txt.\n",
            encoding="utf-8",
        )
        for raw_slug, xml_content in (metadata_xml_overrides or {}).items():
            if not xml_content or not str(xml_content).strip():
                continue
            clean_slug = re.sub(r"[^a-zA-Z0-9_]", "_", str(raw_slug)).strip("_")
            if not clean_slug:
                continue
            parsed_metadata_map[clean_slug] = parse_sap_odata_metadata_xml(str(xml_content), service_slug=clean_slug)
            (meta_dir / f"{clean_slug}.xml").write_text(str(xml_content).strip() + "\n", encoding="utf-8")
            generated_files.append(f"metadata/{clean_slug}.xml")
            has_bundled_metadata = True
        for existing_xml in sorted(meta_dir.glob("*.xml")):
            has_bundled_metadata = True
            if existing_xml.stem not in parsed_metadata_map:
                try:
                    parsed_metadata_map[existing_xml.stem] = parse_sap_odata_metadata_xml(
                        existing_xml.read_text(encoding="utf-8", errors="replace"),
                        service_slug=existing_xml.stem,
                    )
                except Exception:
                    pass
        (target_dir / "hints.json").write_text(
            json.dumps(build_tailored_hints(params, parsed_metadata=parsed_metadata_map), indent=2) + "\n",
            encoding="utf-8",
        )
        generated_files.extend(["Dockerfile", ".dockerignore", "entrypoint.sh", "metering_reverse_proxy.py", "requirements.txt", "hints.json", "metadata/README.txt"])
        preflight_sap_path = target_dir / "preflight_sap.sh"
        preflight_sap_path.write_text(render_sap_preflight_script(params), encoding="utf-8")
        preflight_sap_path.chmod(preflight_sap_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        generated_files.append("preflight_sap.sh")
        exec_dash_path = target_dir / "generate_exec_dashboard.sh"
        exec_dash_path.write_text(render_exec_dashboard_script(params), encoding="utf-8")
        exec_dash_path.chmod(exec_dash_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        generated_files.append("generate_exec_dashboard.sh")

    # CLOUD_PLATFORM_HANDOFF.md (after metadata check so secret list accurately omits unused sap-metadata-password)
    cloud_handoff_md = render_cloud_platform_handoff(params, dir_name, has_bundled_metadata=has_bundled_metadata)
    (target_dir / "CLOUD_PLATFORM_HANDOFF.md").write_text(cloud_handoff_md, encoding="utf-8")
    generated_files.append("CLOUD_PLATFORM_HANDOFF.md")

    # UAT_TEST_PROMPTS.md (tailored golden prompts, negative guardrail tests, BigQuery audit & Day-2 updates)
    (target_dir / "UAT_TEST_PROMPTS.md").write_text(render_uat_test_prompts(params), encoding="utf-8")
    generated_files.append("UAT_TEST_PROMPTS.md")

    # 5. ADK Agent Engine files (Options 1, 2, 3, 5) + tailored usecase_playbook.txt
    if fd_cfg["frontdoor_pattern"] == "adk_agent_engine":
        adk_dir = SKILLS_ROOT / "sap-gemini-enterprise-frontdoor" / "examples" / "adk_sap_delegated_agent"
        shutil.copy2(adk_dir / "agent.py", target_dir / "agent.py")
        shutil.copy2(adk_dir / "deploy_to_agent_engine.py", target_dir / "deploy_to_agent_engine.py")
        (target_dir / "usecase_playbook.txt").write_text(
            render_usecase_domain_playbook(params, parsed_metadata=parsed_metadata_map),
            encoding="utf-8",
        )
        generated_files.extend(["agent.py", "deploy_to_agent_engine.py", "usecase_playbook.txt"])

    # 6. Enterprise Production Artifacts: Terraform IaC (`terraform/`) + optional Apigee MCP Proxy (`apigee-proxy/`)
    gcp = params.get("gcp") or {}
    auth = params.get("auth") or {}
    autonomy = params.get("autonomy") or {}
    apis = _selected_apis(params)
    btp_meta_dest = str(auth.get("btp_metadata_destination_name") or "").strip()
    explicit_meta_sec = str(auth.get("sap_metadata_password_gsm_secret") or "").strip()
    btp_needs_meta = (
        opt == "btp_pp"
        and not has_bundled_metadata
        and not btp_meta_dest
        and bool(explicit_meta_sec or str(auth.get("sap_metadata_user") or "").strip())
    )
    needs_meta = opt in ("nobtp", "basic_sbx") or btp_needs_meta
    hitl_sec = str(autonomy.get("hitl_signing_secret_gsm_name") or "").strip()
    if not hitl_sec and opt in BYO_MCP_OPTIONS and autonomy_mode != "read_only":
        hitl_sec = "sap-hitl-hmac-secret"

    tf_req_secrets: list[str] = []
    tf_mnt_secrets: list[str] = []
    if opt not in NO_OAUTH_OPTIONS:
        tf_req_secrets.append(auth.get("oauth_client_secret_gsm_name") or "sap-oauth-client-secret")
    if needs_meta:
        ms = explicit_meta_sec or "sap-metadata-password"
        tf_req_secrets.append(ms)
        tf_mnt_secrets.append(ms)
    if opt == "btp_pp":
        bs = auth.get("btp_dest_client_secret_gsm_name") or "sap-btp-dest-secret"
        tf_req_secrets.append(bs)
        tf_mnt_secrets.append(bs)
    if hitl_sec:
        tf_req_secrets.append(hitl_sec)
        tf_mnt_secrets.append(hitl_sec)

    tf_apis = [
        "cloudresourcemanager.googleapis.com",
        "serviceusage.googleapis.com",
        "iam.googleapis.com",
        "discoveryengine.googleapis.com",
        "secretmanager.googleapis.com",
    ]
    if opt in BYO_MCP_OPTIONS:
        tf_apis.extend(["run.googleapis.com", "cloudbuild.googleapis.com", "artifactregistry.googleapis.com", "bigquery.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com"])
    if str(gcp.get("model_armor_template") or "").strip():
        tf_apis.append("modelarmor.googleapis.com")
    if opt == "nobtp" or (opt == "basic_sbx" and gcp.get("vpc_network") and not str(gcp.get("vpc_network")).startswith("<")):
        tf_apis.append("compute.googleapis.com")
    if opt == "app_integration_rfc":
        tf_apis.extend(["connectors.googleapis.com", "integrations.googleapis.com"])
    if fd_cfg["frontdoor_pattern"] == "adk_agent_engine":
        tf_apis.extend(["aiplatform.googleapis.com", "storage.googleapis.com"])

    generated_files.extend(
        generate_terraform_module(
            target_dir,
            params,
            odata_services_map=_build_odata_services_map(apis, opt=opt),
            permissions_map=_build_permissions_map(apis, autonomy_mode),
            required_secrets=tf_req_secrets,
            mounted_secrets=tf_mnt_secrets,
            apis_to_enable=tf_apis,
            has_bundled_metadata=has_bundled_metadata,
        )
    )

    if str(gcp.get("enterprise_gateway") or "").strip().lower() == "apigee_mcp" and opt in BYO_MCP_OPTIONS:
        generated_files.extend(generate_apigee_mcp_bundle(target_dir, params))

    # 7. deploy_commands.sh + teardown_commands.sh
    deploy_sh = target_dir / "deploy_commands.sh"
    deploy_sh.write_text(
        render_deploy_commands(params, dir_name, has_bundled_metadata=has_bundled_metadata),
        encoding="utf-8",
    )
    deploy_sh.chmod(deploy_sh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    generated_files.append("deploy_commands.sh")

    teardown_sh = target_dir / "teardown_commands.sh"
    teardown_sh.write_text(render_teardown_commands(params, dir_name), encoding="utf-8")
    teardown_sh.chmod(teardown_sh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    generated_files.append("teardown_commands.sh")

    return {
        "target_dir": str(target_dir),
        "target_dir_rel": dir_name,
        "integration_option": opt,
        "autonomy_mode": autonomy_mode,
        "all_apis_enabled": bool(params.get("all_apis_enabled")),
        "generated_files": generated_files,
        "frontdoor_config": fd_cfg,
        "metadata_parsed_summary": {
            slug: {
                "entity_set_count": m.get("entity_set_count", 0),
                "entity_sets": [e["name"] for e in (m.get("entity_sets") or [])[:10]],
            }
            for slug, m in parsed_metadata_map.items()
        },
    }


def validate_scaffold(target_dir: pathlib.Path, params: dict[str, Any]) -> dict[str, Any]:
    opt = str(params.get("integration_option") or "nobtp").strip().lower()
    apis = _selected_apis(params)
    uc = params.get("use_case") or {}
    checks: list[dict[str, Any]] = []

    # Check 0: SAP Clean Core API Allowlist enforcement
    clean_core_policy = str(uc.get("clean_core_policy") or "allow_tier1_z_wrappers").strip().lower()
    custom_z = [str(a.get("service_name") or "") for a in apis if is_custom_z_service(str(a.get("service_name") or ""))]
    if clean_core_policy == "strict_standard_only":
        checks.append({
            "name": "SAP Clean Core API Allowlist (Strict Standard Only)",
            "passed": len(custom_z) == 0,
            "detail": (
                "100% SAP-released standard OData APIs (0 custom Z*/Y* wrappers)."
                if not custom_z
                else f"Blocked by strict_standard_only Clean Core policy: remove custom Z*/Y* service(s) {', '.join(custom_z)} or switch policy to Tier-1 Governed Z* Wrappers."
            ),
        })

    # Check 0b: SAP OAuth Scope Syntax & OA2_SD_SC CHAR 40 Guardrail
    if opt in ("nobtp", "btp_pp", "sap_mcp_btp") and apis:
        scope_errors: list[str] = []
        for api in apis:
            svc_label = str(api.get("service_name") or api.get("slug") or "api").strip()
            sc = str(api.get("oauth_scope") or "").strip()
            if not sc:
                scope_errors.append(f"{svc_label}: blank oauth_scope")
            elif re.search(r"\s", sc) or not re.fullmatch(r"[A-Za-z0-9_./:-]+", sc):
                scope_errors.append(f"{svc_label}: invalid characters/spaces in '{sc}'")
            elif opt == "nobtp" and len(sc) > 40:
                scope_errors.append(f"{svc_label}: '{sc}' is {len(sc)} chars (exceeds SAP OA2_SD_SC CHAR 40 max)")
        checks.append({
            "name": "SAP OAuth Scope Syntax & CHAR 40 Guardrail",
            "passed": len(scope_errors) == 0,
            "detail": (
                f"Verified {len(apis)} OAuth scope(s) conform to SAP syntax"
                + (" & OA2_SD_SC CHAR 40 limit." if opt == "nobtp" else ".")
                if not scope_errors
                else "Invalid OAuth scope(s): " + "; ".join(scope_errors)
            ),
        })

    # Check 1: Python compilation across scaffolded .py files
    py_files = sorted(target_dir.glob("*.py"))
    if py_files:
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", *[str(p) for p in py_files]],
            capture_output=True,
            text=True,
        )
        checks.append({
            "name": "Python Syntax Compilation",
            "passed": proc.returncode == 0,
            "detail": f"Compiled {len(py_files)} Python module(s) cleanly." if proc.returncode == 0 else (proc.stderr or proc.stdout).strip(),
        })

    # Check 2: Bash syntax on deploy_commands.sh, teardown_commands.sh & entrypoint.sh
    sh_files = [
        p for p in [target_dir / "deploy_commands.sh", target_dir / "teardown_commands.sh", target_dir / "entrypoint.sh"]
        if p.exists()
    ]
    sh_ok = True
    sh_err = []
    for shf in sh_files:
        p = subprocess.run(["bash", "-n", str(shf)], capture_output=True, text=True)
        if p.returncode != 0:
            sh_ok = False
            sh_err.append(p.stderr.strip())
    checks.append({
        "name": "Shell Script Syntax Check",
        "passed": sh_ok,
        "detail": f"Validated {len(sh_files)} shell script(s) via bash -n." if sh_ok else "; ".join(sh_err),
    })

    # Check 3: BYO-MCP Static Security + Autonomy Modes + Zero-JWT-Leak ASGI smoke tests
    if opt in BYO_MCP_OPTIONS:
        env = os.environ.copy()
        first_slug = re.sub(r"[^a-zA-Z0-9_]", "_", str(apis[0].get("slug") or "odata")) if apis else "odata"
        env["UPSTREAM_MCP_ROUTES"] = f"{first_slug}=http://127.0.0.1:3001/mcp"
        verify_script = SKILLS_ROOT / "sap-odata-mcp-go" / "scripts" / "verify_odata_mcp_local.sh"
        proc = subprocess.run(["bash", str(verify_script)], cwd=str(target_dir), env=env, capture_output=True, text=True)
        checks.append({
            "name": "Static Audit, Autonomy Gates & Zero-JWT-Leak ASGI Tests",
            "passed": proc.returncode == 0,
            "detail": (proc.stdout or proc.stderr).strip(),
        })

    # Check 4: Discovery Engine Front-Door Registration Dry-Run
    reg_script = SKILLS_ROOT / "sap-gemini-enterprise-frontdoor" / "scripts" / "register_ge_frontdoor.py"
    proc = subprocess.run(
        [sys.executable, str(reg_script), "--config", str(target_dir / "frontdoor_config.json"), "--dry-run"],
        capture_output=True,
        text=True,
    )
    checks.append({
        "name": "Gemini Enterprise Front-Door Registration (--dry-run)",
        "passed": proc.returncode == 0,
        "detail": (proc.stderr or proc.stdout).strip(),
    })

    # Check 5: Enterprise Terraform IaC & optional Apigee MCP XML Integrity
    tf_files = sorted((target_dir / "terraform").glob("*.tf")) if (target_dir / "terraform").is_dir() else []
    tf_ok = len(tf_files) >= 4
    tf_detail = f"Verified {len(tf_files)} Terraform HCL module file(s) in terraform/."
    if not tf_ok:
        tf_detail = "Expected terraform/ IaC module files were not generated."
    else:
        for tfp in tf_files:
            txt = tfp.read_text(encoding="utf-8")
            if any(pat.search(txt) for pat in SECRET_VALUE_PATTERNS):
                tf_ok = False
                tf_detail = f"Secret pattern detected inside {tfp.name}."
                break
    checks.append({
        "name": "Terraform IaC Export Integrity",
        "passed": tf_ok,
        "detail": tf_detail,
    })

    apigee_dir = target_dir / "apigee-proxy"
    if apigee_dir.is_dir():
        import xml.etree.ElementTree as ET

        xml_files = sorted(apigee_dir.rglob("*.xml"))
        xml_ok = len(xml_files) >= 5
        xml_err = ""
        for xf in xml_files:
            try:
                ET.fromstring(xf.read_text(encoding="utf-8"))
            except ET.ParseError as exc:
                xml_ok = False
                xml_err = f"{xf.name}: {exc}"
                break
        checks.append({
            "name": "Apigee MCP Proxy XML Bundle Validation",
            "passed": xml_ok,
            "detail": f"Parsed {len(xml_files)} valid Apigee XML policies/endpoints." if xml_ok else (xml_err or "Missing Apigee proxy XML files."),
        })

    overall_pass = all(c["passed"] for c in checks)

    # Write VALIDATION_REPORT.md
    report_lines = [
        f"# Local Validation Report — `{target_dir.name}`",
        "",
        f"- **Overall Status**: {'PASS' if overall_pass else 'FAIL'}",
        f"- **Integration Option**: `{opt}`",
        f"- **Autonomy Mode**: `{(params.get('autonomy') or {}).get('mode', 'read_only')}`",
        f"- **SAP APIs Confirmed Enabled**: `{bool(params.get('all_apis_enabled'))}`",
        "",
        "## Check Results",
        "",
    ]
    for c in checks:
        icon = "PASS" if c["passed"] else "FAIL"
        report_lines.append(f"### [{icon}] {c['name']}")
        report_lines.append("```text")
        report_lines.append(c["detail"])
        report_lines.append("```")
        report_lines.append("")
    (target_dir / "VALIDATION_REPORT.md").write_text("\n".join(report_lines), encoding="utf-8")

    return {
        "overall_pass": overall_pass,
        "checks": checks,
        "report_path": str(target_dir / "VALIDATION_REPORT.md"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Parameter-Driven GE <-> SAP Scaffolder & Local Validator")
    parser.add_argument("--params", required=True, type=pathlib.Path, help="Path to install_params.json")
    parser.add_argument("--target-dir", type=pathlib.Path, default=None, help="Optional target directory inside workspace")
    parser.add_argument("--skip-validate", action="store_true", help="Skip local validation checks")
    args = parser.parse_args()

    params = json.loads(args.params.read_text(encoding="utf-8"))
    scaffold_res = scaffold_from_params(params, target_dir=args.target_dir)
    print(json.dumps(scaffold_res, indent=2))

    if not args.skip_validate:
        val_res = validate_scaffold(pathlib.Path(scaffold_res["target_dir"]), params)
        print(json.dumps(val_res, indent=2))
        if not val_res["overall_pass"]:
            sys.exit(1)


if __name__ == "__main__":
    main()
