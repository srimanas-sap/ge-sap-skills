"""
examples/adk_sap_ecc_rfc_agent/agent.py
Customer Reference Template: SAP ECC 6.0 RFC / BAPI Specialist ADK Agent
Connects Gemini Enterprise to SAP ECC 6.0 (or S/4HANA on-prem) directly via
Google Cloud Application Integration & Integration Connectors (SAP ERP Connector)
using `ApplicationIntegrationToolset` — zero ABAP /nSEGW OData development required.

Security Note:
  Google Cloud's SAP ERP Integration Connector invokes RFCs/BAPIs using a configured
  technical SAP service user (S_RFC + SNC) rather than per-user SOAUTH2 principal
  propagation (sy-uname). Default Day-1 deployments restrict actions strictly to
  Read-Only `BAPI_*_GET*` / `*_READ` / `*_SIMULATE` modules (`AUTONOMY_MODE=read_only`).
"""

from __future__ import annotations

import os
from typing import Any

from google.adk.agents import LlmAgent
from google.adk.models.google_llm import Gemini
from google.adk.tools.application_integration_tool.application_integration_toolset import (
    ApplicationIntegrationToolset,
)

CONNECTION_PROJECT = (
    os.environ.get("CONNECTION_PROJECT")
    or os.environ.get("GOOGLE_CLOUD_PROJECT")
    or ""
).strip()
CONNECTION_LOCATION = (
    os.environ.get("CONNECTION_LOCATION")
    or os.environ.get("GOOGLE_CLOUD_REGION")
    or "us-central1"
).strip()
CONNECTION_NAME = os.environ.get("CONNECTION_NAME", "sap-ecc-rfc-conn").strip()
RAW_BAPI_ACTIONS = os.environ.get(
    "SAP_ECC_BAPI_ACTIONS",
    "BAPI_SALESORDER_GETLIST,BAPI_SALESORDER_GETSTATUS,BAPI_MATERIAL_AVAILABILITY",
).strip()
TOOL_NAME_PREFIX = os.environ.get("SAP_ECC_TOOL_PREFIX", "sap_ecc_rfc").strip() or "sap_ecc_rfc"

AGENT_MODEL = os.environ.get("AGENT_MODEL", "gemini-3-flash-preview")
AGENT_MODEL_LOCATION = os.environ.get("AGENT_MODEL_LOCATION", "global")
AGENT_NAME = os.environ.get("AGENT_NAME", "sap_ecc_rfc_bapi_specialist")
AUTONOMY_MODE = os.environ.get("AUTONOMY_MODE", "read_only").strip().lower()
AUTONOMOUS_MAX_AMOUNT = os.environ.get("AUTONOMOUS_MAX_AMOUNT", "5000")

_READ_ONLY_BAPI_HINTS = ("GET", "READ", "LIST", "STATUS", "SIMULATE", "AVAILABILITY", "CHECK", "QUERY", "DISPLAY")
_MUTATING_BAPI_HINTS = ("CREATE", "CHANGE", "UPDATE", "DELETE", "POST", "RELEASE", "CANCEL", "COMMIT", "SAVE")


def _parse_bapi_actions(raw_csv: str, autonomy_mode: str) -> list[str]:
    """Parse configured BAPI/RFC action names and filter mutating modules in read_only mode."""
    parsed = [a.strip() for a in raw_csv.split(",") if a.strip()]
    if autonomy_mode != "read_only":
        return parsed
    safe: list[str] = []
    for action in parsed:
        up = action.upper()
        if any(tok in up for tok in _MUTATING_BAPI_HINTS) and not any(tok in up for tok in _READ_ONLY_BAPI_HINTS):
            continue
        safe.append(action)
    return safe or parsed


ALLOWED_BAPI_ACTIONS = _parse_bapi_actions(RAW_BAPI_ACTIONS, AUTONOMY_MODE)


def _build_ecc_system_instruction() -> str:
    custom = os.environ.get("AGENT_SYSTEM_INSTRUCTION", "").strip()
    if custom:
        return custom

    actions_list = ", ".join(ALLOWED_BAPI_ACTIONS)
    if AUTONOMY_MODE == "read_only":
        mode_guidance = (
            "AUTONOMY_MODE=read_only is enforced. Only execute read-only SAP ECC RFC/BAPI lookups "
            "and simulations. Never attempt to create, post, modify, or delete SAP ERP documents; "
            "if asked to mutate SAP data, explain that writes are disabled in Day-1 Read-Only mode."
        )
    elif AUTONOMY_MODE == "hitl_crud":
        mode_guidance = (
            "AUTONOMY_MODE=hitl_crud is enforced. Before calling any mutating BAPI/RFC (e.g., CREATE/CHANGE/POST), "
            "present the exact parameters, business impact, and SAP Digital Access implications to the user and "
            "require explicit human confirmation before execution."
        )
    else:
        mode_guidance = (
            f"AUTONOMY_MODE=autonomous_crud is active with a monetary threshold of {AUTONOMOUS_MAX_AMOUNT}. "
            "Always confirm high-value or irreversible RFC/BAPI commits with the user before invoking them."
        )

    return (
        "You are an enterprise SAP ECC 6.0 RFC/BAPI specialist running inside Google Cloud Vertex AI "
        "Agent Engine and exposed through Gemini Enterprise.\n"
        f"You connect to SAP ECC via Google Cloud Integration Connectors (connection='{CONNECTION_NAME}', "
        f"location='{CONNECTION_LOCATION}') using SAP JCo/RFC.\n"
        f"Authorized RFC/BAPI actions: {actions_list}.\n"
        f"{mode_guidance}\n"
        "Always report exact SAP document numbers, return messages (RETURN table / BAPIRET2), "
        "and clearly note that calls execute via the governed Integration Connector technical identity."
    )


def _build_ecc_toolset() -> Any:
    return ApplicationIntegrationToolset(
        project=CONNECTION_PROJECT,
        location=CONNECTION_LOCATION,
        connection=CONNECTION_NAME,
        actions=ALLOWED_BAPI_ACTIONS,
        tool_name_prefix=TOOL_NAME_PREFIX,
    )


# Modular extension seam: additional non-SAP tools (Workspace, BigQuery, Salesforce, etc.)
# can be appended to `root_agent.tools` without modifying the SAP ECC RFC core.
root_agent = LlmAgent(
    name=AGENT_NAME,
    model=Gemini(model=AGENT_MODEL),
    description=os.environ.get(
        "AGENT_DESCRIPTION",
        "SAP ECC 6.0 RFC/BAPI specialist powered by Google Cloud Application Integration & ADK.",
    ),
    instruction=_build_ecc_system_instruction(),
    tools=[_build_ecc_toolset()],
)
