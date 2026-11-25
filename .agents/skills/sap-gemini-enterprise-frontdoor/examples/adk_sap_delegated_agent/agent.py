"""
examples/adk_sap_delegated_agent/agent.py
Customer Reference Template: Domain Specialist ADK Agent for Gemini Enterprise (Pattern B)
Connects Gemini Enterprise to a private (--no-allow-unauthenticated) Cloud Run
`odata_mcp_go` + Metering Reverse Proxy using dual headers:
  1. X-Serverless-Authorization: Google IAM OIDC ID token (agent-engine-sa -> Cloud Run IAM)
  2. Authorization: Logged-in Gemini Enterprise user's delegated SAP OAuth 2.0 Bearer token
     forwarded end-to-end via --forward-mcp-headers to SAP PFCG (sy-uname) and SM20.
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any, Generator

import google.auth.transport.requests
import google.oauth2.id_token
import httpx
from google.adk.agents import LlmAgent
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.models.google_llm import Gemini
from google.adk.tools.mcp_tool.mcp_session_manager import (
    StreamableHTTPConnectionParams,
    create_mcp_http_client,
)
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset

GE_AUTH_ID = os.environ.get("GE_AUTHORIZATION_ID", "sap-enterprise-oauth")
MCP_SERVER_URL = os.environ.get("SAP_MCP_SERVER_URL", "https://127.0.0.1:8080/mcp/odata")
CLOUD_RUN_AUDIENCE = os.environ.get(
    "SAP_MCP_CLOUD_RUN_AUDIENCE",
    MCP_SERVER_URL.split("/mcp/")[0],
)
AGENT_MODEL = os.environ.get("AGENT_MODEL", "gemini-3-flash-preview")
AGENT_MODEL_LOCATION = os.environ.get("AGENT_MODEL_LOCATION", "global")
AGENT_NAME = os.environ.get("AGENT_NAME", "sap_enterprise_frontdoor_specialist")
MCP_TIMEOUT_S = float(os.environ.get("SAP_MCP_TIMEOUT_S", "45.0"))
MCP_SSE_READ_TIMEOUT_S = float(os.environ.get("SAP_MCP_SSE_READ_TIMEOUT_S", "120.0"))
ID_TOKEN_TTL_S = float(os.environ.get("SAP_ID_TOKEN_TTL_S", "3000.0"))


class _CloudRunDualTokenAuth(httpx.Auth):
    """Attaches X-Serverless-Authorization for private Cloud Run IAM while preserving SAP Authorization."""

    def __init__(self, audience: str) -> None:
        self._audience = audience
        self._cached_token: str = ""
        self._expires_at: float = 0.0

    def _get_id_token(self) -> str:
        now = time.time()
        if self._cached_token and now < self._expires_at:
            return self._cached_token
        try:
            req = google.auth.transport.requests.Request()
            tok = google.oauth2.id_token.fetch_id_token(req, self._audience)
        except Exception:
            tok = (
                subprocess.check_output(["gcloud", "auth", "print-identity-token"], stderr=subprocess.DEVNULL)
                .decode("utf-8")
                .strip()
            )
        self._cached_token = tok
        self._expires_at = now + ID_TOKEN_TTL_S
        return tok

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        id_tok = self._get_id_token()
        request.headers["X-Serverless-Authorization"] = f"Bearer {id_tok}"
        if not request.headers.get("Authorization"):
            request.headers["Authorization"] = f"Bearer {id_tok}"
        yield request


def _extract_delegated_sap_token(readonly_context: ReadonlyContext) -> str | None:
    """Extract the user's delegated OAuth token injected by Gemini Enterprise toolAuthorizations."""
    state = getattr(readonly_context, "state", None)
    if not state:
        return None
    try:
        state_dict: dict[str, Any] = state.to_dict() if hasattr(state, "to_dict") else dict(state)
    except Exception:
        return None

    def _unwrap(val: Any) -> str | None:
        if isinstance(val, str) and val.strip():
            raw = val.strip()
            return raw[7:].strip() if raw.lower().startswith("bearer ") else raw
        if isinstance(val, dict):
            for key in ("access_token", "accessToken", "token"):
                if val.get(key):
                    return str(val[key]).strip()
        return None

    def _search_mapping(mapping: dict[str, Any], depth: int = 0) -> str | None:
        if depth > 3:
            return None
        for exact_key in (GE_AUTH_ID, f"temp:{GE_AUTH_ID}"):
            tok = _unwrap(mapping.get(exact_key))
            if tok:
                return tok
        for k, v in mapping.items():
            if GE_AUTH_ID in str(k):
                tok = _unwrap(v)
                if tok:
                    return tok
            if isinstance(v, dict):
                nested = _search_mapping(v, depth + 1)
                if nested:
                    return nested
        return None

    return _search_mapping(state_dict)


def _sap_delegated_header_provider(readonly_context: ReadonlyContext) -> dict[str, str]:
    sap_tok = _extract_delegated_sap_token(readonly_context)
    if sap_tok:
        return {"Authorization": f"Bearer {sap_tok}"}
    return {}


def _sap_mcp_client_factory(
    headers: dict[str, str] | None = None,
    timeout: httpx.Timeout | None = None,
    auth: httpx.Auth | None = None,
) -> httpx.AsyncClient:
    effective_auth = auth or _CloudRunDualTokenAuth(CLOUD_RUN_AUDIENCE)
    return create_mcp_http_client(headers=headers, timeout=timeout, auth=effective_auth)


sap_odata_toolset = McpToolset(
    connection_params=StreamableHTTPConnectionParams(
        url=MCP_SERVER_URL,
        timeout=MCP_TIMEOUT_S,
        sse_read_timeout=MCP_SSE_READ_TIMEOUT_S,
        httpx_client_factory=_sap_mcp_client_factory,
    ),
    header_provider=_sap_delegated_header_provider,
)

DEFAULT_SYSTEM_INSTRUCTION = """You are an Enterprise SAP Specialist operating inside Google Cloud Gemini Enterprise.
Rules:
1. Always execute SAP OData queries using the logged-in user's delegated authorization via `sap_odata_toolset`.
2. Enforce SAP OData best practices:
   - Pad numeric SAP document, customer, and supplier IDs to 10 characters with leading zeros when required by SAP ALPHA conversion (e.g., '0000001000', '0001000330').
   - Always supply explicit `select` fields and keep `top` <= 25 when listing large SAP entity sets.
   - Use `expand` (e.g., `to_Item`) when header and line items are needed together to avoid N+1 queries.
3. Combine unstructured enterprise context (contracts, customer emails, PDFs from Google Drive/GCS) and BigQuery analytics with live SAP OData entities.
4. Respect read-only vs. simulation boundaries: never execute a state-changing ERP document creation without presenting a preflight simulation summary and obtaining explicit human confirmation.
5. If SAP returns HTTP 401 or 403, report the SAP OAuth (`S_SCOPE`) or `PFCG` authorization boundary (e.g., Sales Org `VKORG` or Company Code `BUKRS`) clearly without exposing raw tokens.
"""

SYSTEM_INSTRUCTION = os.environ.get("AGENT_SYSTEM_INSTRUCTION", DEFAULT_SYSTEM_INSTRUCTION)
AGENT_DESCRIPTION = os.environ.get(
    "AGENT_DESCRIPTION",
    "Executes live, user-authorized SAP OData workflows alongside unstructured enterprise documents and BigQuery analytics inside Gemini Enterprise.",
)

root_agent = LlmAgent(
    name=AGENT_NAME,
    model=Gemini(model=AGENT_MODEL, client_kwargs={"location": AGENT_MODEL_LOCATION}),
    description=AGENT_DESCRIPTION,
    instruction=SYSTEM_INSTRUCTION,
    tools=[sap_odata_toolset],
)
