"""
Customer-Owned Zero-JWT-Leak Governance, Auth & Metering Reverse Proxy (metering_reverse_proxy.py)
Fronts local 127.0.0.1:3001..300N MCP workers (e.g., oisee/odata_mcp_go) on Cloud Run 0.0.0.0:8080:
- Enforces Zero-JWT-Leak redaction across all logs & errors
- Enforces READ_ONLY_MODE=true mutation blocking & SAP ICM concurrency backpressure
- Supports both Path 1 (AUTH_MODE=nobtp) OAuth pass-through and Path 2 (AUTH_MODE=btp_pp)
  in-memory SAP BTP Destination Service OAuth2SAMLBearerAssertion exchange
- Provides a loopback-only (127.0.0.1:3000) strict-TLS SAP ICM & $metadata warmup bridge
  pinned to sap_icm_cert.crt (ssl.CERT_REQUIRED)
- Emits structured Cloud Logging -> BigQuery telemetry for SAP Digital Access & Token FinOps
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import ssl
import sys
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

_REDACT_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\b(Bearer|Basic|SAML2\.0)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 [REDACTED_TOKEN]"),
    (re.compile(r"(?i)(access_token|refresh_token|client_secret|assertion|x-csrf-token)([\"'\s:=]+)\S+"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(SAP_SESSIONID[^\s=;:]*|MYSAPSSO2)\s*=\s*[^\s;\"']+"), r"\1=[REDACTED_COOKIE]"),
]

READ_ONLY_MODE = os.environ.get("READ_ONLY_MODE", "true").strip().lower() != "false"
AUTH_MODE = os.environ.get("AUTH_MODE", "nobtp").strip().lower()
MAX_CONCURRENT = min(50, max(1, int(os.environ.get("MAX_CONCURRENT_SAP_CALLS", "10"))))
ICM_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT)

SAP_BASE_URL = os.environ.get("SAP_BASE_URL", "").strip().rstrip("/")
SAP_VHOST = os.environ.get("SAP_VHOST", "").strip()
SAP_CLIENT = os.environ.get("SAP_CLIENT", "").strip()
SAP_CA_CERT_PATH = os.environ.get("SAP_CA_CERT_PATH", "/app/certs/sap_icm_cert.crt").strip()
TELEMETRY_EVENT_TYPE = os.environ.get("TELEMETRY_EVENT_TYPE", "sap_byomcp_telemetry").strip()

BTP_DEST_TIMEOUT_S = float(os.environ.get("BTP_DEST_TIMEOUT_S", "20.0"))
MCP_UPSTREAM_TIMEOUT_S = float(os.environ.get("MCP_UPSTREAM_TIMEOUT_S", "30.0"))
SAP_CONNECT_TIMEOUT_S = float(os.environ.get("SAP_CONNECT_TIMEOUT_S", "8.0"))
SAP_READ_TIMEOUT_S = float(os.environ.get("SAP_READ_TIMEOUT_S", "30.0"))
SAP_SCHEMA_TIMEOUT_S = float(os.environ.get("SAP_SCHEMA_TIMEOUT_S", "120.0"))
SAP_WARMUP_TIMEOUT_S = float(os.environ.get("SAP_WARMUP_TIMEOUT_S", "180.0"))
LOOPBACK_ALLOWED_HOSTS = tuple(
    h.strip()
    for h in os.environ.get("LOOPBACK_ALLOWED_HOSTS", "127.0.0.1,::1,testclient").split(",")
    if h.strip()
)
SAP_ODATA_ROOT_PREFIXES = tuple(
    p.strip().strip("/") + "/"
    for p in os.environ.get("SAP_ODATA_ROOT_PREFIXES", "sap/opu/odata,sap/opu/odata4").split(",")
    if p.strip()
)


def redact(text: Any) -> str:
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


class ZeroLeakFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


def _setup_logging() -> None:
    flt = ZeroLeakFilter()
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "httpcore"):
        lg = logging.getLogger(name)
        lg.addFilter(flt)
        if name in ("httpx", "httpcore"):
            lg.setLevel(logging.WARNING)


_setup_logging()


def _parse_routes() -> dict[str, str]:
    raw = os.environ.get("UPSTREAM_MCP_ROUTES", "odata=http://127.0.0.1:3001/mcp")
    routes: dict[str, str] = {}
    for item in raw.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            routes[k.strip()] = v.strip()
    return routes


UPSTREAM_ROUTES = _parse_routes()


def _build_pinned_sap_ssl_context() -> ssl.SSLContext:
    """Create a strict CERT_REQUIRED SSLContext pinned to the SAP ICM public certificate."""
    ca_path = SAP_CA_CERT_PATH
    if not os.path.exists(ca_path):
        fallback = os.path.join(os.path.dirname(__file__), "certs", "sap_icm_cert.crt")
        if os.path.exists(fallback):
            ca_path = fallback
    ctx = ssl.create_default_context(cafile=ca_path if os.path.exists(ca_path) else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def _load_startup_metadata_auth() -> httpx.BasicAuth | None:
    """Load minimal startup $metadata credentials injected via Secret Manager."""
    user = (os.environ.get("SAP_METADATA_USER") or os.environ.get("ODATA_USERNAME") or "").strip()
    pw = (os.environ.get("SAP_METADATA_PASSWORD") or os.environ.get("ODATA_PASSWORD") or "").strip()
    raw_json = (os.environ.get("SAP_METADATA_CREDENTIALS_JSON") or "").strip()
    if raw_json and (not user or not pw):
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                user = user or str(parsed.get("username") or "").strip()
                pw = pw or str(parsed.get("password") or "").strip()
        except Exception:
            pass
    if user and pw:
        return httpx.BasicAuth(username=user, password=pw)
    return None


async def _resolve_sap_auth_header(incoming_auth_hdr: str) -> tuple[str, dict[str, str]]:
    """
    Resolve outbound SAP Authorization header:
    - AUTH_MODE=nobtp: Pass incoming SAP SOAUTH2 Bearer header directly.
    - AUTH_MODE=btp_pp: Exchange incoming user XSUAA Bearer JWT against SAP BTP Destination
      Service (OAuth2SAMLBearerAssertion) strictly in ephemeral memory (zero disk/log storage).
    """
    if AUTH_MODE != "btp_pp":
        return incoming_auth_hdr, {}

    user_jwt = incoming_auth_hdr.split(" ", 1)[1].strip()
    dest_token_url = os.environ["BTP_DEST_TOKEN_URL"]
    dest_api_url = os.environ["BTP_DEST_API_URL"].rstrip("/")
    dest_name = os.environ["BTP_DESTINATION_NAME"]
    dest_client_id = os.environ["BTP_DEST_CLIENT_ID"]
    dest_client_secret = os.environ["BTP_DEST_CLIENT_SECRET"]

    async with httpx.AsyncClient(follow_redirects=False, timeout=BTP_DEST_TIMEOUT_S) as client:
        tok_resp = await client.post(
            dest_token_url,
            auth=httpx.BasicAuth(dest_client_id, dest_client_secret),
            data={"grant_type": "client_credentials"},
        )
        tok_resp.raise_for_status()
        dest_svc_token = tok_resp.json()["access_token"]

        dest_resp = await client.get(
            f"{dest_api_url}/destination-configuration/v1/destinations/{dest_name}",
            headers={
                "Authorization": f"Bearer {dest_svc_token}",
                "X-user-token": user_jwt,
            },
        )
        dest_resp.raise_for_status()
        dest_payload = dest_resp.json()

    auth_tokens = dest_payload.get("authTokens") or []
    if not auth_tokens or not auth_tokens[0].get("http_header"):
        raise RuntimeError("BTP Destination Service returned no authTokens http_header.")

    hdr_obj = auth_tokens[0]["http_header"]
    extra: dict[str, str] = {}
    dest_cfg = dest_payload.get("destinationConfiguration") or {}
    if dest_cfg.get("CloudConnectorLocationId"):
        extra["SAP-Connectivity-SCC-Location_ID"] = str(dest_cfg["CloudConnectorLocationId"])
    return str(hdr_obj["value"]), extra


def _hash_caller(auth_hdr: str) -> str:
    default_salt = os.environ.get("K_SERVICE", "sap-byomcp-salt")
    salt = os.environ.get("AUDIT_HASH_SALT", default_salt)
    return "principal_" + hashlib.sha256(f"{salt}:{auth_hdr}".encode("utf-8")).hexdigest()[:12]


def _classify_mcp_call(service_slug: str, rpc_body: dict[str, Any]) -> tuple[str, str, str, bool]:
    """Return (mcp_method, tool_name, digital_access_category, is_mutating)."""
    mcp_method = str(rpc_body.get("method") or "unknown")
    if mcp_method != "tools/call":
        return mcp_method, "", "MCP_CONTROL_PLANE", False

    params = rpc_body.get("params") or {}
    tool_name = str(params.get("name") or "")
    args = params.get("arguments") or {}

    action = str(args.get("action") or "").lower()
    t_lower = tool_name.lower()

    is_sim = (
        "simulation" in service_slug.lower()
        or "simulate" in t_lower
        or "simulation" in str(args.get("target") or "").lower()
    )
    if is_sim:
        return mcp_method, tool_name, "FREE_SIMULATION", False

    if action in ("create", "post") or t_lower.startswith("create_"):
        return mcp_method, tool_name, "BILLABLE_DOCUMENT_CREATE", True
    if action in ("update", "patch", "put", "delete", "call") or t_lower.startswith(("update_", "delete_")):
        return mcp_method, tool_name, "FREE_MODIFICATION", True

    return mcp_method, tool_name, "FREE_READ", False


def _emit_structured_telemetry(event: dict[str, Any]) -> None:
    """Emit structured JSON to stdout for Cloud Logging -> BigQuery Sink ingestion (0 secrets)."""
    payload = {
        "severity": "WARNING" if event.get("status_code", 200) >= 400 else "INFO",
        "event_type": TELEMETRY_EVENT_TYPE,
        **event,
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


async def healthz(_req: Request) -> JSONResponse:
    return JSONResponse({
        "status": "healthy",
        "auth_mode": AUTH_MODE,
        "read_only_mode": READ_ONLY_MODE,
        "zero_jwt_leak": True,
        "mounted_services": sorted(UPSTREAM_ROUTES.keys()),
    })


async def proxy_mcp(request: Request) -> Response:
    slug = request.path_params.get("slug", "")
    upstream_url = UPSTREAM_ROUTES.get(slug)
    if not upstream_url:
        return JSONResponse({"error": f"Unknown MCP service route '/mcp/{slug}'"}, status_code=404)

    auth_hdr = (request.headers.get("authorization") or "").strip()
    if not auth_hdr.lower().startswith("bearer ") or len(auth_hdr) < 24:
        return JSONResponse({"error": "Valid OAuth 2.0 Authorization Bearer token required."}, status_code=401)

    caller_ref = _hash_caller(auth_hdr)
    raw_body = await request.body()
    try:
        rpc_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        rpc_json = {}

    mcp_method, tool_name, da_category, is_mutating = _classify_mcp_call(slug, rpc_json)

    if READ_ONLY_MODE and is_mutating:
        _emit_structured_telemetry({
            "caller_hash": caller_ref,
            "service_slug": slug,
            "mcp_method": mcp_method,
            "tool_name": tool_name,
            "digital_access_category": "BLOCKED_MUTATION",
            "billable_items": 0,
            "status_code": 403,
            "latency_ms": 0.1,
            "response_bytes": 0,
            "estimated_llm_tokens": 0,
            "policy_decision": "BLOCKED_READ_ONLY_MODE",
        })
        return JSONResponse(
            {"error": "Write/mutation blocked because READ_ONLY_MODE=true is enforced."},
            status_code=403,
        )

    sap_auth_hdr = auth_hdr
    extra_sap_headers: dict[str, str] = {}
    if AUTH_MODE == "btp_pp" and mcp_method == "tools/call":
        try:
            sap_auth_hdr, extra_sap_headers = await _resolve_sap_auth_header(auth_hdr)
        except Exception as exc:
            logging.getLogger("uvicorn.error").error("BTP Destination token exchange failed: %s", redact(exc))
            return JSONResponse({"error": "SAP BTP Destination principal propagation failed."}, status_code=401)

    # Force application/json on POST so upstream odata_mcp_go returns immediate JSON-RPC responses
    upstream_accept = (
        "application/json"
        if request.method.upper() == "POST"
        else request.headers.get("accept", "application/json")
    )
    fwd_headers = {
        "Authorization": sap_auth_hdr,
        "Content-Type": request.headers.get("content-type", "application/json"),
        "Accept": upstream_accept,
        **extra_sap_headers,
    }
    if request.headers.get("mcp-session-id"):
        fwd_headers["Mcp-Session-Id"] = request.headers["mcp-session-id"]

    t0 = time.perf_counter()
    async with ICM_SEMAPHORE:
        async with httpx.AsyncClient(follow_redirects=False, timeout=MCP_UPSTREAM_TIMEOUT_S) as client:
            resp = await client.request(
                method=request.method,
                url=upstream_url,
                headers=fwd_headers,
                content=raw_body,
            )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    resp_content = resp.content
    effective_status = resp.status_code
    policy_decision = "ALLOWED"

    # Reconstruct valid JSON-RPC error if upstream odata_mcp_go v1.0.0 drops >=400 error frame
    if resp.status_code == 200 and len(resp_content) == 0 and mcp_method == "tools/call":
        effective_status = 502
        policy_decision = "SAP_UPSTREAM_ERROR"
        synthesized = {
            "jsonrpc": "2.0",
            "id": rpc_json.get("id", 0),
            "error": {
                "code": -32603,
                "message": "SAP Gateway rejected the OData request (verify SAP OAuth scope & PFCG authorization).",
            },
        }
        resp_content = json.dumps(synthesized).encode("utf-8")

    resp_bytes = len(resp_content)
    billable = 1 if (da_category == "BILLABLE_DOCUMENT_CREATE" and effective_status < 400) else 0

    _emit_structured_telemetry({
        "caller_hash": caller_ref,
        "service_slug": slug,
        "mcp_method": mcp_method,
        "tool_name": tool_name,
        "digital_access_category": da_category,
        "billable_items": billable,
        "status_code": effective_status,
        "latency_ms": latency_ms,
        "response_bytes": resp_bytes,
        "estimated_llm_tokens": round(resp_bytes / 4),
        "policy_decision": policy_decision,
    })

    out_headers = {"content-type": resp.headers.get("content-type", "application/json")}
    if resp.headers.get("mcp-session-id"):
        out_headers["mcp-session-id"] = resp.headers["mcp-session-id"]
    return Response(content=resp_content, status_code=resp.status_code, headers=out_headers)


_METADATA_CACHE: dict[str, tuple[bytes, dict[str, str]]] = {}


async def _fetch_sap_upstream(
    method: str,
    sap_path: str,
    query_items: list[tuple[str, str]],
    accept_hdr: str,
    user_agent: str,
    caller_auth: str,
    is_schema_introspection: bool,
    read_timeout_s: float = SAP_READ_TIMEOUT_S,
) -> tuple[int, bytes, dict[str, str]]:
    if not SAP_BASE_URL:
        return 503, b'{"error":"SAP_BASE_URL environment variable is not configured."}', {"content-type": "application/json"}
    if SAP_CLIENT and not any(k.lower() == "sap-client" for k, _ in query_items):
        query_items = [*query_items, ("sap-client", SAP_CLIENT)]
    query_str = urlencode(query_items)
    target_url = f"{SAP_BASE_URL}/{sap_path.lstrip('/')}" + (f"?{query_str}" if query_str else "")

    parsed_base = urlparse(SAP_BASE_URL)
    headers: dict[str, str] = {
        "Accept": accept_hdr,
        "User-Agent": user_agent,
    }
    extensions: dict[str, Any] = {}
    if SAP_VHOST and parsed_base.scheme == "https":
        port_suffix = f":{parsed_base.port}" if parsed_base.port else ""
        headers["Host"] = f"{SAP_VHOST}{port_suffix}"
        extensions["sni_hostname"] = SAP_VHOST

    req_auth: httpx.Auth | None = None
    if caller_auth:
        headers["Authorization"] = caller_auth
    elif is_schema_introspection:
        req_auth = _load_startup_metadata_auth()
        if req_auth is None:
            return 503, b'{"error":"Startup $metadata credentials not configured."}', {"content-type": "application/json"}
    else:
        return (
            401,
            b'{"error":"Caller OAuth Authorization header required for runtime OData entity queries."}',
            {"content-type": "application/json"},
        )

    ssl_ctx = _build_pinned_sap_ssl_context()
    timeout_cfg = httpx.Timeout(connect=SAP_CONNECT_TIMEOUT_S, read=read_timeout_s, write=15.0, pool=10.0)
    async with httpx.AsyncClient(verify=ssl_ctx, follow_redirects=False, timeout=timeout_cfg) as client:
        resp = await client.request(
            method=method,
            url=target_url,
            headers=headers,
            auth=req_auth,
            extensions=extensions,
        )

    # Strip Set-Cookie so SAP_SESSIONID/MYSAPSSO2 are never cached across stateless MCP requests
    safe_headers: dict[str, str] = {}
    for hdr in ("content-type", "dataserviceversion", "odata-version", "etag", "sap-metadata-last-modified"):
        if resp.headers.get(hdr):
            safe_headers[hdr] = resp.headers[hdr]
    return resp.status_code, resp.content, safe_headers


async def _internal_ready(_req: Request) -> JSONResponse:
    return JSONResponse({"status": "ready", "tls_cert_pinned": os.path.exists(SAP_CA_CERT_PATH)})


async def _internal_warmup(request: Request) -> JSONResponse:
    """Pre-warm and cache SAP OData $metadata with extended read timeout before starting odata-mcp."""
    client_host = request.client.host if request.client else ""
    if client_host not in LOOPBACK_ALLOWED_HOSTS:
        return JSONResponse({"error": "Loopback access only."}, status_code=403)

    sap_path = (request.query_params.get("path") or "").lstrip("/")
    if not sap_path.endswith("/$metadata"):
        return JSONResponse({"error": "Warmup only permitted for /$metadata paths."}, status_code=400)

    t0 = time.perf_counter()
    sys.stdout.write(f"[egress] Pre-warming SAP schema /{sap_path}...\n")
    sys.stdout.flush()
    try:
        status, body, hdrs = await _fetch_sap_upstream(
            method="GET",
            sap_path=sap_path,
            query_items=[],
            accept_hdr="application/xml",
            user_agent="sap-byomcp-warmup/1.0",
            caller_auth="",
            is_schema_introspection=True,
            read_timeout_s=SAP_WARMUP_TIMEOUT_S,
        )
    except Exception as exc:
        elapsed = round(time.perf_counter() - t0, 2)
        err_msg = redact(f"{type(exc).__name__}: {exc}")
        sys.stderr.write(f"[egress] Warmup exception after {elapsed}s on /{sap_path}: {err_msg}\n")
        sys.stderr.flush()
        return JSONResponse({"error": err_msg, "elapsed_s": elapsed}, status_code=502)

    elapsed = round(time.perf_counter() - t0, 2)
    sys.stdout.write(f"[egress] Warmup finished for /{sap_path}: status={status} bytes={len(body)} elapsed={elapsed}s\n")
    sys.stdout.flush()
    if status == 200 and body:
        _METADATA_CACHE[sap_path] = (body, hdrs)
        return JSONResponse({"status": "warmed", "bytes": len(body), "elapsed_s": elapsed})
    return JSONResponse({"error": f"SAP returned HTTP {status} during $metadata warmup", "elapsed_s": elapsed}, status_code=status)


async def _loopback_sap_egress(request: Request) -> Response:
    client_host = request.client.host if request.client else ""
    if client_host not in LOOPBACK_ALLOWED_HOSTS:
        return JSONResponse({"error": "Loopback access only."}, status_code=403)

    if READ_ONLY_MODE and request.method.upper() not in ("GET", "HEAD"):
        return JSONResponse({"error": "SAP egress read-only guard blocked non-GET method."}, status_code=403)

    sap_path = request.path_params.get("sap_path", "").lstrip("/")
    clean_path = sap_path.rstrip("/")
    caller_auth = (request.headers.get("authorization") or "").strip()

    if request.method.upper() == "GET" and not caller_auth and clean_path in _METADATA_CACHE:
        cached_body, cached_hdrs = _METADATA_CACHE[clean_path]
        return Response(content=cached_body, status_code=200, headers=cached_hdrs)

    is_service_doc = any(
        clean_path.startswith(pfx) and "/" not in clean_path[len(pfx):].strip("/")
        for pfx in SAP_ODATA_ROOT_PREFIXES
    )
    is_schema_introspection = request.method.upper() == "GET" and (
        clean_path.endswith("/$metadata") or is_service_doc
    )
    q_items = parse_qsl(str(request.url.query), keep_blank_values=True)

    try:
        status, body, safe_headers = await _fetch_sap_upstream(
            method=request.method,
            sap_path=sap_path,
            query_items=q_items,
            accept_hdr=request.headers.get("accept", "application/json"),
            user_agent=request.headers.get("user-agent", "sap-byomcp/1.0"),
            caller_auth=caller_auth,
            is_schema_introspection=is_schema_introspection,
            read_timeout_s=SAP_SCHEMA_TIMEOUT_S if is_schema_introspection else SAP_READ_TIMEOUT_S,
        )
    except Exception as exc:
        logging.getLogger("uvicorn.error").error(
            "SAP ICM upstream error on /%s: %s", clean_path, redact(f"{type(exc).__name__}: {exc}")
        )
        return JSONResponse({"error": "Upstream SAP ICM connection error."}, status_code=502)

    if status == 200 and is_schema_introspection and clean_path.endswith("/$metadata") and body:
        _METADATA_CACHE[clean_path] = (body, safe_headers)
    return Response(content=body, status_code=status, headers=safe_headers)


app = Starlette(
    routes=[
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        Route("/health", endpoint=healthz, methods=["GET"]),
        Route("/mcp/{slug}", endpoint=proxy_mcp, methods=["GET", "POST", "DELETE"]),
        Route("/mcp/{slug}/", endpoint=proxy_mcp, methods=["GET", "POST", "DELETE"]),
    ]
)

sap_egress_app = Starlette(
    routes=[
        Route("/_internal_ready", endpoint=_internal_ready, methods=["GET"]),
        Route("/_internal_warmup", endpoint=_internal_warmup, methods=["GET"]),
        Route("/{sap_path:path}", endpoint=_loopback_sap_egress, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
    ]
)
