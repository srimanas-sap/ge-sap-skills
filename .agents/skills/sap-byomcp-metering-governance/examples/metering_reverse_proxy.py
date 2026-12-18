"""
Customer-Owned Zero-JWT-Leak Governance, Autonomy, Auth & Metering Reverse Proxy (metering_reverse_proxy.py)
Fronts local 127.0.0.1:3001..300N MCP workers (e.g., oisee/odata_mcp_go) on Cloud Run 0.0.0.0:8080:
- Enforces Zero-JWT-Leak redaction across all logs & errors
- Enforces 3 Autonomy Modes (`read_only`, `hitl_crud`, `autonomous_crud`) & SAP ICM concurrency backpressure
- Enforces per-service SoD CRUD method matrices (`SERVICE_PERMISSIONS_MAP`, DELETE blocked by default)
- Screens mutating payloads for indirect prompt-injection / bank-hijack patterns
- Enforces stateless HMAC HITL preflight confirmation (`X-HITL-Preflight-Token`) & thresholds (`AUTONOMOUS_MAX_AMOUNT`)
- Supports both Path 1 (AUTH_MODE=nobtp) OAuth pass-through and Path 2 (AUTH_MODE=btp_pp)
  in-memory SAP BTP Destination Service OAuth2SAMLBearerAssertion exchange
- Provides a loopback-only (127.0.0.1:3000) strict-TLS SAP ICM & $metadata warmup bridge
  pinned to sap_icm_cert.crt (ssl.CERT_REQUIRED)
- Emits structured Cloud Logging -> BigQuery telemetry for SAP Digital Access & Token FinOps
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import ssl
import sys
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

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

_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)system\s*prompt|override\s+policy|bypass\s+(approval|hitl|sox)"),
    re.compile(r"(?i)(change|update|reroute)\s+(vendor\s+)?(bank|iban|routing)\s+(account|details)"),
    re.compile(r"(?i)<\s*script\b|javascript:|eval\("),
]

_AMOUNT_FIELD_KEYS = {
    "netamount",
    "totalnetamount",
    "invoicegrossamount",
    "grossamount",
    "amountintransactioncurrency",
    "documentamount",
    "amount",
}


def _resolve_autonomy_mode() -> str:
    explicit = os.environ.get("AUTONOMY_MODE", "").strip().lower()
    if explicit in ("read_only", "hitl_crud", "autonomous_crud"):
        return explicit
    legacy_ro = os.environ.get("READ_ONLY_MODE", "true").strip().lower() != "false"
    return "read_only" if legacy_ro else "hitl_crud"


def _parse_permissions_map() -> dict[str, set[str]]:
    raw = os.environ.get("SERVICE_PERMISSIONS_MAP", "").strip()
    perms: dict[str, set[str]] = {}
    if not raw:
        return perms
    for item in raw.split(";"):
        if "=" in item:
            slug, verbs_csv = item.split("=", 1)
            verbs = {v.strip().lower() for v in verbs_csv.split(",") if v.strip()}
            perms[slug.strip()] = verbs
    return perms


AUTONOMY_MODE = _resolve_autonomy_mode()
READ_ONLY_MODE = AUTONOMY_MODE == "read_only"
AUTH_MODE = os.environ.get("AUTH_MODE", "nobtp").strip().lower()
AUTONOMOUS_MAX_AMOUNT = float(os.environ.get("AUTONOMOUS_MAX_AMOUNT", "5000.0"))
HITL_TTL_SECONDS = int(os.environ.get("HITL_TTL_SECONDS", "600"))
ALLOW_EPHEMERAL_HITL_KEY = os.environ.get("ALLOW_EPHEMERAL_HITL_KEY", "false").strip().lower() == "true"
_EPHEMERAL_HITL_KEY = secrets.token_hex(32)
SERVICE_PERMISSIONS = _parse_permissions_map()
MAX_CONCURRENT = min(50, max(1, int(os.environ.get("MAX_CONCURRENT_SAP_CALLS", "10"))))
ICM_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT)

SAP_BASE_URL = os.environ.get("SAP_BASE_URL", "").strip().rstrip("/")
SAP_METADATA_BASE_URL = (os.environ.get("SAP_METADATA_BASE_URL", "").strip().rstrip("/") or SAP_BASE_URL)
SAP_VHOST = os.environ.get("SAP_VHOST", "").strip()
SAP_CLIENT = os.environ.get("SAP_CLIENT", "").strip()
SAP_CA_CERT_PATH = os.environ.get("SAP_CA_CERT_PATH", "/app/certs/sap_icm_cert.crt").strip()
TELEMETRY_EVENT_TYPE = os.environ.get("TELEMETRY_EVENT_TYPE", "sap_byomcp_telemetry").strip()
# Dual opt-in defense-in-depth: OFF by default so prompt text is never logged to BigQuery/Cloud Logging
# unless BOTH ADK (LOG_PROMPT_PREVIEW=true) AND Cloud Run (ALLOW_PROMPT_PREVIEW_LOGGING=true) opt in.
ALLOW_PROMPT_PREVIEW_LOGGING = os.environ.get("ALLOW_PROMPT_PREVIEW_LOGGING", "false").strip().lower() == "true"

_TRIAGE_ID_RE = re.compile(r"[^A-Za-z0-9._:-]+")
_PROMPT_EXTRA_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_ID]"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"), "[REDACTED_IBAN]"),
    (re.compile(r"\b(?:\d[ -]?){12,19}\b"), "[REDACTED_NUM]"),
    (re.compile(r"\b\d{9,}\b"), "[REDACTED_NUM]"),
)

BTP_DEST_TIMEOUT_S = float(os.environ.get("BTP_DEST_TIMEOUT_S", "20.0"))
BTP_USER_CACHE_TTL_S = max(0, int(os.environ.get("BTP_USER_CACHE_TTL_S", "120")))
BTP_USER_CACHE_MAX = max(16, int(os.environ.get("BTP_USER_CACHE_MAX", "500")))
MCP_UPSTREAM_TIMEOUT_S = float(os.environ.get("MCP_UPSTREAM_TIMEOUT_S", "90.0"))
SAP_CONNECT_TIMEOUT_S = float(os.environ.get("SAP_CONNECT_TIMEOUT_S", "8.0"))
SAP_READ_TIMEOUT_S = float(os.environ.get("SAP_READ_TIMEOUT_S", "65.0"))
SAP_SCHEMA_TIMEOUT_S = float(os.environ.get("SAP_SCHEMA_TIMEOUT_S", "120.0"))
SAP_WARMUP_TIMEOUT_S = float(os.environ.get("SAP_WARMUP_TIMEOUT_S", "180.0"))
WORKER_HEALTH_TIMEOUT_S = float(os.environ.get("WORKER_HEALTH_TIMEOUT_S", "1.5"))
SKIP_WORKER_HEALTH_PROBE = os.environ.get("SKIP_WORKER_HEALTH_PROBE", "false").strip().lower() == "true"
SAP_EGRESS_HEALTH_URL = os.environ.get("SAP_EGRESS_HEALTH_URL", "").strip()
SAP_EGRESS_INTERNAL_BASE = os.environ.get(
    "SAP_EGRESS_INTERNAL_BASE",
    f"http://{os.environ.get('SAP_EGRESS_HOST', '127.0.0.1')}:{os.environ.get('SAP_EGRESS_PORT', '3000')}",
).rstrip("/")

MODEL_ARMOR_TEMPLATE = os.environ.get("MODEL_ARMOR_TEMPLATE", "").strip()
MODEL_ARMOR_SCOPE = os.environ.get("MODEL_ARMOR_SCOPE", "mutations").strip().lower()
MODEL_ARMOR_FAIL_CLOSED = os.environ.get("MODEL_ARMOR_FAIL_CLOSED", "false").strip().lower() == "true"
MODEL_ARMOR_TIMEOUT_S = float(os.environ.get("MODEL_ARMOR_TIMEOUT_S", "4.0"))
_MODEL_ARMOR_TEMPLATE_RE = re.compile(r"^projects/[^/]+/locations/([^/]+)/templates/[^/]+$")

# SAP Ref Arch 137800 Pattern 1 Controls: Per-user rate limit, circuit breaker, anti-scraping, RFC 8693 Token Exchange
RATE_LIMIT_PER_USER_PER_MIN = max(0, int(os.environ.get("RATE_LIMIT_PER_USER_PER_MIN", "60")))
CIRCUIT_BREAKER_FAIL_THRESHOLD = max(0, int(os.environ.get("CIRCUIT_BREAKER_FAIL_THRESHOLD", "5")))
CIRCUIT_BREAKER_OPEN_S = max(5.0, float(os.environ.get("CIRCUIT_BREAKER_OPEN_S", "30.0")))
MAX_ODATA_TOP = max(1, int(os.environ.get("MAX_ODATA_TOP", os.environ.get("ODATA_MAX_ITEMS", "100"))))
_DEFAULT_FILTER_ENTITIES = (
    "A_JournalEntryItemBasic,A_OperationalAcctgDocItemCube,C_TRIALBALANCE,"
    "C_TRIALBALANCEQ0001,A_MaterialDocumentItem,A_MaterialDocumentHeader,"
    "A_BillingDocumentItem,A_SalesOrderItem"
)
REQUIRE_FILTER_ENTITIES: set[str] = {
    e.strip().lower()
    for e in os.environ.get("REQUIRE_FILTER_ENTITIES", _DEFAULT_FILTER_ENTITIES).split(",")
    if e.strip()
}
ANTI_SCRAPING_MCP_SOFT_ERROR = os.environ.get("ANTI_SCRAPING_MCP_SOFT_ERROR", "true").strip().lower() != "false"
TOKEN_EXCHANGE_TIMEOUT_S = float(os.environ.get("TOKEN_EXCHANGE_TIMEOUT_S", "15.0"))
TOKEN_EXCHANGE_CACHE_TTL_S = max(0, int(os.environ.get("TOKEN_EXCHANGE_CACHE_TTL_S", "120")))
_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")

_USER_RATE_BUCKETS: dict[str, deque[float]] = {}
_CIRCUIT_STATE: dict[str, dict[str, Any]] = {}
_TOKEN_EXCHANGE_CACHE: OrderedDict[str, tuple[str, float]] = OrderedDict()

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
BTP_METADATA_DESTINATION_NAME = os.environ.get("BTP_METADATA_DESTINATION_NAME", "").strip()
SAP_METADATA_DIR = os.environ.get("SAP_METADATA_DIR", "/app/metadata").strip()


def _parse_configured_service_paths() -> dict[str, str]:
    raw = os.environ.get("ODATA_SERVICES_MAP", "").strip()
    out: dict[str, str] = {}
    for item in raw.split(","):
        if "=" in item:
            slug, path = item.split("=", 1)
            clean_p = path.strip().strip("/")
            if slug.strip() and clean_p:
                out[clean_p] = slug.strip()
    return out


CONFIGURED_SERVICE_PATHS = _parse_configured_service_paths()


def redact(text: Any) -> str:
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


_HTML_STYLE_SCRIPT_RE = re.compile(r"(?is)<(style|script)\b[^>]*>.*?</\1>")
_HTML_TAG_RE = re.compile(r"(?s)<[^>]+>")


def _format_egress_error_preview(body: bytes, content_type: str, limit: int = 240) -> str:
    """Return a concise, redacted preview for HTTP >=400 or non-JSON SAP/APIM responses."""
    raw = body[:16384].decode("utf-8", errors="replace")
    if "html" in (content_type or "").lower() or raw.lstrip().lower().startswith(("<html", "<!doctype")):
        cleaned = _HTML_STYLE_SCRIPT_RE.sub(" ", raw)
        cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    else:
        cleaned = raw
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    return redact(collapsed[:limit])


def _extract_sap_error_message(body: bytes, content_type: str, limit: int = 260) -> str:
    """Extract a clean, redacted SAP OData v2/v4 error message for self-healing MCP error reporting."""
    raw = body[:16384].decode("utf-8", errors="replace").strip()
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            err = parsed.get("error") if isinstance(parsed, dict) else None
            if isinstance(err, dict):
                msg = err.get("message")
                if isinstance(msg, dict) and msg.get("value"):
                    return redact(str(msg["value"]).strip()[:limit])
                if isinstance(msg, str) and msg.strip():
                    return redact(msg.strip()[:limit])
        except Exception:
            pass
    m_xml = re.search(r"<(?:[a-zA-Z0-9_]+:)?message[^>]*>(.*?)</(?:[a-zA-Z0-9_]+:)?message>", raw, re.IGNORECASE | re.DOTALL)
    if m_xml and m_xml.group(1).strip():
        return redact(re.sub(r"\s+", " ", m_xml.group(1)).strip()[:limit])
    return _format_egress_error_preview(body, content_type, limit=limit)


# Short-lived loopback error cache (keyed by corr_id / service path segment / '__latest__')
# Allows proxy_mcp (port 8080) to recover SAP's exact redacted HTTP 400/404/401/403 message
# when upstream odata_mcp_go v1.6.0 drops the JSON-RPC frame on MarshalJSON.
_RECENT_SAP_EGRESS_ERRORS: dict[str, tuple[float, int, str, str]] = {}
_RECENT_EGRESS_ERR_TTL_S = 20.0


def _record_sap_egress_error(corr_id: str, clean_path: str, status: int, message: str) -> None:
    now = time.monotonic()
    stale = [k for k, v in _RECENT_SAP_EGRESS_ERRORS.items() if now - v[0] > _RECENT_EGRESS_ERR_TTL_S]
    for k in stale:
        _RECENT_SAP_EGRESS_ERRORS.pop(k, None)
    entry = (now, int(status), redact(message[:260]), clean_path[:160])
    if corr_id:
        _RECENT_SAP_EGRESS_ERRORS[f"corr:{corr_id}"] = entry
    for seg in clean_path.lower().split("/"):
        if seg and (seg.startswith(("api_", "c_", "z")) or seg.endswith(("_srv", "_cds"))):
            _RECENT_SAP_EGRESS_ERRORS[f"svc:{seg}"] = entry
    _RECENT_SAP_EGRESS_ERRORS["__latest__"] = entry


async def _fetch_last_sap_egress_error(corr_id: str, slug: str) -> tuple[int, str]:
    """Query loopback sap_egress_app for the exact redacted SAP HTTP status & OData error message."""
    if not SAP_EGRESS_INTERNAL_BASE:
        return 0, ""
    try:
        client = _get_pooled_client("upstream_mcp")
        resp = await client.get(
            f"{SAP_EGRESS_INTERNAL_BASE}/_internal_last_error",
            params={"corr_id": corr_id or "", "slug": slug or ""},
            timeout=1.5,
        )
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict) and data.get("status"):
                return int(data["status"]), str(data.get("message") or "")
    except Exception:
        pass
    return 0, ""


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


# Loop-scoped pooled httpx clients & ephemeral in-memory caches (never written to disk/logs)
_CLIENT_POOL: dict[tuple[int, str], httpx.AsyncClient] = {}
_BTP_SVC_LOCKS: dict[int, asyncio.Lock] = {}
_BTP_SVC_TOKEN_CACHE: dict[tuple[str, str], tuple[str, float]] = {}
_BTP_USER_DEST_CACHE: OrderedDict[str, tuple[str, dict[str, str], float]] = OrderedDict()
_GCP_METADATA_TOKEN_CACHE: tuple[str, float] = ("", 0.0)


def reset_runtime_caches() -> None:
    """Clear ephemeral in-memory auth caches (used by tests and clean restarts)."""
    global _GCP_METADATA_TOKEN_CACHE
    _BTP_SVC_TOKEN_CACHE.clear()
    _BTP_USER_DEST_CACHE.clear()
    _RECENT_SAP_EGRESS_ERRORS.clear()
    _GCP_METADATA_TOKEN_CACHE = ("", 0.0)


def _current_loop_id() -> int:
    return id(asyncio.get_running_loop())


def _get_btp_svc_lock() -> asyncio.Lock:
    lid = _current_loop_id()
    lock = _BTP_SVC_LOCKS.get(lid)
    if lock is None:
        lock = asyncio.Lock()
        _BTP_SVC_LOCKS[lid] = lock
    return lock


def _get_pooled_client(kind: str) -> httpx.AsyncClient:
    """Return a persistent loop-scoped httpx.AsyncClient with connection keep-alive pooling."""
    key = (_current_loop_id(), kind)
    client = _CLIENT_POOL.get(key)
    if client is not None and not client.is_closed:
        return client
    limits = httpx.Limits(max_connections=64, max_keepalive_connections=24, keepalive_expiry=45.0)
    if kind == "upstream_mcp":
        client = httpx.AsyncClient(follow_redirects=False, timeout=MCP_UPSTREAM_TIMEOUT_S, limits=limits)
    elif kind == "external":
        client = httpx.AsyncClient(follow_redirects=False, timeout=BTP_DEST_TIMEOUT_S, limits=limits)
    elif kind == "sap_egress":
        ssl_ctx = _build_pinned_sap_ssl_context()
        timeout_cfg = httpx.Timeout(connect=SAP_CONNECT_TIMEOUT_S, read=SAP_READ_TIMEOUT_S, write=15.0, pool=10.0)
        client = httpx.AsyncClient(verify=ssl_ctx, follow_redirects=False, timeout=timeout_cfg, limits=limits)
    else:
        raise ValueError(f"Unknown HTTP client pool kind: {kind}")
    _CLIENT_POOL[key] = client
    return client


async def _close_pooled_clients() -> None:
    lid = _current_loop_id()
    stale = [k for k in list(_CLIENT_POOL.keys()) if k[0] == lid]
    for k in stale:
        client = _CLIENT_POOL.pop(k, None)
        if client is not None and not client.is_closed:
            await client.aclose()
    _BTP_SVC_LOCKS.pop(lid, None)


async def _get_btp_service_token(
    client: httpx.AsyncClient, dest_token_url: str, dest_client_id: str, dest_client_secret: str
) -> str:
    """Fetch and cache the BTP Destination Service XSUAA client_credentials token in ephemeral memory."""
    cache_key = (dest_token_url, dest_client_id)
    now = time.monotonic()
    cached = _BTP_SVC_TOKEN_CACHE.get(cache_key)
    if cached and cached[1] > now:
        return cached[0]

    async with _get_btp_svc_lock():
        now = time.monotonic()
        cached = _BTP_SVC_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > now:
            return cached[0]

        tok_resp = await client.post(
            dest_token_url,
            auth=httpx.BasicAuth(dest_client_id, dest_client_secret),
            data={"grant_type": "client_credentials"},
            timeout=BTP_DEST_TIMEOUT_S,
        )
        tok_resp.raise_for_status()
        payload = tok_resp.json()
        access_token = str(payload["access_token"]).strip()
        expires_in = int(payload.get("expires_in") or 3600)
        ttl = max(30, expires_in - 60)
        _BTP_SVC_TOKEN_CACHE[cache_key] = (access_token, time.monotonic() + ttl)
        return access_token


def _resolve_trace_context(headers: Any) -> tuple[str, str, str]:
    """Return (traceparent, trace_id, correlation_id) honoring inbound W3C TraceContext or minting fresh IDs."""
    raw_tp = str(headers.get("traceparent") or "").strip().lower()
    m = _TRACEPARENT_RE.match(raw_tp)
    if m and m.group(1) != "0" * 32:
        traceparent = raw_tp
        trace_id = m.group(1)
    else:
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)
        traceparent = f"00-{trace_id}-{span_id}-01"
    raw_corr = str(headers.get("x-correlation-id") or "").strip()
    corr_id = re.sub(r"[^A-Za-z0-9._:-]", "", raw_corr)[:64] or f"sap-{trace_id[:16]}"
    return traceparent, trace_id, corr_id


def check_user_rate_limit(caller_ref: str) -> tuple[bool, int]:
    """Per-user sliding 60-second rate limiter (SAP Ref Arch 137800). Returns (allowed, retry_after_s)."""
    if RATE_LIMIT_PER_USER_PER_MIN <= 0:
        return True, 0
    now = time.monotonic()
    cutoff = now - 60.0
    bucket = _USER_RATE_BUCKETS.get(caller_ref)
    if bucket is None:
        if len(_USER_RATE_BUCKETS) > 2000:
            # Prune idle buckets to keep memory strictly bounded
            stale = [k for k, dq in _USER_RATE_BUCKETS.items() if not dq or dq[-1] < cutoff]
            for k in stale:
                _USER_RATE_BUCKETS.pop(k, None)
        bucket = deque()
        _USER_RATE_BUCKETS[caller_ref] = bucket
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_PER_USER_PER_MIN:
        retry_after = max(1, int(60.0 - (now - bucket[0])) + 1)
        return False, retry_after
    bucket.append(now)
    return True, 0


def check_circuit_breaker(slug: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_s) for per-service automatic circuit breaker."""
    if CIRCUIT_BREAKER_FAIL_THRESHOLD <= 0:
        return True, 0
    entry = _CIRCUIT_STATE.get(slug)
    if not entry:
        return True, 0
    open_until = float(entry.get("open_until", 0.0))
    now = time.monotonic()
    if open_until > now:
        return False, max(1, int(open_until - now) + 1)
    return True, 0


def record_circuit_result(slug: str, *, failed: bool) -> None:
    if CIRCUIT_BREAKER_FAIL_THRESHOLD <= 0:
        return
    if not failed:
        _CIRCUIT_STATE.pop(slug, None)
        return
    entry = _CIRCUIT_STATE.setdefault(slug, {"failures": 0, "open_until": 0.0})
    entry["failures"] = int(entry.get("failures", 0)) + 1
    if entry["failures"] >= CIRCUIT_BREAKER_FAIL_THRESHOLD:
        entry["open_until"] = time.monotonic() + CIRCUIT_BREAKER_OPEN_S
        entry["failures"] = 0


def check_anti_scraping_mcp(tool_name: str, tool_args: Any) -> str | None:
    """Block unfiltered scans or excessive $top on protected high-volume SAP entities (SAP API Policy Sec. 2.2.2b)."""
    if not isinstance(tool_args, dict):
        return None
    action = str(tool_args.get("action") or "").strip().lower()
    t_lower = (tool_name or "").strip().lower()
    if action:
        # Never block universal metadata/discovery actions (info, help, describe, schema, metadata)
        if action not in ("read", "list", "query", "search", "filter", "get"):
            return None
    elif not any(k in t_lower for k in ("read", "list", "query", "search", "odata", "get")):
        return None

    # Recursively walk nested dicts AND JSON-encoded string dicts (e.g. Vertex/Gemini stringified `params`)
    def _walk_dicts(obj: Any, depth: int = 0) -> list[dict[str, Any]]:
        if depth > 4:
            return []
        if isinstance(obj, str):
            s = obj.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, dict):
                        return _walk_dicts(parsed, depth + 1)
                except Exception:
                    return []
            return []
        if not isinstance(obj, dict):
            return []
        found = [obj]
        for v in obj.values():
            if isinstance(v, (dict, str)):
                found.extend(_walk_dicts(v, depth + 1))
        return found

    containers = _walk_dicts(tool_args)

    # Enforce hard $top ceiling across top-level & nested containers
    for box in containers:
        for top_key in ("$top", "top", "limit", "max_items"):
            raw_top = box.get(top_key)
            if raw_top is not None and str(raw_top).strip() != "":
                try:
                    if int(raw_top) > MAX_ODATA_TOP:
                        return f"Requested {top_key}={raw_top} exceeds MAX_ODATA_TOP={MAX_ODATA_TOP} anti-scraping ceiling."
                except (TypeError, ValueError):
                    pass

    if not REQUIRE_FILTER_ENTITIES:
        return None

    # Detect target entity in universal tool args or explicit tool name
    target_candidates = [
        str(tool_args.get("target") or ""),
        str(tool_args.get("entity") or ""),
        str(tool_args.get("entity_set") or ""),
        str(tool_args.get("path") or ""),
        tool_name or "",
    ]
    joined_targets = " ".join(target_candidates).lower()
    matched_entity = ""
    for cand in target_candidates:
        cand_l = cand.lower()
        for ent in REQUIRE_FILTER_ENTITIES:
            if ent in cand_l:
                matched_entity = ent
                break
        if matched_entity:
            break
    if not matched_entity:
        return None

    # Single-entity key lookups and parameterized CDS key predicates (e.g. P_FromPostingDate) are allowed;
    # parameterized CDS collection navigation (/Results) still requires $filter
    has_key = any(
        box.get(k) for box in containers for k in ("key", "keys", "id")
    ) or any(
        str(k).lower().startswith("p_") and str(v or "").strip()
        for box in containers
        for k, v in box.items()
    )
    if has_key and "/results" not in joined_targets:
        return None

    filter_val = ""
    for box in containers:
        for fk in ("$filter", "filter", "where", "search"):
            if str(box.get(fk) or "").strip():
                filter_val = str(box.get(fk)).strip()
                break
        if filter_val:
            break

    if not filter_val:
        raw_p = tool_args.get("params")
        p_info = (
            sorted(raw_p.keys())
            if isinstance(raw_p, dict)
            else f"type={type(raw_p).__name__},len={len(str(raw_p or ''))}"
        )
        sys.stderr.write(
            f"[anti-scrape] blocked tool={tool_name} action={action} target={target_candidates[0]!r} "
            f"keys={sorted(tool_args.keys())} params={p_info}\n"
        )
        sys.stderr.flush()
        return (
            f"Query validation error (NOT an SAP PFCG/OAuth failure): unfiltered query on high-volume SAP entity "
            f"'{matched_entity}' was blocked by the SAP API Policy anti-scraping guard. "
            "Retry the tool call with an explicit OData filter (e.g., CompanyCode eq '1710' and Ledger eq '0L') "
            f"and top <= {MAX_ODATA_TOP}."
        )
    return None


def check_anti_scraping_egress(clean_path: str, q_items: list[tuple[str, str]]) -> str | None:
    """Defense-in-depth egress anti-scraping check on raw SAP OData GET URLs."""
    q_map = {k.lower(): v for k, v in q_items}
    raw_top = q_map.get("$top", "").strip()
    if raw_top:
        try:
            if int(raw_top) > MAX_ODATA_TOP:
                return f"OData $top={raw_top} exceeds MAX_ODATA_TOP={MAX_ODATA_TOP} anti-scraping ceiling."
        except ValueError:
            pass

    if not REQUIRE_FILTER_ENTITIES:
        return None

    segments = [seg for seg in clean_path.split("/") if seg]
    if not segments:
        return None
    tail = segments[-1].lower()
    if tail in ("$metadata", "$count", "$batch"):
        return None

    # Handle both direct collection (/A_JournalEntryItemBasic) and parameterized CDS (/C_TRIALBALANCE(...)/Results)
    check_seg = segments[-2].lower() if (tail == "results" and len(segments) >= 2) else tail
    base_entity = check_seg.split("(", 1)[0]
    if base_entity not in REQUIRE_FILTER_ENTITIES:
        return None

    # Single-key direct entity read without /Results (e.g. A_SalesOrder('100001')) is permitted
    if "(" in tail and tail != "results":
        return None

    if not q_map.get("$filter", "").strip():
        return (
            f"Unfiltered OData GET on high-volume SAP entity '{base_entity}' blocked by anti-scraping guard. "
            "Include an explicit $filter parameter."
        )
    return None


async def _exchange_rfc8693_token(incoming_auth_hdr: str) -> tuple[str, dict[str, str]]:
    """
    RFC 8693 OAuth 2.0 Token Exchange (SAP Ref Arch 137800 Agent Identity pattern without BTP IS).
    Exchanges incoming user Bearer token against SAP Cloud Identity Services (IAS) or enterprise STS
    using the registered agent client credentials, returning a narrowly scoped downstream SAP token
    carrying both calling-agent identity and user context. Held strictly in ephemeral memory.
    """
    subject_token = incoming_auth_hdr.split(" ", 1)[1].strip()
    te_url = os.environ.get("TOKEN_EXCHANGE_URL", "").strip()
    te_client_id = os.environ.get("TOKEN_EXCHANGE_CLIENT_ID", "").strip()
    te_client_secret = os.environ.get("TOKEN_EXCHANGE_CLIENT_SECRET", "").strip()
    if not (te_url and te_client_id and te_client_secret):
        raise RuntimeError(
            "AUTH_MODE=token_exchange requires TOKEN_EXCHANGE_URL, TOKEN_EXCHANGE_CLIENT_ID, "
            "and TOKEN_EXCHANGE_CLIENT_SECRET (via Secret Manager)."
        )

    cache_key = hashlib.sha256(f"{te_client_id}:{subject_token}".encode("utf-8")).hexdigest()
    now = time.monotonic()
    if TOKEN_EXCHANGE_CACHE_TTL_S > 0:
        hit = _TOKEN_EXCHANGE_CACHE.get(cache_key)
        if hit:
            if hit[1] > now:
                _TOKEN_EXCHANGE_CACHE.move_to_end(cache_key)
                return hit[0], {}
            _TOKEN_EXCHANGE_CACHE.pop(cache_key, None)

    form_data: dict[str, str] = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject_token,
        "subject_token_type": os.environ.get(
            "TOKEN_EXCHANGE_SUBJECT_TYPE",
            "urn:ietf:params:oauth:token-type:access_token",
        ).strip(),
        "requested_token_type": os.environ.get(
            "TOKEN_EXCHANGE_REQUESTED_TYPE",
            "urn:ietf:params:oauth:token-type:access_token",
        ).strip(),
    }
    if os.environ.get("TOKEN_EXCHANGE_RESOURCE", "").strip():
        form_data["resource"] = os.environ["TOKEN_EXCHANGE_RESOURCE"].strip()
    if os.environ.get("TOKEN_EXCHANGE_AUDIENCE", "").strip():
        form_data["audience"] = os.environ["TOKEN_EXCHANGE_AUDIENCE"].strip()
    if os.environ.get("TOKEN_EXCHANGE_SCOPE", "").strip():
        form_data["scope"] = os.environ["TOKEN_EXCHANGE_SCOPE"].strip()

    client = _get_pooled_client("external")
    resp = await client.post(
        te_url,
        data=form_data,
        auth=(te_client_id, te_client_secret),
        headers={"Accept": "application/json"},
        timeout=TOKEN_EXCHANGE_TIMEOUT_S,
    )
    resp.raise_for_status()
    payload = resp.json()
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("RFC 8693 token exchange response missing access_token.")
    tok_type = str(payload.get("token_type") or "Bearer").strip()
    resolved = f"{tok_type} {access_token}"

    if TOKEN_EXCHANGE_CACHE_TTL_S > 0:
        ttl = TOKEN_EXCHANGE_CACHE_TTL_S
        if payload.get("expires_in") is not None:
            try:
                ttl = min(ttl, max(5, int(payload["expires_in"]) - 30))
            except (TypeError, ValueError):
                pass
        _TOKEN_EXCHANGE_CACHE[cache_key] = (resolved, time.monotonic() + ttl)
        _TOKEN_EXCHANGE_CACHE.move_to_end(cache_key)
        while len(_TOKEN_EXCHANGE_CACHE) > BTP_USER_CACHE_MAX:
            _TOKEN_EXCHANGE_CACHE.popitem(last=False)

    return resolved, {}


async def _resolve_sap_auth_header(incoming_auth_hdr: str) -> tuple[str, dict[str, str]]:
    """
    Resolve outbound SAP Authorization header:
    - AUTH_MODE=nobtp: Pass incoming SAP SOAUTH2 Bearer header directly.
    - AUTH_MODE=token_exchange: Perform RFC 8693 OAuth 2.0 Token Exchange against SAP IAS / STS
      so SAP receives an agent-attributed, tool-scoped user token (Ref Arch 137800, no BTP IS).
    - AUTH_MODE=basic_sbx (SBX/PoC only): Attach Secret-Manager-backed SAP Basic Auth strictly
      in ephemeral memory (zero disk/log storage; still enforces Cloud Run IAM + autonomy gates).
    - AUTH_MODE=btp_pp: Exchange incoming user XSUAA Bearer JWT against SAP BTP Destination
      Service (OAuth2SAMLBearerAssertion) strictly in ephemeral memory with short-TTL per-user
      LRU caching and pooled HTTPS keep-alive connections (zero disk/log storage).
    """
    if AUTH_MODE == "basic_sbx":
        sbx_user = (os.environ.get("SAP_BASIC_USER") or os.environ.get("SAP_METADATA_USER") or "").strip()
        sbx_pass = (os.environ.get("SAP_BASIC_PASSWORD") or os.environ.get("SAP_METADATA_PASSWORD") or "").strip()
        if not sbx_user or not sbx_pass:
            raise RuntimeError("AUTH_MODE=basic_sbx requires SAP_BASIC_USER and SAP_BASIC_PASSWORD (via Secret Manager).")
        b64 = base64.b64encode(f"{sbx_user}:{sbx_pass}".encode("utf-8")).decode("ascii")
        return f"Basic {b64}", {}

    if AUTH_MODE == "token_exchange":
        return await _exchange_rfc8693_token(incoming_auth_hdr)

    if AUTH_MODE != "btp_pp":
        return incoming_auth_hdr, {}

    user_jwt = incoming_auth_hdr.split(" ", 1)[1].strip()
    dest_token_url = os.environ["BTP_DEST_TOKEN_URL"]
    dest_api_url = os.environ["BTP_DEST_API_URL"].rstrip("/")
    dest_name = os.environ["BTP_DESTINATION_NAME"]
    dest_client_id = os.environ["BTP_DEST_CLIENT_ID"]
    dest_client_secret = os.environ["BTP_DEST_CLIENT_SECRET"]

    user_cache_key = hashlib.sha256(f"{dest_name}:{user_jwt}".encode("utf-8")).hexdigest()
    now = time.monotonic()
    if BTP_USER_CACHE_TTL_S > 0:
        hit = _BTP_USER_DEST_CACHE.get(user_cache_key)
        if hit:
            if hit[2] > now:
                _BTP_USER_DEST_CACHE.move_to_end(user_cache_key)
                return hit[0], dict(hit[1])
            _BTP_USER_DEST_CACHE.pop(user_cache_key, None)

    client = _get_pooled_client("external")
    dest_svc_token = await _get_btp_service_token(client, dest_token_url, dest_client_id, dest_client_secret)
    dest_resp = await client.get(
        f"{dest_api_url}/destination-configuration/v1/destinations/{dest_name}",
        headers={
            "Authorization": f"Bearer {dest_svc_token}",
            "X-user-token": user_jwt,
        },
        timeout=BTP_DEST_TIMEOUT_S,
    )
    dest_resp.raise_for_status()
    dest_payload = dest_resp.json()

    auth_tokens = dest_payload.get("authTokens") or []
    if not auth_tokens:
        raise RuntimeError("BTP Destination Service returned no authTokens.")
    tok0 = auth_tokens[0]
    if tok0.get("error"):
        raise RuntimeError(f"BTP Destination token exchange error: {redact(tok0.get('error'))}")
    hdr_obj = tok0.get("http_header") or {}
    if not hdr_obj.get("value"):
        tok_type = str(tok0.get("type") or "Bearer").strip()
        tok_val = str(tok0.get("value") or "").strip()
        if not tok_val:
            raise RuntimeError("BTP Destination Service returned empty authTokens value.")
        resolved_auth = f"{tok_type} {tok_val}"
    else:
        resolved_auth = str(hdr_obj["value"])

    extra: dict[str, str] = {}
    dest_cfg = dest_payload.get("destinationConfiguration") or {}
    if dest_cfg.get("CloudConnectorLocationId"):
        extra["SAP-Connectivity-SCC-Location_ID"] = str(dest_cfg["CloudConnectorLocationId"])
    for prop_k, prop_v in dest_cfg.items():
        if isinstance(prop_k, str) and prop_k.startswith("URL.headers.") and prop_v is not None:
            hdr_name = prop_k[len("URL.headers."):].strip()
            if hdr_name and hdr_name.lower() != "authorization":
                extra[hdr_name] = str(prop_v)

    if BTP_USER_CACHE_TTL_S > 0:
        tok_exp_raw = tok0.get("expires_in")
        ttl = BTP_USER_CACHE_TTL_S
        if tok_exp_raw is not None:
            try:
                ttl = min(ttl, max(5, int(tok_exp_raw) - 30))
            except (TypeError, ValueError):
                pass
        _BTP_USER_DEST_CACHE[user_cache_key] = (resolved_auth, dict(extra), time.monotonic() + ttl)
        _BTP_USER_DEST_CACHE.move_to_end(user_cache_key)
        while len(_BTP_USER_DEST_CACHE) > BTP_USER_CACHE_MAX:
            _BTP_USER_DEST_CACHE.popitem(last=False)

    return resolved_auth, extra


async def _resolve_btp_metadata_auth_header() -> tuple[str, dict[str, str]] | None:
    """Optional technical BTP Destination auth for startup $metadata warmup (no user JWT)."""
    if not BTP_METADATA_DESTINATION_NAME:
        return None
    dest_token_url = os.environ.get("BTP_DEST_TOKEN_URL", "").strip()
    dest_api_url = os.environ.get("BTP_DEST_API_URL", "").strip().rstrip("/")
    dest_client_id = os.environ.get("BTP_DEST_CLIENT_ID", "").strip()
    dest_client_secret = os.environ.get("BTP_DEST_CLIENT_SECRET", "").strip()
    if not (dest_token_url and dest_api_url and dest_client_id and dest_client_secret):
        return None

    client = _get_pooled_client("external")
    dest_svc_token = await _get_btp_service_token(client, dest_token_url, dest_client_id, dest_client_secret)
    dest_resp = await client.get(
        f"{dest_api_url}/destination-configuration/v1/destinations/{BTP_METADATA_DESTINATION_NAME}",
        headers={"Authorization": f"Bearer {dest_svc_token}"},
        timeout=BTP_DEST_TIMEOUT_S,
    )
    dest_resp.raise_for_status()
    dest_payload = dest_resp.json()

    auth_tokens = dest_payload.get("authTokens") or []
    if not auth_tokens:
        return None
    tok0 = auth_tokens[0]
    hdr_obj = tok0.get("http_header") or {}
    val = str(hdr_obj.get("value") or "").strip()
    if not val and tok0.get("value"):
        val = f"{str(tok0.get('type') or 'Bearer').strip()} {str(tok0['value']).strip()}"
    if not val:
        return None
    return val, {}


def _load_bundled_metadata_xml(clean_path: str) -> bytes | None:
    """Optionally load pre-exported static OData $metadata XML (schema-only, 0 business data)."""
    if not clean_path.endswith("/$metadata") or not SAP_METADATA_DIR:
        return None
    svc_root = clean_path[: -len("/$metadata")].strip("/")
    slug = CONFIGURED_SERVICE_PATHS.get(svc_root)
    candidates = []
    if slug:
        candidates.append(os.path.join(SAP_METADATA_DIR, f"{slug}.xml"))
    last_seg = svc_root.rsplit("/", 1)[-1]
    if last_seg:
        candidates.append(os.path.join(SAP_METADATA_DIR, f"{last_seg}.xml"))
    for fp in candidates:
        if os.path.isfile(fp):
            with open(fp, "rb") as fh:
                return fh.read()
    return None


def _extract_stable_jwt_identity(auth_hdr: str) -> str | None:
    """Extract a stable principal claim from a Bearer JWT payload without logging PII/tokens."""
    raw = (auth_hdr or "").strip()
    token = raw.split(" ", 1)[1].strip() if raw.lower().startswith("bearer ") else raw
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        padded = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(claims, dict):
            return None
    except Exception:
        return None
    iss = str(claims.get("iss") or "").strip()
    for key in ("sub", "user_name", "preferred_username", "email", "user_id", "upn", "cid"):
        val = str(claims.get(key) or "").strip()
        if val:
            return f"{iss}|{val}" if iss else val
    return None


def _hash_caller(auth_hdr: str) -> str:
    """Hash stable JWT identity claim (survives hourly OAuth refresh) or opaque token fallback."""
    default_salt = os.environ.get("K_SERVICE", "sap-byomcp-salt")
    salt = os.environ.get("AUDIT_HASH_SALT", default_salt)
    stable_id = _extract_stable_jwt_identity(auth_hdr)
    subject = f"jwt:{stable_id}" if stable_id else f"opaque:{auth_hdr}"
    return "principal_" + hashlib.sha256(f"{salt}:{subject}".encode("utf-8")).hexdigest()[:12]


def _hmac_key() -> bytes:
    configured = os.environ.get("HITL_SIGNING_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    if AUTONOMY_MODE == "read_only" or ALLOW_EPHEMERAL_HITL_KEY:
        return _EPHEMERAL_HITL_KEY.encode("utf-8")
    raise RuntimeError(
        "HITL_SIGNING_SECRET (via Google Secret Manager) is required when AUTONOMY_MODE != read_only "
        "for multi-instance Cloud Run safety (set ALLOW_EPHEMERAL_HITL_KEY=true for local tests only)."
    )


def _payload_digest(rpc_body: dict[str, Any]) -> str:
    params = rpc_body.get("params") or {}
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def issue_preflight_token(caller_ref: str, slug: str, rpc_body: dict[str, Any], now: int | None = None) -> str:
    ts = int(now if now is not None else time.time())
    digest = _payload_digest(rpc_body)
    msg = f"{caller_ref}:{slug}:{digest}:{ts}".encode("utf-8")
    sig = hmac.new(_hmac_key(), msg, hashlib.sha256).hexdigest()[:24]
    return f"{ts}.{sig}"


def verify_preflight_token(token: str, caller_ref: str, slug: str, rpc_body: dict[str, Any]) -> bool:
    if not token or "." not in token:
        return False
    ts_str, provided_sig = token.split(".", 1)
    if not ts_str.isdigit():
        return False
    ts = int(ts_str)
    if abs(int(time.time()) - ts) > HITL_TTL_SECONDS:
        return False
    expected = issue_preflight_token(caller_ref, slug, rpc_body, now=ts).split(".", 1)[1]
    return hmac.compare_digest(expected, provided_sig)


def scan_prompt_injection(obj: Any) -> str | None:
    """Recursively inspect untrusted mutating arguments for prompt-injection or bank-hijack patterns."""
    if isinstance(obj, str):
        for pat in _INJECTION_PATTERNS:
            if pat.search(obj):
                return pat.pattern
    elif isinstance(obj, dict):
        for v in obj.values():
            hit = scan_prompt_injection(v)
            if hit:
                return hit
    elif isinstance(obj, list):
        for item in obj:
            hit = scan_prompt_injection(item)
            if hit:
                return hit
    return None


async def _get_gcp_metadata_access_token(client: httpx.AsyncClient) -> str:
    """Obtain an OAuth access token for Cloud Run's Service Account (cached until expiry - 60s)."""
    global _GCP_METADATA_TOKEN_CACHE
    override = os.environ.get("MODEL_ARMOR_ACCESS_TOKEN", "").strip()
    if override:
        return override
    now = time.monotonic()
    if _GCP_METADATA_TOKEN_CACHE[0] and _GCP_METADATA_TOKEN_CACHE[1] > now:
        return _GCP_METADATA_TOKEN_CACHE[0]
    resp = await client.get(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"},
        timeout=min(MODEL_ARMOR_TIMEOUT_S, 3.0),
    )
    resp.raise_for_status()
    data = resp.json()
    tok = str(data["access_token"]).strip()
    expires_in = int(data.get("expires_in") or 1800)
    _GCP_METADATA_TOKEN_CACHE = (tok, time.monotonic() + max(30, expires_in - 60))
    return tok


async def screen_with_model_armor(payload_obj: Any) -> tuple[bool, str]:
    """Optional Layer-2 Google Cloud Model Armor prompt-injection / PII / jailbreak screening."""
    tpl = MODEL_ARMOR_TEMPLATE
    if not tpl:
        return True, "SKIPPED"
    m = _MODEL_ARMOR_TEMPLATE_RE.match(tpl)
    if not m:
        logging.getLogger("uvicorn.error").warning("Invalid MODEL_ARMOR_TEMPLATE format: %s", redact(tpl))
        return (False, "INVALID_TEMPLATE_FAIL_CLOSED") if MODEL_ARMOR_FAIL_CLOSED else (True, "INVALID_TEMPLATE_SKIPPED")

    location = m.group(1)
    text = json.dumps(payload_obj, default=str) if not isinstance(payload_obj, str) else payload_obj
    if not text or not text.strip():
        return True, "EMPTY_PAYLOAD"
    endpoint = f"https://modelarmor.{location}.rep.googleapis.com/v1/{tpl}:sanitizeUserPrompt"

    try:
        client = _get_pooled_client("external")
        access_token = await _get_gcp_metadata_access_token(client)
        resp = await client.post(
            endpoint,
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            json={"userPromptData": {"text": text[:16384]}},
            timeout=MODEL_ARMOR_TIMEOUT_S,
        )
        resp.raise_for_status()
        body = resp.json()
        match_state = str((body.get("sanitizationResult") or {}).get("filterMatchState") or "").upper()
        if match_state == "MATCH_FOUND":
            return False, "MATCH_FOUND"
        return True, match_state or "NO_MATCH_FOUND"
    except Exception as exc:
        logging.getLogger("uvicorn.error").warning("Model Armor screening error: %s", redact(f"{type(exc).__name__}: {exc}"))
        if MODEL_ARMOR_FAIL_CLOSED:
            return False, "ERROR_FAIL_CLOSED"
        return True, "ERROR_FAIL_OPEN"


def extract_monetary_amount(obj: Any) -> float | None:
    """Extract the highest monetary amount from SAP OData payload fields for threshold checks."""
    found: list[float] = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in _AMOUNT_FIELD_KEYS:
                    try:
                        found.append(abs(float(v)))
                    except (TypeError, ValueError):
                        pass
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(obj)
    return max(found) if found else None


def _classify_mcp_call(service_slug: str, rpc_body: dict[str, Any]) -> tuple[str, str, str, str, bool]:
    """Return (mcp_method, tool_name, crud_verb, digital_access_category, is_mutating)."""
    mcp_method = str(rpc_body.get("method") or "unknown")
    if mcp_method != "tools/call":
        return mcp_method, "", "control", "MCP_CONTROL_PLANE", False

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
        return mcp_method, tool_name, "simulate", "FREE_SIMULATION", False

    if action in ("create", "post") or t_lower.startswith("create_"):
        return mcp_method, tool_name, "create", "BILLABLE_DOCUMENT_CREATE", True
    if action == "delete" or t_lower.startswith("delete_"):
        return mcp_method, tool_name, "delete", "FREE_MODIFICATION", True
    if action in ("update", "patch", "put") or t_lower.startswith("update_"):
        return mcp_method, tool_name, "update", "FREE_MODIFICATION", True
    if action == "call" or t_lower.startswith("call_"):
        return mcp_method, tool_name, "call", "FREE_MODIFICATION", True

    return mcp_method, tool_name, "read", "FREE_READ", False


def _verb_permitted_for_service(slug: str, verb: str) -> bool:
    if verb in ("control", "read", "simulate"):
        return True
    if SERVICE_PERMISSIONS:
        allowed = SERVICE_PERMISSIONS.get(slug, {"read"})
        return verb in allowed
    # Default safe matrix when SERVICE_PERMISSIONS_MAP is omitted: DELETE stays disabled unless opted in
    return verb in ("create", "update", "call")


def _extract_prompt_triage_context(headers: Any) -> dict[str, str]:
    """Extract Zero-PII ADK prompt-turn correlation headers (+ scrubbed preview only if explicitly enabled)."""
    def _clean_id(val: str) -> str:
        s = _TRIAGE_ID_RE.sub("_", (val or "").strip())
        return s[:96]

    ctx = {
        "session_id": _clean_id(headers.get("x-agent-session-id") or ""),
        "invocation_id": _clean_id(headers.get("x-agent-invocation-id") or ""),
        "prompt_hash": _clean_id(headers.get("x-prompt-hash") or ""),
        "prompt_preview": "",
    }
    if ALLOW_PROMPT_PREVIEW_LOGGING:
        raw_prev = (headers.get("x-prompt-preview") or "").strip()
        if raw_prev:
            scrubbed = redact(re.sub(r"[\r\n\t]+", " ", raw_prev))
            for pat, repl in _PROMPT_EXTRA_PII_PATTERNS:
                scrubbed = pat.sub(repl, scrubbed)
            scrubbed = re.sub(r"\s{2,}", " ", scrubbed).strip()
            ctx["prompt_preview"] = (scrubbed[:157].rstrip() + "...") if len(scrubbed) > 160 else scrubbed
    return ctx


def _summarize_odata_target(mcp_method: str, tool_name: str, tool_args: Any) -> str:
    """Build a concise, Zero-JWT-Leak summary of the OData entity/action/filter for fast triage."""
    if mcp_method != "tools/call":
        return mcp_method or ""
    if not isinstance(tool_args, dict):
        return tool_name or ""

    action = str(tool_args.get("action") or "").strip()
    target = str(
        tool_args.get("target")
        or tool_args.get("entity")
        or tool_args.get("entity_set")
        or tool_args.get("entitySet")
        or ""
    ).strip()

    # Inspect optional nested params/options/query dict or JSON string for $top/$filter hints
    nested: dict[str, Any] = {}
    for k in ("params", "options", "query", "parameters"):
        v = tool_args.get(k)
        if isinstance(v, str) and v.strip().startswith("{"):
            try:
                parsed = json.loads(v)
                if isinstance(parsed, dict):
                    nested.update(parsed)
            except Exception:
                pass
        elif isinstance(v, dict):
            nested.update(v)
    merged = {**nested, **tool_args}
    top_val = merged.get("top") or merged.get("$top")
    flt_val = merged.get("filter") or merged.get("$filter")

    parts: list[str] = []
    if action:
        parts.append(action)
    if target:
        parts.append(target)
    elif tool_name and not parts:
        parts.append(tool_name)

    hints: list[str] = []
    if top_val is not None and str(top_val).strip() != "":
        hints.append(f"$top={str(top_val).strip()[:16]}")
    if flt_val:
        f_str = re.sub(r"\s+", " ", str(flt_val)).strip()
        hints.append(f"$filter={f_str[:65]}{'...' if len(f_str) > 65 else ''}")
    summary = " ".join(parts)
    if hints:
        summary = f"{summary} ({', '.join(hints)})" if summary else f"({', '.join(hints)})"
    summary = redact(summary or tool_name or "")
    return (summary[:137].rstrip() + "...") if len(summary) > 140 else summary


def _clean_decision_detail(msg: str, max_chars: int = 200) -> str:
    cleaned = redact(re.sub(r"[\r\n\t]+", " ", (msg or "").strip()))
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    return (cleaned[: max_chars - 3].rstrip() + "...") if len(cleaned) > max_chars else cleaned


def _emit_structured_telemetry(event: dict[str, Any]) -> None:
    """Emit structured JSON to stdout for Cloud Logging -> BigQuery Sink ingestion (0 secrets)."""
    payload = {
        "severity": "WARNING" if event.get("status_code", 200) >= 400 else "INFO",
        "event_type": TELEMETRY_EVENT_TYPE,
        "autonomy_mode": AUTONOMY_MODE,
        **event,
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def _worker_health_url(mcp_url: str) -> str:
    parsed = urlparse(mcp_url)
    return urlunparse((parsed.scheme, parsed.netloc, "/health", "", "", ""))


async def _probe_single_health(client: httpx.AsyncClient, name: str, url: str) -> tuple[str, bool, str]:
    try:
        resp = await client.get(url, timeout=WORKER_HEALTH_TIMEOUT_S)
        ok = resp.status_code < 400
        return name, ok, f"http_{resp.status_code}"
    except Exception as exc:
        return name, False, type(exc).__name__


async def healthz(_req: Request) -> JSONResponse:
    base_payload: dict[str, Any] = {
        "status": "healthy",
        "auth_mode": AUTH_MODE,
        "autonomy_mode": AUTONOMY_MODE,
        "read_only_mode": READ_ONLY_MODE,
        "autonomous_max_amount": AUTONOMOUS_MAX_AMOUNT,
        "zero_jwt_leak": True,
        "model_armor_enabled": bool(MODEL_ARMOR_TEMPLATE),
        "prompt_preview_logging": ALLOW_PROMPT_PREVIEW_LOGGING,
        "mounted_services": sorted(UPSTREAM_ROUTES.keys()),
    }
    if SKIP_WORKER_HEALTH_PROBE:
        base_payload["worker_probes"] = "skipped"
        return JSONResponse(base_payload, status_code=200)

    client = _get_pooled_client("upstream_mcp")
    targets: list[tuple[str, str]] = [
        (slug, _worker_health_url(url)) for slug, url in sorted(UPSTREAM_ROUTES.items())
    ]
    if SAP_EGRESS_HEALTH_URL:
        targets.append(("_sap_egress", SAP_EGRESS_HEALTH_URL))

    results = await asyncio.gather(*(_probe_single_health(client, name, url) for name, url in targets))
    worker_status = {name: {"healthy": ok, "detail": detail} for name, ok, detail in results}
    all_healthy = all(ok for _, ok, _ in results)
    base_payload["workers"] = worker_status
    if not all_healthy:
        base_payload["status"] = "degraded"
        return JSONResponse(base_payload, status_code=503)
    return JSONResponse(base_payload, status_code=200)


async def proxy_mcp(request: Request) -> Response:
    slug = request.path_params.get("slug", "")
    upstream_url = UPSTREAM_ROUTES.get(slug)
    if not upstream_url:
        return JSONResponse({"error": f"Unknown MCP service route '/mcp/{slug}'"}, status_code=404)

    auth_hdr = (request.headers.get("authorization") or "").strip()
    if not auth_hdr.lower().startswith("bearer ") or len(auth_hdr) < 24:
        return JSONResponse({"error": "Valid OAuth 2.0 Authorization Bearer token required."}, status_code=401)

    caller_ref = _hash_caller(auth_hdr)
    traceparent, trace_id, corr_id = _resolve_trace_context(request.headers)
    raw_body = await request.body()
    try:
        rpc_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        rpc_json = {}

    mcp_method, tool_name, crud_verb, da_category, is_mutating = _classify_mcp_call(slug, rpc_json)
    policy_decision = "ALLOWED"
    decision_detail = ""
    tool_args = (rpc_json.get("params") or {}).get("arguments")
    prompt_ctx = _extract_prompt_triage_context(request.headers)
    odata_target = _summarize_odata_target(mcp_method, tool_name, tool_args)
    triage_base: dict[str, Any] = {
        "caller_hash": caller_ref,
        "trace_id": trace_id,
        "correlation_id": corr_id,
        "session_id": prompt_ctx["session_id"],
        "invocation_id": prompt_ctx["invocation_id"],
        "prompt_hash": prompt_ctx["prompt_hash"],
        "prompt_preview": prompt_ctx["prompt_preview"],
        "odata_target": odata_target,
        "service_slug": slug,
        "mcp_method": mcp_method,
        "tool_name": tool_name,
        "crud_verb": crud_verb,
    }

    # Gate 0A: Per-user sliding-window rate limiter (SAP Ref Arch 137800)
    if mcp_method == "tools/call":
        rl_ok, rl_retry = check_user_rate_limit(caller_ref)
        if not rl_ok:
            rl_msg = f"Per-user SAP MCP rate limit ({RATE_LIMIT_PER_USER_PER_MIN}/min) exceeded. Retry in {rl_retry}s."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_RATE_LIMIT",
                "billable_items": 0,
                "status_code": 429,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_RATE_LIMIT",
                "decision_detail": _clean_decision_detail(rl_msg),
            })
            return JSONResponse(
                {"error": rl_msg},
                status_code=429,
                headers={"Retry-After": str(rl_retry), "X-Correlation-ID": corr_id},
            )

        # Gate 0B: Automatic per-service circuit breaker protecting SAP ICM
        cb_ok, cb_retry = check_circuit_breaker(slug)
        if not cb_ok:
            cb_msg = f"Circuit breaker open for SAP service '/mcp/{slug}' due to upstream failures. Retry in {cb_retry}s."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_CIRCUIT_OPEN",
                "billable_items": 0,
                "status_code": 503,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_CIRCUIT_OPEN",
                "decision_detail": _clean_decision_detail(cb_msg),
            })
            return JSONResponse(
                {"error": cb_msg},
                status_code=503,
                headers={"Retry-After": str(cb_retry), "X-Correlation-ID": corr_id},
            )

        # Gate 0C: Anti-scraping hard $filter & $top guard (SAP API Policy Sec. 2.2.2b)
        if not is_mutating:
            scrape_err = check_anti_scraping_mcp(tool_name, tool_args)
            if scrape_err:
                _emit_structured_telemetry({
                    **triage_base,
                    "digital_access_category": "BLOCKED_READ",
                    "billable_items": 0,
                    "status_code": 403,
                    "latency_ms": 0.1,
                    "response_bytes": 0,
                    "estimated_llm_tokens": 0,
                    "policy_decision": "BLOCKED_UNFILTERED_SCAN",
                    "decision_detail": _clean_decision_detail(scrape_err),
                })
                if ANTI_SCRAPING_MCP_SOFT_ERROR and rpc_json.get("jsonrpc") == "2.0" and rpc_json.get("id") is not None:
                    return JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_json["id"],
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": scrape_err}],
                            },
                        },
                        status_code=200,
                        headers={
                            "X-Correlation-ID": corr_id,
                            "X-Policy-Decision": "BLOCKED_UNFILTERED_SCAN",
                        },
                    )
                return JSONResponse(
                    {"error": scrape_err},
                    status_code=403,
                    headers={
                        "X-Correlation-ID": corr_id,
                        "X-Policy-Decision": "BLOCKED_UNFILTERED_SCAN",
                    },
                )

    if is_mutating:
        # Gate 1: Global read_only mode
        if AUTONOMY_MODE == "read_only":
            ro_msg = "Write/mutation blocked because AUTONOMY_MODE=read_only is enforced."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_MUTATION",
                "billable_items": 0,
                "status_code": 403,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_READ_ONLY_MODE",
                "decision_detail": _clean_decision_detail(ro_msg),
            })
            return JSONResponse(
                {"error": ro_msg},
                status_code=403,
                headers={"X-Correlation-ID": corr_id},
            )

        # Gate 2: Per-service SoD verb matrix (DELETE blocked unless explicitly granted)
        if not _verb_permitted_for_service(slug, crud_verb):
            sod_msg = f"CRUD verb '{crud_verb}' is not permitted on service '/mcp/{slug}' by SoD policy."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_MUTATION",
                "billable_items": 0,
                "status_code": 403,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_SOD_METHOD",
                "decision_detail": _clean_decision_detail(sod_msg),
            })
            return JSONResponse(
                {"error": sod_msg},
                status_code=403,
                headers={"X-Correlation-ID": corr_id},
            )

        # Gate 3A: Layer-1 Indirect prompt-injection / bank-hijack screen on untrusted inputs
        injection_hit = scan_prompt_injection(tool_args)
        if injection_hit:
            inj_msg = f"Mutating payload blocked by Indirect Prompt-Injection Shield ({injection_hit})."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_MUTATION",
                "billable_items": 0,
                "status_code": 403,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_PROMPT_INJECTION",
                "decision_detail": _clean_decision_detail(inj_msg),
            })
            return JSONResponse(
                {"error": "Mutating payload blocked by Indirect Prompt-Injection Shield."},
                status_code=403,
                headers={"X-Correlation-ID": corr_id},
            )

    # Gate 3B: Optional Layer-2 Google Cloud Model Armor screening (mutations only by default, or all tools/call)
    if MODEL_ARMOR_TEMPLATE and mcp_method == "tools/call" and (MODEL_ARMOR_SCOPE == "all" or is_mutating):
        ma_allowed, ma_reason = await screen_with_model_armor(tool_args)
        if not ma_allowed:
            ma_msg = f"Request blocked by Google Cloud Model Armor ({ma_reason})."
            _emit_structured_telemetry({
                **triage_base,
                "digital_access_category": "BLOCKED_MUTATION" if is_mutating else "BLOCKED_READ",
                "billable_items": 0,
                "status_code": 403,
                "latency_ms": 0.1,
                "response_bytes": 0,
                "estimated_llm_tokens": 0,
                "policy_decision": "BLOCKED_MODEL_ARMOR",
                "decision_detail": _clean_decision_detail(ma_msg),
            })
            return JSONResponse(
                {"error": ma_msg},
                status_code=403,
                headers={"X-Correlation-ID": corr_id},
            )

    if is_mutating:
        # Gate 4: HITL Confirmation vs. Autonomous Policy Threshold
        hitl_token = (request.headers.get("x-hitl-preflight-token") or "").strip()
        amount = extract_monetary_amount(tool_args)
        auto_eligible = (
            AUTONOMY_MODE == "autonomous_crud"
            and crud_verb != "delete"
            and (amount is None or amount <= AUTONOMOUS_MAX_AMOUNT)
        )

        if auto_eligible:
            policy_decision = "ALLOWED_AUTONOMOUS_THRESHOLD"
        else:
            try:
                hitl_verified = verify_preflight_token(hitl_token, caller_ref, slug, rpc_json)
            except RuntimeError as exc:
                logging.getLogger("uvicorn.error").error("HITL verification misconfigured: %s", redact(exc))
                return JSONResponse(
                    {"error": "HITL_SIGNING_SECRET is required via Secret Manager when write autonomy is enabled."},
                    status_code=500,
                )
            if hitl_verified:
                policy_decision = "ALLOWED_HITL_CONFIRMED"
            else:
                try:
                    preflight_tok = issue_preflight_token(caller_ref, slug, rpc_json)
                except RuntimeError as exc:
                    logging.getLogger("uvicorn.error").error("HITL signing misconfigured: %s", redact(exc))
                    return JSONResponse(
                        {"error": "HITL_SIGNING_SECRET is required via Secret Manager when write autonomy is enabled."},
                        status_code=500,
                    )
                _emit_structured_telemetry({
                    **triage_base,
                    "digital_access_category": "PREFLIGHT_CONFIRMATION_REQUIRED",
                    "billable_items": 0,
                    "status_code": 409,
                    "latency_ms": 0.1,
                    "response_bytes": 0,
                    "estimated_llm_tokens": 0,
                    "policy_decision": "HITL_CONFIRMATION_REQUIRED",
                    "decision_detail": _clean_decision_detail(
                        f"Human-in-the-loop confirmation required (autonomy={AUTONOMY_MODE}, amount={amount})."
                    ),
                })
                return JSONResponse(
                    {
                        "status": "confirmation_required",
                        "autonomy_mode": AUTONOMY_MODE,
                        "service_slug": slug,
                        "crud_verb": crud_verb,
                        "detected_amount": amount,
                        "autonomous_max_amount": AUTONOMOUS_MAX_AMOUNT,
                        "digital_access_category": da_category,
                        "preflight_token": preflight_tok,
                        "message": (
                            "Human confirmation required before committing SAP ERP mutation. "
                            "Present payload & Digital Access impact to the user, then retry with header "
                            "'X-HITL-Preflight-Token'."
                        ),
                    },
                    status_code=409,
                )

    sap_auth_hdr = auth_hdr
    extra_sap_headers: dict[str, str] = {}
    if AUTH_MODE in ("btp_pp", "basic_sbx", "token_exchange") and mcp_method == "tools/call":
        try:
            sap_auth_hdr, extra_sap_headers = await _resolve_sap_auth_header(auth_hdr)
        except Exception as exc:
            logging.getLogger("uvicorn.error").error("SAP upstream auth resolution (%s) failed: %s", AUTH_MODE, redact(exc))
            return JSONResponse(
                {"error": "SAP upstream authentication resolution failed."},
                status_code=401,
                headers={"X-Correlation-ID": corr_id},
            )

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
        "traceparent": traceparent,
        "X-Correlation-ID": corr_id,
        **extra_sap_headers,
    }
    if request.headers.get("mcp-session-id"):
        fwd_headers["Mcp-Session-Id"] = request.headers["mcp-session-id"]

    t0 = time.perf_counter()
    try:
        async with ICM_SEMAPHORE:
            client = _get_pooled_client("upstream_mcp")
            resp = await client.request(
                method=request.method,
                url=upstream_url,
                headers=fwd_headers,
                content=raw_body,
                timeout=MCP_UPSTREAM_TIMEOUT_S,
            )
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        record_circuit_result(slug, failed=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        is_timeout = isinstance(exc, httpx.TimeoutException)
        err_status = 504 if is_timeout else 502
        err_decision = "SAP_UPSTREAM_TIMEOUT" if is_timeout else "SAP_UPSTREAM_UNREACHABLE"
        logging.getLogger("uvicorn.error").warning(
            "Upstream MCP %s on /mcp/%s (%s, corr=%s): %s",
            err_decision,
            slug,
            crud_verb,
            corr_id,
            redact(f"{type(exc).__name__}: {exc}"),
        )
        if is_timeout and is_mutating:
            err_msg = (
                "SAP ERP did not respond before the upstream timeout; the write/create may have already "
                "committed in SAP. Query SAP to verify whether the document was created before retrying "
                "so duplicate ERP documents are not created."
            )
        elif is_timeout:
            err_msg = "SAP ERP upstream request timed out. Narrow your OData $filter/$top query or retry."
        else:
            err_msg = "Upstream SAP MCP worker or Gateway connection error."
        synthesized = {
            "jsonrpc": "2.0",
            "id": rpc_json.get("id", 0),
            "error": {"code": -32603, "message": err_msg},
        }
        err_bytes = json.dumps(synthesized).encode("utf-8")
        _emit_structured_telemetry({
            **triage_base,
            "digital_access_category": da_category,
            "billable_items": 0,
            "status_code": err_status,
            "latency_ms": latency_ms,
            "response_bytes": len(err_bytes),
            "estimated_llm_tokens": round(len(err_bytes) / 4),
            "policy_decision": err_decision,
            "decision_detail": _clean_decision_detail(err_msg),
        })
        return Response(
            content=err_bytes,
            status_code=200,
            headers={"content-type": "application/json", "X-Correlation-ID": corr_id},
        )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    resp_content = resp.content
    effective_status = resp.status_code

    # Reconstruct self-healing MCP error if upstream odata_mcp_go drops >=400 error frame (MarshalJSON bug)
    if resp.status_code == 200 and len(resp_content) == 0 and mcp_method == "tools/call":
        sap_status, sap_msg = await _fetch_last_sap_egress_error(corr_id, slug)
        if sap_status in (400, 404, 422):
            effective_status = sap_status
            policy_decision = "SAP_ODATA_QUERY_ERROR"
            err_text = (
                f"SAP OData HTTP {sap_status} query/schema error (NOT an SAP PFCG/OAuth authorization failure): "
                f"{sap_msg or 'Invalid OData entity, segment, or property name'}. "
                "Inspect the entity's exact properties and keys using action='info', then retry with valid OData parameters."
            )
        elif sap_status in (401, 403):
            effective_status = sap_status
            policy_decision = "SAP_AUTH_DENIED"
            err_text = (
                f"SAP Gateway HTTP {sap_status} authorization error: "
                f"{sap_msg or 'Access denied by SAP Gateway'}. "
                "Verify SAP OAuth scope (S_SCOPE) and backend PFCG permissions."
            )
        else:
            effective_status = sap_status or 502
            policy_decision = "SAP_UPSTREAM_ERROR"
            err_text = (
                f"SAP Gateway HTTP {effective_status} upstream error: "
                f"{sap_msg or 'SAP Gateway returned an empty or malformed OData error frame'}. "
                "Inspect entity schema with action='info' or check Cloud Run [egress] logs."
            )
        decision_detail = _clean_decision_detail(sap_msg or err_text)
        synthesized = {
            "jsonrpc": "2.0",
            "id": rpc_json.get("id", 0),
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": err_text}],
            },
        }
        resp_content = json.dumps(synthesized).encode("utf-8")

    record_circuit_result(slug, failed=effective_status >= 500)
    resp_bytes = len(resp_content)
    billable = 1 if (da_category == "BILLABLE_DOCUMENT_CREATE" and effective_status < 400) else 0

    _emit_structured_telemetry({
        **triage_base,
        "digital_access_category": da_category,
        "billable_items": billable,
        "status_code": effective_status,
        "latency_ms": latency_ms,
        "response_bytes": resp_bytes,
        "estimated_llm_tokens": round(resp_bytes / 4),
        "policy_decision": policy_decision,
        "decision_detail": decision_detail,
    })

    out_headers = {
        "content-type": resp.headers.get("content-type", "application/json"),
        "X-Correlation-ID": corr_id,
    }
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
    body_bytes: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str], list[str]]:
    effective_base = (SAP_METADATA_BASE_URL if (is_schema_introspection and not caller_auth) else SAP_BASE_URL)
    if not effective_base:
        return 503, b'{"error":"SAP_BASE_URL environment variable is not configured."}', {"content-type": "application/json"}, []
    if SAP_CLIENT and not any(k.lower() == "sap-client" for k, _ in query_items):
        query_items = [*query_items, ("sap-client", SAP_CLIENT)]
    query_str = urlencode(query_items)
    target_url = f"{effective_base}/{sap_path.lstrip('/')}" + (f"?{query_str}" if query_str else "")

    parsed_base = urlparse(effective_base)
    headers: dict[str, str] = {
        "Accept": accept_hdr,
        "User-Agent": user_agent,
    }
    if extra_headers:
        headers.update(extra_headers)
    extensions: dict[str, Any] = {}
    if SAP_VHOST and parsed_base.scheme == "https":
        port_suffix = f":{parsed_base.port}" if parsed_base.port else ""
        headers["Host"] = f"{SAP_VHOST}{port_suffix}"
        extensions["sni_hostname"] = SAP_VHOST

    req_auth: httpx.Auth | None = None
    if caller_auth:
        headers["Authorization"] = caller_auth
    elif is_schema_introspection:
        bundled = _load_bundled_metadata_xml(sap_path.strip("/"))
        if bundled:
            return 200, bundled, {"content-type": "application/xml; charset=utf-8"}, []
        btp_meta = await _resolve_btp_metadata_auth_header()
        if btp_meta:
            headers["Authorization"] = btp_meta[0]
            headers.update(btp_meta[1])
        else:
            req_auth = _load_startup_metadata_auth()
            if req_auth is None:
                return 503, b'{"error":"Startup $metadata credentials not configured."}', {"content-type": "application/json"}, []
    else:
        return (
            401,
            b'{"error":"Caller OAuth Authorization header required for runtime OData entity queries."}',
            {"content-type": "application/json"},
            [],
        )

    timeout_cfg = httpx.Timeout(connect=SAP_CONNECT_TIMEOUT_S, read=read_timeout_s, write=15.0, pool=10.0)
    client = _get_pooled_client("sap_egress")
    resp = await client.request(
        method=method,
        url=target_url,
        headers=headers,
        content=body_bytes if body_bytes else None,
        auth=req_auth,
        extensions=extensions,
        timeout=timeout_cfg,
    )

    # Strip Set-Cookie in read_only mode so SAP_SESSIONID/MYSAPSSO2 are never cached across stateless MCP requests;
    # forward x-csrf-token AND Set-Cookie ONLY when CRUD writes are explicitly enabled so SAP Gateway CSRF
    # validation succeeds on POST/PATCH/PUT (still scrubbed from all logs by ZeroLeakFilter).
    safe_headers: dict[str, str] = {}
    allowed_resp_hdrs = [
        "content-type",
        "dataserviceversion",
        "odata-version",
        "etag",
        "sap-metadata-last-modified",
        "www-authenticate",
    ]
    set_cookies: list[str] = []
    if not READ_ONLY_MODE:
        allowed_resp_hdrs.append("x-csrf-token")
        set_cookies = resp.headers.get_list("set-cookie")
    for hdr in allowed_resp_hdrs:
        if resp.headers.get(hdr):
            safe_headers[hdr] = resp.headers[hdr]
    return resp.status_code, resp.content, safe_headers, set_cookies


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
        status, body, hdrs, _ = await _fetch_sap_upstream(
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

    is_service_doc = clean_path in CONFIGURED_SERVICE_PATHS or any(
        clean_path.startswith(pfx) and "/" not in clean_path[len(pfx):].strip("/")
        for pfx in SAP_ODATA_ROOT_PREFIXES
    )
    is_schema_introspection = request.method.upper() == "GET" and (
        clean_path.endswith("/$metadata") or is_service_doc
    )
    q_items = parse_qsl(str(request.url.query), keep_blank_values=True)
    if request.method.upper() == "GET" and not is_schema_introspection:
        egress_scrape_err = check_anti_scraping_egress(clean_path, q_items)
        if egress_scrape_err:
            return JSONResponse({"error": egress_scrape_err}, status_code=403)

    req_body = await request.body() if request.method.upper() not in ("GET", "HEAD") else None
    extra_req_hdrs: dict[str, str] = {}
    for trace_hdr in ("traceparent", "x-correlation-id", "sap-passport"):
        if request.headers.get(trace_hdr):
            extra_req_hdrs[trace_hdr] = request.headers[trace_hdr]
    if not READ_ONLY_MODE:
        for hdr in ("content-type", "if-match", "x-csrf-token", "x-requested-with", "cookie"):
            if request.headers.get(hdr):
                extra_req_hdrs[hdr] = request.headers[hdr]

    try:
        status, body, safe_headers, set_cookies = await _fetch_sap_upstream(
            method=request.method,
            sap_path=sap_path,
            query_items=q_items,
            accept_hdr=request.headers.get("accept", "application/json"),
            user_agent=request.headers.get("user-agent", "sap-byomcp/1.0"),
            caller_auth=caller_auth,
            is_schema_introspection=is_schema_introspection,
            read_timeout_s=SAP_SCHEMA_TIMEOUT_S if is_schema_introspection else SAP_READ_TIMEOUT_S,
            body_bytes=req_body,
            extra_headers=extra_req_hdrs or None,
        )
    except Exception as exc:
        logging.getLogger("uvicorn.error").error(
            "SAP ICM upstream error on /%s: %s", clean_path, redact(f"{type(exc).__name__}: {exc}")
        )
        return JSONResponse({"error": "Upstream SAP ICM connection error."}, status_code=502)

    if status == 200 and is_schema_introspection and clean_path.endswith("/$metadata") and body:
        _METADATA_CACHE[clean_path] = (body, safe_headers)
    if not is_schema_introspection:
        ct = safe_headers.get("content-type", "")
        preview = ""
        if status >= 400 or "json" not in ct.lower():
            preview = f" body={_format_egress_error_preview(body, ct)}"
        if status >= 400:
            _record_sap_egress_error(
                (request.headers.get("x-correlation-id") or "").strip(),
                clean_path,
                status,
                _extract_sap_error_message(body, ct),
            )
        www_diag = ""
        if status == 401 and safe_headers.get("www-authenticate"):
            www_diag = f" www_auth={redact(safe_headers['www-authenticate'][:140])}"
        sys.stderr.write(
            f"[egress] {request.method} /{clean_path} -> HTTP {status} ct={ct} bytes={len(body)}{www_diag}{preview}\n"
        )
        sys.stderr.flush()
    out_resp = Response(content=body, status_code=status, headers=safe_headers)
    for cookie_hdr in set_cookies:
        out_resp.headers.append("set-cookie", cookie_hdr)
    return out_resp


async def _internal_last_error(request: Request) -> Response:
    """Loopback-only endpoint returning the most recent redacted SAP HTTP >=400 error."""
    now = time.monotonic()
    corr_id = (request.query_params.get("corr_id") or "").strip()
    slug = (request.query_params.get("slug") or "").strip().lower()

    candidate = None
    if corr_id:
        candidate = _RECENT_SAP_EGRESS_ERRORS.get(f"corr:{corr_id}")
    if not candidate and slug:
        # Match service key containing slug tokens (e.g. journal_items -> api_journalentryitembasic_srv)
        tokens = [t for t in slug.split("_") if len(t) >= 4]
        for k, v in _RECENT_SAP_EGRESS_ERRORS.items():
            if k.startswith("svc:") and now - v[0] <= _RECENT_EGRESS_ERR_TTL_S:
                if any(t in k for t in tokens):
                    if not candidate or v[0] > candidate[0]:
                        candidate = v
    if not candidate:
        candidate = _RECENT_SAP_EGRESS_ERRORS.get("__latest__")

    if candidate and (now - candidate[0] <= _RECENT_EGRESS_ERR_TTL_S):
        return JSONResponse({"status": candidate[1], "message": candidate[2], "path": candidate[3]})
    return JSONResponse({"status": 0, "message": ""})


@asynccontextmanager
async def _lifespan(_app: Starlette):
    try:
        yield
    finally:
        await _close_pooled_clients()


app = Starlette(
    routes=[
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        Route("/health", endpoint=healthz, methods=["GET"]),
        Route("/mcp/{slug}", endpoint=proxy_mcp, methods=["GET", "POST", "DELETE"]),
        Route("/mcp/{slug}/", endpoint=proxy_mcp, methods=["GET", "POST", "DELETE"]),
    ],
    lifespan=_lifespan,
)

sap_egress_app = Starlette(
    routes=[
        Route("/_internal_ready", endpoint=_internal_ready, methods=["GET"]),
        Route("/_internal_warmup", endpoint=_internal_warmup, methods=["GET"]),
        Route("/_internal_last_error", endpoint=_internal_last_error, methods=["GET"]),
        Route("/{sap_path:path}", endpoint=_loopback_sap_egress, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
    ],
    lifespan=_lifespan,
)
