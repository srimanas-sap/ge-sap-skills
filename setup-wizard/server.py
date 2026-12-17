#!/usr/bin/env python3
"""
setup-wizard/server.py
Zero-dependency local & Public Cloud Run (Stateless) HTTP server for the
Google Material 3 (GM3) GE <-> SAP Parameter-Driven Setup Studio.

Modes:
  1. Local / Cloud Shell Mode (default):
     - Supports workspace cert discovery, optional gcloud auto-fill, local folder scaffolding,
       and 1-click Cloud Shell .tar.gz bundle download.
  2. Public Hosted Stateless Mode (WIZARD_HOSTED_STATELESS=true):
     - Zero customer data, params, or certificates are ever persisted to server disk.
     - Full interactive functionality via ephemeral TemporaryDirectory endpoints:
       * POST /api/inspect-cert        (stateless OpenSSL public cert validation)
       * POST /api/validate-ephemeral  (ephemeral scaffold + ASGI Zero-JWT-Leak validation)
       * POST /api/build-bundle        (ephemeral scaffold + in-memory POSIX .tar.gz download)
     - Optional team-wide Agent Deployment Registry via WIZARD_REGISTRY_GCS_BUCKET (for private/IAP
       org deployments); public multi-tenant instances default to browser-local + JSON export/import.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import functools
import http.server
import importlib.util
import io
import json
import os
import pathlib
import re
import secrets
import socketserver
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from typing import Any

from api_advisor_engine import (
    discover_apis_byok,
    discover_apis_offline,
    normalize_discovered_payload,
)
from apply_install_params import (
    REPO_ROOT,
    WIZARD_CERTS_DIR,
    inspect_public_cert_pem,
    sanitize_slug,
    scaffold_from_params,
    validate_scaffold,
)
from auth_gate import AuthGate, OAUTH_STATE_COOKIE_NAME, SESSION_COOKIE_NAME

WIZARD_DIR = pathlib.Path(__file__).resolve().parent
AUTH_GATE = AuthGate()
HOSTED_STATELESS = (
    os.environ.get("WIZARD_HOSTED_STATELESS", "false").strip().lower() == "true"
    or os.environ.get("WIZARD_READONLY_HOSTING", "false").strip().lower() == "true"
)
REGISTRY_GCS_BUCKET = os.environ.get("WIZARD_REGISTRY_GCS_BUCKET", "").strip().removeprefix("gs://").strip("/")
REGISTRY_GCS_OBJECT = os.environ.get("WIZARD_REGISTRY_GCS_OBJECT", "agent_registry.json").strip().lstrip("/")
REGISTRY_LOCAL_FILE = os.environ.get("WIZARD_REGISTRY_FILE", "").strip()

RATE_LIMIT_MAX_POSTS = int(os.environ.get("WIZARD_RATE_LIMIT_PER_MIN", "30"))
DISCOVER_RATE_LIMIT_PER_MIN = int(os.environ.get("WIZARD_DISCOVER_RATE_LIMIT_PER_MIN", "12"))
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
_DISCOVER_BUCKETS: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
_REGISTRY_LOCK = threading.Lock()
_GOV_CACHE_LOCK = threading.Lock()
_GOV_CACHE: dict[tuple[str, str, str, int, str, int], tuple[float, dict[str, Any]]] = {}
_GOV_CACHE_TTL_SECONDS = 10.0
_EXEC_DASHBOARD_MOD: Any = None

_BQ_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,29}$")
_BQ_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_BQ_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

_BUNDLE_SKIP_NAMES = {"__pycache__", ".DS_Store", ".venv", ".venv-adk"}

_CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


def _build_governance_csp(nonce: str) -> str:
    return (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        f"script-src 'nonce-{nonce}'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )


def _governance_bq_config() -> tuple[str, str, str]:
    project = os.environ.get("GOVERNANCE_BQ_PROJECT", "").strip()
    dataset = os.environ.get("GOVERNANCE_BQ_DATASET", "sap_mcp_governance").strip() or "sap_mcp_governance"
    view = os.environ.get("GOVERNANCE_BQ_VIEW", "v_sap_byomcp_bi_flat_telemetry").strip() or "v_sap_byomcp_bi_flat_telemetry"
    return project, dataset, view


def _load_exec_dashboard_module() -> Any:
    global _EXEC_DASHBOARD_MOD
    if _EXEC_DASHBOARD_MOD is not None:
        return _EXEC_DASHBOARD_MOD
    script_path = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "sap-byomcp-metering-governance"
        / "scripts"
        / "build_exec_dashboard.py"
    )
    spec = importlib.util.spec_from_file_location("ge_sap_build_exec_dashboard", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load dashboard generator at {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _EXEC_DASHBOARD_MOD = mod
    return mod


def _registry_mode() -> str:
    if REGISTRY_GCS_BUCKET:
        return "gcs"
    if REGISTRY_LOCAL_FILE and not HOSTED_STATELESS:
        return "server_file"
    return "browser_local"


def _check_rate_limit(client_ip: str, *, buckets: dict[str, collections.deque[float]] = _RATE_BUCKETS, limit: int = RATE_LIMIT_MAX_POSTS) -> bool:
    now = time.monotonic()
    with _RATE_LOCK:
        dq = buckets[client_ip]
        while dq and now - dq[0] > 60.0:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True


def _run_cmd(args: list[str], timeout: float = 10.0) -> str:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:
        return ""


def _should_skip_bundle_item(path: pathlib.Path) -> bool:
    for part in path.parts:
        if part in _BUNDLE_SKIP_NAMES or part.startswith(".venv"):
            return True
    return path.suffix in (".pyc", ".pyo") or path.name.endswith(".tar.gz")


def _pack_tar_gz(skills_dir: pathlib.Path, sandbox_dir: pathlib.Path, sandbox_arc_name: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        for item in sorted(skills_dir.rglob("*")):
            rel_item = item.relative_to(skills_dir.parent.parent)
            if _should_skip_bundle_item(rel_item) or not item.is_file():
                continue
            ti = tf.gettarinfo(str(item), arcname=rel_item.as_posix())
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            with item.open("rb") as fh:
                tf.addfile(ti, fh)

        for item in sorted(sandbox_dir.rglob("*")):
            rel_sub = item.relative_to(sandbox_dir)
            if _should_skip_bundle_item(rel_sub) or not item.is_file():
                continue
            arcname = f"{sandbox_arc_name}/{rel_sub.as_posix()}"
            ti = tf.gettarinfo(str(item), arcname=arcname)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            with item.open("rb") as fh:
                tf.addfile(ti, fh)
    return buf.getvalue()


def build_cloudshell_bundle_bytes(dir_rel: str) -> tuple[str, bytes]:
    """Package .agents/skills/ + an existing local scaffold folder into a POSIX .tar.gz."""
    clean_rel = dir_rel.strip().strip("/")
    if not clean_rel or "/" in clean_rel or "\\" in clean_rel or clean_rel.startswith("."):
        raise ValueError("Invalid scaffold directory name.")
    target_dir = (REPO_ROOT / clean_rel).resolve()
    try:
        target_dir.relative_to(REPO_ROOT)
    except ValueError as exc:
        raise ValueError("Bundle path must remain inside workspace root.") from exc
    if not target_dir.is_dir() or not (target_dir / "install_params.json").is_file():
        raise FileNotFoundError(f"Scaffold directory '{clean_rel}' not found. Run 'Scaffold & Validate Locally' first.")

    skills_dir = (REPO_ROOT / ".agents" / "skills").resolve()
    if not skills_dir.is_dir():
        raise FileNotFoundError("Repository .agents/skills/ directory not found.")

    return f"{clean_rel}-cloudshell-bundle.tar.gz", _pack_tar_gz(skills_dir, target_dir, clean_rel)


def build_ephemeral_bundle_bytes(
    params: dict[str, Any],
    cert_pem: str | None = None,
    metadata_xml_files: dict[str, str] | None = None,
) -> tuple[str, bytes]:
    """Statelessly scaffold in an ephemeral temp dir, pack POSIX .tar.gz in memory, and wipe disk immediately."""
    skills_dir = (REPO_ROOT / ".agents" / "skills").resolve()
    if not skills_dir.is_dir():
        raise FileNotFoundError("Container .agents/skills/ directory not found.")

    uc_slug = sanitize_slug(
        (params.get("use_case") or {}).get("id") or (params.get("use_case") or {}).get("name") or "sap-usecase"
    )
    env_tag = sanitize_slug((params.get("gcp") or {}).get("environment") or "", "")
    dir_name = f"{uc_slug}-{env_tag}-sandbox" if env_tag and env_tag not in uc_slug else f"{uc_slug}-sandbox"

    with tempfile.TemporaryDirectory(prefix="ge-sap-bundle-") as tmp_root:
        target_dir = pathlib.Path(tmp_root) / dir_name
        scaffold_from_params(
            params,
            target_dir=target_dir,
            allow_outside_repo=True,
            cert_pem_override=cert_pem,
            metadata_xml_overrides=metadata_xml_files,
        )
        raw_bytes = _pack_tar_gz(skills_dir, target_dir, dir_name)
    return f"{dir_name}-cloudshell-bundle.tar.gz", raw_bytes


def validate_ephemeral_params(
    params: dict[str, Any],
    cert_pem: str | None = None,
    metadata_xml_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Statelessly scaffold & run full local validation in an ephemeral temp dir (zero server disk retention)."""
    uc_slug = sanitize_slug(
        (params.get("use_case") or {}).get("id") or (params.get("use_case") or {}).get("name") or "sap-usecase"
    )
    env_tag = sanitize_slug((params.get("gcp") or {}).get("environment") or "", "")
    dir_name = f"{uc_slug}-{env_tag}-sandbox" if env_tag and env_tag not in uc_slug else f"{uc_slug}-sandbox"

    with tempfile.TemporaryDirectory(prefix="ge-sap-val-") as tmp_root:
        target_dir = pathlib.Path(tmp_root) / dir_name
        sc = scaffold_from_params(
            params,
            target_dir=target_dir,
            allow_outside_repo=True,
            cert_pem_override=cert_pem,
            metadata_xml_overrides=metadata_xml_files,
        )
        val = validate_scaffold(target_dir, params)
    # Strip host temp path from API response
    sc_clean = {k: v for k, v in sc.items() if k != "target_dir"}
    sc_clean["ephemeral"] = True
    return {"ok": val["overall_pass"], "scaffold": sc_clean, "validation": val}


def _metadata_access_token() -> str:
    req = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        return str(json.loads(resp.read().decode("utf-8"))["access_token"])


def _governance_access_token() -> str:
    """Obtain read-only GCP OAuth token from Cloud Run metadata server (or gcloud locally)."""
    try:
        return _metadata_access_token()
    except Exception:
        if not HOSTED_STATELESS:
            tok = _run_cmd(["gcloud", "auth", "print-access-token"], timeout=8)
            if tok:
                return tok
        raise RuntimeError("GCP runtime credentials unavailable for BigQuery telemetry query.")


def _parse_bq_query_response(data: dict[str, Any]) -> list[dict[str, Any]]:
    fields = [str(f.get("name") or "") for f in ((data.get("schema") or {}).get("fields") or [])]
    out: list[dict[str, Any]] = []
    for raw_row in data.get("rows") or []:
        cells = raw_row.get("f") or []
        rec: dict[str, Any] = {}
        for idx, col_name in enumerate(fields):
            if not col_name or idx >= len(cells):
                continue
            val = cells[idx].get("v") if isinstance(cells[idx], dict) else None
            rec[col_name] = "" if val is None else val
        out.append(rec)
    return out


def query_governance_bigquery(
    *,
    days: int = 30,
    service: str = "",
    limit: int = 2000,
    nocache: bool = False,
) -> dict[str, Any]:
    """Query the customer's BigQuery flat telemetry view via REST API v2 (zero extra SDK dependencies)."""
    project, dataset, view = _governance_bq_config()
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if not project:
        return {
            "ok": True,
            "live_bq_enabled": False,
            "project_id": "",
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": 0,
            "rows": [],
        }

    if not _BQ_PROJECT_RE.match(project):
        return {
            "ok": False,
            "live_bq_enabled": True,
            "project_id": project,
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": 0,
            "rows": [],
            "error": "Invalid GOVERNANCE_BQ_PROJECT identifier format.",
        }
    if not _BQ_IDENT_RE.match(dataset) or not _BQ_IDENT_RE.match(view):
        return {
            "ok": False,
            "live_bq_enabled": True,
            "project_id": project,
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": 0,
            "rows": [],
            "error": "Invalid GOVERNANCE_BQ_DATASET or GOVERNANCE_BQ_VIEW identifier format.",
        }

    clean_days = max(1, min(90, int(days)))
    clean_limit = max(1, min(5000, int(limit)))
    clean_service = service.strip()
    if clean_service and not _BQ_SERVICE_RE.match(clean_service):
        raise ValueError("Invalid Cloud Run service filter.")

    cache_key = (project, dataset, view, clean_days, clean_service, clean_limit)
    if not nocache:
        with _GOV_CACHE_LOCK:
            cached = _GOV_CACHE.get(cache_key)
            if cached and (time.monotonic() - cached[0]) < _GOV_CACHE_TTL_SECONDS:
                return cached[1]

    sql = (
        "SELECT "
        "FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E3SZ', t.event_ts) AS event_ts, "
        "t.cloud_run_service, t.gcp_region, t.principal_hash, t.trace_id, t.correlation_id, "
        "t.sap_service, t.mcp_method, t.mcp_tool, t.autonomy_mode, t.crud_verb, "
        "t.digital_access_category, t.billable_items, t.policy_decision, t.http_status, "
        "t.latency_ms, t.response_bytes, t.estimated_llm_tokens "
        f"FROM `{project}.{dataset}.{view}` AS t "
        "WHERE t.event_ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @days DAY) "
        "AND (@service = '' OR t.cloud_run_service = @service) "
        "ORDER BY t.event_ts DESC "
        "LIMIT @max_rows"
    )
    payload = {
        "query": sql,
        "useLegacySql": False,
        "parameterMode": "NAMED",
        "queryParameters": [
            {"name": "days", "parameterType": {"type": "INT64"}, "parameterValue": {"value": str(clean_days)}},
            {"name": "service", "parameterType": {"type": "STRING"}, "parameterValue": {"value": clean_service}},
            {"name": "max_rows", "parameterType": {"type": "INT64"}, "parameterValue": {"value": str(clean_limit)}},
        ],
        "maxResults": clean_limit,
        "timeoutMs": 15000,
        "maximumBytesBilled": "500000000",
    }

    try:
        tok = _governance_access_token()
        url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{urllib.parse.quote(project, safe='')}/queries"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {tok}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        # Poll briefly if BigQuery slot cold-start did not finish within initial timeout
        job_ref = data.get("jobReference") or {}
        job_id = str(job_ref.get("jobId") or "")
        job_loc = str(job_ref.get("location") or "")
        for _ in range(3):
            if data.get("jobComplete", True) or not job_id:
                break
            poll_qs = urllib.parse.urlencode(
                {k: v for k, v in (("maxResults", str(clean_limit)), ("timeoutMs", "10000"), ("location", job_loc)) if v}
            )
            poll_url = (
                f"https://bigquery.googleapis.com/bigquery/v2/projects/{urllib.parse.quote(project, safe='')}"
                f"/queries/{urllib.parse.quote(job_id, safe='')}?{poll_qs}"
            )
            poll_req = urllib.request.Request(
                poll_url,
                headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(poll_req, timeout=15) as poll_resp:
                data = json.loads(poll_resp.read().decode("utf-8"))

        dash_mod = _load_exec_dashboard_module()
        raw_rows = _parse_bq_query_response(data)
        normalized = [dash_mod._normalize_row(r) for r in raw_rows]
        result: dict[str, Any] = {
            "ok": True,
            "live_bq_enabled": True,
            "project_id": project,
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": len(normalized),
            "rows": normalized,
        }
        with _GOV_CACHE_LOCK:
            if len(_GOV_CACHE) > 32:
                _GOV_CACHE.clear()
            _GOV_CACHE[cache_key] = (time.monotonic(), result)
        return result
    except urllib.error.HTTPError as exc:
        err_msg = f"BigQuery API HTTP {exc.code}"
        try:
            err_body = json.loads(exc.read().decode("utf-8", errors="replace"))
            api_msg = str((err_body.get("error") or {}).get("message") or "").strip()
            if api_msg:
                err_msg = api_msg[:260]
        except Exception:
            pass
        if exc.code == 403:
            err_msg = (
                f"IAM access denied querying {project}.{dataset}.{view}. "
                f"Grant roles/bigquery.jobUser on {project} and dataset READER on {dataset} to the Studio SA. ({err_msg})"
            )
        elif exc.code == 404:
            err_msg = (
                f"Telemetry view {project}.{dataset}.{view} not found yet. "
                "Run deploy_commands.sh --stage metering on at least one SAP BYO-MCP agent first."
            )
        return {
            "ok": False,
            "live_bq_enabled": True,
            "project_id": project,
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": 0,
            "rows": [],
            "error": err_msg,
        }
    except Exception as exc:
        return {
            "ok": False,
            "live_bq_enabled": True,
            "project_id": project,
            "dataset": dataset,
            "view": view,
            "generated_utc": now_utc,
            "count": 0,
            "rows": [],
            "error": f"{type(exc).__name__}: {exc}",
        }


def _read_server_registry() -> list[dict[str, Any]]:
    mode = _registry_mode()
    if mode == "server_file":
        p = pathlib.Path(REGISTRY_LOCAL_FILE)
        if not p.is_file():
            return []
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else data.get("entries", [])
    if mode == "gcs":
        tok = _metadata_access_token()
        url = f"https://storage.googleapis.com/storage/v1/b/{urllib.parse.quote(REGISTRY_GCS_BUCKET)}/o/{urllib.parse.quote(REGISTRY_GCS_OBJECT, safe='')}?alt=media"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data if isinstance(data, list) else data.get("entries", [])
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return []
            raise
    return []


def _write_server_registry(entries: list[dict[str, Any]]) -> None:
    mode = _registry_mode()
    payload = json.dumps({"schema_version": "1.0", "entries": entries}, indent=2).encode("utf-8")
    if mode == "server_file":
        p = pathlib.Path(REGISTRY_LOCAL_FILE)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
    elif mode == "gcs":
        tok = _metadata_access_token()
        url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{urllib.parse.quote(REGISTRY_GCS_BUCKET)}/o"
            f"?uploadType=media&name={urllib.parse.quote(REGISTRY_GCS_OBJECT, safe='')}"
        )
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10):
            pass


def discover_workspace_certs() -> list[dict[str, str]]:
    """Find valid public X.509 certificates (.pem/.crt) in the repo root and .wizard_certs/."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for base in (WIZARD_CERTS_DIR, REPO_ROOT):
        if not base.is_dir():
            continue
        for pat in ("*.pem", "*.crt"):
            for p in sorted(base.glob(pat)):
                if not p.is_file():
                    continue
                rel = str(p.relative_to(REPO_ROOT))
                if rel in seen:
                    continue
                seen.add(rel)
                try:
                    meta = inspect_public_cert_pem(p.read_text(encoding="utf-8", errors="replace"))
                    found.append({
                        "path": rel,
                        "name": p.name,
                        "cn": meta.get("cn", ""),
                        "subject": meta.get("subject", ""),
                        "not_after": meta.get("not_after", ""),
                    })
                except ValueError:
                    continue
    return found


def discover_gcp_context(project_override: str = "", ge_location: str = "global") -> dict[str, Any]:
    """Read-only auto-discovery of active gcloud project, VPCs, GSM secret names, buckets, SAs, and GE apps."""
    account = _run_cmd(["gcloud", "config", "get-value", "account"])
    active_project = project_override.strip() or _run_cmd(["gcloud", "config", "get-value", "project"])
    region = _run_cmd(["gcloud", "config", "get-value", "run/region"]) or _run_cmd(["gcloud", "config", "get-value", "compute/region"]) or "us-central1"
    access_tok = _run_cmd(["gcloud", "auth", "print-access-token"], timeout=8) if account else ""

    result: dict[str, Any] = {
        "authenticated": bool(account and active_project and access_tok),
        "token_expired": bool(account and not access_tok),
        "auth_error": (
            f"gcloud session for '{account}' needs reauthentication. Run 'gcloud auth login' in your terminal, then click Auto-Fill again."
            if (account and not access_tok)
            else ""
        ),
        "account": account,
        "project_id": active_project,
        "region": region,
        "vpc_networks": [],
        "secrets": [],
        "buckets": [],
        "service_accounts": [],
        "ge_engines": [],
    }
    if not active_project or not access_tok:
        return result

    def _list_vpcs() -> list[str]:
        out = _run_cmd(["gcloud", "compute", "networks", "list", f"--project={active_project}", "--format=value(name)"], timeout=12)
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    def _list_secrets() -> list[str]:
        out = _run_cmd(["gcloud", "secrets", "list", f"--project={active_project}", "--format=value(name)"], timeout=12)
        return [ln.strip().rsplit("/", 1)[-1] for ln in out.splitlines() if ln.strip()]

    def _list_buckets() -> list[str]:
        out = _run_cmd(["gcloud", "storage", "buckets", "list", f"--project={active_project}", "--format=value(name)"], timeout=12)
        return [f"gs://{ln.strip()}" for ln in out.splitlines() if ln.strip()]

    def _list_sas() -> list[str]:
        out = _run_cmd(["gcloud", "iam", "service-accounts", "list", f"--project={active_project}", "--format=value(email)"], timeout=12)
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    def _list_ge_engines() -> list[dict[str, str]]:
        proj_num = _run_cmd(["gcloud", "projects", "describe", active_project, "--format=value(projectNumber)"], timeout=10)
        tok = _run_cmd(["gcloud", "auth", "print-access-token"], timeout=10)
        if not proj_num or not tok:
            return []
        loc = ge_location if ge_location in ("global", "us", "eu") else "global"
        host = "https://discoveryengine.googleapis.com" if loc == "global" else f"https://{loc}-discoveryengine.googleapis.com"
        url = f"{host}/v1alpha/projects/{proj_num}/locations/{loc}/collections/default_collection/engines"
        try:
            req = urllib.request.Request(
                url,
                headers={"Authorization": f"Bearer {tok}", "X-Goog-User-Project": active_project, "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return [
                    {"id": str(e.get("name", "")).rsplit("/", 1)[-1], "display_name": str(e.get("displayName") or "")}
                    for e in (data.get("engines") or [])
                ]
        except Exception:
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        f_vpc = pool.submit(_list_vpcs)
        f_sec = pool.submit(_list_secrets)
        f_bkt = pool.submit(_list_buckets)
        f_sa = pool.submit(_list_sas)
        f_ge = pool.submit(_list_ge_engines)
        result["vpc_networks"] = f_vpc.result()
        result["secrets"] = f_sec.result()
        result["buckets"] = f_bkt.result()
        result["service_accounts"] = f_sa.result()
        result["ge_engines"] = f_ge.result()

    return result


class WizardRequestHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", getattr(self, "_custom_csp", None) or _CSP_HEADER)
        super().end_headers()

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _send_json(
        self,
        payload: dict[str, Any],
        status: int = 200,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(
        self,
        raw: bytes,
        status: int = 200,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_redirect(
        self,
        location: str,
        status: int = 302,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()

    def _require_auth(self, *, is_api: bool = False) -> dict[str, Any] | None:
        identity = AUTH_GATE.authenticate_request(self.headers)
        if identity is not None:
            return identity
        if is_api:
            self._send_json(
                {"ok": False, "error": "Authentication required.", "login_url": "/login"},
                status=401,
            )
        else:
            self._send_redirect("/login")
        return None

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 6_000_000:
            raise ValueError("Invalid or oversized JSON payload (max 6 MB).")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _extract_params_and_assets(
        self, body: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None, dict[str, str] | None]:
        if isinstance(body.get("params"), dict):
            cert_raw = body.get("cert_pem")
            raw_meta = body.get("metadata_xml_files")
            meta_map: dict[str, str] | None = None
            if isinstance(raw_meta, dict):
                meta_map = {str(k): str(v) for k, v in raw_meta.items() if k and v}
            return body["params"], (str(cert_raw).strip() if cert_raw else None), meta_map
        return body, None, None

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        clean_path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if clean_path in ("/api/health", "/health"):
            payload: dict[str, Any] = {
                "status": "healthy",
                "hosted_stateless": HOSTED_STATELESS,
                "readonly_hosting": HOSTED_STATELESS,
                "auth_required": AUTH_GATE.enabled,
                "auth_mode": AUTH_GATE.mode,
                "service": "ge-sap-setup-wizard",
            }
            if not AUTH_GATE.enabled or AUTH_GATE.authenticate_request(self.headers) is not None:
                payload["registry_mode"] = _registry_mode()
                payload["api_discovery"] = "skill0_zero_iam"
                payload["governance_live_bq"] = bool(_governance_bq_config()[0])
            self._send_json(payload)
            return

        # ── Controlled Access Auth Routes (Publicly reachable when auth gate is enabled) ──
        if clean_path == "/login":
            if not AUTH_GATE.enabled or AUTH_GATE.authenticate_request(self.headers) is not None:
                self._send_redirect("/")
                return
            self._send_html(AUTH_GATE.render_login_html())
            return

        if clean_path == "/auth/login":
            if AUTH_GATE.mode != "google_oidc":
                self._send_redirect("/login")
                return
            try:
                auth_url, state_cookie = AUTH_GATE.build_google_login_redirect(self.headers)
                self._send_redirect(auth_url, extra_headers=[("Set-Cookie", state_cookie)])
            except ValueError as exc:
                self._send_html(AUTH_GATE.render_login_html(error_msg=str(exc)), status=500)
            return

        if clean_path == "/auth/callback":
            if AUTH_GATE.mode != "google_oidc":
                self._send_redirect("/login")
                return
            secure = AUTH_GATE.is_https_request(self.headers)
            clear_oauth = AUTH_GATE.clear_cookie(OAUTH_STATE_COOKIE_NAME, secure=secure)
            try:
                identity, clear_oauth = AUTH_GATE.exchange_google_code(self.headers, qs)
            except ValueError as exc:
                self._send_html(
                    AUTH_GATE.render_login_html(error_msg=str(exc)),
                    status=400,
                    extra_headers=[("Set-Cookie", clear_oauth)],
                )
                return
            if not AUTH_GATE.is_email_allowed(identity["email"]):
                self._send_html(
                    AUTH_GATE.render_login_html(denied_email=identity["email"], status_code=403),
                    status=403,
                    extra_headers=[
                        ("Set-Cookie", clear_oauth),
                        ("Set-Cookie", AUTH_GATE.clear_cookie(SESSION_COOKIE_NAME, secure=secure)),
                    ],
                )
                return
            session_cookie = AUTH_GATE.create_session_cookie(
                email=identity["email"],
                name=identity["name"],
                mode="google_oidc",
                secure=secure,
            )
            self._send_redirect(
                "/",
                extra_headers=[
                    ("Set-Cookie", clear_oauth),
                    ("Set-Cookie", session_cookie),
                ],
            )
            return

        if clean_path == "/auth/logout":
            secure = AUTH_GATE.is_https_request(self.headers)
            self._send_redirect(
                "/login" if AUTH_GATE.enabled else "/",
                extra_headers=[
                    ("Set-Cookie", AUTH_GATE.clear_cookie(SESSION_COOKIE_NAME, secure=secure)),
                    ("Set-Cookie", AUTH_GATE.clear_cookie(OAUTH_STATE_COOKIE_NAME, secure=secure)),
                ],
            )
            return

        # ── Enforce Authentication on ALL App Pages, Assets & APIs ──
        is_api_or_asset = clean_path.startswith(("/api/", "/js/", "/css/"))
        identity = self._require_auth(is_api=is_api_or_asset)
        if identity is None:
            return

        if clean_path == "/api/me":
            self._send_json({"ok": True, **identity})
            return

        if clean_path in ("/governance", "/governance/"):
            try:
                project, dataset, _ = _governance_bq_config()
                dash_mod = _load_exec_dashboard_module()
                nonce = secrets.token_urlsafe(16)
                svc_param = (qs.get("service") or [""])[0].strip()
                html_str = dash_mod.build_dashboard_html(
                    [],
                    project_id=project or "Stateless 0-IAM Mode",
                    dataset=dataset,
                    service_name=svc_param or "All SAP Agents",
                    use_case_name="GE ↔ SAP Setup Studio — Fleet Governance",
                    autonomy_mode="Fleet Policy",
                    live_api_url="/api/governance/telemetry",
                    studio_back_url="/",
                    live_bq_enabled=bool(project),
                    script_nonce=nonce,
                )
                self._custom_csp = _build_governance_csp(nonce)
                try:
                    self._send_html(html_str.encode("utf-8"))
                finally:
                    self._custom_csp = None
            except Exception as exc:
                self._send_json({"ok": False, "error": f"Governance UI error: {exc}"}, status=500)
            return

        if clean_path == "/api/governance/telemetry":
            if not _check_rate_limit(self._client_ip()):
                self._send_json({"ok": False, "error": "Rate limit exceeded. Please wait a moment and retry."}, status=429)
                return
            try:
                days = int((qs.get("days") or ["30"])[0])
            except ValueError:
                days = 30
            try:
                limit = int((qs.get("limit") or ["2000"])[0])
            except ValueError:
                limit = 2000
            svc_filter = (qs.get("service") or [""])[0].strip()
            nocache = (qs.get("nocache") or [""])[0].strip().lower() in ("1", "true", "yes")
            try:
                res = query_governance_bigquery(
                    days=days,
                    service=svc_filter,
                    limit=limit,
                    nocache=nocache,
                )
                self._send_json(res)
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if clean_path == "/api/workspace-detect":
            if HOSTED_STATELESS:
                self._send_json({"certs": [], "hosted_stateless": True})
                return
            self._send_json({"certs": discover_workspace_certs(), "hosted_stateless": False})
            return

        if clean_path == "/api/gcp-discover":
            if HOSTED_STATELESS:
                self._send_json({"authenticated": False, "hosted_stateless": True})
                return
            proj = (qs.get("project") or [""])[0]
            ge_loc = (qs.get("ge_location") or ["global"])[0]
            self._send_json(discover_gcp_context(project_override=proj, ge_location=ge_loc))
            return

        if clean_path == "/api/registry":
            mode = _registry_mode()
            if mode == "browser_local":
                self._send_json({"mode": "browser_local", "entries": []})
                return
            try:
                with _REGISTRY_LOCK:
                    self._send_json({"mode": mode, "entries": _read_server_registry()})
            except Exception as exc:
                self._send_json({"error": f"Registry read error: {exc}"}, status=500)
            return

        if clean_path == "/api/download-bundle":
            if HOSTED_STATELESS:
                self._send_json({"error": "Use POST /api/build-bundle in stateless hosted mode."}, status=400)
                return
            dir_rel = (qs.get("dir") or [""])[0]
            try:
                bundle_name, raw_bytes = build_cloudshell_bundle_bytes(dir_rel)
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Disposition", f'attachment; filename="{bundle_name}"')
                self.send_header("Content-Length", str(len(raw_bytes)))
                self.end_headers()
                self.wfile.write(raw_bytes)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        super().do_GET()

    def do_POST(self) -> None:
        clean_path = self.path.split("?")[0]

        # ── Pre-auth Passcode Verification & Logout Endpoints ──
        if clean_path == "/auth/logout":
            secure = AUTH_GATE.is_https_request(self.headers)
            self._send_json(
                {"ok": True},
                extra_headers=[("Set-Cookie", AUTH_GATE.clear_cookie(SESSION_COOKIE_NAME, secure=secure))],
            )
            return

        if clean_path == "/auth/passcode":
            if AUTH_GATE.mode != "passcode":
                self._send_json({"ok": False, "error": "Passcode mode is not enabled."}, status=400)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 8192:
                self._send_html(AUTH_GATE.render_login_html(error_msg="Invalid access code submission."), status=400)
                return
            raw_body = self.rfile.read(length).decode("utf-8", errors="ignore")
            ctype = (self.headers.get("Content-Type") or "").lower()
            submitted = ""
            if "application/json" in ctype:
                try:
                    submitted = str(json.loads(raw_body).get("passcode") or "")
                except Exception:
                    submitted = ""
            else:
                parsed_form = urllib.parse.parse_qs(raw_body)
                submitted = (parsed_form.get("passcode") or [""])[0]
            ok, err_msg = AUTH_GATE.verify_passcode(self._client_ip(), submitted)
            if not ok:
                if "application/json" in ctype:
                    self._send_json({"ok": False, "error": err_msg}, status=403)
                else:
                    self._send_html(AUTH_GATE.render_login_html(error_msg=err_msg), status=403)
                return
            session_cookie = AUTH_GATE.create_session_cookie(
                email="pilot-teammate",
                name="Pilot Teammate",
                mode="passcode",
                secure=AUTH_GATE.is_https_request(self.headers),
            )
            if "application/json" in ctype:
                self._send_json({"ok": True}, extra_headers=[("Set-Cookie", session_cookie)])
            else:
                self._send_redirect("/", extra_headers=[("Set-Cookie", session_cookie)])
            return

        if self._require_auth(is_api=True) is None:
            return

        allowed_post = {
            "/api/discover-apis",
            "/api/inspect-cert",
            "/api/validate-ephemeral",
            "/api/build-bundle",
            "/api/registry",
            "/api/scaffold",
            "/api/validate",
            "/api/scaffold-and-validate",
            "/api/upload-cert",
        }
        if clean_path not in allowed_post:
            self._send_json({"error": f"Unknown API endpoint: {clean_path}"}, status=404)
            return

        if not _check_rate_limit(self._client_ip()):
            self._send_json({"ok": False, "error": "Rate limit exceeded. Please wait a moment and retry."}, status=429)
            return

        try:
            body = self._read_json_body()

            # ── Stateless Endpoints (work identically on Public Cloud Run & Localhost) ──
            if clean_path == "/api/discover-apis":
                if not _check_rate_limit(
                    self._client_ip(),
                    buckets=_DISCOVER_BUCKETS,
                    limit=DISCOVER_RATE_LIMIT_PER_MIN,
                ):
                    self._send_json(
                        {"ok": False, "error": "Discovery rate limit exceeded. Wait 60 seconds and retry."},
                        status=429,
                    )
                    return
                mode = str(body.get("mode") or "offline").strip().lower()
                description = str(body.get("description") or "")
                sap_edition = str(body.get("sap_edition") or "SAP S/4HANA").strip()
                industry = str(body.get("industry") or "").strip()
                use_case_name = str(body.get("use_case_name") or "").strip()

                if mode == "import_json":
                    raw_payload = body.get("payload")
                    if isinstance(raw_payload, str):
                        raw_payload = json.loads(raw_payload)
                    if not isinstance(raw_payload, dict):
                        raise ValueError("Paste a valid JSON object returned by Cloud Shell Vertex AI Discovery.")
                    res = normalize_discovered_payload(
                        raw_payload,
                        description=description,
                        sap_edition=sap_edition,
                        source="cloud_shell_vertex_ai",
                    )
                elif mode == "byok":
                    byok_key = str(body.get("byok_api_key") or "")
                    res = discover_apis_byok(
                        description,
                        byok_key,
                        sap_edition=sap_edition,
                        industry=industry,
                        use_case_name=use_case_name,
                    )
                else:
                    res = discover_apis_offline(
                        description,
                        sap_edition=sap_edition,
                        industry=industry,
                        use_case_name=use_case_name,
                    )
                self._send_json(res)
                return

            if clean_path == "/api/inspect-cert":
                raw_name = str(body.get("filename") or "sap_icm_cert.pem")
                pem_content = str(body.get("content") or "")
                meta = inspect_public_cert_pem(pem_content)
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", pathlib.Path(raw_name).name)
                self._send_json({"ok": True, "name": safe_name, "path": safe_name, "ephemeral": True, **meta})
                return

            if clean_path == "/api/validate-ephemeral":
                params, cert_pem, meta_xml = self._extract_params_and_assets(body)
                self._send_json(validate_ephemeral_params(params, cert_pem=cert_pem, metadata_xml_files=meta_xml))
                return

            if clean_path == "/api/build-bundle":
                params, cert_pem, meta_xml = self._extract_params_and_assets(body)
                bundle_name, raw_bytes = build_ephemeral_bundle_bytes(
                    params, cert_pem=cert_pem, metadata_xml_files=meta_xml
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Disposition", f'attachment; filename="{bundle_name}"')
                self.send_header("Content-Length", str(len(raw_bytes)))
                self.end_headers()
                self.wfile.write(raw_bytes)
                return

            if clean_path == "/api/registry":
                mode = _registry_mode()
                if mode == "browser_local":
                    self._send_json({"ok": True, "mode": "browser_local", "saved": False})
                    return
                entries = body.get("entries")
                if not isinstance(entries, list):
                    raise ValueError("Expected 'entries' array.")
                with _REGISTRY_LOCK:
                    _write_server_registry(entries)
                self._send_json({"ok": True, "mode": mode, "count": len(entries)})
                return

            # ── Local Workspace Disk-Writing Endpoints (blocked in Hosted Stateless mode) ──
            if HOSTED_STATELESS:
                self._send_json(
                    {
                        "error": (
                            "Server is running in stateless public Cloud Run mode (zero disk persistence). "
                            "Use /api/inspect-cert, /api/validate-ephemeral, or /api/build-bundle."
                        )
                    },
                    status=403,
                )
                return

            if clean_path == "/api/upload-cert":
                raw_name = str(body.get("filename") or "sap_icm_cert.pem")
                pem_content = str(body.get("content") or "")
                meta = inspect_public_cert_pem(pem_content)
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", pathlib.Path(raw_name).name)
                if not safe_name.lower().endswith((".pem", ".crt")):
                    safe_name += ".pem"
                WIZARD_CERTS_DIR.mkdir(parents=True, exist_ok=True)
                dest = WIZARD_CERTS_DIR / safe_name
                dest.write_text(pem_content.strip() + "\n", encoding="utf-8")
                self._send_json({
                    "ok": True,
                    "path": str(dest.relative_to(REPO_ROOT)),
                    "name": safe_name,
                    **meta,
                })
                return

            if clean_path == "/api/scaffold":
                params, cert_pem, meta_xml = self._extract_params_and_assets(body)
                res = scaffold_from_params(params, cert_pem_override=cert_pem, metadata_xml_overrides=meta_xml)
                self._send_json({"ok": True, "scaffold": res})
                return
            if clean_path == "/api/scaffold-and-validate":
                params, cert_pem, meta_xml = self._extract_params_and_assets(body)
                res = scaffold_from_params(params, cert_pem_override=cert_pem, metadata_xml_overrides=meta_xml)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), params)
                self._send_json({"ok": val["overall_pass"], "scaffold": res, "validation": val})
                return
            if clean_path == "/api/validate":
                params, cert_pem, meta_xml = self._extract_params_and_assets(body)
                res = scaffold_from_params(params, cert_pem_override=cert_pem, metadata_xml_overrides=meta_xml)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), params)
                self._send_json({"ok": val["overall_pass"], "validation": val})
                return
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=400)
        except Exception as exc:
            self._send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, status=500)


class ReusableThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    parser = argparse.ArgumentParser(description="GM3 GE <-> SAP Parameter-Driven Setup Studio Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))
    parser.add_argument("--open", action="store_true", help="Open wizard in default browser")
    args = parser.parse_args()

    handler_cls = functools.partial(WizardRequestHandler, directory=str(WIZARD_DIR))
    url = f"http://{args.host}:{args.port}"
    print(
        f"🚀 GE <-> SAP Setup Studio running at {url} "
        f"(hosted_stateless={HOSTED_STATELESS}, auth_mode={AUTH_GATE.mode}, registry={_registry_mode()})"
    )
    if args.open:
        webbrowser.open(url)
    with ReusableThreadingTCPServer((args.host, args.port), handler_cls) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down Setup Studio server.")


if __name__ == "__main__":
    main()
