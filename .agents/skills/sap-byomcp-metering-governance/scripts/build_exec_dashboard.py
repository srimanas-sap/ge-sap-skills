#!/usr/bin/env python3
"""
build_exec_dashboard.py
Generates a self-contained, interactive Google Material 3 Executive Governance,
SAP Digital Access & FinOps HTML Dashboard directly from BigQuery telemetry JSON.

Zero external Python dependencies, zero runtime CDN dependencies (works offline
and inside strict air-gapped / VPC-SC corporate environments), zero JWT/secret exposure.

Usage:
  python3 build_exec_dashboard.py \
    --input /tmp/sap_telemetry.json \
    --output SAP_GOVERNANCE_DASHBOARD.html \
    --project my-gcp-project \
    --dataset sap_mcp_governance \
    --service sap-trial-balance-mcp \
    --usecase "Trial Balance Report & Multi-Ledger Close Triage" \
    --autonomy read_only
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import pathlib
import sys
from typing import Any


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> tags (escapes </script>, <, >, &)."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize rows from either v_sap_byomcp_bi_flat_telemetry or raw run_googleapis_com_stdout."""
    jp = row.get("jsonPayload") if isinstance(row.get("jsonPayload"), dict) else {}
    res_labels = (
        row.get("resource", {}).get("labels", {})
        if isinstance(row.get("resource"), dict)
        else {}
    )

    def _pick(*keys: str, default: Any = "") -> Any:
        for k in keys:
            val = row.get(k)
            if val is not None and val != "":
                return val
            val2 = jp.get(k)
            if val2 is not None and val2 != "":
                return val2
        return default

    def _to_int(v: Any, default: int = 0) -> int:
        try:
            return int(float(v))
        except (TypeError, ValueError):
            return default

    def _to_float(v: Any, default: float = 0.0) -> float:
        try:
            return round(float(v), 1)
        except (TypeError, ValueError):
            return default

    def _norm_ts(raw_ts: Any) -> str:
        s = str(raw_ts or "").strip()
        if not s:
            return ""
        # Handle BigQuery REST API v2 numeric/scientific epoch seconds (e.g. "1.766012345E9")
        try:
            if s[0].isdigit() and ("-" not in s) and (":" not in s):
                epoch = float(s)
                if epoch > 1e12:  # milliseconds
                    epoch /= 1000.0
                dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
                return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        except (ValueError, OverflowError, OSError):
            pass
        return s

    ts = _norm_ts(_pick("event_ts", "timestamp", default=""))
    return {
        "event_ts": ts,
        "cloud_run_service": str(
            row.get("cloud_run_service") or res_labels.get("service_name") or ""
        ).strip(),
        "gcp_region": str(row.get("gcp_region") or res_labels.get("location") or "").strip(),
        "principal_hash": str(_pick("principal_hash", "caller_hash", default="anonymous")).strip(),
        "trace_id": str(_pick("trace_id", default="")).strip(),
        "correlation_id": str(_pick("correlation_id", default="")).strip(),
        "sap_service": str(_pick("sap_service", "service_slug", default="odata")).strip(),
        "mcp_method": str(_pick("mcp_method", default="")).strip(),
        "mcp_tool": str(_pick("mcp_tool", "tool_name", default="")).strip(),
        "autonomy_mode": str(_pick("autonomy_mode", default="read_only")).strip(),
        "crud_verb": str(_pick("crud_verb", default="read")).strip().lower(),
        "digital_access_category": str(_pick("digital_access_category", default="FREE_READ")).strip(),
        "billable_items": _to_int(_pick("billable_items", default=0)),
        "policy_decision": str(_pick("policy_decision", default="ALLOWED")).strip(),
        "http_status": _to_int(_pick("http_status", "status_code", default=200)),
        "latency_ms": _to_float(_pick("latency_ms", default=0.0)),
        "response_bytes": _to_int(_pick("response_bytes", default=0)),
        "estimated_llm_tokens": _to_int(_pick("estimated_llm_tokens", default=0)),
    }


def build_dashboard_html(
    rows: list[dict[str, Any]],
    *,
    project_id: str = "<PROJECT_ID>",
    dataset: str = "sap_mcp_governance",
    service_name: str = "All SAP Agents",
    use_case_name: str = "SAP Enterprise Agents",
    autonomy_mode: str = "read_only",
    live_api_url: str = "",
    studio_back_url: str = "",
    live_bq_enabled: bool = False,
    script_nonce: str = "",
) -> str:
    """Render a standalone or live BigQuery-backed Google Material 3 Executive Governance Dashboard HTML."""
    normalized = [_normalize_row(r) for r in rows if isinstance(r, dict)]
    normalized.sort(key=lambda r: r.get("event_ts") or "", reverse=True)

    generated_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    meta = {
        "project_id": project_id,
        "dataset": dataset,
        "service_name": service_name,
        "use_case_name": use_case_name,
        "autonomy_mode": autonomy_mode,
        "generated_utc": generated_utc,
        "live_api_url": live_api_url,
        "studio_back_url": studio_back_url,
        "live_bq_enabled": bool(live_bq_enabled),
    }

    title_esc = html.escape(f"SAP AI Governance & FinOps Cockpit — {use_case_name}")
    meta_json = _safe_json_for_script(meta)
    rows_json = _safe_json_for_script(normalized)
    script_nonce_attr = f' nonce="{html.escape(script_nonce, quote=True)}"' if script_nonce else ""
    back_btn_html = (
        f'<a class="btn" href="{html.escape(studio_back_url)}" style="text-decoration:none">&larr; Setup Studio</a>'
        if studio_back_url
        else ""
    )
    live_controls_html = (
        '<button type="button" class="btn btn-light" id="btn-refresh-live" style="display:none">&#x21bb; Refresh Live</button>'
        '<label class="btn" id="lbl-auto-refresh" style="display:none;cursor:pointer"><input type="checkbox" id="chk-auto-refresh" style="margin:0"> <span>Auto (30s)</span></label>'
        if live_api_url
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title_esc}</title>
  <style>
    :root {{
      --bg: #f4f7fc;
      --surface: #ffffff;
      --surface-alt: #f8fafd;
      --surface-hover: #f1f5fb;
      --border: #dde3ee;
      --border-soft: #e9eef6;
      --text: #182230;
      --text-muted: #556275;
      --text-subtle: #7b8798;
      --primary: #1a73e8;
      --primary-soft: #e8f0fe;
      --green: #137333;
      --green-bg: #e6f4ea;
      --amber: #b06000;
      --amber-bg: #fef7e0;
      --red: #c5221f;
      --red-bg: #fce8e6;
      --purple: #7627bb;
      --purple-bg: #f3e8fd;
      --teal: #007b83;
      --teal-bg: #e4f7fb;
      --shadow-sm: 0 1px 2px rgba(24, 34, 48, 0.05), 0 1px 3px rgba(24, 34, 48, 0.06);
      --shadow-md: 0 6px 20px rgba(24, 34, 48, 0.07);
      --radius: 16px;
      --radius-sm: 10px;
      --font-sans: "Google Sans", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
    }}
    body.dark {{
      --bg: #0e141f;
      --surface: #151d2c;
      --surface-alt: #1b2538;
      --surface-hover: #212e45;
      --border: #2a3750;
      --border-soft: #222e44;
      --text: #ecf2fc;
      --text-muted: #9eb0cb;
      --text-subtle: #7588a6;
      --primary: #669df6;
      --primary-soft: rgba(102, 157, 246, 0.16);
      --green: #81c995;
      --green-bg: rgba(129, 201, 149, 0.16);
      --amber: #fdd663;
      --amber-bg: rgba(253, 214, 99, 0.16);
      --red: #f28b82;
      --red-bg: rgba(242, 139, 130, 0.16);
      --purple: #c58af9;
      --purple-bg: rgba(197, 138, 249, 0.16);
      --teal: #78d9ec;
      --teal-bg: rgba(120, 217, 236, 0.16);
      --shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.3);
      --shadow-md: 0 8px 24px rgba(0, 0, 0, 0.35);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--font-sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }}
    .shell {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 20px 24px 48px;
    }}
    .topbar {{
      background: linear-gradient(135deg, #1a73e8 0%, #174ea6 58%, #0d3b66 100%);
      color: #ffffff;
      border-radius: 20px;
      padding: 22px 26px;
      box-shadow: var(--shadow-md);
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 18px;
      flex-wrap: wrap;
      margin-bottom: 18px;
    }}
    .brand-row {{
      display: flex;
      align-items: center;
      gap: 14px;
    }}
    .brand-icon {{
      width: 46px;
      height: 46px;
      border-radius: 14px;
      background: rgba(255, 255, 255, 0.18);
      backdrop-filter: blur(8px);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      border: 1px solid rgba(255, 255, 255, 0.25);
    }}
    .brand-title {{
      font-size: 21px;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 0;
    }}
    .brand-sub {{
      font-size: 13px;
      opacity: 0.9;
      margin-top: 3px;
    }}
    .meta-pills {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 12px;
    }}
    .meta-pill {{
      font-size: 11.5px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.15);
      border: 1px solid rgba(255, 255, 255, 0.22);
      color: #fff;
      font-family: var(--font-mono);
    }}
    .meta-pill.ok {{
      background: rgba(52, 168, 83, 0.28);
      border-color: rgba(129, 201, 149, 0.5);
    }}
    .top-actions {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }}
    .btn {{
      appearance: none;
      border: 1px solid rgba(255, 255, 255, 0.28);
      background: rgba(255, 255, 255, 0.14);
      color: #ffffff;
      font: inherit;
      font-size: 12.5px;
      font-weight: 600;
      padding: 8px 13px;
      border-radius: 999px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background 0.15s ease, transform 0.12s ease;
    }}
    .btn:hover {{ background: rgba(255, 255, 255, 0.24); transform: translateY(-1px); }}
    .btn-light {{
      background: #ffffff;
      color: #174ea6;
      border-color: #ffffff;
    }}
    .btn-light:hover {{ background: #edf3fe; }}
    .btn-surface {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
    }}
    .btn-surface:hover {{ background: var(--surface-hover); }}

    .filter-bar {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 12px 16px;
      box-shadow: var(--shadow-sm);
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 18px;
    }}
    .filter-group {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      align-items: center;
    }}
    .filter-bar label {{
      font-size: 11.5px;
      font-weight: 600;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 6px;
    }}
    .filter-bar select, .filter-bar input[type="search"] {{
      font: inherit;
      font-size: 12.5px;
      color: var(--text);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 6px 10px;
      outline: none;
    }}
    .filter-bar select:focus, .filter-bar input[type="search"]:focus {{
      border-color: var(--primary);
      box-shadow: 0 0 0 3px var(--primary-soft);
    }}
    .seg-group {{
      display: inline-flex;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px;
    }}
    .seg-btn {{
      border: none;
      background: transparent;
      color: var(--text-muted);
      font: inherit;
      font-size: 12px;
      font-weight: 600;
      padding: 5px 11px;
      border-radius: 999px;
      cursor: pointer;
    }}
    .seg-btn.active {{
      background: var(--primary);
      color: #ffffff;
    }}

    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 18px;
    }}
    @media (max-width: 1220px) {{ .kpi-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }} }}
    @media (max-width: 720px) {{ .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px 18px;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 6px;
      position: relative;
      overflow: hidden;
      transition: transform 0.15s ease, box-shadow 0.15s ease;
    }}
    .kpi-card:hover {{ transform: translateY(-2px); box-shadow: var(--shadow-md); }}
    .kpi-card::before {{
      content: "";
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 3.5px;
      background: var(--accent, var(--primary));
    }}
    .kpi-label {{
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
    }}
    .kpi-value {{
      font-size: 27px;
      font-weight: 700;
      letter-spacing: -0.03em;
      color: var(--text);
      line-height: 1.1;
    }}
    .kpi-sub {{
      font-size: 12px;
      color: var(--text-muted);
    }}

    .charts-grid {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 16px;
      margin-bottom: 18px;
    }}
    @media (max-width: 1120px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
      box-shadow: var(--shadow-sm);
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
    }}
    .card-title {{
      font-size: 14.5px;
      font-weight: 700;
      margin: 0;
    }}
    .card-badge {{
      font-size: 11px;
      font-weight: 600;
      padding: 3px 9px;
      border-radius: 999px;
      background: var(--primary-soft);
      color: var(--primary);
    }}
    .bar-list {{
      display: flex;
      flex-direction: column;
      gap: 11px;
    }}
    .bar-item {{
      cursor: pointer;
      padding: 4px 6px;
      border-radius: 8px;
      transition: background 0.12s ease;
    }}
    .bar-item:hover {{ background: var(--surface-hover); }}
    .bar-top {{
      display: flex;
      justify-content: space-between;
      font-size: 12.5px;
      margin-bottom: 5px;
    }}
    .bar-name {{ font-family: var(--font-mono); font-weight: 600; }}
    .bar-num {{ color: var(--text-muted); font-weight: 600; }}
    .bar-track {{
      height: 9px;
      border-radius: 999px;
      background: var(--border-soft);
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }}
    .donut-wrap {{
      display: flex;
      align-items: center;
      gap: 18px;
      flex-wrap: wrap;
    }}
    .donut-legend {{
      flex: 1;
      min-width: 150px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }}
    .legend-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 12px;
      cursor: pointer;
      padding: 3px 6px;
      border-radius: 6px;
    }}
    .legend-row:hover {{ background: var(--surface-hover); }}
    .legend-left {{ display: flex; align-items: center; gap: 8px; min-width: 0; }}
    .legend-dot {{ width: 10px; height: 10px; border-radius: 3px; flex-shrink: 0; }}
    .legend-lbl {{
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      font-weight: 600;
    }}

    .timeline-card {{ margin-bottom: 18px; }}
    .timeline-svg {{ width: 100%; height: 170px; display: block; }}

    .table-wrap {{
      overflow-x: auto;
      border: 1px solid var(--border-soft);
      border-radius: 12px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }}
    th {{
      text-align: left;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      background: var(--surface-alt);
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }}
    td {{
      padding: 9px 12px;
      border-bottom: 1px solid var(--border-soft);
      vertical-align: middle;
      white-space: nowrap;
    }}
    tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: var(--surface-hover); }}
    .mono {{ font-family: var(--font-mono); font-size: 11.5px; }}
    .pill {{
      display: inline-flex;
      align-items: center;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      font-family: var(--font-mono);
    }}
    .pill.green {{ background: var(--green-bg); color: var(--green); }}
    .pill.amber {{ background: var(--amber-bg); color: var(--amber); }}
    .pill.red {{ background: var(--red-bg); color: var(--red); }}
    .pill.purple {{ background: var(--purple-bg); color: var(--purple); }}
    .pill.blue {{ background: var(--primary-soft); color: var(--primary); }}
    .pill.teal {{ background: var(--teal-bg); color: var(--teal); }}

    .compliance-strip {{
      margin-top: 14px;
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--green-bg);
      color: var(--green);
      font-size: 12px;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .empty-state {{
      text-align: center;
      padding: 32px 16px;
      color: var(--text-muted);
      font-size: 13px;
    }}
    .footer-note {{
      margin-top: 18px;
      font-size: 11.5px;
      color: var(--text-subtle);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .trace-btn {{
      border: none;
      background: transparent;
      color: var(--primary);
      font-family: var(--font-mono);
      font-size: 11.5px;
      cursor: pointer;
      padding: 0;
      text-decoration: underline dotted;
    }}
    .toast {{
      position: fixed;
      bottom: 20px;
      right: 20px;
      background: #182230;
      color: #fff;
      padding: 10px 16px;
      border-radius: 10px;
      font-size: 12.5px;
      font-weight: 600;
      box-shadow: var(--shadow-md);
      opacity: 0;
      pointer-events: none;
      transition: opacity 0.2s ease;
    }}
    .toast.show {{ opacity: 1; }}
    @media print {{
      .filter-bar, .top-actions, .toast {{ display: none !important; }}
      body {{ background: #fff !important; color: #000 !important; }}
      .shell {{ padding: 0; max-width: none; }}
      .card, .kpi-card {{ box-shadow: none !important; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div>
        <div class="brand-row">
          <div class="brand-icon" aria-hidden="true">
            <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/>
              <path d="M9 12l2 2 4-4"/>
            </svg>
          </div>
          <div>
            <h1 class="brand-title">SAP AI Governance, Digital Access &amp; FinOps Cockpit</h1>
            <div class="brand-sub" id="sub-usecase"></div>
          </div>
        </div>
        <div class="meta-pills" id="meta-pills"></div>
      </div>
      <div class="top-actions">
        {back_btn_html}
        {live_controls_html}
        <label class="btn" title="Load a fresh JSON export from BigQuery (bq query --format=json)">
          <input type="file" id="file-json-upload" accept=".json,application/json" style="display:none">
          <span>Upload BQ JSON</span>
        </label>
        <button type="button" class="btn" id="btn-export-csv">Export CSV</button>
        <button type="button" class="btn" id="btn-theme">Dark / Light</button>
        <button type="button" class="btn btn-light" id="btn-print">Print / PDF</button>
      </div>
    </header>

    <div id="live-status-banner" style="display:none;margin-bottom:14px;padding:10px 16px;border-radius:12px;border:1px solid var(--border);background:var(--surface);font-size:12.5px;color:var(--text-muted);align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
      <span id="live-status-text"></span>
      <button type="button" class="btn btn-surface" id="btn-load-sample" style="display:none">Load Sample Preview</button>
    </div>

    <section class="filter-bar">
      <div class="filter-group">
        <div class="seg-group" role="group" aria-label="Time range">
          <button type="button" class="seg-btn active" data-window="all">All Loaded</button>
          <button type="button" class="seg-btn" data-window="1h">1h</button>
          <button type="button" class="seg-btn" data-window="24h">24h</button>
          <button type="button" class="seg-btn" data-window="7d">7d</button>
          <button type="button" class="seg-btn" data-window="30d">30d</button>
        </div>
        <label>Agent / Cloud Run
          <select id="filter-cloudrun"><option value="">All Agents</option></select>
        </label>
        <label>SAP Service
          <select id="filter-service"><option value="">All Services</option></select>
        </label>
        <label>Policy Decision
          <select id="filter-decision"><option value="">All Decisions</option></select>
        </label>
        <label style="cursor:pointer">
          <input type="checkbox" id="filter-hide-cp"> Hide MCP Control Plane
        </label>
      </div>
      <div class="filter-group">
        <input type="search" id="filter-search" placeholder="Search service, principal, trace ID…" style="min-width:200px">
        <button type="button" class="btn btn-surface" id="btn-reset-filters">Reset</button>
      </div>
    </section>

    <section class="kpi-grid" id="kpi-grid"></section>

    <section class="charts-grid">
      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Calls by SAP OData Service</h2>
          <span class="card-badge" id="badge-svc-count">0 services</span>
        </div>
        <div class="bar-list" id="chart-services"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Governance &amp; Security Decisions</h2>
          <span class="card-badge">Click slice to filter</span>
        </div>
        <div class="donut-wrap" id="chart-decisions"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">SAP Digital Access License Meter</h2>
          <span class="card-badge">SAP API Policy</span>
        </div>
        <div class="donut-wrap" id="chart-digital-access"></div>
        <div class="compliance-strip" id="compliance-strip"></div>
      </div>
    </section>

    <section class="card timeline-card">
      <div class="card-head">
        <h2 class="card-title">Invocation &amp; Guardrail Timeline</h2>
        <span class="card-badge" id="badge-timeline">Allowed vs. Guardrail / Error</span>
      </div>
      <div id="chart-timeline"></div>
    </section>

    <section class="card">
      <div class="card-head">
        <h2 class="card-title">Zero-JWT-Leak Governance Audit Trail</h2>
        <span class="card-badge" id="badge-table-count">0 events</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>SAP Service</th>
              <th>Principal Hash</th>
              <th>Verb</th>
              <th>Digital Access</th>
              <th>Policy Decision</th>
              <th>HTTP</th>
              <th>Latency</th>
              <th>Est. Tokens</th>
              <th>Trace ID</th>
            </tr>
          </thead>
          <tbody id="audit-tbody"></tbody>
        </table>
      </div>
    </section>

    <footer class="footer-note">
      <span id="footer-source"></span>
      <span>Powered by Customer-Owned BigQuery Sink (<code>v_sap_byomcp_bi_flat_telemetry</code>) · Zero Plaintext JWTs / Secrets · Ref Arch 137800 Pattern 1</span>
    </footer>
  </div>

  <div class="toast" id="toast"></div>

  <script{script_nonce_attr}>
    const META = {meta_json};
    let ALL_ROWS = {rows_json};

    const _urlParams = new URLSearchParams(window.location.search || '');
    const state = {{
      window: 'all',
      cloudRun: _urlParams.get('service') || '',
      service: '',
      decision: '',
      hideControlPlane: false,
      search: ''
    }};

    const PALETTE = ['#1a73e8', '#7627bb', '#007b83', '#137333', '#e37400', '#c5221f', '#3c4043', '#0b57d0'];

    function decisionColor(d) {{
      if (!d) return '#5f6368';
      if (d.startsWith('ALLOWED')) return '#137333';
      if (d === 'BLOCKED_UNFILTERED_SCAN' || d === 'HITL_CONFIRMATION_REQUIRED' || d === 'RATE_LIMITED') return '#e37400';
      if (d === 'SAP_ODATA_QUERY_ERROR') return '#7627bb';
      if (d.startsWith('BLOCKED') || d === 'SAP_AUTH_DENIED') return '#c5221f';
      return '#5f6368';
    }}

    function decisionPillClass(d) {{
      if (!d) return 'blue';
      if (d.startsWith('ALLOWED')) return 'green';
      if (d === 'BLOCKED_UNFILTERED_SCAN' || d === 'HITL_CONFIRMATION_REQUIRED' || d === 'RATE_LIMITED') return 'amber';
      if (d === 'SAP_ODATA_QUERY_ERROR') return 'purple';
      if (d.startsWith('BLOCKED') || d === 'SAP_AUTH_DENIED') return 'red';
      return 'blue';
    }}

    function daColor(cat) {{
      if (cat === 'FREE_READ' || cat === 'FREE_SIMULATION') return '#137333';
      if (cat === 'BILLABLE_DOCUMENT_CREATE') return '#e37400';
      if (cat === 'MCP_CONTROL_PLANE') return '#1a73e8';
      if (cat && cat.startsWith('BLOCKED')) return '#c5221f';
      return '#7627bb';
    }}

    function esc(s) {{
      return String(s == null ? '' : s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }}

    function fmtNum(n) {{
      return Number(n || 0).toLocaleString();
    }}

    function showToast(msg) {{
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.classList.add('show');
      setTimeout(() => el.classList.remove('show'), 2200);
    }}

    function parseTs(ts) {{
      if (!ts) return NaN;
      const normalized = String(ts).includes('T') ? ts : String(ts).replace(' ', 'T').replace(/ UTC$/, 'Z');
      return Date.parse(normalized);
    }}

    function percentile(arr, p) {{
      if (!arr.length) return 0;
      const sorted = [...arr].sort((a, b) => a - b);
      const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
      return sorted[idx];
    }}

    function getFilteredRows() {{
      const nowMs = Date.now();
      const winMs = {{ '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 }}[state.window] || 0;
      const q = state.search.trim().toLowerCase();
      return ALL_ROWS.filter((r) => {{
        if (winMs) {{
          const t = parseTs(r.event_ts);
          if (!Number.isNaN(t) && (nowMs - t) > winMs) return false;
        }}
        if (state.cloudRun && r.cloud_run_service !== state.cloudRun) return false;
        if (state.service && r.sap_service !== state.service) return false;
        if (state.decision && r.policy_decision !== state.decision) return false;
        if (state.hideControlPlane && r.digital_access_category === 'MCP_CONTROL_PLANE') return false;
        if (q) {{
          const hay = `${{r.cloud_run_service}} ${{r.sap_service}} ${{r.mcp_tool}} ${{r.principal_hash}} ${{r.policy_decision}} ${{r.digital_access_category}} ${{r.trace_id}} ${{r.correlation_id}} ${{r.http_status}}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }}
        return true;
      }});
    }}

    function renderDonut(containerId, entries, colorFn, onClickKey) {{
      const el = document.getElementById(containerId);
      const total = entries.reduce((a, b) => a + b[1], 0);
      if (!total) {{
        el.innerHTML = '<div class="empty-state">No events match current filters.</div>';
        return;
      }}
      const r = 56, cx = 74, cy = 74, circ = 2 * Math.PI * r;
      let offset = 0;
      const slices = entries.map(([label, count], idx) => {{
        const frac = count / total;
        const dash = frac * circ;
        const col = colorFn(label, idx);
        const seg = `<circle cx="${{cx}}" cy="${{cy}}" r="${{r}}" fill="none" stroke="${{col}}" stroke-width="20" stroke-dasharray="${{dash.toFixed(2)}} ${{(circ - dash).toFixed(2)}}" stroke-dashoffset="${{(-offset).toFixed(2)}}" transform="rotate(-90 ${{cx}} ${{cy}})" style="cursor:pointer" data-click-${{onClickKey}}="${{esc(label)}}"><title>${{esc(label)}}: ${{fmtNum(count)}} (${{Math.round(frac * 100)}}%)</title></circle>`;
        offset += dash;
        return seg;
      }}).join('');

      const legend = entries.slice(0, 7).map(([label, count], idx) => {{
        const pct = Math.round((count / total) * 100);
        const col = colorFn(label, idx);
        return `<div class="legend-row" data-click-${{onClickKey}}="${{esc(label)}}">
          <div class="legend-left"><span class="legend-dot" style="background:${{col}}"></span><span class="legend-lbl mono" title="${{esc(label)}}">${{esc(label)}}</span></div>
          <span class="bar-num">${{fmtNum(count)}} (${{pct}}%)</span>
        </div>`;
      }}).join('');

      el.innerHTML = `
        <svg width="148" height="148" viewBox="0 0 148 148" aria-label="Distribution donut chart">
          <circle cx="${{cx}}" cy="${{cy}}" r="${{r}}" fill="none" stroke="var(--border-soft)" stroke-width="20"/>
          ${{slices}}
          <text x="${{cx}}" y="${{cy - 2}}" text-anchor="middle" fill="var(--text)" font-size="20" font-weight="700">${{fmtNum(total)}}</text>
          <text x="${{cx}}" y="${{cy + 14}}" text-anchor="middle" fill="var(--text-muted)" font-size="10.5" font-weight="600">EVENTS</text>
        </svg>
        <div class="donut-legend">${{legend}}</div>`;
    }}

    function renderTimeline(rows) {{
      const el = document.getElementById('chart-timeline');
      if (!rows.length) {{
        el.innerHTML = '<div class="empty-state">No events in selected window.</div>';
        return;
      }}
      const parsed = rows.map((r) => ({{ r, ms: parseTs(r.event_ts) }})).filter((x) => !Number.isNaN(x.ms));
      if (!parsed.length) {{
        el.innerHTML = '<div class="empty-state">Timestamps unavailable for timeline chart.</div>';
        return;
      }}
      const minMs = Math.min(...parsed.map((x) => x.ms));
      const maxMs = Math.max(...parsed.map((x) => x.ms));
      const spanH = (maxMs - minMs) / 3600e3;
      const bucketMs = spanH <= 2 ? 300e3 : spanH <= 48 ? 3600e3 : 86400e3;
      const buckets = new Map();
      for (const {{ r, ms }} of parsed) {{
        const key = Math.floor(ms / bucketMs) * bucketMs;
        if (!buckets.has(key)) buckets.set(key, {{ ok: 0, guard: 0, err: 0 }});
        const b = buckets.get(key);
        if ((r.policy_decision || '').startsWith('ALLOWED') && r.http_status < 400) b.ok += 1;
        else if ((r.policy_decision || '').startsWith('BLOCKED') || r.policy_decision === 'RATE_LIMITED' || r.policy_decision === 'HITL_CONFIRMATION_REQUIRED') b.guard += 1;
        else b.err += 1;
      }}
      const keys = [...buckets.keys()].sort((a, b) => a - b).slice(-32);
      const maxVal = Math.max(1, ...keys.map((k) => buckets.get(k).ok + buckets.get(k).guard + buckets.get(k).err));
      const W = 960, H = 165, padL = 36, padR = 12, padT = 14, padB = 28;
      const plotW = W - padL - padR, plotH = H - padT - padB;
      const step = plotW / Math.max(1, keys.length);
      const barW = Math.max(8, Math.min(34, step * 0.65));

      const bars = keys.map((k, i) => {{
        const b = buckets.get(k);
        const x = padL + i * step + (step - barW) / 2;
        const hOk = (b.ok / maxVal) * plotH;
        const hGuard = (b.guard / maxVal) * plotH;
        const hErr = (b.err / maxVal) * plotH;
        const yOk = padT + plotH - hOk;
        const yGuard = yOk - hGuard;
        const yErr = yGuard - hErr;
        const d = new Date(k);
        const lbl = bucketMs >= 86400e3
          ? d.toISOString().slice(5, 10)
          : d.toISOString().slice(11, 16);
        const showLbl = keys.length <= 12 || i % Math.ceil(keys.length / 10) === 0;
        const tip = `${{d.toISOString().slice(0, 16).replace('T', ' ')}} UTC — Allowed: ${{b.ok}}, Guardrail Blocked: ${{b.guard}}, Error: ${{b.err}}`;
        return `<g>
          <title>${{tip}}</title>
          ${{hOk ? `<rect x="${{x.toFixed(1)}}" y="${{yOk.toFixed(1)}}" width="${{barW.toFixed(1)}}" height="${{hOk.toFixed(1)}}" rx="3" fill="#1a73e8"/>` : ''}}
          ${{hGuard ? `<rect x="${{x.toFixed(1)}}" y="${{yGuard.toFixed(1)}}" width="${{barW.toFixed(1)}}" height="${{hGuard.toFixed(1)}}" rx="3" fill="#e37400"/>` : ''}}
          ${{hErr ? `<rect x="${{x.toFixed(1)}}" y="${{yErr.toFixed(1)}}" width="${{barW.toFixed(1)}}" height="${{hErr.toFixed(1)}}" rx="3" fill="#c5221f"/>` : ''}}
          ${{showLbl ? `<text x="${{(x + barW / 2).toFixed(1)}}" y="${{H - 8}}" text-anchor="middle" fill="var(--text-subtle)" font-size="10">${{lbl}}</text>` : ''}}
        </g>`;
      }}).join('');

      el.innerHTML = `<svg class="timeline-svg" viewBox="0 0 ${{W}} ${{H}}" preserveAspectRatio="none">
        <line x1="${{padL}}" y1="${{padT}}" x2="${{W - padR}}" y2="${{padT}}" stroke="var(--border-soft)" stroke-dasharray="3 3"/>
        <line x1="${{padL}}" y1="${{padT + plotH / 2}}" x2="${{W - padR}}" y2="${{padT + plotH / 2}}" stroke="var(--border-soft)" stroke-dasharray="3 3"/>
        <line x1="${{padL}}" y1="${{padT + plotH}}" x2="${{W - padR}}" y2="${{padT + plotH}}" stroke="var(--border)"/>
        <text x="${{padL - 6}}" y="${{padT + 4}}" text-anchor="end" fill="var(--text-subtle)" font-size="10">${{maxVal}}</text>
        <text x="${{padL - 6}}" y="${{padT + plotH}}" text-anchor="end" fill="var(--text-subtle)" font-size="10">0</text>
        ${{bars}}
      </svg>`;
    }}

    function populateFilterOptions() {{
      const crSel = document.getElementById('filter-cloudrun');
      const svcSel = document.getElementById('filter-service');
      const decSel = document.getElementById('filter-decision');
      const crs = [...new Set(ALL_ROWS.map((r) => r.cloud_run_service).filter(Boolean))].sort();
      const svcs = [...new Set(ALL_ROWS.map((r) => r.sap_service).filter(Boolean))].sort();
      const decs = [...new Set(ALL_ROWS.map((r) => r.policy_decision).filter(Boolean))].sort();
      if (crSel) {{
        crSel.innerHTML = '<option value="">All Agents</option>' + crs.map((c) => `<option value="${{esc(c)}}">${{esc(c)}}</option>`).join('');
        crSel.value = state.cloudRun;
      }}
      svcSel.innerHTML = '<option value="">All Services</option>' + svcs.map((s) => `<option value="${{esc(s)}}">${{esc(s)}}</option>`).join('');
      decSel.innerHTML = '<option value="">All Decisions</option>' + decs.map((d) => `<option value="${{esc(d)}}">${{esc(d)}}</option>`).join('');
      svcSel.value = state.service;
      decSel.value = state.decision;
    }}

    function render() {{
      const rows = getFilteredRows();
      const total = rows.length;
      const dataCalls = rows.filter((r) => r.digital_access_category !== 'MCP_CONTROL_PLANE').length;
      const billableDocs = rows.reduce((acc, r) => acc + (r.billable_items || 0), 0);
      const guardBlocks = rows.filter((r) => (r.policy_decision || '').startsWith('BLOCKED') || r.policy_decision === 'RATE_LIMITED' || r.policy_decision === 'HITL_CONFIRMATION_REQUIRED' || r.policy_decision === 'SAP_AUTH_DENIED').length;
      const principals = new Set(rows.map((r) => r.principal_hash).filter((p) => p && p !== 'anonymous')).size;
      const latencies = rows.map((r) => r.latency_ms).filter((v) => v > 0);
      const p50 = Math.round(percentile(latencies, 50));
      const p95 = Math.round(percentile(latencies, 95));
      const totalTokens = rows.reduce((acc, r) => acc + (r.estimated_llm_tokens || 0), 0);
      const totalKb = (rows.reduce((acc, r) => acc + (r.response_bytes || 0), 0) / 1024).toFixed(1);

      document.getElementById('kpi-grid').innerHTML = `
        <div class="kpi-card" style="--accent:#1a73e8">
          <div class="kpi-label">Total SAP MCP Calls</div>
          <div class="kpi-value">${{fmtNum(total)}}</div>
          <div class="kpi-sub">${{fmtNum(dataCalls)}} data · ${{fmtNum(total - dataCalls)}} control plane</div>
        </div>
        <div class="kpi-card" style="--accent:${{billableDocs === 0 ? '#137333' : '#e37400'}}">
          <div class="kpi-label">SAP Digital Access</div>
          <div class="kpi-value">${{billableDocs === 0 ? '$0' : fmtNum(billableDocs)}}</div>
          <div class="kpi-sub">${{billableDocs === 0 ? '0 billable document creates' : 'Estimated billable creates'}}</div>
        </div>
        <div class="kpi-card" style="--accent:#e37400">
          <div class="kpi-label">Guardrails Enforced</div>
          <div class="kpi-value">${{fmtNum(guardBlocks)}}</div>
          <div class="kpi-sub">Anti-scrape, Read-Only &amp; Auth gates</div>
        </div>
        <div class="kpi-card" style="--accent:#7627bb">
          <div class="kpi-label">Named SAP Principals</div>
          <div class="kpi-value">${{fmtNum(principals)}}</div>
          <div class="kpi-sub">Hashed sy-uname (Zero PII)</div>
        </div>
        <div class="kpi-card" style="--accent:${{p95 < 1500 ? '#137333' : p95 < 4000 ? '#e37400' : '#c5221f'}}">
          <div class="kpi-label">SAP Latency (p50 / p95)</div>
          <div class="kpi-value">${{fmtNum(p50)}}<span style="font-size:15px;font-weight:600;color:var(--text-muted)"> / ${{fmtNum(p95)}} ms</span></div>
          <div class="kpi-sub">End-to-end Cloud Run → SAP ICM</div>
        </div>
        <div class="kpi-card" style="--accent:#007b83">
          <div class="kpi-label">FinOps Context Volume</div>
          <div class="kpi-value">${{fmtNum(totalTokens)}}</div>
          <div class="kpi-sub">Est. LLM tokens (${{totalKb}} KB OData)</div>
        </div>`;

      // Chart 1: SAP Services
      const svcMap = new Map();
      rows.forEach((r) => svcMap.set(r.sap_service || 'odata', (svcMap.get(r.sap_service || 'odata') || 0) + 1));
      const svcEntries = [...svcMap.entries()].sort((a, b) => b[1] - a[1]);
      document.getElementById('badge-svc-count').textContent = `${{svcEntries.length}} service(s)`;
      const maxSvc = Math.max(1, ...(svcEntries.map((e) => e[1])));
      document.getElementById('chart-services').innerHTML = svcEntries.length
        ? svcEntries.slice(0, 8).map(([svc, count], idx) => `
            <div class="bar-item" data-click-service="${{esc(svc)}}">
              <div class="bar-top">
                <span class="bar-name">${{esc(svc)}}</span>
                <span class="bar-num">${{fmtNum(count)}} (${{Math.round((count / Math.max(1, total)) * 100)}}%)</span>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:${{((count / maxSvc) * 100).toFixed(1)}}%;background:${{PALETTE[idx % PALETTE.length]}}"></div></div>
            </div>`).join('')
        : '<div class="empty-state">No SAP OData service calls in window.</div>';

      // Chart 2: Policy Decisions
      const decMap = new Map();
      rows.forEach((r) => decMap.set(r.policy_decision || 'ALLOWED', (decMap.get(r.policy_decision || 'ALLOWED') || 0) + 1));
      renderDonut('chart-decisions', [...decMap.entries()].sort((a, b) => b[1] - a[1]), (lbl) => decisionColor(lbl), 'decision');

      // Chart 3: SAP Digital Access
      const daMap = new Map();
      rows.forEach((r) => daMap.set(r.digital_access_category || 'FREE_READ', (daMap.get(r.digital_access_category || 'FREE_READ') || 0) + 1));
      renderDonut('chart-digital-access', [...daMap.entries()].sort((a, b) => b[1] - a[1]), (lbl) => daColor(lbl), 'da');
      document.getElementById('compliance-strip').innerHTML = billableDocs === 0
        ? '✓ 100% Free-Tier Reads &amp; Guardrails — $0 SAP Digital Access Document Impact'
        : `⚠ ${{fmtNum(billableDocs)}} Billable Document Create(s) Metered for SAP Digital Access Reconciliation`;

      // Timeline
      renderTimeline(rows);

      // Audit Table (top 200 filtered rows)
      document.getElementById('badge-table-count').textContent = `${{fmtNum(rows.length)}} event(s)${{rows.length > 200 ? ' (showing latest 200)' : ''}}`;
      const tbody = document.getElementById('audit-tbody');
      tbody.innerHTML = rows.length
        ? rows.slice(0, 200).map((r) => {{
            const shortTs = String(r.event_ts || '').replace('T', ' ').slice(0, 19);
            const shortTrace = r.trace_id ? r.trace_id.slice(0, 12) + '…' : '—';
            const httpCls = r.http_status >= 500 ? 'red' : r.http_status >= 400 ? 'amber' : 'green';
            return `<tr>
              <td class="mono">${{esc(shortTs)}}</td>
              <td class="mono" style="font-weight:600">${{esc(r.sap_service)}}${{r.cloud_run_service ? `<div style="font-size:10px;font-weight:500;color:var(--text-subtle)">${{esc(r.cloud_run_service)}}</div>` : ''}}</td>
              <td class="mono">${{esc(r.principal_hash)}}</td>
              <td class="mono">${{esc(r.crud_verb)}}</td>
              <td><span class="pill teal">${{esc(r.digital_access_category)}}</span></td>
              <td><span class="pill ${{decisionPillClass(r.policy_decision)}}">${{esc(r.policy_decision)}}</span></td>
              <td><span class="pill ${{httpCls}}">${{r.http_status}}</span></td>
              <td class="mono">${{fmtNum(r.latency_ms)}} ms</td>
              <td class="mono">${{fmtNum(r.estimated_llm_tokens)}}</td>
              <td>${{r.trace_id ? `<button type="button" class="trace-btn" data-copy-trace="${{esc(r.trace_id)}}" title="Click to copy full W3C trace_id">${{esc(shortTrace)}}</button>` : '—'}}</td>
            </tr>`;
          }}).join('')
        : '<tr><td colspan="10"><div class="empty-state">No telemetry events match your filters. Run a prompt in Gemini Enterprise or click Reset.</div></td></tr>';

      // Bind interactive click-to-filter on bars/donuts & trace copy
      document.querySelectorAll('[data-click-service]').forEach((n) => {{
        n.addEventListener('click', () => {{
          const v = n.dataset.clickService;
          state.service = state.service === v ? '' : v;
          document.getElementById('filter-service').value = state.service;
          render();
        }});
      }});
      document.querySelectorAll('[data-click-decision]').forEach((n) => {{
        n.addEventListener('click', () => {{
          const v = n.dataset.clickDecision;
          state.decision = state.decision === v ? '' : v;
          document.getElementById('filter-decision').value = state.decision;
          render();
        }});
      }});
      document.querySelectorAll('[data-copy-trace]').forEach((btn) => {{
        btn.addEventListener('click', () => {{
          navigator.clipboard?.writeText(btn.dataset.copyTrace);
          showToast('Copied full W3C trace_id');
        }});
      }});
    }}

    function updateHeaderMeta() {{
      document.getElementById('sub-usecase').textContent = `${{META.use_case_name}} · Customer-Owned BigQuery & Zero-JWT-Leak Telemetry`;
      document.getElementById('meta-pills').innerHTML = [
        `<span class="meta-pill">Project: ${{esc(META.project_id)}}</span>`,
        `<span class="meta-pill">Dataset: ${{esc(META.dataset)}}</span>`,
        `<span class="meta-pill">Scope: ${{esc(state.cloudRun || META.service_name)}}</span>`,
        META.live_bq_enabled
          ? `<span class="meta-pill ok">&#9679; Live BigQuery</span>`
          : `<span class="meta-pill ok">&#10003; Zero-JWT-Leak · Ref Arch 137800</span>`,
        `<span class="meta-pill" id="pill-updated">Updated: ${{esc(META.generated_utc)}}</span>`
      ].join('');
      document.getElementById('footer-source').textContent = `BigQuery Source: ${{META.project_id}}.${{META.dataset}}.v_sap_byomcp_bi_flat_telemetry`;
    }}
    updateHeaderMeta();

    // Wire top & filter controls
    document.querySelectorAll('[data-window]').forEach((btn) => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('[data-window]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.window = btn.dataset.window;
        render();
      }});
    }});
    document.getElementById('filter-cloudrun')?.addEventListener('change', (e) => {{ state.cloudRun = e.target.value; updateHeaderMeta(); render(); }});
    document.getElementById('filter-service').addEventListener('change', (e) => {{ state.service = e.target.value; render(); }});
    document.getElementById('filter-decision').addEventListener('change', (e) => {{ state.decision = e.target.value; render(); }});
    document.getElementById('filter-hide-cp').addEventListener('change', (e) => {{ state.hideControlPlane = e.target.checked; render(); }});
    document.getElementById('filter-search').addEventListener('input', (e) => {{ state.search = e.target.value; render(); }});
    document.getElementById('btn-reset-filters').addEventListener('click', () => {{
      state.window = 'all'; state.cloudRun = ''; state.service = ''; state.decision = ''; state.hideControlPlane = false; state.search = '';
      document.querySelectorAll('[data-window]').forEach((b) => b.classList.toggle('active', b.dataset.window === 'all'));
      if (document.getElementById('filter-cloudrun')) document.getElementById('filter-cloudrun').value = '';
      document.getElementById('filter-service').value = '';
      document.getElementById('filter-decision').value = '';
      document.getElementById('filter-hide-cp').checked = false;
      document.getElementById('filter-search').value = '';
      updateHeaderMeta();
      render();
    }});
    document.getElementById('btn-theme').addEventListener('click', () => document.body.classList.toggle('dark'));
    document.getElementById('btn-print').addEventListener('click', () => window.print());
    document.getElementById('btn-export-csv').addEventListener('click', () => {{
      const rows = getFilteredRows();
      const cols = ['event_ts', 'cloud_run_service', 'sap_service', 'principal_hash', 'crud_verb', 'digital_access_category', 'billable_items', 'policy_decision', 'http_status', 'latency_ms', 'estimated_llm_tokens', 'trace_id'];
      const csv = [cols.join(','), ...rows.map((r) => cols.map((c) => `"${{String(r[c] ?? '').replace(/"/g, '""')}}"`).join(','))].join('\\n');
      const blob = new Blob([csv], {{ type: 'text/csv;charset=utf-8' }});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `sap-governance-audit-${{new Date().toISOString().slice(0, 10)}}.csv`;
      a.click();
      showToast(`Exported ${{rows.length}} audit rows to CSV`);
    }});
    document.getElementById('file-json-upload').addEventListener('change', async (e) => {{
      const file = e.target.files?.[0];
      if (!file) return;
      try {{
        const parsed = JSON.parse(await file.text());
        if (!Array.isArray(parsed)) throw new Error('Expected JSON array from bq query --format=json');
        ALL_ROWS = parsed.map((r) => ({{
          event_ts: r.event_ts || r.timestamp || '',
          cloud_run_service: r.cloud_run_service || '',
          principal_hash: r.principal_hash || r.caller_hash || 'anonymous',
          trace_id: r.trace_id || '',
          correlation_id: r.correlation_id || '',
          sap_service: r.sap_service || r.service_slug || 'odata',
          mcp_tool: r.mcp_tool || r.tool_name || '',
          crud_verb: String(r.crud_verb || 'read').toLowerCase(),
          digital_access_category: r.digital_access_category || 'FREE_READ',
          billable_items: Number(r.billable_items || 0),
          policy_decision: r.policy_decision || 'ALLOWED',
          http_status: Number(r.http_status || r.status_code || 200),
          latency_ms: Number(r.latency_ms || 0),
          response_bytes: Number(r.response_bytes || 0),
          estimated_llm_tokens: Number(r.estimated_llm_tokens || 0)
        }}));
        populateFilterOptions();
        render();
        showToast(`Loaded ${{ALL_ROWS.length}} fresh rows from ${{file.name}}`);
      }} catch (err) {{
        showToast('Invalid JSON file: ' + err.message);
      }}
      e.target.value = '';
    }});

    // Hosted Setup Studio live BigQuery pull + auto-refresh support
    let autoRefreshTimer = null;
    async function refreshFromLiveApi(silent, bypassCache) {{
      if (!META.live_api_url) return;
      const btn = document.getElementById('btn-refresh-live');
      const lblAuto = document.getElementById('lbl-auto-refresh');
      if (btn) {{ btn.disabled = true; if (!silent) btn.textContent = 'Syncing…'; }}
      try {{
        const qs = new URLSearchParams({{ days: '30' }});
        if (bypassCache) qs.set('nocache', '1');
        const resp = await fetch(`${{META.live_api_url}}?${{qs.toString()}}`, {{ credentials: 'same-origin' }});
        if (resp.status === 401) {{
          window.location.href = '/login';
          return;
        }}
        if (!resp.ok) throw new Error(`HTTP ${{resp.status}}`);
        const data = await resp.json();
        if (data.project_id) META.project_id = data.project_id;
        if (data.dataset) META.dataset = data.dataset;
        if (data.generated_utc) META.generated_utc = data.generated_utc;
        META.live_bq_enabled = Boolean(data.live_bq_enabled);
        const banner = document.getElementById('live-status-banner');
        const bText = document.getElementById('live-status-text');
        const bSample = document.getElementById('btn-load-sample');
        if (META.live_bq_enabled) {{
          if (btn) btn.style.display = 'inline-flex';
          if (lblAuto) lblAuto.style.display = 'inline-flex';
        }}
        if (!data.live_bq_enabled) {{
          if (banner && bText) {{
            banner.style.display = 'flex';
            bText.innerHTML = '<strong>Stateless 0-IAM Mode:</strong> Live BigQuery pull is off on this server. Upload a <code>bq query --format=json</code> file above, load sample data, or enable <code>--governance-bq-project</code> when deploying your self-hosted Setup Studio.';
            if (bSample) bSample.style.display = 'inline-flex';
          }}
        }} else if (data.error) {{
          if (banner && bText) {{
            banner.style.display = 'flex';
            bText.textContent = `BigQuery live query warning: ${{data.error}}`;
          }}
        }} else {{
          if (banner) banner.style.display = 'none';
          ALL_ROWS = Array.isArray(data.rows) ? data.rows : [];
          populateFilterOptions();
          render();
          if (!silent) showToast(`Synced ${{ALL_ROWS.length}} live BigQuery events`);
        }}
        updateHeaderMeta();
      }} catch (err) {{
        if (!silent) showToast('Live refresh failed: ' + err.message);
      }} finally {{
        if (btn) {{ btn.disabled = false; btn.innerHTML = '&#x21bb; Refresh Live'; }}
      }}
    }}

    if (META.live_api_url) {{
      const btnRef = document.getElementById('btn-refresh-live');
      const lblAuto = document.getElementById('lbl-auto-refresh');
      const chkAuto = document.getElementById('chk-auto-refresh');
      if (META.live_bq_enabled) {{
        if (btnRef) btnRef.style.display = 'inline-flex';
        if (lblAuto) lblAuto.style.display = 'inline-flex';
      }}
      btnRef?.addEventListener('click', () => refreshFromLiveApi(false, true));
      chkAuto?.addEventListener('change', (e) => {{
        if (autoRefreshTimer) {{ clearInterval(autoRefreshTimer); autoRefreshTimer = null; }}
        if (e.target.checked) {{
          refreshFromLiveApi(true, true);
          autoRefreshTimer = setInterval(() => refreshFromLiveApi(true, true), 30000);
          showToast('Live auto-refresh enabled (every 30s)');
        }}
      }});
      document.getElementById('btn-load-sample')?.addEventListener('click', () => {{
        const now = Date.now();
        const mk = (minsAgo, svc, dec, da, http, lat, tok) => ({{
          event_ts: new Date(now - minsAgo * 60000).toISOString(),
          cloud_run_service: 'sap-trial-balance-mcp',
          principal_hash: 'principal_demo_cfo01',
          trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
          sap_service: svc,
          crud_verb: dec === 'BLOCKED_READ_ONLY' ? 'create' : 'read',
          digital_access_category: da,
          billable_items: 0,
          policy_decision: dec,
          http_status: http,
          latency_ms: lat,
          response_bytes: tok * 4,
          estimated_llm_tokens: tok
        }});
        ALL_ROWS = [
          mk(2, 'journal_items', 'ALLOWED', 'FREE_READ', 200, 412, 1850),
          mk(3, 'gl_accounts', 'ALLOWED', 'FREE_READ', 200, 290, 920),
          mk(4, 'profit_center', 'ALLOWED', 'FREE_READ', 200, 245, 640),
          mk(5, 'journal_items', 'BLOCKED_UNFILTERED_SCAN', 'BLOCKED_READ', 403, 1.2, 0),
          mk(7, 'company_code', 'ALLOWED', 'FREE_READ', 200, 198, 410),
          mk(12, 'supplier_invoice', 'BLOCKED_READ_ONLY', 'BLOCKED_MUTATION', 403, 0.9, 0)
        ];
        populateFilterOptions();
        render();
        showToast('Loaded 6 illustrative preview events');
      }});
      refreshFromLiveApi(true);
    }}

    populateFilterOptions();
    render();
  </script>
</body>
</html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Material 3 Executive SAP Governance HTML Dashboard from BigQuery JSON.")
    ap.add_argument("--input", required=True, help="Path to JSON array exported via `bq query --format=json` (or '-' for stdin).")
    ap.add_argument("--output", default="SAP_GOVERNANCE_DASHBOARD.html", help="Output standalone HTML path.")
    ap.add_argument("--project", default="<PROJECT_ID>", help="GCP Project ID.")
    ap.add_argument("--dataset", default="sap_mcp_governance", help="BigQuery governance dataset.")
    ap.add_argument("--service", default="sap-odata-mcp", help="Cloud Run BYO-MCP service name.")
    ap.add_argument("--usecase", default="SAP Enterprise Agent", help="Business use-case display name.")
    ap.add_argument("--autonomy", default="read_only", help="Autonomy mode (read_only / hitl_crud / autonomous_crud).")
    args = ap.parse_args()

    raw_text = sys.stdin.read() if args.input == "-" else pathlib.Path(args.input).read_text(encoding="utf-8")
    raw_text = raw_text.strip()
    rows = json.loads(raw_text) if raw_text else []
    if not isinstance(rows, list):
        raise SystemExit("Input JSON must be an array of telemetry row objects.")

    html_doc = build_dashboard_html(
        rows,
        project_id=args.project,
        dataset=args.dataset,
        service_name=args.service,
        use_case_name=args.usecase,
        autonomy_mode=args.autonomy,
    )
    out_path = pathlib.Path(args.output)
    out_path.write_text(html_doc, encoding="utf-8")
    print(f"✅ Built interactive Executive Governance Dashboard: {out_path} ({len(rows)} telemetry events)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
