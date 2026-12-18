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
        "session_id": str(_pick("session_id", default="")).strip(),
        "invocation_id": str(_pick("invocation_id", default="")).strip(),
        "prompt_hash": str(_pick("prompt_hash", default="")).strip(),
        "prompt_preview": str(_pick("prompt_preview", default="")).strip(),
        "odata_target": str(_pick("odata_target", default="")).strip(),
        "decision_detail": str(_pick("decision_detail", default="")).strip(),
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
    upload_btn_style = ' style="display:none"' if live_bq_enabled else ""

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
    tbody tr[data-triage-idx] {{ cursor: pointer; }}
    .target-cell {{
      max-width: 240px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .turn-list {{ display: flex; flex-direction: column; gap: 12px; }}
    .turn-card {{
      border: 1px solid var(--border);
      border-radius: 12px;
      background: var(--surface-alt);
      padding: 13px 15px;
      cursor: pointer;
      transition: border-color 0.15s ease, background 0.15s ease;
    }}
    .turn-card:hover {{ border-color: var(--primary); background: var(--surface-hover); }}
    .turn-head {{
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }}
    .turn-prompt {{
      font-size: 13px;
      font-weight: 600;
      color: var(--text);
      line-height: 1.4;
      word-break: break-word;
    }}
    .turn-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      font-size: 11.5px;
      color: var(--text-muted);
      margin-top: 4px;
    }}
    .turn-steps {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 8px;
    }}
    .step-chip {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 9px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 11px;
      font-family: var(--font-mono);
      color: var(--text);
    }}
    .triage-backdrop {{
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.48);
      backdrop-filter: blur(2px);
      z-index: 900;
      display: none;
      justify-content: flex-end;
    }}
    .triage-backdrop.open {{ display: flex; }}
    .triage-drawer {{
      width: min(560px, 96vw);
      height: 100%;
      background: var(--surface);
      color: var(--text);
      box-shadow: -8px 0 32px rgba(15, 23, 42, 0.22);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }}
    .triage-head {{
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: var(--surface-alt);
    }}
    .triage-body {{
      padding: 18px 20px 28px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }}
    .triage-sec {{
      border: 1px solid var(--border-soft);
      border-radius: 12px;
      padding: 13px 15px;
      background: var(--surface-alt);
    }}
    .triage-sec-title {{
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin-bottom: 8px;
    }}
    .prompt-box {{
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      font-size: 12.5px;
      line-height: 1.5;
      color: var(--text);
      word-break: break-word;
    }}
    .prompt-box.zero-pii {{
      border-color: var(--green);
      background: var(--green-bg);
      color: var(--green);
      font-size: 12px;
    }}
    .triage-kv-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
      margin-top: 10px;
    }}
    .triage-kv {{
      background: var(--surface);
      border: 1px solid var(--border-soft);
      border-radius: 8px;
      padding: 7px 9px;
      min-width: 0;
    }}
    .triage-k {{ font-size: 10px; text-transform: uppercase; color: var(--text-subtle); font-weight: 700; }}
    .triage-v {{
      font-family: var(--font-mono);
      font-size: 11.5px;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }}
    .wf-item {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border-radius: 9px;
      border: 1px solid var(--border-soft);
      background: var(--surface);
      margin-top: 6px;
      cursor: pointer;
      font-size: 12px;
    }}
    .wf-item.active {{ border-color: var(--primary); box-shadow: 0 0 0 2px var(--primary-soft); }}
    .triage-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .triage-link-btn {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 7px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--primary);
      font-size: 12px;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
    }}
    .triage-link-btn:hover {{ background: var(--primary-soft); border-color: var(--primary); }}
    @media print {{
      .filter-bar, .top-actions, .toast, .triage-backdrop {{ display: none !important; }}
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
        <label class="btn" id="lbl-upload-json"{upload_btn_style} title="Offline mode: load a JSON export from bq query --format=json">
          <input type="file" id="file-json-upload" accept=".json,application/json" style="display:none">
          <span>Upload BQ JSON</span>
        </label>
        <button type="button" class="btn" id="btn-export-csv">Export CSV</button>
        <button type="button" class="btn btn-light" id="btn-print">Print / PDF</button>
        <button type="button" class="btn" id="btn-theme" title="Toggle Dark / Light theme" aria-label="Toggle Dark / Light theme">&#9790;</button>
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
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
          <h2 class="card-title">Zero-JWT-Leak Governance Audit Trail</h2>
          <div class="seg-group" role="group" aria-label="Audit view mode">
            <button type="button" class="seg-btn active" data-audit-view="table">All Events</button>
            <button type="button" class="seg-btn" data-audit-view="turns">Group by Prompt Turn</button>
          </div>
        </div>
        <span class="card-badge" id="badge-table-count">0 events · Click any row to triage</span>
      </div>
      <div id="audit-table-wrap" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th id="th-timestamp">Timestamp (Local)</th>
              <th>SAP Service</th>
              <th>Prompt / OData Target</th>
              <th>Principal Hash</th>
              <th>Verb</th>
              <th>Digital Access</th>
              <th>Policy Decision</th>
              <th>HTTP</th>
              <th>Latency</th>
              <th>Est. Tokens</th>
              <th>Trace / Triage</th>
            </tr>
          </thead>
          <tbody id="audit-tbody"></tbody>
        </table>
      </div>
      <div id="audit-turns-wrap" class="turn-list" style="display:none"></div>
    </section>

    <footer class="footer-note">
      <span id="footer-source"></span>
      <span>Powered by Customer-Owned BigQuery Sink (<code>v_sap_byomcp_bi_flat_telemetry</code>) · Zero Plaintext JWTs / Secrets · Ref Arch 137800 Pattern 1</span>
    </footer>
  </div>

  <div class="triage-backdrop" id="triage-backdrop" role="dialog" aria-modal="true" aria-label="Prompt and Trace Triage">
    <aside class="triage-drawer">
      <div class="triage-head">
        <div>
          <div style="font-size:15px;font-weight:700">Prompt &amp; Trace Triage Inspector</div>
          <div style="font-size:11.5px;color:var(--text-muted)" id="triage-subtitle">Correlating Gemini Enterprise prompt turn → SAP OData call</div>
        </div>
        <button type="button" class="btn btn-surface" id="btn-close-triage">Close &times;</button>
      </div>
      <div class="triage-body" id="triage-body"></div>
    </aside>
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
      search: '',
      auditView: 'table'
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
      const raw = String(ts).trim();
      const normalized = raw.includes('T') ? raw : raw.replace(' ', 'T').replace(/ UTC$/, 'Z');
      return Date.parse(normalized);
    }}

    const LOCAL_TZ_SHORT = (() => {{
      try {{
        const parts = new Intl.DateTimeFormat(undefined, {{ timeZoneName: 'short' }}).formatToParts(new Date());
        return parts.find((p) => p.type === 'timeZoneName')?.value || 'Local';
      }} catch {{
        return 'Local';
      }}
    }})();

    function _pad2(n) {{ return String(n).padStart(2, '0'); }}

    function fmtLocalDateTime(ts, includeSeconds = true, includeTz = false) {{
      const ms = typeof ts === 'number' ? ts : parseTs(ts);
      if (Number.isNaN(ms)) return String(ts || '—');
      const d = new Date(ms);
      const base = `${{d.getFullYear()}}-${{_pad2(d.getMonth() + 1)}}-${{_pad2(d.getDate())}} ${{_pad2(d.getHours())}}:${{_pad2(d.getMinutes())}}${{includeSeconds ? ':' + _pad2(d.getSeconds()) : ''}}`;
      return includeTz ? `${{base}} ${{LOCAL_TZ_SHORT}}` : base;
    }}

    function fmtLocalTime(ts, includeSeconds = true) {{
      const ms = typeof ts === 'number' ? ts : parseTs(ts);
      if (Number.isNaN(ms)) return '—';
      const d = new Date(ms);
      return `${{_pad2(d.getHours())}}:${{_pad2(d.getMinutes())}}${{includeSeconds ? ':' + _pad2(d.getSeconds()) : ''}}`;
    }}

    function fmtLocalMonthDay(ms) {{
      const d = new Date(ms);
      return `${{_pad2(d.getMonth() + 1)}}-${{_pad2(d.getDate())}}`;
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
          const hay = `${{r.cloud_run_service}} ${{r.sap_service}} ${{r.mcp_tool}} ${{r.principal_hash}} ${{r.policy_decision}} ${{r.digital_access_category}} ${{r.trace_id}} ${{r.correlation_id}} ${{r.session_id}} ${{r.invocation_id}} ${{r.prompt_hash}} ${{r.prompt_preview}} ${{r.odata_target}} ${{r.decision_detail}} ${{r.http_status}}`.toLowerCase();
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
        const lbl = bucketMs >= 86400e3
          ? fmtLocalMonthDay(k)
          : fmtLocalTime(k, false);
        const showLbl = keys.length <= 12 || i % Math.ceil(keys.length / 10) === 0;
        const tip = `${{fmtLocalDateTime(k, false, true)}} — Allowed: ${{b.ok}}, Guardrail Blocked: ${{b.guard}}, Error: ${{b.err}}`;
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
          <div class="kpi-label">FinOps Context &amp; Est. Spend</div>
          <div class="kpi-value">${{fmtNum(totalTokens)}}<span style="font-size:14px;font-weight:600;color:var(--text-muted)"> tok</span></div>
          <div class="kpi-sub">Est. ~$${{((totalTokens / 1e6) * 0.10).toFixed(4)}} LLM context &middot; ${{totalKb}} KB OData</div>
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

      // Audit Table & Group-by-Prompt-Turn View
      const visibleRows = rows.slice(0, 200);
      window.__VISIBLE_AUDIT_ROWS = visibleRows;
      document.getElementById('badge-table-count').textContent = `${{fmtNum(rows.length)}} event(s)${{rows.length > 200 ? ' (showing latest 200)' : ''}} · Click any row to triage`;

      const tableWrap = document.getElementById('audit-table-wrap');
      const turnsWrap = document.getElementById('audit-turns-wrap');
      if (tableWrap && turnsWrap) {{
        tableWrap.style.display = state.auditView === 'table' ? 'block' : 'none';
        turnsWrap.style.display = state.auditView === 'turns' ? 'flex' : 'none';
      }}

      const tbody = document.getElementById('audit-tbody');
      tbody.innerHTML = visibleRows.length
        ? visibleRows.map((r, idx) => {{
            const localTs = fmtLocalDateTime(r.event_ts, true, false);
            const utcTip = String(r.event_ts || '').replace('T', ' ').slice(0, 19) + ' UTC';
            const shortTrace = r.trace_id ? r.trace_id.slice(0, 10) + '…' : '—';
            const httpCls = r.http_status >= 500 ? 'red' : r.http_status >= 400 ? 'amber' : 'green';
            const targetLine = r.odata_target || r.mcp_tool || r.mcp_method || '—';
            const promptLine = r.prompt_preview
              ? `Prompt: "${{r.prompt_preview}}"`
              : (r.prompt_hash ? `${{r.prompt_hash}}${{r.invocation_id ? ' · inv ' + r.invocation_id.slice(0, 10) : ''}}` : (r.decision_detail || ''));
            return `<tr data-triage-idx="${{idx}}" title="Click to open Prompt & Trace Triage Inspector">
              <td class="mono" title="UTC: ${{esc(utcTip)}}">${{esc(localTs)}}</td>
              <td class="mono" style="font-weight:600">${{esc(r.sap_service)}}${{r.cloud_run_service ? `<div style="font-size:10px;font-weight:500;color:var(--text-subtle)">${{esc(r.cloud_run_service)}}</div>` : ''}}</td>
              <td class="target-cell">
                <div class="mono" style="font-weight:600;overflow:hidden;text-overflow:ellipsis" title="${{esc(targetLine)}}">${{esc(targetLine)}}</div>
                ${{promptLine ? `<div style="font-size:10.5px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis" title="${{esc(promptLine)}}">${{esc(promptLine)}}</div>` : ''}}
              </td>
              <td class="mono">${{esc(r.principal_hash)}}</td>
              <td class="mono">${{esc(r.crud_verb)}}</td>
              <td><span class="pill teal">${{esc(r.digital_access_category)}}</span></td>
              <td><span class="pill ${{decisionPillClass(r.policy_decision)}}">${{esc(r.policy_decision)}}</span></td>
              <td><span class="pill ${{httpCls}}">${{r.http_status}}</span></td>
              <td class="mono">${{fmtNum(r.latency_ms)}} ms</td>
              <td class="mono">${{fmtNum(r.estimated_llm_tokens)}}</td>
              <td>
                <button type="button" class="trace-btn" data-open-triage="${{idx}}" title="Inspect prompt turn, sibling SAP calls & Cloud Trace">${{esc(shortTrace)}} &rarr;</button>
              </td>
            </tr>`;
          }}).join('')
        : '<tr><td colspan="11"><div class="empty-state">No telemetry events match your filters. Run a prompt in Gemini Enterprise or click Reset.</div></td></tr>';

      // Grouped by Prompt Turn (invocation_id -> trace_id fallback)
      if (turnsWrap) {{
        const groups = new Map();
        visibleRows.forEach((r, idx) => {{
          const key = r.invocation_id || r.trace_id || `single_${{idx}}`;
          if (!groups.has(key)) groups.set(key, {{ key, isInvocation: Boolean(r.invocation_id), rows: [], firstIdx: idx }});
          groups.get(key).rows.push({{ r, idx }});
        }});
        const turnArr = [...groups.values()];
        turnsWrap.innerHTML = turnArr.length
          ? turnArr.map((g) => {{
              const chronological = [...g.rows].reverse();
              const headRow = g.rows[0].r;
              const promptPreview = g.rows.find((x) => x.r.prompt_preview)?.r.prompt_preview || '';
              const promptHash = g.rows.find((x) => x.r.prompt_hash)?.r.prompt_hash || '';
              const sessId = g.rows.find((x) => x.r.session_id)?.r.session_id || '';
              const totalLat = Math.round(g.rows.reduce((a, x) => a + (x.r.latency_ms || 0), 0));
              const totalTok = g.rows.reduce((a, x) => a + (x.r.estimated_llm_tokens || 0), 0);
              const blockedCnt = g.rows.filter((x) => (x.r.policy_decision || '').startsWith('BLOCKED') || x.r.http_status >= 400).length;
              const badgeCls = blockedCnt > 0 ? 'amber' : 'green';
              const badgeLbl = blockedCnt > 0 ? `${{blockedCnt}} block / err` : 'All allowed';
              const titleHtml = promptPreview
                ? `<div class="turn-prompt">&ldquo;${{esc(promptPreview)}}&rdquo;</div>`
                : `<div class="turn-prompt">${{g.isInvocation ? 'Zero-PII Prompt Turn' : 'Trace Group (Pre-Invocation Header)'}} <span class="mono" style="color:var(--primary)">${{esc(promptHash || g.key.slice(0, 18))}}</span></div>`;
              const stepsHtml = chronological.slice(0, 10).map((x, stepNo) => {{
                const col = decisionColor(x.r.policy_decision);
                const lbl = x.r.odata_target || x.r.sap_service;
                return `<span class="step-chip" title="${{esc(x.r.policy_decision + (x.r.decision_detail ? ': ' + x.r.decision_detail : ''))}}">
                  <span style="width:7px;height:7px;border-radius:50%;background:${{col}}"></span>
                  <span>#${{stepNo + 1}} ${{esc(x.r.sap_service)}}</span>
                  <span style="color:var(--text-subtle)">${{esc(lbl.slice(0, 26))}}</span>
                  <strong>${{x.r.http_status}}</strong>
                </span>`;
              }}).join('');
              return `<div class="turn-card" data-triage-idx="${{g.firstIdx}}">
                <div class="turn-head">
                  <div style="min-width:0;flex:1">
                    ${{titleHtml}}
                    <div class="turn-meta">
                      <span class="mono" title="UTC: ${{esc(String(headRow.event_ts || ''))}}">${{esc(fmtLocalDateTime(headRow.event_ts, true, true))}}</span>
                      <span>&middot; ${{g.rows.length}} SAP call(s)</span>
                      <span>&middot; ${{fmtNum(totalLat)}} ms total</span>
                      <span>&middot; ${{fmtNum(totalTok)}} est. tokens</span>
                      ${{sessId ? `<span class="mono">&middot; session ${{esc(sessId.slice(0, 14))}}</span>` : ''}}
                    </div>
                  </div>
                  <div style="display:flex;align-items:center;gap:8px;flex-shrink:0">
                    <span class="pill ${{badgeCls}}">${{badgeLbl}}</span>
                    <span class="pill blue">Triage &rarr;</span>
                  </div>
                </div>
                <div class="turn-steps">${{stepsHtml}}${{chronological.length > 10 ? `<span class="step-chip">+${{chronological.length - 10}} more</span>` : ''}}</div>
              </div>`;
            }}).join('')
          : '<div class="empty-state">No prompt turns match your filters.</div>';
      }}

      // Bind interactive click-to-filter on bars/donuts & triage drawer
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
      document.querySelectorAll('[data-triage-idx]').forEach((el) => {{
        el.addEventListener('click', () => {{
          const idx = Number(el.dataset.triageIdx);
          if (Number.isFinite(idx) && visibleRows[idx]) openTriageDrawer(visibleRows[idx]);
        }});
      }});
      document.querySelectorAll('[data-open-triage]').forEach((btn) => {{
        btn.addEventListener('click', (e) => {{
          e.stopPropagation();
          const idx = Number(btn.dataset.openTriage);
          if (Number.isFinite(idx) && visibleRows[idx]) openTriageDrawer(visibleRows[idx]);
        }});
      }});
    }}

    function buildGcpConsoleUrls(r) {{
      const proj = (META.project_id && !META.project_id.includes(' ') && META.project_id !== '<PROJECT_ID>') ? META.project_id : '';
      if (!proj) return {{ proj: '', traceUrl: '', logsUrl: '', agentUrl: '', gcloudCmd: '' }};
      const tid = r.trace_id || '';
      const cid = r.correlation_id || '';
      const svc = r.cloud_run_service || '';
      const tsMs = parseTs(r.event_ts);
      const startIso = !Number.isNaN(tsMs) ? new Date(tsMs - 120000).toISOString() : '';
      const endIso = !Number.isNaN(tsMs) ? new Date(tsMs + 120000).toISOString() : '';

      const traceUrl = tid
        ? `https://console.cloud.google.com/traces/list?project=${{encodeURIComponent(proj)}}&tid=${{encodeURIComponent(tid)}}`
        : `https://console.cloud.google.com/traces/list?project=${{encodeURIComponent(proj)}}`;

      const logClauses = ['resource.type="cloud_run_revision"'];
      if (svc) logClauses.push(`resource.labels.service_name="${{svc}}"`);
      if (r.invocation_id) logClauses.push(`(jsonPayload.invocation_id="${{r.invocation_id}}" OR textPayload:"[egress]")`);
      else if (tid) logClauses.push(`(jsonPayload.trace_id="${{tid}}" OR trace:"${{tid}}" OR textPayload:"[egress]")`);
      else if (cid) logClauses.push(`"${{cid}}"`);
      if (startIso && endIso) logClauses.push(`timestamp>="${{startIso}}" AND timestamp<="${{endIso}}"`);
      const logQuery = logClauses.join(' AND ');
      const logsUrl = `https://console.cloud.google.com/logs/query;query=${{encodeURIComponent(logQuery)}}?project=${{encodeURIComponent(proj)}}`;
      const agentUrl = `https://console.cloud.google.com/vertex-ai/agents/agent-engines?project=${{encodeURIComponent(proj)}}`;

      const cliFilter = logQuery.replace(/'/g, "'\\''");
      const gcloudCmd = `gcloud logging read '${{cliFilter}}' --project=${{proj}} --limit=30 --format="table(timestamp.date('%H:%M:%S'),severity,jsonPayload.service_slug,jsonPayload.policy_decision,jsonPayload.odata_target,jsonPayload.decision_detail,textPayload)"`;
      return {{ proj, traceUrl, logsUrl, agentUrl, gcloudCmd }};
    }}

    function openTriageDrawer(row) {{
      const backdrop = document.getElementById('triage-backdrop');
      const body = document.getElementById('triage-body');
      const sub = document.getElementById('triage-subtitle');
      if (!backdrop || !body) return;

      // Find all sibling SAP calls in the same prompt turn (invocation_id preferred, else trace_id)
      const groupKey = row.invocation_id || row.trace_id || '';
      const siblings = groupKey
        ? ALL_ROWS.filter((x) => (row.invocation_id ? x.invocation_id === row.invocation_id : x.trace_id === row.trace_id))
            .slice()
            .sort((a, b) => String(a.event_ts || '').localeCompare(String(b.event_ts || '')))
        : [row];
      window.__TRIAGE_SIBLINGS = siblings;

      const anyPreview = row.prompt_preview || siblings.find((x) => x.prompt_preview)?.prompt_preview || '';
      const anyPromptHash = row.prompt_hash || siblings.find((x) => x.prompt_hash)?.prompt_hash || '';
      const anySession = row.session_id || siblings.find((x) => x.session_id)?.session_id || '';
      const anyInv = row.invocation_id || '';
      const gcp = buildGcpConsoleUrls(row);

      if (sub) {{
        sub.textContent = `${{row.sap_service}} · ${{fmtLocalDateTime(row.event_ts, true, true)}} · ${{siblings.length}} call(s) in turn`;
      }}

      const promptBoxHtml = anyPreview
        ? `<div class="prompt-box">
             <div style="margin-bottom:6px"><span class="pill amber">Opt-In Redacted Prompt Preview (160 chars)</span></div>
             <div>&ldquo;${{esc(anyPreview)}}&rdquo;</div>
           </div>`
        : `<div class="prompt-box zero-pii">
             <strong>&#10003; Zero-PII Privacy Active (Default):</strong> User prompt text is intentionally withheld from BigQuery &amp; Cloud Run logs. Use <code>invocation_id</code> / <code>session_id</code> or click <strong>Vertex AI Agent Engine</strong> / <strong>Cloud Trace</strong> below to view the full prompt &amp; LLM reasoning inside your GCP project.
           </div>`;

      const detailBanner = row.decision_detail
        ? `<div style="margin-top:10px;padding:9px 11px;border-radius:9px;border:1px solid var(--border);background:var(--surface);font-size:12px;line-height:1.45">
             <div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--text-subtle);margin-bottom:3px">Policy / SAP Diagnostic Detail</div>
             <div class="mono" style="white-space:normal;word-break:break-word">${{esc(row.decision_detail)}}</div>
           </div>`
        : '';

      const wfHtml = siblings.map((s, i) => {{
        const isCurrent = s === row || (s.event_ts === row.event_ts && s.correlation_id === row.correlation_id && s.sap_service === row.sap_service);
        const tsShort = fmtLocalTime(s.event_ts, true);
        const httpCls = s.http_status >= 500 ? 'red' : s.http_status >= 400 ? 'amber' : 'green';
        return `<div class="wf-item ${{isCurrent ? 'active' : ''}}" data-sibling-idx="${{i}}">
          <div style="min-width:0;flex:1">
            <div class="mono" style="font-weight:600">#${{i + 1}} ${{esc(s.sap_service)}} <span style="color:var(--text-muted);font-weight:400">${{esc(s.odata_target || s.mcp_tool || s.mcp_method)}}</span></div>
            <div style="font-size:11px;color:var(--text-subtle)">${{esc(tsShort)}} ${{esc(LOCAL_TZ_SHORT)}} &middot; ${{fmtNum(s.latency_ms)}} ms &middot; ${{fmtNum(s.estimated_llm_tokens)}} tok</div>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-shrink:0">
            <span class="pill ${{decisionPillClass(s.policy_decision)}}">${{esc(s.policy_decision)}}</span>
            <span class="pill ${{httpCls}}">${{s.http_status}}</span>
          </div>
        </div>`;
      }}).join('');

      const linksHtml = gcp.proj
        ? `<div class="triage-links">
             <a class="triage-link-btn" href="${{esc(gcp.traceUrl)}}" target="_blank" rel="noopener noreferrer">Open in Cloud Trace &#8599;</a>
             <a class="triage-link-btn" href="${{esc(gcp.logsUrl)}}" target="_blank" rel="noopener noreferrer">Open Cloud Run Logs + [egress] &#8599;</a>
             <a class="triage-link-btn" href="${{esc(gcp.agentUrl)}}" target="_blank" rel="noopener noreferrer">Open Agent Engine Traces &#8599;</a>
             <button type="button" class="triage-link-btn" id="btn-copy-gcloud-triage">Copy gcloud Triage Command</button>
           </div>`
        : `<div style="font-size:12px;color:var(--text-muted)">Connect this dashboard to a GCP project to unlock 1-click Cloud Trace, Cloud Logging, and Vertex AI Agent Engine deep links.</div>`;

      body.innerHTML = `
        <div class="triage-sec">
          <div class="triage-sec-title">1. Triggering Prompt Turn &amp; Correlation IDs</div>
          ${{promptBoxHtml}}
          <div class="triage-kv-grid">
            <div class="triage-kv"><div class="triage-k">Invocation ID (Prompt Turn)</div><div class="triage-v" title="${{esc(anyInv || 'Not present (pre-upgrade agent)')}}">${{esc(anyInv || '— (upgrade ADK to tag)')}}</div></div>
            <div class="triage-kv"><div class="triage-k">Session ID</div><div class="triage-v" title="${{esc(anySession || '—')}}">${{esc(anySession || '—')}}</div></div>
            <div class="triage-kv"><div class="triage-k">Prompt Hash (Zero PII)</div><div class="triage-v">${{esc(anyPromptHash || '—')}}</div></div>
            <div class="triage-kv"><div class="triage-k">Named Principal Hash</div><div class="triage-v">${{esc(row.principal_hash || 'anonymous')}}</div></div>
            <div class="triage-kv"><div class="triage-k">W3C Trace ID</div><div class="triage-v" title="${{esc(row.trace_id)}}">${{esc(row.trace_id || '—')}}</div></div>
            <div class="triage-kv"><div class="triage-k">Correlation ID</div><div class="triage-v" title="${{esc(row.correlation_id)}}">${{esc(row.correlation_id || '—')}}</div></div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
            ${{row.trace_id ? `<button type="button" class="btn btn-surface" data-copy-val="${{esc(row.trace_id)}}">Copy Trace ID</button>` : ''}}
            ${{anyInv ? `<button type="button" class="btn btn-surface" data-copy-val="${{esc(anyInv)}}">Copy Invocation ID</button>` : ''}}
            ${{anySession ? `<button type="button" class="btn btn-surface" data-copy-val="${{esc(anySession)}}">Copy Session ID</button>` : ''}}
          </div>
        </div>

        <div class="triage-sec">
          <div class="triage-sec-title">2. Selected SAP OData Call &amp; Governance Verdict</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px">
            <span class="pill ${{decisionPillClass(row.policy_decision)}}">${{esc(row.policy_decision)}}</span>
            <span class="pill teal">${{esc(row.digital_access_category)}}</span>
            <span class="pill blue">HTTP ${{row.http_status}}</span>
            <span class="pill blue">${{fmtNum(row.latency_ms)}} ms</span>
          </div>
          <div class="triage-kv-grid">
            <div class="triage-kv"><div class="triage-k">SAP Service / Cloud Run</div><div class="triage-v">${{esc(row.sap_service)}} · ${{esc(row.cloud_run_service || '—')}}</div></div>
            <div class="triage-kv"><div class="triage-k">OData Target &amp; Params</div><div class="triage-v" title="${{esc(row.odata_target || row.mcp_tool || '—')}}">${{esc(row.odata_target || row.mcp_tool || '—')}}</div></div>
          </div>
          ${{detailBanner}}
        </div>

        <div class="triage-sec">
          <div class="triage-sec-title">3. Prompt Turn Waterfall (${{siblings.length}} correlated SAP call${{siblings.length === 1 ? '' : 's'}})</div>
          <div>${{wfHtml}}</div>
        </div>

        <div class="triage-sec">
          <div class="triage-sec-title">4. Jump to Full Logs &amp; LLM Reasoning in Google Cloud</div>
          ${{linksHtml}}
        </div>
      `;

      body.querySelectorAll('[data-copy-val]').forEach((b) => {{
        b.addEventListener('click', () => {{
          navigator.clipboard?.writeText(b.dataset.copyVal);
          showToast('Copied to clipboard');
        }});
      }});
      body.querySelectorAll('[data-sibling-idx]').forEach((el) => {{
        el.addEventListener('click', () => {{
          const sIdx = Number(el.dataset.siblingIdx);
          if (Number.isFinite(sIdx) && siblings[sIdx]) openTriageDrawer(siblings[sIdx]);
        }});
      }});
      document.getElementById('btn-copy-gcloud-triage')?.addEventListener('click', () => {{
        navigator.clipboard?.writeText(gcp.gcloudCmd);
        showToast('Copied gcloud logging read triage command');
      }});

      backdrop.classList.add('open');
    }}

    function closeTriageDrawer() {{
      document.getElementById('triage-backdrop')?.classList.remove('open');
    }}
    document.getElementById('btn-close-triage')?.addEventListener('click', closeTriageDrawer);
    document.getElementById('triage-backdrop')?.addEventListener('click', (e) => {{
      if (e.target && e.target.id === 'triage-backdrop') closeTriageDrawer();
    }});
    document.addEventListener('keydown', (e) => {{
      if (e.key === 'Escape') closeTriageDrawer();
    }});

    document.querySelectorAll('[data-audit-view]').forEach((btn) => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('[data-audit-view]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.auditView = btn.dataset.auditView;
        render();
      }});
    }});

    function updateHeaderMeta() {{
      document.getElementById('sub-usecase').textContent = `${{META.use_case_name}} · Customer-Owned BigQuery & Zero-JWT-Leak Telemetry`;
      const thTs = document.getElementById('th-timestamp');
      if (thTs) thTs.textContent = `Timestamp (${{LOCAL_TZ_SHORT}})`;
      const updatedLocal = fmtLocalDateTime(META.generated_utc, false, true);
      document.getElementById('meta-pills').innerHTML = [
        `<span class="meta-pill">Project: ${{esc(META.project_id)}}</span>`,
        `<span class="meta-pill">Dataset: ${{esc(META.dataset)}}</span>`,
        `<span class="meta-pill">Scope: ${{esc(state.cloudRun || META.service_name)}}</span>`,
        META.live_bq_enabled
          ? `<span class="meta-pill ok">&#9679; Live BigQuery</span>`
          : `<span class="meta-pill ok">&#10003; Zero-JWT-Leak · Ref Arch 137800</span>`,
        `<span class="meta-pill" id="pill-updated" title="UTC: ${{esc(META.generated_utc)}}">Updated: ${{esc(updatedLocal)}}</span>`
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
      const cols = ['event_ts', 'cloud_run_service', 'sap_service', 'odata_target', 'principal_hash', 'session_id', 'invocation_id', 'prompt_hash', 'prompt_preview', 'crud_verb', 'digital_access_category', 'billable_items', 'policy_decision', 'decision_detail', 'http_status', 'latency_ms', 'estimated_llm_tokens', 'trace_id'];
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
          session_id: r.session_id || '',
          invocation_id: r.invocation_id || '',
          prompt_hash: r.prompt_hash || '',
          prompt_preview: r.prompt_preview || '',
          odata_target: r.odata_target || '',
          decision_detail: r.decision_detail || '',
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
        const lblUpload = document.getElementById('lbl-upload-json');
        const banner = document.getElementById('live-status-banner');
        const bText = document.getElementById('live-status-text');
        const bSample = document.getElementById('btn-load-sample');
        if (META.live_bq_enabled) {{
          if (btn) btn.style.display = 'inline-flex';
          if (lblAuto) lblAuto.style.display = 'inline-flex';
          if (lblUpload) lblUpload.style.display = 'none';
        }} else {{
          if (lblUpload) lblUpload.style.display = 'inline-flex';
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
        const mk = (minsAgo, svc, dec, da, http, lat, tok, inv, phash, target, detail) => ({{
          event_ts: new Date(now - minsAgo * 60000).toISOString(),
          cloud_run_service: 'sap-trial-balance-mcp',
          principal_hash: 'principal_demo_cfo01',
          trace_id: inv === 'inv_close_triage_01' ? '4bf92f3577b34da6a3ce929d0e0e4736' : '8ac12d7709e44ba19fa8410c2b91e002',
          correlation_id: `corr_${{inv}}_${{minsAgo}}`,
          session_id: 'sess_ge_cfo_demo_01',
          invocation_id: inv,
          prompt_hash: phash,
          prompt_preview: '',
          odata_target: target,
          decision_detail: detail,
          sap_service: svc,
          crud_verb: dec === 'BLOCKED_READ_ONLY_MODE' ? 'create' : 'read',
          digital_access_category: da,
          billable_items: 0,
          policy_decision: dec,
          http_status: http,
          latency_ms: lat,
          response_bytes: tok * 4,
          estimated_llm_tokens: tok
        }});
        ALL_ROWS = [
          mk(2, 'journal_items', 'ALLOWED', 'FREE_READ', 200, 412, 1850, 'inv_close_triage_01', 'prompt_8f2a9c41b0e7', "list A_JournalEntryItemBasic ($top=50, $filter=CompanyCode eq '1710' and Ledger eq '0L')", ''),
          mk(3, 'gl_accounts', 'ALLOWED', 'FREE_READ', 200, 290, 920, 'inv_close_triage_01', 'prompt_8f2a9c41b0e7', "list A_GLAccountInChartOfAccounts ($top=25, $filter=ChartOfAccounts eq 'YCOA')", ''),
          mk(4, 'profit_center', 'ALLOWED', 'FREE_READ', 200, 245, 640, 'inv_close_triage_01', 'prompt_8f2a9c41b0e7', "list A_ProfitCenter ($top=25, $filter=ControllingArea eq 'A000')", ''),
          mk(5, 'journal_items', 'BLOCKED_UNFILTERED_SCAN', 'BLOCKED_READ', 403, 1.2, 0, 'inv_close_triage_01', 'prompt_8f2a9c41b0e7', 'list A_JournalEntryItemBasic', 'Blocked unfiltered read on high-volume SAP entity A_JournalEntryItemBasic — add $filter.'),
          mk(7, 'company_code', 'ALLOWED', 'FREE_READ', 200, 198, 410, 'inv_close_triage_01', 'prompt_8f2a9c41b0e7', "list A_CompanyCode ($filter=CompanyCode eq '1710')", ''),
          mk(12, 'supplier_invoice', 'BLOCKED_READ_ONLY_MODE', 'BLOCKED_MUTATION', 403, 0.9, 0, 'inv_write_test_02', 'prompt_3e91d40ac712', 'create A_SupplierInvoice', 'Write/mutation blocked because AUTONOMY_MODE=read_only is enforced.')
        ];
        populateFilterOptions();
        render();
        showToast('Loaded 6 illustrative preview events (2 prompt turns)');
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
