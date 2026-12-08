#!/usr/bin/env python3
"""
setup-wizard/server.py
Zero-dependency local (& Cloud Run compatible) HTTP server for the
Google Material 3 (GM3) GE <-> SAP Parameter-Driven Setup Wizard.

Usage:
  python3 setup-wizard/server.py                # Serves on http://127.0.0.1:8765
  python3 setup-wizard/server.py --open         # Opens browser automatically
  PORT=8080 HOST=0.0.0.0 WIZARD_READONLY_HOSTING=true python3 setup-wizard/server.py
"""

from __future__ import annotations

import argparse
import concurrent.futures
import functools
import http.server
import io
import json
import os
import pathlib
import re
import socketserver
import subprocess
import tarfile
import urllib.parse
import urllib.request
import webbrowser
from typing import Any

from apply_install_params import (
    REPO_ROOT,
    WIZARD_CERTS_DIR,
    inspect_public_cert_pem,
    scaffold_from_params,
    validate_scaffold,
)

WIZARD_DIR = pathlib.Path(__file__).resolve().parent
READONLY_HOSTING = os.environ.get("WIZARD_READONLY_HOSTING", "false").strip().lower() == "true"


def _run_cmd(args: list[str], timeout: float = 10.0) -> str:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:
        return ""


_BUNDLE_SKIP_NAMES = {"__pycache__", ".DS_Store", ".venv", ".venv-adk"}


def build_cloudshell_bundle_bytes(dir_rel: str) -> tuple[str, bytes]:
    """Package .agents/skills/ + a validated scaffold folder into an in-memory POSIX .tar.gz for Cloud Shell."""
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

    def _should_skip(path: pathlib.Path) -> bool:
        for part in path.parts:
            if part in _BUNDLE_SKIP_NAMES or part.startswith(".venv"):
                return True
        return path.suffix in (".pyc", ".pyo") or path.name.endswith(".tar.gz")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        for root_dir in (skills_dir, target_dir):
            for item in sorted(root_dir.rglob("*")):
                rel_item = item.relative_to(REPO_ROOT)
                if _should_skip(rel_item) or not item.is_file():
                    continue
                ti = tf.gettarinfo(str(item), arcname=rel_item.as_posix())
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                with item.open("rb") as fh:
                    tf.addfile(ti, fh)

    bundle_name = f"{clean_rel}-cloudshell-bundle.tar.gz"
    return bundle_name, buf.getvalue()


def discover_workspace_certs() -> list[dict[str, str]]:
    """Find valid public X.509 certificates (.pem/.crt) in the repo root and .wizard_certs/."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    search_dirs = [WIZARD_CERTS_DIR, REPO_ROOT]
    for base in search_dirs:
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
            f"gcloud session for '{account}' needs reauthentication. Run 'gcloud auth login' in your terminal, then click Auto-Detect again."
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
        super().end_headers()

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 2_000_000:
            raise ValueError("Invalid or oversized JSON payload.")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        clean_path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if clean_path in ("/api/health", "/health"):
            self._send_json({
                "status": "healthy",
                "readonly_hosting": READONLY_HOSTING,
                "service": "ge-sap-setup-wizard",
            })
            return

        if clean_path == "/api/workspace-detect":
            if READONLY_HOSTING:
                self._send_json({"certs": [], "readonly_hosting": True})
                return
            self._send_json({"certs": discover_workspace_certs(), "readonly_hosting": False})
            return

        if clean_path == "/api/gcp-discover":
            if READONLY_HOSTING:
                self._send_json({"authenticated": False, "readonly_hosting": True})
                return
            proj = (qs.get("project") or [""])[0]
            ge_loc = (qs.get("ge_location") or ["global"])[0]
            self._send_json(discover_gcp_context(project_override=proj, ge_location=ge_loc))
            return

        if clean_path == "/api/download-bundle":
            if READONLY_HOSTING:
                self._send_json({"error": "Bundle download is available in local/Cloud Shell Setup Studio mode."}, status=403)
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
        if clean_path not in ("/api/scaffold", "/api/validate", "/api/scaffold-and-validate", "/api/upload-cert"):
            self._send_json({"error": f"Unknown API endpoint: {clean_path}"}, status=404)
            return

        if READONLY_HOSTING:
            self._send_json(
                {
                    "error": (
                        "Wizard is running in read-only hosted mode. "
                        "Use the Download buttons to save install_params.json and SAP_BASIS_HANDOFF.md locally."
                    )
                },
                status=403,
            )
            return

        try:
            body = self._read_json_body()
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
                res = scaffold_from_params(body)
                self._send_json({"ok": True, "scaffold": res})
                return
            if clean_path == "/api/scaffold-and-validate":
                res = scaffold_from_params(body)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), body)
                self._send_json({"ok": val["overall_pass"], "scaffold": res, "validation": val})
                return
            if clean_path == "/api/validate":
                res = scaffold_from_params(body)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), body)
                self._send_json({"ok": val["overall_pass"], "validation": val})
                return
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=400)
        except Exception as exc:
            self._send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, status=500)


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def main() -> None:
    parser = argparse.ArgumentParser(description="GM3 GE <-> SAP Parameter-Driven Setup Wizard Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))
    parser.add_argument("--open", action="store_true", help="Open wizard in default browser")
    args = parser.parse_args()

    handler_cls = functools.partial(WizardRequestHandler, directory=str(WIZARD_DIR))
    url = f"http://{args.host}:{args.port}"
    print(f"🚀 GE <-> SAP Setup Wizard running at {url} (readonly_hosting={READONLY_HOSTING})")
    if args.open:
        webbrowser.open(url)
    with ReusableTCPServer((args.host, args.port), handler_cls) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down Setup Wizard server.")


if __name__ == "__main__":
    main()
