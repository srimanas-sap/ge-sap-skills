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
import functools
import http.server
import json
import os
import pathlib
import socketserver
import webbrowser
from typing import Any

from apply_install_params import scaffold_from_params, validate_scaffold

WIZARD_DIR = pathlib.Path(__file__).resolve().parent
READONLY_HOSTING = os.environ.get("WIZARD_READONLY_HOSTING", "false").strip().lower() == "true"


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
        if self.path.split("?")[0] in ("/api/health", "/health"):
            self._send_json({
                "status": "healthy",
                "readonly_hosting": READONLY_HOSTING,
                "service": "ge-sap-setup-wizard",
            })
            return
        super().do_GET()

    def do_POST(self) -> None:
        clean_path = self.path.split("?")[0]
        if clean_path not in ("/api/scaffold", "/api/validate", "/api/scaffold-and-validate"):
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
            params = self._read_json_body()
            if clean_path == "/api/scaffold":
                res = scaffold_from_params(params)
                self._send_json({"ok": True, "scaffold": res})
                return
            if clean_path == "/api/scaffold-and-validate":
                res = scaffold_from_params(params)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), params)
                self._send_json({"ok": val["overall_pass"], "scaffold": res, "validation": val})
                return
            if clean_path == "/api/validate":
                res = scaffold_from_params(params)
                val = validate_scaffold(pathlib.Path(res["target_dir"]), params)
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
