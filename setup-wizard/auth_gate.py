#!/usr/bin/env python3
"""
setup-wizard/auth_gate.py
Zero-dependency controlled teammate access gate for the GE <-> SAP Setup Studio.

Supported Modes (WIZARD_AUTH_MODE):
  - none        : Localhost development or Cloud Run native --iap (set WIZARD_TRUST_IAP_HEADER=true with --iap).
  - google_oidc : OAuth 2.0 Authorization Code + PKCE (S256) + CSRF state cookie + fail-closed
                  WIZARD_ALLOWED_EMAILS / WIZARD_ALLOWED_DOMAINS allowlist re-checked on EVERY request.
  - passcode    : Secret-Manager-backed pilot passcode (constant-time hmac.compare_digest + per-IP lockout).

Security Properties:
  - Fail-closed: if WIZARD_AUTH_MODE=google_oidc and both allowlists are empty, ALL users are denied.
  - Strictly compatible with CSP `script-src 'self'` (zero third-party JS loaded on login pages).
  - Signed HMAC-SHA256 HttpOnly; SameSite=Lax (+ Secure on HTTPS) session cookies.
  - Zero logging or echoing of client secrets, session secrets, OAuth codes, or passcodes.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import html
import http.cookies
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SESSION_COOKIE_NAME = "ge_sap_studio_session"
OAUTH_STATE_COOKIE_NAME = "ge_sap_studio_oauth"
SESSION_TTL_SECONDS = int(os.environ.get("WIZARD_SESSION_TTL_SECONDS", "28800"))  # 8 hours
OAUTH_STATE_TTL_SECONDS = 300  # 5 minutes

PASSCODE_MAX_FAILURES = 5
PASSCODE_LOCKOUT_SECONDS = 900  # 15 minutes


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _split_csv_lower(raw: str) -> set[str]:
    return {item.strip().lower() for item in (raw or "").split(",") if item.strip()}


class AuthGate:
    """Stateless HMAC-signed session and Google OIDC / Passcode / IAP access gate."""

    def __init__(self, env: dict[str, str] | None = None) -> None:
        src = env if env is not None else os.environ
        raw_mode = (src.get("WIZARD_AUTH_MODE") or "none").strip().lower()
        if raw_mode not in ("none", "google_oidc", "passcode"):
            raw_mode = "none"
        self.mode: str = raw_mode
        self.trust_iap_header: bool = (src.get("WIZARD_TRUST_IAP_HEADER") or "false").strip().lower() == "true"

        self.google_client_id: str = (src.get("WIZARD_GOOGLE_CLIENT_ID") or "").strip()
        self.google_client_secret: str = (src.get("WIZARD_GOOGLE_CLIENT_SECRET") or "").strip()
        self.allowed_emails: set[str] = _split_csv_lower(src.get("WIZARD_ALLOWED_EMAILS") or "")
        self.allowed_domains: set[str] = {
            d.lstrip("@") for d in _split_csv_lower(src.get("WIZARD_ALLOWED_DOMAINS") or "")
        }
        self.public_origin: str = (src.get("WIZARD_PUBLIC_ORIGIN") or "").strip().rstrip("/")
        self.passcode: str = (src.get("WIZARD_ACCESS_CODE") or "").strip()
        self.pilot_contact: str = (src.get("WIZARD_ACCESS_CONTACT") or "your Setup Studio administrator").strip()

        raw_session_secret = (src.get("WIZARD_SESSION_SECRET") or "").strip()
        self._ephemeral_secret = not bool(raw_session_secret)
        self._session_secret: bytes = (
            raw_session_secret.encode("utf-8") if raw_session_secret else secrets.token_bytes(32)
        )

        self._lock = threading.Lock()
        self._passcode_failures: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    @property
    def enabled(self) -> bool:
        return self.mode != "none"

    def is_email_allowed(self, email: str) -> bool:
        """Fail-closed allowlist verification for Google OIDC emails."""
        clean = (email or "").strip().lower()
        if not clean or "@" not in clean:
            return False
        if not self.allowed_emails and not self.allowed_domains:
            return False  # Fail closed — never allow everyone if allowlist is misconfigured
        if clean in self.allowed_emails:
            return True
        domain = clean.rsplit("@", 1)[1]
        return domain in self.allowed_domains

    def resolve_origin(self, headers: Any) -> str:
        if self.public_origin:
            return self.public_origin
        proto = (headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip().lower()
        if proto not in ("http", "https"):
            proto = "http"
        host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "127.0.0.1:8765").split(",")[0].strip()
        return f"{proto}://{host}"

    def is_https_request(self, headers: Any) -> bool:
        return self.resolve_origin(headers).startswith("https://")

    def redirect_uri(self, headers: Any) -> str:
        return f"{self.resolve_origin(headers)}/auth/callback"

    def _sign_token(self, payload: dict[str, Any]) -> str:
        body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = _b64url_encode(hmac.new(self._session_secret, body.encode("ascii"), hashlib.sha256).digest())
        return f"{body}.{sig}"

    def _verify_token(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        parts = token.split(".", 1)
        if len(parts) != 2:
            return None
        body, sig = parts
        expected = _b64url_encode(hmac.new(self._session_secret, body.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            data = json.loads(_b64url_decode(body).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        if float(data.get("exp") or 0) <= time.time():
            return None
        return data

    def _extract_cookie(self, headers: Any, name: str) -> str:
        raw = headers.get("Cookie") or ""
        if not raw:
            return ""
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return ""
        morsel = jar.get(name)
        return morsel.value if morsel else ""

    def format_set_cookie(self, name: str, value: str, *, max_age: int, secure: bool, path: str = "/") -> str:
        parts = [f"{name}={value}", f"Path={path}", f"Max-Age={max_age}", "HttpOnly", "SameSite=Lax"]
        if secure:
            parts.append("Secure")
        return "; ".join(parts)

    def create_session_cookie(self, *, email: str, name: str, mode: str, secure: bool) -> str:
        tok = self._sign_token({
            "email": email,
            "name": name[:80],
            "mode": mode,
            "exp": int(time.time()) + SESSION_TTL_SECONDS,
        })
        return self.format_set_cookie(SESSION_COOKIE_NAME, tok, max_age=SESSION_TTL_SECONDS, secure=secure)

    def clear_cookie(self, name: str, *, secure: bool) -> str:
        return self.format_set_cookie(name, "", max_age=0, secure=secure)

    def authenticate_request(self, headers: Any) -> dict[str, Any] | None:
        """
        Return authenticated identity dict if authorized, else None.
        In WIZARD_AUTH_MODE=none: returns IAP identity (if trusted) or local/open identity.
        """
        if self.mode == "none":
            if self.trust_iap_header:
                raw_iap = (headers.get("X-Goog-Authenticated-User-Email") or "").strip()
                email = raw_iap.split(":", 1)[-1].strip() if raw_iap else ""
                return {
                    "authenticated": bool(email),
                    "auth_mode": "iap",
                    "email": email,
                    "name": email.split("@", 1)[0] if email else "",
                    "can_logout": False,
                }
            return {
                "authenticated": True,
                "auth_mode": "none",
                "email": "",
                "name": "",
                "can_logout": False,
            }

        raw_tok = self._extract_cookie(headers, SESSION_COOKIE_NAME)
        data = self._verify_token(raw_tok)
        if not data:
            return None
        if data.get("mode") != self.mode:
            return None
        if self.mode == "google_oidc":
            email = str(data.get("email") or "").strip().lower()
            if not self.is_email_allowed(email):
                return None  # Live revocation when removed from allowlist
        return {
            "authenticated": True,
            "auth_mode": self.mode,
            "email": str(data.get("email") or ""),
            "name": str(data.get("name") or ""),
            "can_logout": True,
        }

    # ── Google OIDC Authorization Code + PKCE Flow ────────────────────────────

    def build_google_login_redirect(self, headers: Any) -> tuple[str, str]:
        """Returns (google_authorize_url, set_cookie_header_for_oauth_state)."""
        if not self.google_client_id or not self.google_client_secret:
            raise ValueError(
                "Google OIDC is enabled but WIZARD_GOOGLE_CLIENT_ID or WIZARD_GOOGLE_CLIENT_SECRET is missing."
            )
        state_val = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(32)
        challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())

        oauth_tok = self._sign_token({
            "state": state_val,
            "verifier": verifier,
            "exp": int(time.time()) + OAUTH_STATE_TTL_SECONDS,
        })
        cookie_hdr = self.format_set_cookie(
            OAUTH_STATE_COOKIE_NAME,
            oauth_tok,
            max_age=OAUTH_STATE_TTL_SECONDS,
            secure=self.is_https_request(headers),
        )

        params: dict[str, str] = {
            "client_id": self.google_client_id,
            "redirect_uri": self.redirect_uri(headers),
            "response_type": "code",
            "scope": "openid email profile",
            "state": state_val,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        if len(self.allowed_domains) == 1 and not self.allowed_emails:
            params["hd"] = next(iter(self.allowed_domains))

        auth_url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)
        return auth_url, cookie_hdr

    def verify_google_id_token_claims(self, id_token: str) -> dict[str, Any]:
        """Verify claims of a Google ID token received directly over TLS from oauth2.googleapis.com/token."""
        parts = (id_token or "").split(".")
        if len(parts) != 3:
            raise ValueError("Malformed Google ID token.")
        try:
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        except Exception as exc:
            raise ValueError("Unable to decode Google ID token claims.") from exc

        iss = str(claims.get("iss") or "")
        if iss not in ("https://accounts.google.com", "accounts.google.com"):
            raise ValueError("Unexpected ID token issuer.")
        if str(claims.get("aud") or "") != self.google_client_id:
            raise ValueError("ID token audience mismatch.")
        if float(claims.get("exp") or 0) <= time.time() - 30:
            raise ValueError("ID token is expired.")
        if claims.get("email_verified") is not True:
            raise ValueError("Google account email is not verified.")
        email = str(claims.get("email") or "").strip().lower()
        if not email or "@" not in email:
            raise ValueError("Google ID token did not include a valid email address.")
        return {
            "email": email,
            "name": str(claims.get("name") or email.split("@", 1)[0]).strip(),
        }

    def exchange_google_code(self, headers: Any, query_params: dict[str, list[str]]) -> tuple[dict[str, Any], str]:
        """
        Verify CSRF state cookie + exchange OAuth authorization code + verify ID token claims.
        Returns (identity_dict, clear_oauth_cookie_header).
        """
        clear_oauth = self.clear_cookie(OAUTH_STATE_COOKIE_NAME, secure=self.is_https_request(headers))
        if query_params.get("error"):
            err = html.escape(str(query_params["error"][0]))
            raise ValueError(f"Google Sign-In was cancelled or returned an error ({err}).")

        code = (query_params.get("code") or [""])[0].strip()
        q_state = (query_params.get("state") or [""])[0].strip()
        if not code or not q_state:
            raise ValueError("Missing OAuth authorization code or state.")

        raw_state_cookie = self._extract_cookie(headers, OAUTH_STATE_COOKIE_NAME)
        cookie_data = self._verify_token(raw_state_cookie)
        if not cookie_data or not hmac.compare_digest(str(cookie_data.get("state") or ""), q_state):
            raise ValueError("Invalid or expired OAuth state. Please start Sign-In again.")

        verifier = str(cookie_data.get("verifier") or "")
        form_data = urllib.parse.urlencode({
            "client_id": self.google_client_id,
            "client_secret": self.google_client_secret,
            "code": code,
            "code_verifier": verifier,
            "grant_type": "authorization_code",
            "redirect_uri": self.redirect_uri(headers),
        }).encode("utf-8")

        req = urllib.request.Request(
            "https://oauth2.googleapis.com/token",
            data=form_data,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                token_resp = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise ValueError(
                f"Google token exchange failed (HTTP {exc.code}). Verify Authorized Redirect URI "
                f"({self.redirect_uri(headers)}) and OAuth client credentials."
            ) from None
        except Exception:
            raise ValueError("Could not reach Google OAuth token endpoint. Please retry.") from None

        id_token = str(token_resp.get("id_token") or "")
        identity = self.verify_google_id_token_claims(id_token)
        return identity, clear_oauth

    # ── Passcode Pilot Mode (Optional Zero-OAuth Gate) ────────────────────────

    def verify_passcode(self, client_ip: str, submitted: str) -> tuple[bool, str]:
        if not self.passcode:
            return False, "Passcode mode is enabled but WIZARD_ACCESS_CODE is not configured."
        now = time.monotonic()
        with self._lock:
            dq = self._passcode_failures[client_ip]
            while dq and now - dq[0] > PASSCODE_LOCKOUT_SECONDS:
                dq.popleft()
            if len(dq) >= PASSCODE_MAX_FAILURES:
                return False, "Too many failed attempts. Wait 15 minutes and retry."
            if hmac.compare_digest((submitted or "").strip(), self.passcode):
                dq.clear()
                return True, ""
            dq.append(now)
            remaining = max(0, PASSCODE_MAX_FAILURES - len(dq))
            return False, f"Invalid pilot access code ({remaining} attempts remaining)."

    # ── Clean GM3 Login & Access Denied HTML (CSP script-src 'self' safe) ────

    def render_login_html(
        self,
        *,
        error_msg: str = "",
        denied_email: str = "",
        status_code: int = 200,
    ) -> bytes:
        err_block = ""
        if denied_email:
            err_block = (
                '<div class="banner err">'
                f"<strong>Access Denied for {html.escape(denied_email)}</strong>"
                f"<div>This Setup Studio pilot is restricted to allowlisted teammates. "
                f"Contact {html.escape(self.pilot_contact)} to request access, or sign in with an authorized account.</div>"
                "</div>"
            )
        elif error_msg:
            err_block = f'<div class="banner err"><strong>Sign-In Error</strong><div>{html.escape(error_msg)}</div></div>'

        allow_summary = ""
        if self.mode == "google_oidc":
            if self.allowed_domains and self.allowed_emails:
                allow_summary = f"Allowlisted emails ({len(self.allowed_emails)}) + domains: {', '.join(sorted(self.allowed_domains))}"
            elif self.allowed_emails:
                allow_summary = f"Strict invite-only pilot ({len(self.allowed_emails)} allowlisted teammate email{'s' if len(self.allowed_emails) != 1 else ''})"
            elif self.allowed_domains:
                allow_summary = f"Restricted to verified @{', @'.join(sorted(self.allowed_domains))} accounts"
            else:
                allow_summary = "Fail-closed: no allowlisted emails/domains configured yet"

            action_html = (
                '<a class="btn-google" href="/auth/login">'
                '<span class="g-mark" aria-hidden="true">G</span>'
                "<span>Sign in with Google</span>"
                "</a>"
                f'<div class="meta">{html.escape(allow_summary)}</div>'
            )
        else:
            action_html = (
                '<form method="POST" action="/auth/passcode" class="code-form">'
                '<label for="passcode">Pilot Access Code</label>'
                '<input id="passcode" name="passcode" type="password" autocomplete="off" required placeholder="Enter team pilot code">'
                '<button type="submit" class="btn-primary">Continue to Setup Studio</button>'
                "</form>"
                '<div class="meta">Protected by Secret Manager pilot code · 5-attempt lockout</div>'
            )

        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign In · GE ↔ SAP Setup Studio</title>
<style>
  :root {{ --blue:#1a73e8; --ink:#202124; --sub:#5f6368; --bg:#f8f9fa; --border:#dadce0; --err-bg:#fce8e6; --err:#c5221f; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:var(--bg); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; color:var(--ink); padding:24px; }}
  .card {{ width:100%; max-width:450px; background:#fff; border:1px solid var(--border); border-radius:20px; padding:32px 28px; box-shadow:0 4px 20px rgba(32,33,36,0.06); }}
  .brand-mark {{ width:36px; height:36px; border-radius:10px; background:linear-gradient(135deg,#1a73e8 0%,#0d652d 100%); color:#fff; display:inline-flex; align-items:center; justify-content:center; font-weight:700; font-size:15px; margin-bottom:14px; letter-spacing:-.02em; }}
  .pill {{ display:inline-block; font-size:11px; font-weight:700; letter-spacing:.04em; text-transform:uppercase; color:#174ea6; background:#e8f0fe; padding:4px 10px; border-radius:999px; margin-bottom:10px; margin-left:8px; vertical-align:top; margin-top:6px; }}
  h1 {{ margin:0 0 8px; font-size:21px; line-height:1.25; }}
  h1 sup {{ color:var(--blue); font-size:14px; }}
  p {{ margin:0 0 20px; font-size:13.5px; color:var(--sub); line-height:1.5; }}
  .banner {{ border-radius:12px; padding:12px 14px; font-size:13px; margin-bottom:18px; line-height:1.45; }}
  .banner.err {{ background:var(--err-bg); color:var(--err); border:1px solid #f6aea9; }}
  .btn-google {{ display:flex; align-items:center; justify-content:center; gap:10px; width:100%; padding:12px 16px; border-radius:999px; border:1px solid var(--border); background:#fff; color:var(--ink); text-decoration:none; font-size:14px; font-weight:600; transition:background .15s, box-shadow .15s; }}
  .btn-google:hover {{ background:#f1f3f4; box-shadow:0 1px 4px rgba(0,0,0,0.08); }}
  .g-mark {{ width:22px; height:22px; border-radius:50%; background:var(--blue); color:#fff; display:inline-flex; align-items:center; justify-content:center; font-weight:700; font-size:13px; }}
  .code-form {{ display:flex; flex-direction:column; gap:10px; }}
  .code-form label {{ font-size:12.5px; font-weight:600; color:var(--sub); }}
  .code-form input {{ padding:11px 12px; border:1px solid var(--border); border-radius:10px; font-size:14px; }}
  .btn-primary {{ padding:11px 16px; border-radius:999px; border:none; background:var(--blue); color:#fff; font-size:14px; font-weight:600; cursor:pointer; }}
  .btn-primary:hover {{ background:#1765cc; }}
  .meta {{ margin-top:16px; font-size:12px; color:var(--sub); text-align:center; }}
  .foot {{ margin-top:20px; padding-top:14px; border-top:1px solid #eee; font-size:11.5px; color:var(--sub); line-height:1.5; }}
  .foot a {{ color:var(--blue); text-decoration:none; font-weight:600; }}
  .foot a:hover {{ text-decoration:underline; }}
</style>
</head>
<body>
  <main class="card">
    <div><span class="brand-mark" aria-hidden="true">SAP</span><span class="pill">Controlled Pilot Access</span></div>
    <h1>GE ↔ SAP Setup Studio<sup>*</sup></h1>
    <p>Sign in to configure SAP OData APIs, Day-1 governance guardrails, and Cloud Shell deployment bundles for Google Cloud Gemini Enterprise.</p>
    {err_block}
    {action_html}
    <div class="foot">
      100% stateless hosted mode · Zero customer data or SAP certificates persisted on server.<br>
      <strong>* Community Open-Source Accelerator — Not an Official Google Product or Service.</strong> Built on <a href="https://github.com/srimanas-sap/ge-sap-skills" target="_blank" rel="noopener noreferrer">Antigravity GE↔SAP Skills</a> &amp; MIT <a href="https://github.com/oisee/odata_mcp_go" target="_blank" rel="noopener noreferrer">oisee/odata_mcp_go</a>. Provided "AS IS" without warranty or Google Cloud SLA.
    </div>
  </main>
</body>
</html>"""
        return page.encode("utf-8")
