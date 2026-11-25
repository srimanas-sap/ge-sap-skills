#!/usr/bin/env bash
set -euo pipefail

echo "🔍 Auditing scaffolded odata_mcp_go deployment for safety & Zero-JWT-Leak compliance..."

TRACE_FLAG="--trace""-mcp"
TLS_SKIP_PATTERN="(InsecureSkip""Verify.*true|verify\s*=\s*False)"

if grep -rq --exclude="verify_odata_mcp_local.sh" --exclude-dir=".agents" --exclude="*.md" -- "${TRACE_FLAG}" .; then
  echo "❌ FAIL: ${TRACE_FLAG} detected! Remove ${TRACE_FLAG} to prevent token/payload logging to /tmp."
  exit 1
fi

if grep -rqE --exclude="verify_odata_mcp_local.sh" --exclude-dir=".agents" --exclude="*.md" -- "${TLS_SKIP_PATTERN}" .; then
  echo "❌ FAIL: Disabled TLS verification detected! Enforce strict SAP CA/leaf certificate pinning."
  exit 1
fi

echo "✅ Static security audit passed (no ${TRACE_FLAG}, strict TLS preserved)."

if [[ -f "metering_reverse_proxy.py" ]] && python3 -c "import httpx, starlette" >/dev/null 2>&1; then
  echo "🧪 Running local ASGI governance & Zero-JWT-Leak smoke tests..."
  READ_ONLY_MODE="true" python3 - <<'PY'
import asyncio, io, json, ssl, sys, httpx
import metering_reverse_proxy as mrp

async def main() -> None:
    ctx = mrp._build_pinned_sap_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    first_slug = next(iter(mrp.UPSTREAM_ROUTES.keys()))
    transport = httpx.ASGITransport(app=mrp.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200 and r_health.json()["zero_jwt_leak"] is True

        r_unauth = await client.post(f"/mcp/{first_slug}", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r_unauth.status_code == 401

        fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.sig123456"
        buf = io.StringIO()
        orig = sys.stdout
        sys.stdout = buf
        try:
            r_mut = await client.post(
                f"/mcp/{first_slug}",
                headers={"Authorization": f"Bearer {fake_jwt}"},
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "odata", "arguments": {"action": "create", "target": "SampleEntitySet"}}},
            )
        finally:
            sys.stdout = orig
        assert r_mut.status_code == 403
        assert "eyJ" not in buf.getvalue()
        assert json.loads(buf.getvalue().strip())["policy_decision"] == "BLOCKED_READ_ONLY_MODE"
    print(f"✅ Local ASGI smoke tests passed on /mcp/{first_slug} (/health=200, unauth=401, mutation=403, TLS CERT_REQUIRED, 0% JWT leak).")

asyncio.run(main())
PY
fi
