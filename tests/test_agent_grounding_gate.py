"""Unit tests for Layer 2 deterministic Zero-Tool-Grounding Gate in ADK SAP agent.py."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import types
from typing import Any

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
AGENT_PATH = (
    REPO_ROOT
    / ".agents"
    / "skills"
    / "sap-gemini-enterprise-frontdoor"
    / "examples"
    / "adk_sap_delegated_agent"
    / "agent.py"
)


class _FakePart:
    def __init__(self, text: str | None = None, function_call: Any = None, thought: bool = False) -> None:
        self.text = text
        self.function_call = function_call
        self.thought = thought


class _FakeContent:
    def __init__(self, role: str = "model", parts: list[Any] | None = None) -> None:
        self.role = role
        self.parts = parts or []


class _FakeGenerateContentConfig:
    def __init__(self, **kwargs: Any) -> None:
        for k, v in kwargs.items():
            setattr(self, k, v)


class _FakeLlmResponse:
    def __init__(
        self,
        content: Any = None,
        partial: bool = False,
        error_code: str | None = None,
        grounding_metadata: Any = None,
    ) -> None:
        self.content = content
        self.partial = partial
        self.error_code = error_code
        self.grounding_metadata = grounding_metadata


class _FakeLlmAgent:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        for k, v in kwargs.items():
            setattr(self, k, v)


def _load_agent_module(monkeypatch: pytest.MonkeyPatch, env: dict[str, str] | None = None) -> types.ModuleType:
    """Import agent.py with lightweight stubs for google.adk / google.genai / google.auth."""
    defaults = {
        "SAP_MCP_SERVER_URLS": "trial_balance=https://mcp.example.run.app/mcp/trial_balance,journal_entry=https://mcp.example.run.app/mcp/journal_entry",
        "AGENT_MODEL": "gemini-3-flash-preview",
        "GROUNDING_DATA_STORE_ID": "",
        "STRICT_GROUNDED_ONLY": "false",
        "AGENT_TEMPERATURE": "",
    }
    merged = {**defaults, **(env or {})}
    for k, v in merged.items():
        monkeypatch.setenv(k, v)

    # Build minimal stub hierarchy
    stub_modules: dict[str, types.ModuleType] = {}

    def _pkg(name: str) -> types.ModuleType:
        m = types.ModuleType(name)
        m.__path__ = []  # type: ignore[attr-defined]
        stub_modules[name] = m
        return m

    _pkg("google")
    _pkg("google.auth")
    g_auth_t = _pkg("google.auth.transport")
    g_auth_req = types.ModuleType("google.auth.transport.requests")
    g_auth_req.Request = object  # type: ignore[attr-defined]
    g_auth_t.requests = g_auth_req  # type: ignore[attr-defined]
    stub_modules["google.auth.transport.requests"] = g_auth_req

    g_oauth2 = _pkg("google.oauth2")
    g_id_tok = types.ModuleType("google.oauth2.id_token")
    g_id_tok.fetch_id_token = lambda req, aud: "fake-id-token"  # type: ignore[attr-defined]
    g_oauth2.id_token = g_id_tok  # type: ignore[attr-defined]
    stub_modules["google.oauth2.id_token"] = g_id_tok

    _pkg("google.adk")
    g_agents = _pkg("google.adk.agents")
    g_agents.LlmAgent = _FakeLlmAgent  # type: ignore[attr-defined]
    g_ro = types.ModuleType("google.adk.agents.readonly_context")
    g_ro.ReadonlyContext = object  # type: ignore[attr-defined]
    stub_modules["google.adk.agents.readonly_context"] = g_ro

    _pkg("google.adk.models")
    g_gemini = types.ModuleType("google.adk.models.google_llm")
    g_gemini.Gemini = lambda **kw: kw  # type: ignore[attr-defined]
    stub_modules["google.adk.models.google_llm"] = g_gemini

    g_resp = types.ModuleType("google.adk.models.llm_response")
    g_resp.LlmResponse = _FakeLlmResponse  # type: ignore[attr-defined]
    stub_modules["google.adk.models.llm_response"] = g_resp

    _pkg("google.adk.tools")
    _pkg("google.adk.tools.mcp_tool")
    g_sess = types.ModuleType("google.adk.tools.mcp_tool.mcp_session_manager")
    g_sess.StreamableHTTPConnectionParams = lambda **kw: kw  # type: ignore[attr-defined]
    g_sess.create_mcp_http_client = lambda **kw: kw  # type: ignore[attr-defined]
    stub_modules["google.adk.tools.mcp_tool.mcp_session_manager"] = g_sess

    g_ts = types.ModuleType("google.adk.tools.mcp_tool.mcp_toolset")
    g_ts.McpToolset = lambda **kw: kw  # type: ignore[attr-defined]
    stub_modules["google.adk.tools.mcp_tool.mcp_toolset"] = g_ts

    g_genai = _pkg("google.genai")
    g_genai_types = types.ModuleType("google.genai.types")
    g_genai_types.GenerateContentConfig = _FakeGenerateContentConfig  # type: ignore[attr-defined]
    g_genai_types.Content = _FakeContent  # type: ignore[attr-defined]
    g_genai_types.Part = _FakePart  # type: ignore[attr-defined]
    g_genai.types = g_genai_types  # type: ignore[attr-defined]
    stub_modules["google.genai.types"] = g_genai_types

    for name, mod in stub_modules.items():
        monkeypatch.setitem(sys.modules, name, mod)

    spec = importlib.util.spec_from_file_location("test_adk_sap_agent_mod", AGENT_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_ctx(invocation_id: str, prompt: str, state: dict[str, Any] | None = None) -> Any:
    return types.SimpleNamespace(
        invocation_id=invocation_id,
        user_content=_FakeContent(role="user", parts=[_FakePart(text=prompt)]),
        state={} if state is None else state,
    )


def test_agent_rule8_scope_and_model_aware_temperature(monkeypatch: pytest.MonkeyPatch) -> None:
    mod_g3 = _load_agent_module(monkeypatch, {"AGENT_MODEL": "gemini-3-flash-preview"})
    assert "Rule 8" in mod_g3.SYSTEM_INSTRUCTION or "8. HONEST ABSTENTION" in mod_g3.SYSTEM_INSTRUCTION
    assert "trial_balance, journal_entry" in mod_g3.SYSTEM_INSTRUCTION
    assert "NOT ATTACHED" in mod_g3.SYSTEM_INSTRUCTION
    # Gemini 3 preserves Vertex AI default temperature (None -> do not force 0.0)
    assert mod_g3.AGENT_TEMPERATURE is None
    assert "generate_content_config" not in mod_g3.root_agent.kwargs
    assert mod_g3.root_agent.after_tool_callback is mod_g3._after_tool_mark_grounded
    assert mod_g3.root_agent.after_model_callback is mod_g3._after_model_grounding_gate

    mod_g25 = _load_agent_module(monkeypatch, {"AGENT_MODEL": "gemini-2.5-flash"})
    assert mod_g25.AGENT_TEMPERATURE == 0.0
    assert mod_g25.root_agent.generate_content_config.temperature == 0.0


def test_balanced_mode_blocks_zero_tool_erp_hallucination_and_hedged_leaks(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_agent_module(monkeypatch, {"STRICT_GROUNDED_ONLY": "false"})
    ctx = _make_ctx("inv-ungrounded-1", "What is the depreciation of Fixed Asset 100045 in Company Code 1710?")

    # 1. Direct hallucinated currency / asset record
    hallucinated = _FakeLlmResponse(
        content=_FakeContent(
            parts=[
                _FakePart(
                    text="Fixed Asset 100045 in Company Code 1710 has an acquisition value of $125,000.00 and net book value of $82,500.00."
                )
            ]
        )
    )
    intercepted = mod._after_model_grounding_gate(ctx, hallucinated)
    assert intercepted is not None
    out_text = intercepted.content.parts[0].text
    assert "cannot verify this request from live SAP data" in out_text
    assert "`trial_balance`, `journal_entry`" in out_text
    assert "/nAW01N" in out_text

    # 2. Hedged hallucination (says "cannot verify" yet still fabricates a Markdown table & dollar amounts)
    hedged = _FakeLlmResponse(
        content=_FakeContent(
            parts=[
                _FakePart(
                    text="I cannot verify live data, but here is an illustrative estimate:\n| Asset | Value |\n|---|---|\n| 100045 | $82,500.00 |"
                )
            ]
        )
    )
    assert mod._after_model_grounding_gate(ctx, hedged) is not None

    # 3. Clean honest abstention passes untouched
    honest = _FakeLlmResponse(
        content=_FakeContent(
            parts=[
                _FakePart(
                    text="I cannot verify Fixed Asset 100045 because Fixed Assets (FI-AA) is not connected to this agent. Please check SAP GUI /nAW01N."
                )
            ]
        )
    )
    assert mod._after_model_grounding_gate(ctx, honest) is None

    # 4. Greeting / capability inquiry passes untouched
    greet_ctx = _make_ctx("inv-greet-1", "Hi! Which SAP services are connected to you?")
    greet_resp = _FakeLlmResponse(
        content=_FakeContent(parts=[_FakePart(text="Hello! I am connected to trial_balance and journal_entry.")])
    )
    assert mod._after_model_grounding_gate(greet_ctx, greet_resp) is None

    # 5. General conceptual SAP explanation without fabricated figures passes in Balanced Mode
    concept_ctx = _make_ctx("inv-concept-1", "What is the difference between SAP Ledger 0L and 2L?")
    concept_resp = _FakeLlmResponse(
        content=_FakeContent(parts=[_FakePart(text="Ledger 0L is the leading ledger while 2L is typically used as a parallel ledger.")])
    )
    assert mod._after_model_grounding_gate(concept_ctx, concept_resp) is None


def test_strict_mode_blocks_any_non_abstaining_zero_tool_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_agent_module(monkeypatch, {"STRICT_GROUNDED_ONLY": "true"})
    ctx = _make_ctx("inv-strict-1", "What is our company travel reimbursement policy for meals?")
    ungrounded_policy = _FakeLlmResponse(
        content=_FakeContent(parts=[_FakePart(text="Employees are reimbursed for reasonable business meals with receipts.")])
    )
    intercepted = mod._after_model_grounding_gate(ctx, ungrounded_policy)
    assert intercepted is not None
    assert "GROUNDING_DATA_STORE_ID" in intercepted.content.parts[0].text


def test_grounded_tool_turn_passes_and_does_not_leak_to_next_invocation(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_agent_module(monkeypatch, {"STRICT_GROUNDED_ONLY": "true"})
    shared_state: dict[str, Any] = {}

    # Turn 1a: function_call is never blocked
    ctx1 = _make_ctx("inv-live-1", "Show Trial Balance for Company Code 1710", state=shared_state)
    fn_call_resp = _FakeLlmResponse(content=_FakeContent(parts=[_FakePart(function_call={"name": "trial_balance_get"})]))
    assert mod._after_model_grounding_gate(ctx1, fn_call_resp) is None

    # Turn 1b: SAP MCP tool executes and marks invocation grounded
    fake_tool = types.SimpleNamespace(name="trial_balance_get")
    assert mod._after_tool_mark_grounded(fake_tool, {"CompanyCode": "1710"}, ctx1, {"rows": 5}) is None

    # Turn 1c: Model returns live financial table -> ALLOWED even in Strict Mode!
    live_table = _FakeLlmResponse(
        content=_FakeContent(
            parts=[
                _FakePart(
                    text="Live SAP Trial Balance for Company Code 1710:\n| G/L | Balance |\n|---|---|\n| 0011001000 | $1,245,890.23 |"
                )
            ]
        )
    )
    assert mod._after_model_grounding_gate(ctx1, live_table) is None

    # Turn 2: New invocation in SAME session where NO tool ran -> ungrounded financial answer IS blocked!
    ctx2 = _make_ctx("inv-ungrounded-2", "Now tell me HR payroll totals for Company Code 1710", state=shared_state)
    hallucinated_next = _FakeLlmResponse(
        content=_FakeContent(parts=[_FakePart(text="Total HR payroll for Company Code 1710 is $840,000.00.")])
    )
    assert mod._after_model_grounding_gate(ctx2, hallucinated_next) is not None


def test_vertex_ai_search_grounding_metadata_allows_response(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_agent_module(
        monkeypatch,
        {
            "STRICT_GROUNDED_ONLY": "true",
            "GROUNDING_DATA_STORE_ID": "projects/p/locations/global/collections/default_collection/dataStores/policy-ds",
        },
    )
    ctx = _make_ctx("inv-rag-1", "What is our close memo materiality threshold?")
    rag_resp = _FakeLlmResponse(
        content=_FakeContent(parts=[_FakePart(text="Per Close Memo 2026, the materiality threshold is $50,000.00.")]),
        grounding_metadata=types.SimpleNamespace(grounding_chunks=[{"uri": "gs://policies/close-memo.pdf"}]),
    )
    assert mod._after_model_grounding_gate(ctx, rag_resp) is None
