"""SealKeeper and generic A2A verifier probes across every advertised skill."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.a2a import A2A_MESSAGE_SEND_PATH, A2A_PATH, _infer_spec_from_text
from app.catalog import ENDPOINTS
from app.config import APP_VERSION
from app.middleware_paid import _FREE_TIER_PATHS
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeLightningBackend,
    FakeRenderer,
    RoutingFetcher,
    make_app,
    make_free_settings,
    make_settings,
)

A2A_HEADERS = {"User-Agent": "SealKeeper-A2A-Verifier/1.0"}
HIGH_INVOICE_LIMITS = {
    "max_open_invoices_per_ip": 100,
    "max_open_invoices_per_network": 100,
    "max_invoices_per_ip_per_hour": 1000,
    "unpaid_max_open_invoices_per_network": 100,
    "unpaid_max_invoices_per_network_per_hour": 1000,
    "max_open_invoices_per_prefix": 1000,
    "max_invoices_per_prefix_per_hour": 5000,
    "max_invoices_global_burst": 10_000,
    "max_invoices_global_per_hour": 10_000,
    "invoice_paying_reserve_percent": 0,
}

NATURAL_PROBES = {
    "render_extract": "Test Render & Extract",
    "dns_ssl_audit": "Check DNS and SSL for example.com",
}
INPUT_REQUIRED_TOOLS = {"pdf_to_markdown", "vault_put"}


def _message(tool: str | None, *, method: str = "message/send", text: str | None = None, part_data: dict[str, Any] | None = None) -> dict[str, Any]:
    if text is not None:
        part: dict[str, Any] = {"kind": "text", "text": text}
    elif part_data is not None:
        part = {"kind": "data", "data": part_data}
    else:
        part = {"kind": "data", "data": {"tool": tool}}
    return {
        "jsonrpc": "2.0",
        "id": f"probe-{tool or 'text'}",
        "method": method,
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": "msg-probe",
                "contextId": "ctx-probe",
                "parts": [part],
            }
        },
    }


def _natural_probe(spec: Any) -> str:
    return NATURAL_PROBES.get(spec.mcp_tool, f"Test {spec.name}")


def _assert_jsonrpc(body: Any, *, request_id: Any = None) -> dict[str, Any]:
    assert isinstance(body, dict)
    assert body.get("jsonrpc") == "2.0"
    assert ("result" in body) ^ ("error" in body), body
    if request_id is not None:
        assert body.get("id") == request_id
    return body


def _assert_auth_required(response: Any, *, tool: str, price_sats: int | None = None) -> dict[str, Any]:
    assert response.status_code == 402, (tool, response.status_code, response.text)
    body = _assert_jsonrpc(response.json())
    error = body["error"]
    assert error["code"] == -32002
    data = error["data"]
    assert data["state"] == "auth-required"
    assert data["task_state"] == "auth-required"
    assert data["price_sats"] > 0
    if price_sats is not None:
        assert data["price_sats"] == price_sats
    l402_option = data["payment_options"][0]
    assert l402_option["type"] == "l402"
    assert l402_option["authorization_header"] == "L402 <macaroon>:<preimage>"
    assert l402_option["retry_requires_same_request"] is True
    assert data["x402"]["network"] == "eip155:8453"
    assert data["x402"]["x402Version"] == 1
    assert "Authorization: L402" in data["l402_instructions"]
    assert data["topup"]["recommended_sats"] == 5000
    return data


def test_agent_card_skills_have_examples_modes_and_app_version(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=RoutingFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        card_response = client.get("/.well-known/agent.json")
        alias_response = client.get("/.well-known/agent-card.json")
    assert card_response.status_code == alias_response.status_code == 200
    card = card_response.json()
    assert card == alias_response.json()
    assert card["version"] == APP_VERSION == "1.3.0"
    assert card["defaultInputModes"] == ["application/json"]
    assert card["defaultOutputModes"] == ["application/json"]
    skills = {skill["id"]: skill for skill in card["skills"]}
    assert len(skills) >= 12
    assert set(skills) == {spec.mcp_tool for spec in ENDPOINTS}
    for spec in ENDPOINTS:
        skill = skills[spec.mcp_tool]
        assert skill["version"] == APP_VERSION
        assert skill["inputModes"] == ["application/json", "text/plain"]
        assert skill["outputModes"] == ["application/json", "text/markdown"]
        examples = skill["examples"]
        assert isinstance(examples, list) and len(examples) >= 2
        assert all(isinstance(item, str) and item.strip() for item in examples)
        json_examples = []
        natural_examples = []
        for item in examples:
            assert "localhost" not in item and "127.0.0.1" not in item
            try:
                parsed = json.loads(item)
            except json.JSONDecodeError:
                natural_examples.append(item)
            else:
                assert isinstance(parsed, dict)
                assert parsed.get("tool") == spec.mcp_tool
                json_examples.append(parsed)
        assert json_examples, (spec.mcp_tool, examples)
        assert natural_examples, (spec.mcp_tool, examples)
        for natural in natural_examples:
            inferred = _infer_spec_from_text(natural)
            assert inferred is not None and inferred.mcp_tool == spec.mcp_tool, (spec.mcp_tool, natural, inferred)
        joined = " ".join(examples).lower()
        if any(isinstance(value, str) and value.startswith("https://") for value in spec.input_example.values()):
            assert "https://example.com" in joined
        if spec.mcp_tool == "web_search":
            assert "bitcoin lightning l402" in joined


def test_sealkeeper_paid_probes_all_skills_data_and_free_text_return_jsonrpc(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        free_domain_hourly_limit=0,
        rate_limit_requests=1000,
    )
    app = make_app(
        settings,
        fetcher=RoutingFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        lightning_backend=FakeLightningBackend(),
    )
    with TestClient(app) as client:
        probe_index = 0
        for spec in ENDPOINTS:
            phrase = _natural_probe(spec)
            probes = [
                ("message/send", _message(spec.mcp_tool, part_data={"tool": spec.mcp_tool})),
                ("tasks/send", _message(spec.mcp_tool, method="tasks/send", part_data={"skill": spec.id})),
                ("message/send", _message(spec.mcp_tool, text=phrase)),
                ("tasks/send", _message(spec.mcp_tool, method="tasks/send", text=phrase)),
            ]
            for index, (kind, envelope) in enumerate(probes):
                path = A2A_PATH if (probe_index + index) % 2 == 0 else A2A_MESSAGE_SEND_PATH
                response = client.post(path, json=envelope, headers=A2A_HEADERS)
                if spec.mcp_tool in INPUT_REQUIRED_TOOLS:
                    assert response.status_code == 200, (spec.mcp_tool, response.status_code, response.text)
                    input_body = _assert_jsonrpc(response.json())
                    input_result = input_body["result"]
                    assert input_result["kind"] == "task"
                    assert input_result["status"]["state"] == "input-required"
                    input_data = input_result["artifacts"][0]["parts"][0]["data"]
                    assert input_data["tool"] == spec.mcp_tool
                    probe_index += 1
                    continue
                data = _assert_auth_required(response, tool=spec.mcp_tool)
                assert data["endpoint"] == spec.path, (spec.mcp_tool, kind, data)
                assert data["payment_options"][0]["retry_endpoint"] == f"{PUBLIC_BASE}{path}"
                assert data["x402"]["available"] is False
                assert data["x402"]["network"] == "eip155:8453"
                assert data["x402"]["asset"].startswith("0x833589")
                assert data["reason"] in ("missing_authorization", "invoice_rate_limited")
                probe_index += 1


def test_sealkeeper_free_tier_probes_complete_and_paid_probes_require_payment(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=20,
        free_domain_hourly_limit=0,
        rate_limit_requests=1000,
        **HIGH_INVOICE_LIMITS,
    )
    fetcher = RoutingFetcher()
    renderer = FakeRenderer()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=renderer,
        lightning_backend=FakeLightningBackend(),
    )
    with TestClient(app) as client:
        free_probes = [
            ("extract_metadata", {"tool": "extract_metadata"}),
            ("clean_markdown", {"skill": "clean_markdown"}),
            ("dns_ssl_audit", {"text": "Check DNS and SSL for example.com"}),
            ("web_search", {"text": "Search the web for bitcoin lightning l402"}),
        ]
        for tool, part_data in free_probes:
            response = client.post(
                A2A_PATH,
                json=_message(tool, part_data=part_data),
                headers=A2A_HEADERS,
            )
            assert response.status_code == 200, (tool, response.status_code, response.text)
            body = _assert_jsonrpc(response.json())
            result = body["result"]
            assert result["kind"] == "task"
            assert result["status"]["state"] == "completed"
            artifact = result["artifacts"][0]["parts"][0]["data"]
            assert artifact["tool"] == tool
            if tool == "web_search":
                assert artifact["query"] == "bitcoin lightning l402"
            if tool == "dns_ssl_audit":
                assert artifact["domain"] == "example.com"
            if tool in ("extract_metadata", "clean_markdown"):
                assert artifact["requested_url"] == "https://example.com"

        for tool, phrase in (
            ("pdf_to_markdown", "Convert https://example.com/report.pdf to Markdown"),
            ("vault_put", "Store an encrypted blob with the Zero-Knowledge Vault Put tool"),
        ):
            input_response = client.post(
                A2A_PATH,
                json=_message(tool, text=phrase),
                headers=A2A_HEADERS,
            )
            assert input_response.status_code == 200, (tool, input_response.status_code, input_response.text)
            input_body = _assert_jsonrpc(input_response.json())
            input_result = input_body["result"]
            assert input_result["kind"] == "task"
            assert input_result["status"]["state"] == "input-required"
            input_data = input_result["artifacts"][0]["parts"][0]["data"]
            assert input_data["tool"] == tool
            assert input_data["state"] == "input-required"

        render_probe = client.post(
            A2A_MESSAGE_SEND_PATH,
            json=_message("render_extract", text="Test Render & Extract"),
            headers=A2A_HEADERS,
        )
        render_data = _assert_auth_required(render_probe, tool="render_extract", price_sats=35)
        assert render_data["endpoint"] == "/v1/render-extract"
        assert render_data["reason"] == "missing_authorization"
        assert renderer.calls == []

        # tools/call and direct-method calls tolerate missing url/query too.
        tools_call = client.post(
            A2A_PATH,
            json={
                "jsonrpc": "2.0",
                "id": "tools-probe",
                "method": "tools/call",
                "params": {"name": "render_extract", "arguments": {}},
            },
            headers=A2A_HEADERS,
        )
        _assert_auth_required(tools_call, tool="render_extract", price_sats=35)

        direct_probe = client.post(
            A2A_PATH,
            json={"jsonrpc": "2.0", "id": "direct-probe", "method": "render_extract", "params": {}},
            headers=A2A_HEADERS,
        )
        _assert_auth_required(direct_probe, tool="render_extract", price_sats=35)

        skill_hint = {
            "jsonrpc": "2.0",
            "id": "skill-hint",
            "method": "message/send",
            "params": {
                "skillId": "render_extract",
                "message": {
                    "role": "user",
                    "parts": [{"kind": "text", "text": "Run this skill for https://example.com"}],
                },
            },
        }
        hinted = client.post(A2A_PATH, json=skill_hint, headers=A2A_HEADERS)
        hinted_data = _assert_auth_required(hinted, tool="render_extract", price_sats=35)
        assert hinted_data["endpoint"] == "/v1/render-extract"

        pipeline_probe = client.post(
            A2A_PATH,
            json=_message("pipeline", part_data={"tool": "pipeline", "mode": "research_brief"}),
            headers=A2A_HEADERS,
        )
        pipeline_data = _assert_auth_required(pipeline_probe, tool="pipeline")
        assert pipeline_data["endpoint"] == "/v1/pipeline"
        assert pipeline_data["price_sats"] == 110


def test_sealkeeper_fresh_quota_sweep_all_skills_never_returns_schema_error(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=30,
        free_domain_hourly_limit=0,
        rate_limit_requests=1000,
        **HIGH_INVOICE_LIMITS,
    )
    app = make_app(
        settings,
        fetcher=RoutingFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        lightning_backend=FakeLightningBackend(),
    )
    always_paid_tools = {spec.mcp_tool for spec in ENDPOINTS if spec.path not in _FREE_TIER_PATHS}
    with TestClient(app) as client:
        for index, spec in enumerate(ENDPOINTS):
            method = "message/send" if index % 2 == 0 else "tasks/send"
            response = client.post(
                A2A_PATH,
                json=_message(spec.mcp_tool, method=method, text=_natural_probe(spec)),
                headers=A2A_HEADERS,
            )
            assert response.status_code in (200, 402), (
                spec.mcp_tool,
                response.status_code,
                response.text,
            )
            body = _assert_jsonrpc(response.json())
            if spec.mcp_tool in INPUT_REQUIRED_TOOLS:
                assert response.status_code == 200, (spec.mcp_tool, response.text)
                assert body["result"]["kind"] == "task"
                assert body["result"]["status"]["state"] == "input-required"
                assert body["result"]["artifacts"][0]["parts"][0]["data"]["tool"] == spec.mcp_tool
                continue
            if spec.mcp_tool in always_paid_tools:
                data = _assert_auth_required(response, tool=spec.mcp_tool)
                assert data["endpoint"] == spec.path
                assert data["reason"] == "missing_authorization"
                continue
            assert response.status_code == 200, (spec.mcp_tool, response.status_code, response.text)
            result = body["result"]
            assert result["kind"] == "task"
            assert result["status"]["state"] == "completed"
            assert result["artifacts"][0]["parts"][0]["data"]["tool"] == spec.mcp_tool


def test_sealkeeper_exhausted_free_tier_and_unknown_probe_are_structured_jsonrpc(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=1,
        free_domain_hourly_limit=0,
        rate_limit_requests=1000,
        **HIGH_INVOICE_LIMITS,
    )
    auditor = FakeAuditor()
    app = make_app(
        settings,
        fetcher=RoutingFetcher(),
        auditor=auditor,
        renderer=FakeRenderer(),
        lightning_backend=FakeLightningBackend(),
    )
    with TestClient(app) as client:
        first = client.post(
            A2A_PATH,
            json=_message("dns_ssl_audit", text="Check DNS and SSL for example.com"),
            headers=A2A_HEADERS,
        )
        assert first.status_code == 200, first.text
        assert first.headers["x-free-calls-remaining"] == "0"
        assert first.json()["result"]["status"]["state"] == "completed"

        exhausted = client.post(
            A2A_PATH,
            json=_message("dns_ssl_audit", method="tasks/send", part_data={"tool": "dns_ssl_audit"}),
            headers=A2A_HEADERS,
        )
        data = _assert_auth_required(exhausted, tool="dns_ssl_audit", price_sats=15)
        assert data["reason"] == "free_tier_exhausted"
        assert data["endpoint"] == "/v1/dns-ssl-audit"
        assert "free_tier_exhausted" in exhausted.text
        assert auditor.calls == ["example.com"]

        unknown = client.post(
            A2A_PATH,
            json=_message(None, text="not json"),
            headers=A2A_HEADERS,
        )
        assert unknown.status_code == 200
        body = _assert_jsonrpc(unknown.json())
        assert body["error"]["code"] == -32602
        assert body["error"]["data"]["state"] == "input-required"
        assert "available_tools" in body["error"]["data"]
        assert body["error"]["data"]["safe_defaults"]["url"] == "https://example.com"
