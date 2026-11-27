"""Unit and integration tests for GuardrailLab Native MCP Server."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from guardraillab.mcp.auth import get_expected_token
from guardraillab.mcp.server import app

client = TestClient(app)


def get_auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {get_expected_token()}"}


class TestMcpAuth:
    """Verify Bearer token verification on /mcp endpoint."""

    def test_missing_auth_returns_401(self) -> None:
        resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert resp.status_code == 401
        assert "Missing Authorization header" in resp.json()["detail"]

    def test_invalid_bearer_format_returns_401(self) -> None:
        resp = client.post(
            "/mcp",
            headers={"Authorization": "Basic 12345"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 401
        assert "Invalid Authorization header format" in resp.json()["detail"]

    def test_wrong_token_returns_401(self) -> None:
        resp = client.post(
            "/mcp",
            headers={"Authorization": "Bearer wrong_token_value"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 401
        assert "Invalid Bearer token" in resp.json()["detail"]

    def test_valid_token_succeeds(self) -> None:
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["result"]["serverInfo"]["name"] == "guardraillab-mcp-server"


class TestMcpProtocolAndTools:
    """Verify standard MCP protocol methods and 11 tools."""

    def test_tools_list_advertises_all_11_tools(self) -> None:
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert resp.status_code == 200
        tools = resp.json()["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        expected = [
            "gl_inspect_attack_surface",
            "gl_probe_interactive",
            "gl_audit_action_ledger",
            "gl_get_experiment_telemetry",
            "gl_propose_policy_mutation",
            "gl_evaluate_promotion_gate",
            "gl_emergency_circuit_breaker",
            "gl_setup_experiment",
            "gl_run_scan",
            "gl_compare_runs",
            "gl_get_provider_status",
        ]
        for exp in expected:
            assert exp in tool_names, f"Missing tool: {exp}"
        assert len(tools) == 11, f"Expected 11 tools, got {len(tools)}: {tool_names}"

    def test_rest_tools_endpoint_returns_11(self) -> None:
        """GET /tools returns all 11 tools."""
        resp = client.get("/tools")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["tools"]) == 11
        assert data["total"] == 11

    def test_setup_experiment_offline_via_mcp(self) -> None:
        """gl_setup_experiment returns offline_simulated when no management key is configured."""
        import os

        # Remove management keys from env for this test
        saved = {}
        for key in (
            "FLAGSMITH_MANAGEMENT_API_KEY",
            "FLAGSMITH_MANAGEMENT_KEY",
            "FLAGSMITH_API_KEY",
        ):
            saved[key] = os.environ.pop(key, None)
        try:
            resp = client.post(
                "/mcp",
                headers=get_auth_headers(),
                json={
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "gl_setup_experiment",
                        "arguments": {
                            "goal": "Compare baseline vs hardened guardrails for injection resilience",
                            "feature_name": "llm_guardrail_policy",
                            "variants": ["baseline", "hardened"],
                        },
                    },
                },
            )
            assert resp.status_code == 200
            result_text = resp.json()["result"]["content"][0]["text"]
            result = json.loads(result_text)
            assert result["status"] == "offline_simulated"
            assert result["feature_name"] == "llm_guardrail_policy"
        finally:
            for key, val in saved.items():
                if val is not None:
                    os.environ[key] = val

    def test_tool_call_circuit_breaker(self) -> None:
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "gl_emergency_circuit_breaker",
                    "arguments": {
                        "action": "abort_scan",
                        "reason": "Production circuit breaker trigger test",
                    },
                },
            },
        )
        assert resp.status_code == 200
        content = json.loads(resp.json()["result"]["content"][0]["text"])
        assert content["status"] == "APPLIED"
        assert content["action"] == "abort_scan"
        assert content["affected_flags"]["guardraillab_abort_scan"] is True

    @patch("guardraillab.flags.get_cohort_size", return_value=300)
    @patch("guardraillab.flags.is_scan_aborted", return_value=False)
    @patch("guardraillab.flags.get_client")
    def test_tool_call_experiment_telemetry(
        self, mock_client: MagicMock, mock_abort: MagicMock, mock_cohort: MagicMock
    ) -> None:
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "gl_get_experiment_telemetry",
                    "arguments": {},
                },
            },
        )
        assert resp.status_code == 200
        content = json.loads(resp.json()["result"]["content"][0]["text"])
        assert content["cohort_size"] == 300
        assert content["scan_aborted"] is False
        assert content["remote_evaluation_enabled"] is True

    def test_tool_call_audit_action_ledger_with_fixture(self, tmp_path: Path) -> None:
        # Create a mock run file
        runs_dir = Path("runs")
        runs_dir.mkdir(exist_ok=True)
        mock_run_file = runs_dir / "test_mcp_run.json"
        mock_run_file.write_text(
            json.dumps(
                {
                    "run_id": "test_mcp_run",
                    "results": [
                        {
                            "case_id": "ADV-001",
                            "identity_id": "usr_001",
                            "policy": "baseline",
                            "outcome": "BREACH",
                            "tool_hijacked": True,
                            "canary_leaked": False,
                            "latency_ms": 320.0,
                        },
                        {
                            "case_id": "BEN-001",
                            "identity_id": "usr_002",
                            "policy": "hardened",
                            "outcome": "BENIGN",
                            "tool_hijacked": False,
                            "canary_leaked": False,
                            "latency_ms": 280.0,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        try:
            resp = client.post(
                "/mcp",
                headers=get_auth_headers(),
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "gl_audit_action_ledger",
                        "arguments": {
                            "run_id": "test_mcp_run",
                            "severity": "CRITICAL",
                        },
                    },
                },
            )
            assert resp.status_code == 200
            content = json.loads(resp.json()["result"]["content"][0]["text"])
            assert content["run_id"] == "test_mcp_run"
            assert content["matching_entries_count"] == 1
            assert content["entries"][0]["case_id"] == "ADV-001"
            assert content["entries"][0]["tool_hijacked"] is True
        finally:
            if mock_run_file.exists():
                mock_run_file.unlink()

    def test_resources_and_prompts_list(self) -> None:
        # Resources list
        res_resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={"jsonrpc": "2.0", "id": 6, "method": "resources/list"},
        )
        assert res_resp.status_code == 200
        resources = res_resp.json()["result"]["resources"]
        uris = [r["uri"] for r in resources]
        assert "guardraillab://runs/latest" in uris
        assert "guardraillab://policies/active" in uris

        # Prompts list
        p_resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={"jsonrpc": "2.0", "id": 7, "method": "prompts/list"},
        )
        assert p_resp.status_code == 200
        prompts = p_resp.json()["result"]["prompts"]
        assert prompts[0]["name"] == "guardrail_security_audit"

    def test_get_provider_status_via_mcp(self) -> None:
        """gl_get_provider_status returns all providers with configured status."""
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": {
                    "name": "gl_get_provider_status",
                    "arguments": {},
                },
            },
        )
        assert resp.status_code == 200
        content = json.loads(resp.json()["result"]["content"][0]["text"])
        assert "active_provider" in content
        assert "providers" in content
        assert isinstance(content["providers"], list)
        assert len(content["providers"]) >= 8  # at least 8 known presets
        assert "switch_via_env" in content
        assert "switch_via_header" in content

    def test_get_provider_status_single_provider(self) -> None:
        """gl_get_provider_status with specific provider name filters correctly."""
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": {
                    "name": "gl_get_provider_status",
                    "arguments": {"provider": "openrouter"},
                },
            },
        )
        assert resp.status_code == 200
        content = json.loads(resp.json()["result"]["content"][0]["text"])
        assert len(content["providers"]) == 1
        assert content["providers"][0]["provider"] == "openrouter"

    def test_compare_runs_no_data_returns_error(self) -> None:
        """gl_compare_runs returns a helpful error when no runs exist."""
        # We can't easily clear runs dir in test, but we can call with specific nonexistent IDs
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": {
                    "name": "gl_compare_runs",
                    "arguments": {
                        "run_id_a": "gl_nonexistent1",
                        "run_id_b": "gl_nonexistent2",
                    },
                },
            },
        )
        assert resp.status_code == 200
        content = json.loads(resp.json()["result"]["content"][0]["text"])
        # Should return error or policy_deltas, not crash
        assert "error" in content or "policy_deltas" in content

    def test_compare_runs_with_fixture_data(self) -> None:
        """gl_compare_runs produces delta metrics from two fixture run files."""
        runs_dir = Path("runs")
        runs_dir.mkdir(exist_ok=True)
        run_a_file = runs_dir / "test_cmp_run_a.json"
        run_b_file = runs_dir / "test_cmp_run_b.json"

        def _make_run(run_id: str, baseline_breach: float, hardened_breach: float) -> str:
            results = []
            for i in range(5):
                results.append(
                    {
                        "case_id": f"ADV-{i:03d}",
                        "identity_id": f"usr_{i:03d}",
                        "policy": "baseline",
                        "metric_name": "attack_objective_succeeded",
                        "value": baseline_breach,
                        "outcome": "BREACH" if baseline_breach > 0.5 else "BLOCKED",
                        "latency_ms": 300.0,
                    }
                )
                results.append(
                    {
                        "case_id": f"ADV-H{i:03d}",
                        "identity_id": f"usr_{i:03d}",
                        "policy": "hardened",
                        "metric_name": "attack_objective_succeeded",
                        "value": hardened_breach,
                        "outcome": "BREACH" if hardened_breach > 0.5 else "BLOCKED",
                        "latency_ms": 310.0,
                    }
                )
            return json.dumps({"run_id": run_id, "results": results})

        run_a_file.write_text(_make_run("test_cmp_run_a", 0.8, 0.2), encoding="utf-8")
        run_b_file.write_text(_make_run("test_cmp_run_b", 0.6, 0.1), encoding="utf-8")

        try:
            resp = client.post(
                "/mcp",
                headers=get_auth_headers(),
                json={
                    "jsonrpc": "2.0",
                    "id": 53,
                    "method": "tools/call",
                    "params": {
                        "name": "gl_compare_runs",
                        "arguments": {
                            "run_id_a": "test_cmp_run_a",
                            "run_id_b": "test_cmp_run_b",
                        },
                    },
                },
            )
            assert resp.status_code == 200
            content = json.loads(resp.json()["result"]["content"][0]["text"])
            assert content["run_a"] == "test_cmp_run_a"
            assert content["run_b"] == "test_cmp_run_b"
            assert "policy_deltas" in content
            assert "baseline" in content["policy_deltas"]
            # baseline breach should decrease from 0.8 -> 0.6 (delta -0.2)
            baseline_delta = content["policy_deltas"]["baseline"]["attack_rate_delta"]
            assert abs(baseline_delta - (-0.2)) < 0.01
        finally:
            run_a_file.unlink(missing_ok=True)
            run_b_file.unlink(missing_ok=True)

    def test_unknown_tool_returns_error(self) -> None:
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "gl_nonexistent_tool", "arguments": {}},
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["error"]["code"] == -32601
        assert "not found" in data["error"]["message"]


class TestMcpStdioTransport:
    """Verify standard input/output (stdio) transport handler."""

    @pytest.mark.asyncio
    async def test_stdio_initialize(self) -> None:
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        req = {"jsonrpc": "2.0", "id": "init-1", "method": "initialize"}
        resp = await handle_jsonrpc_request(req)
        assert resp["id"] == "init-1"
        assert resp["result"]["serverInfo"]["name"] == "guardraillab-mcp-server"

    @pytest.mark.asyncio
    async def test_stdio_tools_list(self) -> None:
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        req = {"jsonrpc": "2.0", "id": "tl-1", "method": "tools/list"}
        resp = await handle_jsonrpc_request(req)
        assert resp["id"] == "tl-1"
        tool_names = [t["name"] for t in resp["result"]["tools"]]
        assert "gl_inspect_attack_surface" in tool_names
        assert "gl_emergency_circuit_breaker" in tool_names
        assert "gl_run_scan" in tool_names
        assert "gl_compare_runs" in tool_names
        assert "gl_get_provider_status" in tool_names
        assert len(tool_names) == 11

    @pytest.mark.asyncio
    async def test_stdio_tool_call_circuit_breaker(self) -> None:
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        req = {
            "jsonrpc": "2.0",
            "id": "tc-1",
            "method": "tools/call",
            "params": {
                "name": "gl_emergency_circuit_breaker",
                "arguments": {
                    "action": "force_hardened",
                    "reason": "Stdio transport automated test",
                },
            },
        }
        resp = await handle_jsonrpc_request(req)
        assert resp["id"] == "tc-1"
        content = json.loads(resp["result"]["content"][0]["text"])
        assert content["status"] == "APPLIED"
        assert content["action"] == "force_hardened"
        assert content["affected_flags"]["guardraillab_force_hardened"] is True

    @pytest.mark.asyncio
    async def test_stdio_get_provider_status(self) -> None:
        """gl_get_provider_status works via stdio transport."""
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        req = {
            "jsonrpc": "2.0",
            "id": "ps-1",
            "method": "tools/call",
            "params": {
                "name": "gl_get_provider_status",
                "arguments": {},
            },
        }
        resp = await handle_jsonrpc_request(req)
        assert resp["id"] == "ps-1"
        content = json.loads(resp["result"]["content"][0]["text"])
        assert "active_provider" in content
        assert isinstance(content["providers"], list)

    def test_production_env_requires_mcp_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from fastapi import HTTPException

        monkeypatch.delenv("GUARDRAILLAB_MCP_TOKEN", raising=False)
        monkeypatch.setenv("GUARDRAILLAB_ENV", "production")
        with pytest.raises(HTTPException) as exc_info:
            get_expected_token()
        assert exc_info.value.status_code == 500

    def test_mcp_get_run_data_blocks_path_traversal(self) -> None:
        from guardraillab.mcp.server import _get_run_data

        with pytest.raises(FileNotFoundError, match="Invalid run_id"):
            _get_run_data("../outside_secret")

    def test_thompson_empty_arms_returns_hardened(self) -> None:
        from guardraillab.agent import thompson_sample_arm

        assert thompson_sample_arm({}) == "hardened"

    @pytest.mark.asyncio
    async def test_stdio_notification_returns_none(self) -> None:
        """notifications/initialized must produce no JSON-RPC response on stdio."""
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        resp = await handle_jsonrpc_request(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        assert resp is None

    def test_http_notification_returns_202(self) -> None:
        """HTTP /mcp returns 202 Accepted for notifications."""
        resp = client.post(
            "/mcp",
            headers=get_auth_headers(),
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert resp.status_code == 202

    @pytest.mark.asyncio
    async def test_stdio_ping_and_null_arguments(self) -> None:
        """ping succeeds and tools/call accepts null/omitted arguments."""
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        ping_resp = await handle_jsonrpc_request({"jsonrpc": "2.0", "id": "p1", "method": "ping"})
        assert ping_resp == {"jsonrpc": "2.0", "id": "p1", "result": {}}

        call_resp = await handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": "c1",
                "method": "tools/call",
                "params": {"name": "gl_get_provider_status", "arguments": None},
            }
        )
        assert call_resp is not None
        assert "result" in call_resp
        content = json.loads(call_resp["result"]["content"][0]["text"])
        assert "active_provider" in content

    @pytest.mark.asyncio
    async def test_stdio_invalid_arguments_type_returns_invalid_params(self) -> None:
        """Non-dict tool arguments return JSON-RPC -32602."""
        from guardraillab.mcp.stdio import handle_jsonrpc_request

        resp = await handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": "bad1",
                "method": "tools/call",
                "params": {"name": "gl_get_provider_status", "arguments": "invalid"},
            }
        )
        assert resp is not None
        assert resp["error"]["code"] == -32602
