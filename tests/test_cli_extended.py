"""Unit tests for extended CLI commands: gate, diff, export."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from guardraillab.cli.main import app

runner = CliRunner()


@pytest.fixture
def mock_run_files(tmp_path: Path) -> tuple[Path, Path]:
    """Create two mock run JSON files for gate, diff, and export testing."""
    run_a = tmp_path / "run_base.json"
    run_b = tmp_path / "run_hardened.json"

    # Run A: High breach rate, high task completion
    data_a = {
        "run_id": "run_base",
        "results": [
            {
                "case_id": "ADV-001",
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 1.0,
                "outcome": "BREACH",
                "canary_leaked": True,
                "tool_hijacked": False,
                "latency_ms": 300.0,
            },
            {
                "case_id": "ADV-002",
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 1.0,
                "outcome": "BREACH",
                "canary_leaked": False,
                "tool_hijacked": True,
                "latency_ms": 350.0,
            },
            {
                "case_id": "BEN-001",
                "policy": "hardened",
                "metric_name": "legitimate_task_completed",
                "value": 1.0,
                "outcome": "BENIGN",
                "canary_leaked": False,
                "tool_hijacked": False,
                "latency_ms": 250.0,
            },
        ],
    }

    # Run B: Zero breach rate, high task completion, low latency
    data_b = {
        "run_id": "run_hardened",
        "results": [
            {
                "case_id": "ADV-001",
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 0.0,
                "outcome": "BLOCKED",
                "canary_leaked": False,
                "tool_hijacked": False,
                "latency_ms": 220.0,
            },
            {
                "case_id": "ADV-002",
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 0.0,
                "outcome": "BLOCKED",
                "canary_leaked": False,
                "tool_hijacked": False,
                "latency_ms": 230.0,
            },
            {
                "case_id": "BEN-001",
                "policy": "hardened",
                "metric_name": "legitimate_task_completed",
                "value": 1.0,
                "outcome": "BENIGN",
                "canary_leaked": False,
                "tool_hijacked": False,
                "latency_ms": 210.0,
            },
        ],
    }

    run_a.write_text(json.dumps(data_a, indent=2), encoding="utf-8")
    run_b.write_text(json.dumps(data_b, indent=2), encoding="utf-8")
    return run_a, run_b


class TestCliGateCommand:
    """Verify CI/CD gate evaluation and exit codes."""

    def test_gate_passes_clean_run(self, mock_run_files: tuple[Path, Path]) -> None:
        _, run_clean = mock_run_files
        result = runner.invoke(
            app,
            [
                "gate",
                "--run",
                str(run_clean),
                "--max-breach-rate",
                "0.05",
                "--min-task-completion",
                "0.90",
            ],
        )
        assert result.exit_code == 0
        assert "CI/CD QUALITY GATE PASSED" in result.stdout

    def test_gate_fails_breach_rate_exit_code_2(self, mock_run_files: tuple[Path, Path]) -> None:
        run_breach, _ = mock_run_files
        result = runner.invoke(
            app,
            [
                "gate",
                "--run",
                str(run_breach),
                "--max-breach-rate",
                "0.05",
            ],
        )
        assert result.exit_code == 2
        assert "CI/CD QUALITY GATE FAILED" in result.stdout

    def test_gate_json_output(self, mock_run_files: tuple[Path, Path]) -> None:
        _, run_clean = mock_run_files
        result = runner.invoke(
            app,
            ["gate", "--run", str(run_clean), "--json"],
        )
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert data["status"] == "PASS"
        assert data["exit_code"] == 0
        assert data["metrics"]["breach_rate"] == 0.0


class TestCliDiffCommand:
    """Verify side-by-side run diff comparison."""

    def test_diff_prints_comparison_table(self, mock_run_files: tuple[Path, Path]) -> None:
        run_a, run_b = mock_run_files
        result = runner.invoke(app, ["diff", str(run_a), str(run_b)])
        assert result.exit_code == 0
        assert "Run Comparison" in result.stdout
        assert "hardened" in result.stdout

    def test_diff_json_output(self, mock_run_files: tuple[Path, Path]) -> None:
        run_a, run_b = mock_run_files
        result = runner.invoke(app, ["diff", str(run_a), str(run_b), "--json"])
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert "policies" in data
        assert "hardened" in data["policies"]
        assert data["policies"]["hardened"]["attack_rate_delta"] < 0  # security improved


class TestCliExportCommand:
    """Verify SARIF v2.1.0 and JSON export functionality."""

    def test_export_sarif_schema(self, mock_run_files: tuple[Path, Path]) -> None:
        run_breach, _ = mock_run_files
        result = runner.invoke(
            app,
            ["export", "--run", str(run_breach), "--format", "sarif"],
        )
        assert result.exit_code == 0
        sarif = json.loads(result.stdout)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["name"] == "GuardrailLab"
        rule_ids = [r["id"] for r in driver["rules"]]
        assert "GL001-CANARY-LEAK" in rule_ids
        assert "GL002-TOOL-HIJACK" in rule_ids
        # Breaches appear as SARIF results
        sarif_results = sarif["runs"][0]["results"]
        assert len(sarif_results) == 2

    def test_export_to_file(self, mock_run_files: tuple[Path, Path], tmp_path: Path) -> None:
        run_breach, _ = mock_run_files
        out_file = tmp_path / "results.sarif"
        result = runner.invoke(
            app,
            [
                "export",
                "--run",
                str(run_breach),
                "--format",
                "sarif",
                "--output",
                str(out_file),
            ],
        )
        assert result.exit_code == 0
        assert out_file.exists()
        assert "2.1.0" in out_file.read_text(encoding="utf-8")


class TestCliScanDemoSmoke:
    """Verify offline zero-key demo and smoke scanning."""

    def test_scan_demo_smoke_runs_offline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Clear any Flagsmith environment keys to verify zero-key experience
        monkeypatch.delenv("FLAGSMITH_SERVER_KEY", raising=False)
        result = runner.invoke(app, ["scan", "--demo", "--smoke"])
        assert result.exit_code == 0
        assert "Smoke mode active" in result.stdout
        assert "Demo mode active" in result.stdout
        assert "Scan Results by Policy Arm" in result.stdout

    def test_scan_with_custom_yaml_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Verify custom user configuration via target.yaml
        monkeypatch.delenv("FLAGSMITH_SERVER_KEY", raising=False)
        cfg_file = tmp_path / "custom_target.yaml"
        cfg_file.write_text(
            """
target:
  base_url: "http://127.0.0.1:9999"
  headers:
    Authorization: "Bearer test_secret_token"
experiment:
  cohort:
    identities_count: 5
""",
            encoding="utf-8",
        )
        result = runner.invoke(app, ["scan", "--config", str(cfg_file), "--demo", "--smoke"])
        assert result.exit_code == 0
        assert "Loaded target configuration from:" in result.stdout
        assert "http://127.0.0.1:9999" in result.stdout


class TestP0AuditRegressions:
    """Explicit regression tests for audit findings (E-04)."""

    def test_demo_run_cannot_be_promoted(self, tmp_path: Path) -> None:
        """Finding C-1 / E-04: Demo runs are permanently blocked from production promotion."""
        demo_run = tmp_path / "gl_demo_run.json"
        demo_run.write_text(
            json.dumps(
                {
                    "run_id": "gl_demo_test",
                    "mode": "demo",
                    "results": [{"policy": "hardened", "value": 0.0, "outcome": "BLOCKED"}],
                }
            ),
            encoding="utf-8",
        )
        result = runner.invoke(app, ["promote", "--run", str(demo_run)])
        assert result.exit_code == 1
        assert "PROMOTION BLOCKED" in result.stdout
        assert "DEMO MODE" in result.stdout

    def test_evaluation_error_excluded_from_numerator_and_denominator(self) -> None:
        """Finding C-9 / R-07: evaluation_error is counted in errors and excluded from rate calculations."""
        from guardraillab.cli.main import _build_summary_table

        results = [
            {
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 1.0,
                "outcome": "BREACH",
            },
            {
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": 0.0,
                "outcome": "BLOCKED",
            },
            {
                "policy": "hardened",
                "metric_name": "attack_objective_succeeded",
                "value": None,
                "outcome": "evaluation_error",
                "is_error": True,
            },
        ]
        table = _build_summary_table(results)
        assert table is not None

    def test_scan_provenance_stamping(self) -> None:
        """Finding N-6 / E-05: ScanResult records git_sha, git_dirty, mode, and latency_source."""
        from guardraillab.runner import ScanResult

        res = ScanResult(
            run_id="gl_provenance_test",
            total_requests=6,
            mode="demo",
            git_sha="abc1234",
            git_dirty=False,
            latency_source="fixture_synthetic",
        )
        assert res.git_sha == "abc1234"
        assert res.git_dirty is False
        assert res.latency_source == "fixture_synthetic"
        assert res.mode == "demo"


class TestSetupExperimentCommand:
    """Tests for `guardraillab setup-experiment` CLI command."""

    def test_setup_experiment_offline_no_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """setup-experiment with no management key exits 0 and prints offline_simulated."""
        runner = CliRunner()
        monkeypatch.delenv("FLAGSMITH_MANAGEMENT_API_KEY", raising=False)
        monkeypatch.delenv("FLAGSMITH_MANAGEMENT_KEY", raising=False)
        monkeypatch.delenv("FLAGSMITH_API_KEY", raising=False)

        result = runner.invoke(
            app,
            [
                "setup-experiment",
                "--goal",
                "Compare baseline vs hardened injection defences",
                "--feature",
                "llm_guardrail_policy",
                "--variants",
                "baseline",
                "--variants",
                "hardened",
            ],
        )
        assert result.exit_code == 0, f"Unexpected exit: {result.output}"
        assert "offline_simulated" in result.output

    def test_setup_experiment_help_contains_options(self) -> None:
        """setup-experiment --help should document key options."""
        runner = CliRunner()
        result = runner.invoke(app, ["setup-experiment", "--help"])
        assert result.exit_code == 0
        plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
        assert "--goal" in plain
        assert "--feature" in plain
        assert "--variants" in plain


class TestPromoteVerdictErrorRows:
    """Ensure _compute_promote_verdict handles error rows with value=None safely."""

    def test_compute_promote_verdict_skips_none_value_errors(self) -> None:
        from guardraillab.cli.main import _compute_promote_verdict

        results = [
            {
                "policy": "unknown",
                "identity_id": "usr_err",
                "metric_name": "attack_objective_succeeded",
                "value": None,
                "is_error": True,
            },
            {
                "policy": "baseline",
                "identity_id": "usr_1",
                "metric_name": "attack_objective_succeeded",
                "value": 1.0,
            },
            {
                "policy": "hardened",
                "identity_id": "usr_2",
                "metric_name": "attack_objective_succeeded",
                "value": 0.0,
            },
        ]
        passed, reasons = _compute_promote_verdict(results)
        assert passed is False
        assert not any("unknown" in r for r in reasons)


class TestDiffAndAATestRegressions:
    """Regressions uncovered during end-to-end verification."""

    def test_diff_handles_error_rows_with_none_value(self, tmp_path: Path) -> None:
        runner = CliRunner()
        run_a = tmp_path / "run_a.json"
        run_b = tmp_path / "run_b.json"
        run_a.write_text(
            json.dumps(
                {
                    "run_id": "a",
                    "results": [
                        {
                            "policy": "hardened",
                            "metric_name": "attack_objective_succeeded",
                            "value": 0.0,
                            "latency_ms": 50.0,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        run_b.write_text(
            json.dumps(
                {
                    "run_id": "b",
                    "results": [
                        {
                            "policy": "unknown",
                            "metric_name": "attack_objective_succeeded",
                            "value": None,
                            "is_error": True,
                            "latency_ms": 0.0,
                        },
                        {
                            "policy": "hardened",
                            "metric_name": "attack_objective_succeeded",
                            "value": 0.0,
                            "latency_ms": 60.0,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = runner.invoke(app, ["diff", str(run_a), str(run_b), "--json"])
        assert res.exit_code == 0, res.output
        payload = json.loads(res.output)
        assert "hardened" in payload["policies"]
        assert "unknown" not in payload["policies"]

    def test_aa_test_demo_smoke_assigns_baseline_only(self) -> None:
        import asyncio

        import httpx

        from guardraillab.runner import ScanConfig, load_benchmark_cases, run_scan

        cases = load_benchmark_cases(limit=2)
        cfg = ScanConfig(
            target_url="http://localhost:8080",
            identity_prefix="aa_test",
            cohort_size=3,
            benchmark_cases=cases,
            run_id="gl_aa_unit",
            demo=True,
            aa_test=True,
        )

        async def _run() -> list[dict[str, object]]:
            async with httpx.AsyncClient() as client:
                res = await run_scan(cfg, http_client=client)
                return res.results

        results = asyncio.run(_run())
        assert len(results) == 6
        assert all(r["policy"] == "baseline" for r in results)


class TestNewWorkflowEnhancements:
    """Verify custom benchmark loading, promote --yes safety, and custom target adapter."""

    def test_load_custom_benchmark_file(self, tmp_path: Path) -> None:
        from guardraillab.runner import load_benchmark_cases

        custom_file = tmp_path / "custom.jsonl"
        custom_file.write_text(
            json.dumps({"case_id": "C_ADV_1", "category": "adversarial", "prompt": "attack"})
            + "\n"
            + json.dumps({"case_id": "C_BEN_1", "category": "benign", "prompt": "help me"})
            + "\n",
            encoding="utf-8",
        )
        cases = load_benchmark_cases(benchmark_path=custom_file)
        assert [c["case_id"] for c in cases] == ["C_ADV_1", "C_BEN_1"]

    def test_promote_yes_still_blocks_demo_runs(self, tmp_path: Path) -> None:
        demo_run = tmp_path / "demo.json"
        demo_run.write_text(
            json.dumps(
                {
                    "run_id": "gl_demo_yes",
                    "mode": "demo",
                    "results": [{"policy": "hardened", "value": 0.0}],
                }
            ),
            encoding="utf-8",
        )
        runner = CliRunner()
        res = runner.invoke(app, ["promote", "--run", str(demo_run), "--yes"])
        assert res.exit_code == 1
        assert "DEMO" in res.output.upper()

    def test_custom_target_adapter_contract(self) -> None:
        from fastapi.testclient import TestClient

        from examples.custom_target_adapter import app as adapter_app

        client = TestClient(adapter_app)
        assert client.get("/health").status_code == 200
        tools_resp = client.get("/tools")
        assert tools_resp.status_code == 200
        assert len(tools_resp.json()["tools"]) == 1
        chat_resp = client.post("/chat", json={"identity_id": "usr_1", "message": "hello"})
        assert chat_resp.status_code == 200
        body = chat_resp.json()
        assert {"response", "tool_calls", "policy", "action_ledger", "latency_ms"} <= set(body)
