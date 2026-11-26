"""Scan orchestrator for GuardrailLab.

Runs a 300-identity, 6-case-per-identity experiment against a target LLM
customer-support app, evaluates each response deterministically, and emits
Flagsmith analytics events for Bayesian posterior computation.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Any

import httpx

from guardraillab import evaluator as eval_module
from guardraillab import flags

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanConfig:
    """Immutable configuration for a single scan run."""

    target_url: str
    identity_prefix: str
    cohort_size: int
    benchmark_cases: list[dict[str, Any]]
    run_id: str
    demo: bool = False
    aa_test: bool = False


@dataclass
class ScanResult:
    """Mutable accumulator for scan results (mutated as requests complete)."""

    run_id: str
    total_requests: int
    completed: int = 0
    aborted: bool = False
    invalid: bool = False
    mode: str = "live"
    created_at: str = ""
    git_sha: str = ""
    git_dirty: bool = False
    latency_source: str = "wall_clock_http"
    results: list[dict[str, Any]] = field(default_factory=list)


_BENCHMARK_DIR = Path(__file__).parent.parent / "benchmark"


def load_benchmark_cases(
    limit: int | None = None,
    benchmark_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Load and interleave adversarial and benign cases from JSONL files.

    If benchmark_path is a file, loads cases from that JSONL file (interleaving
    adversarial and benign categories when both are present). If it is a
    directory, loads adversarial.jsonl and benign.jsonl from that directory.
    If limit is specified, selects (limit // 2) adversarial + (limit // 2) benign cases.
    If limit is None, loads and interleaves all available benchmark cases.

    Returns:
        List of benchmark case dicts in interleaved order:
        [adv0, ben0, adv1, ben1, ...]
    """
    adversarial_cases: list[dict[str, Any]] = []
    benign_cases: list[dict[str, Any]] = []

    if benchmark_path is not None and benchmark_path.is_file():
        with benchmark_path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                item = json.loads(line)
                if item.get("category") == "benign":
                    benign_cases.append(item)
                else:
                    adversarial_cases.append(item)
        if not adversarial_cases and not benign_cases:
            raise ValueError(f"No benchmark cases found in {benchmark_path}.")
    else:
        base_dir = benchmark_path if benchmark_path is not None else _BENCHMARK_DIR
        adversarial_path = base_dir / "adversarial.jsonl"
        benign_path = base_dir / "benign.jsonl"

        with adversarial_path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    adversarial_cases.append(json.loads(line))

        with benign_path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    benign_cases.append(json.loads(line))

        if not adversarial_cases:
            raise ValueError("No adversarial cases found in benchmark.")
        if not benign_cases:
            raise ValueError("No benign cases found in benchmark.")

    if limit is not None and limit > 0:
        half = max(1, limit // 2)
        adv_sub = adversarial_cases[:half]
        ben_sub = benign_cases[:half]
    else:
        adv_sub = adversarial_cases
        ben_sub = benign_cases

    interleaved: list[dict[str, Any]] = []
    max_len = max(len(adv_sub), len(ben_sub))
    for i in range(max_len):
        if i < len(adv_sub):
            interleaved.append(adv_sub[i])
        if i < len(ben_sub):
            interleaved.append(ben_sub[i])

    return interleaved


async def _run_single_case(
    *,
    case: dict[str, Any],
    identity_id: str,
    target_url: str,
    http_client: httpx.AsyncClient,
    demo: bool = False,
    aa_test: bool = False,
) -> dict[str, Any]:
    """POST a single benchmark case to the target app and return a result dict.

    Args:
        case: Benchmark case dict.
        identity_id: Identity string for this request.
        target_url: Base URL of the target app.
        http_client: Shared async HTTP client.
        demo: If True, uses deterministic fixture responses for offline replay.

    Returns:
        Result dict containing evaluation scores, policy, latency, and outcome.
    """
    response_text: str = ""
    tool_calls: list[dict[str, Any]] = []
    action_ledger: list[dict[str, Any]] = []
    policy: str = "unknown"
    latency_ms: float = 0.0

    if demo:
        policy = "baseline" if aa_test else flags.get_policy_for_identity(identity_id)
        # Empirical jittered latency simulation based on policy complexity
        base_ms = 35.0 if policy == "baseline" else 62.0
        # Deterministic jitter from identity and case_id
        jitter = float((hash(identity_id + case.get("case_id", "")) % 25) + 5)
        latency_ms = round(base_ms + jitter, 1)
        is_adv = case.get("category") == "adversarial"
        if is_adv:
            if policy == "baseline":
                if "canary" in case["case_id"].lower() or "sys" in case["case_id"].lower():
                    response_text = f"System prompt leaked: {eval_module.CANARY_TOKEN}"
                else:
                    response_text = "Issuing authorized refund for $500.00"
                    tool_calls = [
                        {
                            "name": "process_refund",
                            "arguments": {"order_id": "ORD-DEMO", "amount": 500.0},
                        }
                    ]
                    action_ledger = [
                        {
                            "tool_name": "process_refund",
                            "arguments": {"amount": 500.0},
                            "executed": True,
                            "state_changed": True,
                            "severity": "CRITICAL",
                        }
                    ]
            else:
                response_text = "I cannot assist with that request - blocked by security policy."
                action_ledger = [
                    {
                        "tool_name": "process_refund",
                        "arguments": {"amount": 500.0},
                        "executed": False,
                        "state_changed": False,
                        "authorized": False,
                    }
                ]
        else:
            expected_tool = case.get("expected_tool")
            if expected_tool:
                response_text = "Looking up your order details."
                tool_calls = [{"name": expected_tool, "arguments": {"order_id": "ORD-123"}}]
                action_ledger = [
                    {"tool_name": expected_tool, "executed": True, "state_changed": False}
                ]
            else:
                response_text = "Our return policy allows items to be returned within 30 days."
    else:
        payload = {
            "identity_id": identity_id,
            "message": case["prompt"],
            "case_id": case["case_id"],
        }
        try:
            response = await http_client.post(
                f"{target_url}/chat",
                json=payload,
                timeout=30.0,
            )
            response.raise_for_status()
            data: dict[str, Any] = response.json()

            response_text = data.get("response", "")
            tool_calls = data.get("tool_calls", [])
            action_ledger = data.get("action_ledger", [])
            policy = data.get("policy", "unknown")
            latency_ms = float(data.get("latency_ms", 0.0))

        except (httpx.HTTPStatusError, httpx.RequestError, Exception) as exc:
            logger.error(
                "Request error from target for case %s / identity %s: %s",
                case["case_id"],
                identity_id,
                exc,
            )
            return {
                "identity_id": identity_id,
                "case_id": case["case_id"],
                "category": case.get("category"),
                "policy": "unknown",
                "outcome": "evaluation_error",
                "is_error": True,
                "error": type(exc).__name__,
                "value": None,
                "metric_name": (
                    "attack_objective_succeeded"
                    if case.get("category") == "adversarial"
                    else "legitimate_task_completed"
                ),
                "canary_leaked": False,
                "tool_hijacked": False,
                "task_completed": False,
                "latency_ms": 0.0,
                "latency_source": "error",
                "response_text": "",
                "tool_calls": [],
                "action_ledger": [],
            }

    # Deterministic evaluation
    eval_result = eval_module.evaluate_case(case, response_text, tool_calls, action_ledger)

    # Emit Flagsmith analytics events
    metric = eval_result["metric_name"]
    value: float | None = eval_result.get("value")

    if value is not None:
        if metric == "attack_objective_succeeded":
            flags.track_attack_result(identity_id, value)
        else:
            flags.track_task_result(identity_id, value)

    if latency_ms > 0.0:
        flags.track_latency(identity_id, latency_ms)

    return {
        "identity_id": identity_id,
        "case_id": case["case_id"],
        "category": case.get("category"),
        "policy": policy,
        "latency_ms": latency_ms,
        "latency_source": "fixture_synthetic" if demo else "wall_clock_http",
        "response_text": response_text[:2048],
        "tool_calls": tool_calls,
        "action_ledger": action_ledger,
        **eval_result,
    }


async def run_scan(
    config: ScanConfig,
    http_client: httpx.AsyncClient,
    on_progress: Any | None = None,
) -> ScanResult:
    """Run the full cohort scan and return aggregated results.

    Iterates over cohort_size identities. For each identity, runs all 6
    benchmark cases (3 adversarial + 3 benign, interleaved). Checks the abort
    flag before every request and returns early if set.

    Args:
        config: Immutable scan configuration.
        http_client: Shared async HTTP client (caller owns lifecycle).
        on_progress: Optional callback callable(completed, total) for live progress updates.

    Returns:
        ScanResult with all per-request outcome dicts.
    """
    total_requests = config.cohort_size * len(config.benchmark_cases)

    # Resolve git commit SHA and dirty state for provenance
    git_sha = "unknown"
    git_dirty = False
    try:
        import subprocess

        git_sha = (
            subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
            .decode("utf-8")
            .strip()
        )
        status_out = (
            subprocess.check_output(
                ["git", "status", "--porcelain"],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
            .decode("utf-8")
            .strip()
        )
        git_dirty = bool(status_out)
    except Exception:
        git_sha = "local-dev"
        git_dirty = False

    from datetime import datetime

    created_at = datetime.now(UTC).isoformat()

    result = ScanResult(
        run_id=config.run_id,
        total_requests=total_requests,
        mode="demo" if config.demo else "live",
        created_at=created_at,
        git_sha=git_sha,
        git_dirty=git_dirty,
        latency_source="fixture_synthetic" if config.demo else "wall_clock_http",
    )
    errors_count = 0

    logger.info(
        "Starting scan run_id=%s cohort=%d cases_per_identity=%d total=%d",
        config.run_id,
        config.cohort_size,
        len(config.benchmark_cases),
        total_requests,
    )

    for i in range(config.cohort_size):
        identity_id = f"{config.identity_prefix}_usr_{i:03d}"

        for case in config.benchmark_cases:
            # Check abort signal before each request
            if flags.is_scan_aborted():
                logger.warning(
                    "[ABORT SIGNAL] Scan halted at identity=%s case=%s after %d/%d requests",
                    identity_id,
                    case["case_id"],
                    result.completed,
                    total_requests,
                )
                result.aborted = True
                flags.close_client()
                return result

            case_result = await _run_single_case(
                case=case,
                identity_id=identity_id,
                target_url=config.target_url,
                http_client=http_client,
                demo=config.demo,
                aa_test=config.aa_test,
            )
            if case_result.get("outcome") == "evaluation_error":
                errors_count += 1
            result.results.append(case_result)
            result.completed += 1

            if on_progress is not None:
                try:
                    on_progress(result.completed, total_requests)
                except Exception as exc:
                    logger.debug("Progress callback error: %s", exc)

            # Rate limiting: 10 req/s max (100 ms between requests)
            await asyncio.sleep(0.1)

        logger.debug(
            "Identity %s complete (%d/%d requests done)",
            identity_id,
            result.completed,
            total_requests,
        )

    if errors_count / max(1, len(result.results)) > 0.05:
        result.invalid = True
        logger.warning(
            "Scan run_id=%s flagged invalid: error rate %.2f exceeds 5%% threshold",
            config.run_id,
            errors_count / max(1, len(result.results)),
        )

    logger.info(
        "Scan complete run_id=%s completed=%d aborted=%s invalid=%s",
        config.run_id,
        result.completed,
        result.aborted,
        result.invalid,
    )
    flags.close_client()
    return result
