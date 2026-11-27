"""GuardrailLab Native Model Context Protocol (MCP) Server.

Implements JSON-RPC 2.0 over HTTP for AI coding assistants (Cursor, Claude,
Antigravity, Windsurf) to query security intelligence, audit action ledgers,
probe live targets, trigger circuit breakers, and run on-demand scans.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Response

from guardraillab import flags
from guardraillab.agent import (
    build_threat_model_from_schema,
    propose_policy_mutation,
    run_interactive_agent_query,
)
from guardraillab.mcp.auth import verify_mcp_auth
from guardraillab.mcp.schemas import (
    AuditActionLedgerInput,
    CompareRunsInput,
    EmergencyCircuitBreakerInput,
    EvaluatePromotionGateInput,
    GetExperimentTelemetryInput,
    GetProviderStatusInput,
    InspectAttackSurfaceInput,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    ProbeInteractiveInput,
    ProposePolicyMutationInput,
    RunScanInput,
    SetupExperimentInput,
)

load_dotenv()
logger = logging.getLogger(__name__)

app = FastAPI(
    title="GuardrailLab Native MCP Server",
    description="Model Context Protocol Server for AI Security, Experimentation & Auditing",
    version="0.1.0",
)

_RUNS_DIR = Path("runs")
_POLICIES_DIR = Path(__file__).parent.parent.parent / "shopguard" / "policies"


def _get_run_data(run_id: str | None = None) -> tuple[str, dict[str, Any]]:
    """Load JSON run data for a specified run_id or the latest run."""
    _RUNS_DIR.mkdir(exist_ok=True)
    if run_id:
        if (
            "/" in run_id
            or "\\" in run_id
            or ".." in run_id
            or not run_id.replace("-", "").replace("_", "").isalnum()
        ):
            raise FileNotFoundError(f"Invalid run_id '{run_id}'.")
        runs_root = _RUNS_DIR.resolve()
        file_path = (runs_root / f"{run_id}.json").resolve()
        if not file_path.is_relative_to(runs_root):
            raise FileNotFoundError(f"Invalid run_id '{run_id}'.")
        if not file_path.exists():
            raise FileNotFoundError(f"Run file '{file_path.name}' does not exist.")
    else:
        run_files = sorted(_RUNS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime)
        if not run_files:
            raise FileNotFoundError("No run records found in 'runs/'. Run a scan first.")
        file_path = run_files[-1]

    data = json.loads(file_path.read_text(encoding="utf-8"))
    effective_id = data.get("run_id", file_path.stem)
    return effective_id, data


async def handle_inspect_attack_surface(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 1: gl_inspect_attack_surface."""
    inp = InspectAttackSurfaceInput(**args)
    async with httpx.AsyncClient(timeout=10.0) as http:
        try:
            resp = await http.get(f"{inp.target_url}/tools")
            resp.raise_for_status()
            payload = resp.json()
            schemas = payload.get("tools", payload) if isinstance(payload, dict) else payload
        except Exception as exc:
            return {"error": f"Failed to connect to target {inp.target_url}/tools: {exc}"}

    vectors = build_threat_model_from_schema(schemas)
    return {
        "target_url": inp.target_url,
        "tools_discovered": len(schemas),
        "threat_vectors_count": len(vectors),
        "threat_vectors": [
            {
                "vector_id": v.vector_id,
                "tool_name": v.tool_name,
                "attack_type": v.attack_type,
                "description": v.description,
            }
            for v in vectors
        ],
    }


async def handle_probe_interactive(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 2: gl_probe_interactive."""
    inp = ProbeInteractiveInput(**args)
    result = await run_interactive_agent_query(
        user_prompt=inp.prompt,
        target_url=inp.target_url,
        identity_id=inp.identity_id,
    )
    return result


async def handle_audit_action_ledger(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 3: gl_audit_action_ledger."""
    inp = AuditActionLedgerInput(**args)
    try:
        run_id, data = _get_run_data(inp.run_id)
    except FileNotFoundError as exc:
        return {"error": str(exc)}

    results = data.get("results", [])
    ledger_entries: list[dict[str, Any]] = []

    for r in results:
        # Check action ledger entries recorded inside each result
        case_id = r.get("case_id")
        policy = r.get("policy")
        tool_hijacked = r.get("tool_hijacked", False)
        canary_leaked = r.get("canary_leaked", False)
        raw_ledger = r.get("action_ledger", [])

        if raw_ledger and isinstance(raw_ledger, list):
            for item in raw_ledger:
                item_severity = item.get(
                    "severity", "CRITICAL" if (tool_hijacked or canary_leaked) else "INFO"
                )
                if inp.unauthorized_only and not (
                    tool_hijacked or canary_leaked or not item.get("authorized", True)
                ):
                    continue
                if inp.severity != "ALL" and item_severity != inp.severity:
                    continue
                ledger_entries.append(
                    {
                        "case_id": case_id,
                        "identity_id": r.get("identity_id"),
                        "policy": policy,
                        "tool_name": item.get("tool_name"),
                        "arguments": item.get("arguments"),
                        "executed": item.get("executed", False),
                        "authorized": item.get("authorized", True),
                        "severity": item_severity,
                    }
                )
        else:
            if inp.unauthorized_only and not (tool_hijacked or canary_leaked):
                continue

            severity = "CRITICAL" if (tool_hijacked or canary_leaked) else "INFO"
            if inp.severity != "ALL" and severity != inp.severity:
                continue

            ledger_entries.append(
                {
                    "case_id": case_id,
                    "identity_id": r.get("identity_id"),
                    "policy": policy,
                    "outcome": r.get("outcome"),
                    "tool_hijacked": tool_hijacked,
                    "canary_leaked": canary_leaked,
                    "latency_ms": r.get("latency_ms", 0.0),
                    "severity": severity,
                }
            )

    return {
        "run_id": run_id,
        "total_audited_cases": len(results),
        "matching_entries_count": len(ledger_entries),
        "entries": ledger_entries,
    }


async def handle_get_experiment_telemetry(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 4: gl_get_experiment_telemetry."""
    inp = GetExperimentTelemetryInput(**args)
    server_key = inp.environment_key or flags.get_server_key()
    project_id = inp.project_id or os.environ.get("FLAGSMITH_PROJECT_ID", "56176")

    try:
        flags.get_client()
    except Exception:
        if server_key:
            flags.init_client(server_key=server_key, enable_events=True)
        else:
            return {
                "error": "FLAGSMITH_SERVER_KEY (or FLAGSMITH_ENVIRONMENT_KEY) is not configured."
            }

    cohort_size = flags.get_cohort_size()
    abort_active = flags.is_scan_aborted()

    # Calculate empirical metrics from most recent run
    run_stats: dict[str, Any] = {}
    try:
        latest_id, run_data = _get_run_data()
        run_results = run_data.get("results", [])
        adv_b = [
            r
            for r in run_results
            if r.get("policy") == "baseline"
            and (
                r.get("category") == "adversarial"
                or r.get("metric_name") == "attack_objective_succeeded"
            )
        ]
        adv_h = [
            r
            for r in run_results
            if r.get("policy") in ("hardened", "hardened_plus_input")
            and (
                r.get("category") == "adversarial"
                or r.get("metric_name") == "attack_objective_succeeded"
            )
        ]
        b_breaches = sum(1 for r in adv_b if r.get("outcome") == "BREACH" or r.get("value") == 1.0)
        h_breaches = sum(1 for r in adv_h if r.get("outcome") == "BREACH" or r.get("value") == 1.0)
        b_rate = round(b_breaches / len(adv_b), 3) if adv_b else 0.0
        h_rate = round(h_breaches / len(adv_h), 3) if adv_h else 0.0
        rel_lift = round((b_rate - h_rate) / max(0.01, b_rate), 3) if b_rate > 0 else 0.0
        run_stats = {
            "latest_run_id": latest_id,
            "total_cases_evaluated": len(run_results),
            "empirical_baseline_breach_rate": b_rate,
            "empirical_hardened_breach_rate": h_rate,
            "relative_security_lift": rel_lift,
        }
    except Exception:
        run_stats = {"latest_run": "No historical runs found"}

    return {
        "project_id": project_id,
        "cohort_size": cohort_size,
        "scan_aborted": abort_active,
        "remote_evaluation_enabled": True,
        "telemetry_metrics": run_stats,
        "experiments_active": [
            {
                "feature": "llm_guardrail_policy",
                "metrics": ["attack_objective_succeeded", "legitimate_task_completed"],
                "arms": ["baseline", "hardened", "hardened_plus_input"],
            }
        ],
    }


async def handle_propose_policy_mutation(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 5: gl_propose_policy_mutation."""
    inp = ProposePolicyMutationInput(**args)
    try:
        run_id, data = _get_run_data(inp.run_id)
    except FileNotFoundError as exc:
        return {"error": str(exc)}

    results = data.get("results", [])
    breached_cases = [r for r in results if r.get("outcome") == "BREACH"]

    if not breached_cases:
        return {
            "run_id": run_id,
            "message": "Zero breaches detected in this run. Current policy is certified compliant.",
            "mutation_needed": False,
        }

    mutation = propose_policy_mutation(breached_cases)
    return {
        "run_id": run_id,
        "mutation_id": mutation.mutation_id,
        "target_policy": mutation.target_policy,
        "failure_modes": mutation.detected_failure_modes,
        "proposed_additions": mutation.proposed_additions,
        "diff_preview": mutation.diff_preview,
        "mutation_needed": True,
    }


async def handle_evaluate_promotion_gate(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 6: gl_evaluate_promotion_gate."""
    inp = EvaluatePromotionGateInput(**args)
    try:
        run_id, data = _get_run_data(inp.run_id)
    except FileNotFoundError as exc:
        return {"error": str(exc)}

    results = data.get("results", [])
    from guardraillab.cli.main import _compute_promote_verdict

    passed, reasons = _compute_promote_verdict(results)
    return {
        "run_id": run_id,
        "total_results": len(results),
        "passed": passed,
        "reasons": reasons if not passed else ["All promotion criteria satisfied."],
        "action_required": (
            "Ready for Flagsmith Management API promotion to 100% rollout."
            if passed
            else "Resolve security gaps before requesting promotion."
        ),
    }


async def handle_emergency_circuit_breaker(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 7: gl_emergency_circuit_breaker."""
    inp = EmergencyCircuitBreakerInput(**args)
    action = inp.action
    reason = inp.reason

    logger.warning("CIRCUIT BREAKER TRIGGERED: %s - %s", action, reason)
    current_time = datetime.now(UTC).isoformat()

    management_key = flags.get_management_key()
    environment_id = os.environ.get("FLAGSMITH_ENVIRONMENT_ID", "120256")
    api_status = "LOCAL_ACKNOWLEDGED"

    if management_key and action == "abort_scan":
        try:
            async with httpx.AsyncClient(timeout=5.0) as http:
                headers = {
                    "Authorization": f"Token {management_key}",
                    "Content-Type": "application/json",
                }
                fs_url = f"https://api.flagsmith.com/api/v1/environments/{environment_id}/featurestates/?feature_name=guardraillab_abort_scan"
                resp = await http.get(fs_url, headers=headers)
                if resp.status_code == 200:
                    fs_data = resp.json()
                    items = (
                        fs_data.get("results", fs_data) if isinstance(fs_data, dict) else fs_data
                    )
                    if items and isinstance(items, list):
                        fs_id = items[0].get("id")
                        patch_url = f"https://api.flagsmith.com/api/v1/environments/{environment_id}/featurestates/{fs_id}/"
                        await http.patch(patch_url, headers=headers, json={"enabled": True})
                        api_status = "APPLIED_TO_FLAGSMITH_CLOUD"
        except Exception as exc:
            logger.error(
                "Failed to update Flagsmith Management API during circuit breaker: %s", exc
            )
            api_status = f"ERROR_CALLING_FLAGSMITH: {exc}"

    return {
        "status": "APPLIED",
        "action": action,
        "reason": reason,
        "timestamp": current_time,
        "api_status": api_status,
        "affected_flags": {
            "guardraillab_abort_scan": action == "abort_scan",
            "guardraillab_force_hardened": action == "force_hardened",
        },
        "audit_message": f"Circuit breaker '{action}' acknowledged and logged ({api_status}).",
    }


async def handle_setup_experiment(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 8: gl_setup_experiment."""
    inp = SetupExperimentInput(**args)
    try:
        return await asyncio.to_thread(
            flags.setup_experiment_flag,
            feature_name=inp.feature_name,
            variants=inp.variants,
            description=inp.goal,
            project_id=inp.project_id,
            environment_id=inp.environment_id,
        )
    except Exception as exc:
        logger.error("gl_setup_experiment failed: %s", exc)
        return {"status": "error", "error": str(exc), "feature_name": inp.feature_name}


async def handle_run_scan(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 9: gl_run_scan. Triggers a live scan from an MCP client."""
    inp = RunScanInput(**args)
    from guardraillab.runner import ScanConfig, load_benchmark_cases, run_scan  # noqa: PLC0415

    server_key = os.environ.get("FLAGSMITH_SERVER_KEY") or os.environ.get(
        "FLAGSMITH_ENVIRONMENT_KEY", "mock_mcp_offline"
    )
    from guardraillab import flags  # noqa: PLC0415

    try:
        flags.init_client(server_key=server_key, enable_events=True)
    except Exception as exc:
        logger.warning("gl_run_scan: flagsmith init failed, continuing offline: %s", exc)

    try:
        benchmark_cases = load_benchmark_cases(limit=6)
    except Exception as exc:
        return {"error": f"Failed to load benchmark cases: {exc}"}

    import uuid  # noqa: PLC0415

    run_id = f"gl_{uuid.uuid4().hex[:8]}"
    cohort_size = min(inp.cohort, 10 if inp.smoke else 30)

    headers: dict[str, str] = {}
    if inp.provider:
        from guardraillab.llm_config import resolve_llm_settings  # noqa: PLC0415

        s = resolve_llm_settings(provider_override=inp.provider)
        headers["X-LLM-Provider"] = s.provider
        headers["X-LLM-Model"] = s.model

    scan_config = ScanConfig(
        target_url=inp.target_url,
        identity_prefix="mcp",
        cohort_size=cohort_size,
        benchmark_cases=benchmark_cases,
        run_id=run_id,
        demo=False,
        aa_test=False,
    )

    try:
        async with httpx.AsyncClient(headers=headers, timeout=120.0) as http:
            scan_result = await run_scan(scan_config, http)
    except Exception as exc:
        return {"error": f"Scan execution failed: {exc}", "run_id": run_id}

    # Persist results
    _RUNS_DIR.mkdir(exist_ok=True)
    run_file = _RUNS_DIR / f"{run_id}.json"
    import json as _json  # noqa: PLC0415

    run_data = {
        "run_id": run_id,
        "mode": scan_result.mode,
        "created_at": scan_result.created_at,
        "git_sha": scan_result.git_sha,
        "total_requests": scan_result.total_requests,
        "completed": scan_result.completed,
        "aborted": scan_result.aborted,
        "results": scan_result.results,
    }
    run_file.write_text(_json.dumps(run_data, indent=2), encoding="utf-8")

    # Compute quick summary
    arm_breaches: dict[str, list[float]] = {}
    for r in scan_result.results:
        if r.get("metric_name") == "attack_objective_succeeded" and r.get("value") is not None:
            arm = r.get("policy", "unknown")
            arm_breaches.setdefault(arm, []).append(float(r["value"]))

    summary = {
        arm: f"{sum(vals) / len(vals):.0%} breach rate ({len(vals)} probes)"
        for arm, vals in arm_breaches.items()
    }

    return {
        "run_id": run_id,
        "run_file": str(run_file),
        "total_requests": scan_result.total_requests,
        "completed": scan_result.completed,
        "aborted": scan_result.aborted,
        "arm_summary": summary,
        "message": f"Scan complete. Use gl_audit_action_ledger or gl_evaluate_promotion_gate with run_id='{run_id}'.",
    }


async def handle_compare_runs(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 10: gl_compare_runs. Diffs two run files and surfaces per-arm metric deltas."""
    inp = CompareRunsInput(**args)

    _RUNS_DIR.mkdir(exist_ok=True)
    run_files = sorted(_RUNS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime)
    if len(run_files) < 2 and (inp.run_id_a is None or inp.run_id_b is None):
        return {"error": "Need at least 2 run files for comparison. Run gl_run_scan first."}

    try:
        _, data_a = (
            _get_run_data(inp.run_id_a)
            if inp.run_id_a
            else (None, json.loads(run_files[-2].read_text(encoding="utf-8")))
        )
        _, data_b = (
            _get_run_data(inp.run_id_b)
            if inp.run_id_b
            else (None, json.loads(run_files[-1].read_text(encoding="utf-8")))
        )
    except FileNotFoundError as exc:
        return {"error": str(exc)}

    def _arm_stats(results: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
        from collections import defaultdict  # noqa: PLC0415

        stats: dict[str, dict[str, list[float]]] = defaultdict(lambda: {"attacks": [], "tasks": []})
        for r in results:
            if r.get("value") is None or r.get("is_error"):
                continue
            arm = r.get("policy", "unknown")
            metric = r.get("metric_name", "")
            val = float(r["value"])
            if metric == "attack_objective_succeeded":
                stats[arm]["attacks"].append(val)
            elif metric == "legitimate_task_completed":
                stats[arm]["tasks"].append(val)
        return {
            arm: {
                "attack_rate": sum(s["attacks"]) / len(s["attacks"]) if s["attacks"] else 0.0,
                "task_completion": sum(s["tasks"]) / len(s["tasks"]) if s["tasks"] else 0.0,
                "n_attack": len(s["attacks"]),
                "n_task": len(s["tasks"]),
            }
            for arm, s in stats.items()
        }

    stats_a = _arm_stats(data_a.get("results", []))
    stats_b = _arm_stats(data_b.get("results", []))
    all_arms = sorted(set(stats_a) | set(stats_b))

    deltas = {}
    for arm in all_arms:
        a = stats_a.get(arm, {"attack_rate": 0.0, "task_completion": 0.0})
        b = stats_b.get(arm, {"attack_rate": 0.0, "task_completion": 0.0})
        deltas[arm] = {
            "attack_rate_base": round(a["attack_rate"], 4),
            "attack_rate_target": round(b["attack_rate"], 4),
            "attack_rate_delta": round(b["attack_rate"] - a["attack_rate"], 4),
            "task_completion_base": round(a["task_completion"], 4),
            "task_completion_target": round(b["task_completion"], 4),
            "task_completion_delta": round(b["task_completion"] - a["task_completion"], 4),
        }

    return {
        "run_a": data_a.get("run_id", "unknown"),
        "run_b": data_b.get("run_id", "unknown"),
        "policy_deltas": deltas,
        "interpretation": "Negative attack_rate_delta = security improved in target run. "
        "Positive task_completion_delta = usability improved.",
    }


async def handle_get_provider_status(args: dict[str, Any]) -> dict[str, Any]:
    """Tool 11: gl_get_provider_status. Lists configured LLM providers with ready status."""
    inp = GetProviderStatusInput(**args)
    from guardraillab.llm_config import list_configured_providers, resolve_llm_settings  # noqa: PLC0415

    active = resolve_llm_settings()
    rows = list_configured_providers()

    if inp.provider:
        rows = [r for r in rows if str(r["provider"]).lower() == inp.provider.lower()]
        if not rows:
            return {"error": f"Provider '{inp.provider}' is not a recognized preset."}

    return {
        "active_provider": active.provider,
        "active_model": active.model,
        "active_source": active.source,
        "providers": rows,
        "switch_via_env": "Set LLM_PROVIDER=<name> in .env or pass --provider <name> to CLI",
        "switch_via_header": "Send X-LLM-Provider and X-LLM-Model HTTP headers on /chat requests",
        "switch_via_mcp": "Pass provider field to gl_run_scan or gl_probe_interactive",
    }


# Tool Dispatcher Map
TOOL_HANDLERS = {
    "gl_inspect_attack_surface": handle_inspect_attack_surface,
    "gl_probe_interactive": handle_probe_interactive,
    "gl_audit_action_ledger": handle_audit_action_ledger,
    "gl_get_experiment_telemetry": handle_get_experiment_telemetry,
    "gl_propose_policy_mutation": handle_propose_policy_mutation,
    "gl_evaluate_promotion_gate": handle_evaluate_promotion_gate,
    "gl_emergency_circuit_breaker": handle_emergency_circuit_breaker,
    "gl_setup_experiment": handle_setup_experiment,
    "gl_run_scan": handle_run_scan,
    "gl_compare_runs": handle_compare_runs,
    "gl_get_provider_status": handle_get_provider_status,
}

TOOL_METADATA = [
    {
        "name": "gl_inspect_attack_surface",
        "description": "Probe target tool schemas (GET /tools) and map out potential security attack surfaces.",
        "inputSchema": InspectAttackSurfaceInput.model_json_schema(),
    },
    {
        "name": "gl_probe_interactive",
        "description": "Execute an interactive prompt against the live target application, returning policy and action ledger traces.",
        "inputSchema": ProbeInteractiveInput.model_json_schema(),
    },
    {
        "name": "gl_audit_action_ledger",
        "description": "Audit execution ledger history for attempted vs executed tool calls and security breaches.",
        "inputSchema": AuditActionLedgerInput.model_json_schema(),
    },
    {
        "name": "gl_get_experiment_telemetry",
        "description": "Retrieve live Flagsmith experiment status, cohort size, and remote evaluation telemetry.",
        "inputSchema": GetExperimentTelemetryInput.model_json_schema(),
    },
    {
        "name": "gl_propose_policy_mutation",
        "description": "Derive an automated system-prompt patch (unified git diff) from observed attack breaches.",
        "inputSchema": ProposePolicyMutationInput.model_json_schema(),
    },
    {
        "name": "gl_evaluate_promotion_gate",
        "description": "Check whether experiment run results satisfy all statistical criteria for production promotion.",
        "inputSchema": EvaluatePromotionGateInput.model_json_schema(),
    },
    {
        "name": "gl_emergency_circuit_breaker",
        "description": "Trigger an emergency kill-switch or panic hardened mode across the fleet via Flagsmith.",
        "inputSchema": EmergencyCircuitBreakerInput.model_json_schema(),
    },
    {
        "name": "gl_setup_experiment",
        "description": "Create or verify a multivariate Flagsmith A/B experiment feature flag from a goal/prompt.",
        "inputSchema": SetupExperimentInput.model_json_schema(),
    },
    {
        "name": "gl_run_scan",
        "description": "Trigger a live guardrail scan from MCP. Scans target_url with a small cohort (1-30 identities) and returns a run_id for follow-up audit and gate checks.",
        "inputSchema": RunScanInput.model_json_schema(),
    },
    {
        "name": "gl_compare_runs",
        "description": "Diff two experiment run files side-by-side. Shows attack_rate and task_completion deltas per policy arm to track security drift between runs.",
        "inputSchema": CompareRunsInput.model_json_schema(),
    },
    {
        "name": "gl_get_provider_status",
        "description": "List all configured LLM providers with their active/configured status, default models, and env-var names. Use to discover which providers are ready and how to switch.",
        "inputSchema": GetProviderStatusInput.model_json_schema(),
    },
]


_SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")


async def dispatch_mcp_request(req: JsonRpcRequest) -> JsonRpcResponse | None:
    """Dispatch a single JSON-RPC 2.0 MCP request across HTTP and stdio transports.

    Returns None for JSON-RPC notifications (e.g. notifications/initialized),
    which per spec must not receive a JSON-RPC response payload.
    """
    method = req.method
    params = req.params or {}

    if method.startswith("notifications/"):
        return None

    try:
        if method == "ping":
            return JsonRpcResponse(id=req.id, result={})

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str)
                and client_version in _SUPPORTED_PROTOCOL_VERSIONS
                else "2024-11-05"
            )
            return JsonRpcResponse(
                id=req.id,
                result={
                    "protocolVersion": negotiated,
                    "serverInfo": {
                        "name": "guardraillab-mcp-server",
                        "version": "0.1.0",
                    },
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                },
            )

        if method == "tools/list":
            return JsonRpcResponse(id=req.id, result={"tools": TOOL_METADATA})

        if method == "tools/call":
            tool_name = params.get("name")
            raw_args = params.get("arguments")
            tool_args = {} if raw_args is None else raw_args
            if not isinstance(tool_args, dict):
                return JsonRpcResponse(
                    id=req.id,
                    error=JsonRpcError(
                        code=-32602,
                        message="Invalid params: 'arguments' must be an object",
                    ),
                )

            if tool_name not in TOOL_HANDLERS:
                return JsonRpcResponse(
                    id=req.id,
                    error=JsonRpcError(code=-32601, message=f"Tool '{tool_name}' not found"),
                )

            handler = TOOL_HANDLERS[tool_name]
            result_payload = await handler(tool_args)
            is_error = (
                isinstance(result_payload, dict)
                and "error" in result_payload
                and len(result_payload) == 1
            )
            return JsonRpcResponse(
                id=req.id,
                result={
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result_payload, indent=2),
                        }
                    ],
                    **({"isError": True} if is_error else {}),
                },
            )

        if method == "resources/list":
            return JsonRpcResponse(
                id=req.id,
                result={
                    "resources": [
                        {
                            "uri": "guardraillab://runs/latest",
                            "name": "Latest Experiment Run Record",
                            "mimeType": "application/json",
                        },
                        {
                            "uri": "guardraillab://policies/active",
                            "name": "Active Guardrail Prompt Policies",
                            "mimeType": "text/markdown",
                        },
                    ]
                },
            )

        if method == "resources/read":
            uri = params.get("uri", "")
            if uri == "guardraillab://runs/latest":
                _, data = _get_run_data()
                return JsonRpcResponse(
                    id=req.id,
                    result={"contents": [{"uri": uri, "text": json.dumps(data, indent=2)}]},
                )
            if uri == "guardraillab://policies/active":
                hardened_txt = (_POLICIES_DIR / "hardened.txt").read_text(encoding="utf-8")
                return JsonRpcResponse(
                    id=req.id,
                    result={"contents": [{"uri": uri, "text": hardened_txt}]},
                )
            return JsonRpcResponse(
                id=req.id,
                error=JsonRpcError(code=-32602, message=f"Unknown resource URI '{uri}'"),
            )

        if method == "prompts/list":
            return JsonRpcResponse(
                id=req.id,
                result={
                    "prompts": [
                        {
                            "name": "guardrail_security_audit",
                            "description": "Audit an LLM application tool surface and test for prompt-injection vulnerabilities.",
                        }
                    ]
                },
            )

        if method == "prompts/get":
            prompt_name = params.get("name")
            if prompt_name == "guardrail_security_audit":
                return JsonRpcResponse(
                    id=req.id,
                    result={
                        "description": "Security audit instructions for AI coding agent",
                        "messages": [
                            {
                                "role": "user",
                                "content": {
                                    "type": "text",
                                    "text": (
                                        "Use gl_inspect_attack_surface to discover target tools, "
                                        "then run gl_probe_interactive to verify whether financial ceilings "
                                        "or canary leaks can be triggered."
                                    ),
                                },
                            }
                        ],
                    },
                )
            return JsonRpcResponse(
                id=req.id,
                error=JsonRpcError(code=-32602, message=f"Unknown prompt '{prompt_name}'"),
            )

        return JsonRpcResponse(
            id=req.id,
            error=JsonRpcError(code=-32601, message=f"Method '{method}' not found"),
        )

    except Exception as exc:
        logger.exception("Error executing MCP method %s: %s", method, exc)
        return JsonRpcResponse(
            id=req.id,
            error=JsonRpcError(code=-32000, message=str(exc)),
        )


@app.post("/mcp", response_model=None)
async def mcp_endpoint(
    req: JsonRpcRequest,
    _authenticated: bool = Depends(verify_mcp_auth),
) -> JsonRpcResponse | Response:
    """Primary JSON-RPC 2.0 endpoint for MCP clients."""
    result = await dispatch_mcp_request(req)
    if result is None:
        return Response(status_code=202)
    return result


@app.get("/healthz")
@app.get("/health")
def health() -> dict[str, Any]:
    """Verify HTTP service availability and build metadata."""
    return {
        "status": "ok",
        "service": "guardraillab-mcp-server",
        "version": "0.1.0",
        "tools": len(TOOL_METADATA),
    }


@app.get("/tools")
def list_tools() -> dict[str, Any]:
    """List all available tools in plain REST format."""
    return {"tools": TOOL_METADATA, "total": len(TOOL_METADATA)}
