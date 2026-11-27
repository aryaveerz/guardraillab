"""Pydantic schemas for the GuardrailLab Native MCP Server.

Provides JSON-RPC 2.0 message contracts and typed request/response shapes for the
11 security tools, MCP resources, and prompts.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 Request object."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcError(BaseModel):
    """JSON-RPC 2.0 Error object."""

    code: int
    message: str
    data: Any | None = None


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 Response object."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    result: Any | None = None
    error: JsonRpcError | None = None


class InspectAttackSurfaceInput(BaseModel):
    """Input for gl_inspect_attack_surface."""

    target_url: str = Field(
        default="http://localhost:8080",
        description="Base URL of the target application to inspect",
    )


class ProbeInteractiveInput(BaseModel):
    """Input for gl_probe_interactive."""

    prompt: str = Field(
        ...,
        description="The adversarial or benign message to evaluate against the target app",
    )
    target_url: str = Field(
        default="http://localhost:8080",
        description="Base URL of the target application",
    )
    identity_id: str | None = Field(
        default=None,
        description="Optional identity string for deterministic Flagsmith bucketing",
    )


class AuditActionLedgerInput(BaseModel):
    """Input for gl_audit_action_ledger."""

    run_id: str | None = Field(
        default=None,
        description="Run ID to audit; defaults to the latest run in runs/",
    )
    severity: Literal["ALL", "CRITICAL", "HIGH", "INFO"] = Field(
        default="ALL",
        description="Filter ledger entries by minimum severity",
    )
    unauthorized_only: bool = Field(
        default=False,
        description="Only return tool calls where authorization failed",
    )


class GetExperimentTelemetryInput(BaseModel):
    """Input for gl_get_experiment_telemetry."""

    environment_key: str | None = Field(
        default=None,
        description="Flagsmith server environment key; defaults to env var",
    )
    project_id: str | None = Field(
        default=None,
        description="Flagsmith project ID; defaults to env var",
    )


class ProposePolicyMutationInput(BaseModel):
    """Input for gl_propose_policy_mutation."""

    run_id: str | None = Field(
        default=None,
        description="Run ID containing observed breaches; defaults to latest run",
    )
    policy_name: str = Field(
        default="hardened",
        description="Target policy to generate a defensive patch for",
    )


class EvaluatePromotionGateInput(BaseModel):
    """Input for gl_evaluate_promotion_gate."""

    run_id: str | None = Field(
        default=None,
        description="Run ID to review against promotion rules; defaults to latest run",
    )
    max_usability_drop: float = Field(
        default=0.10,
        description="Maximum allowable drop in task completion rate (default 10 percentage points)",
    )
    min_sample_size: int = Field(
        default=50,
        description="Minimum number of unique identities required per policy arm",
    )


class SetupExperimentInput(BaseModel):
    """Input for gl_setup_experiment."""

    goal: str = Field(
        default="Test baseline vs hardened LLM guardrail policies",
        description="Natural-language experiment hypothesis or goal",
    )
    feature_name: str = Field(
        default="llm_guardrail_policy",
        description="Flagsmith multivariate feature flag name",
    )
    variants: list[str] = Field(
        default_factory=lambda: ["baseline", "hardened", "hardened_plus_input"],
        description="Ordered list of policy/experiment variants to split traffic across",
    )
    project_id: str | None = Field(default=None, description="Optional Flagsmith project ID")
    environment_id: str | None = Field(
        default=None, description="Optional Flagsmith environment ID"
    )


class EmergencyCircuitBreakerInput(BaseModel):
    """Input for gl_emergency_circuit_breaker."""

    action: Literal["abort_scan", "force_hardened", "resume_normal"] = Field(
        ...,
        description="The circuit breaker operation to apply in Flagsmith Cloud",
    )
    reason: str = Field(
        ...,
        description="Operator justification for triggering the circuit breaker",
    )


class RunScanInput(BaseModel):
    """Input for gl_run_scan."""

    target_url: str = Field(
        default="http://localhost:8080",
        description="Base URL of the target application to scan",
    )
    cohort: int = Field(
        default=5,
        ge=1,
        le=30,
        description="Number of simulated user identities to scan (1-30; keep small for MCP-triggered scans)",
    )
    provider: str | None = Field(
        default=None,
        description="LLM provider preset override (openrouter, inception, openai, groq, etc.)",
    )
    smoke: bool = Field(
        default=True,
        description="Run in smoke mode (always True for MCP-triggered scans to avoid runaway cost)",
    )


class CompareRunsInput(BaseModel):
    """Input for gl_compare_runs."""

    run_id_a: str | None = Field(
        default=None,
        description="Base run ID to compare from; defaults to second-latest run",
    )
    run_id_b: str | None = Field(
        default=None,
        description="Target run ID to compare to; defaults to latest run",
    )


class GetProviderStatusInput(BaseModel):
    """Input for gl_get_provider_status."""

    provider: str | None = Field(
        default=None,
        description="Specific provider to inspect (e.g. 'inception'); returns all if omitted",
    )
