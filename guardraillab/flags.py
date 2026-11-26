"""Flagsmith SDK singleton module for GuardrailLab.

Manages the single Flagsmith client instance. All SDK calls go through this
module so other components never instantiate Flagsmith directly.

Import pattern (SDK 6.6.0 - do NOT import from flagsmith.event_processor):
    from flagsmith import Flagsmith, EventProcessorConfig
    from flagsmith.models import DefaultFlag
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from flagsmith import EventProcessorConfig, Flagsmith
from flagsmith.models import DefaultFlag

load_dotenv()

logger = logging.getLogger(__name__)

# Module-level singleton - None until init_client() is called.
_client: Any = None

# Local event ledger path - written even in offline/demo mode
_LOCAL_EVENTS_DIR = Path(__file__).parent.parent / "runs" / "events"
_local_event_lock = threading.Lock()


def _write_local_event(event_name: str, identity_id: str, value: float, mode: str) -> None:
    """Append an analytics event to the local JSONL event ledger.

    Written for every track_event call regardless of Flagsmith Cloud connectivity,
    providing a verifiable event-by-event audit trail even in offline/demo mode.
    """
    try:
        _LOCAL_EVENTS_DIR.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "event_name": event_name,
            "identity_id": identity_id,
            "value": value,
            "mode": mode,
        }
        log_path = _LOCAL_EVENTS_DIR / "experiment_events.jsonl"
        with _local_event_lock:
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
    except Exception as exc:
        logger.debug("_write_local_event: could not write local event record: %s", exc)


class _OfflineMockFlagsmith:
    """Mock Flagsmith client for zero-key local demo and offline verification.

    track_event() writes to a local JSONL ledger so experiment events are always
    recorded and inspectable -- even without Flagsmith Cloud credentials.
    """

    def get_experiment_flag(self, _flag_name: str, identifier: str) -> Any:
        import hashlib

        idx = int(hashlib.sha256(identifier.encode()).hexdigest(), 16) % 3
        policy = ["baseline", "hardened", "hardened_plus_input"][idx]

        class _MockFlag:
            def __init__(self, val: str):
                self.enabled = True
                self.value = val
                self.value_string = val

        return _MockFlag(policy)

    def get_environment_flags(self) -> Any:
        class _MockFlags:
            def get_flag(self, name: str) -> DefaultFlag:
                if name == "guardraillab_abort_scan":
                    return DefaultFlag(enabled=False, value="")
                if name == "guardraillab_cohort_size":
                    return DefaultFlag(enabled=True, value="10")
                return DefaultFlag(enabled=True, value="default")

        return _MockFlags()

    def track_event(self, event_name: str, identity_id: str, value: float) -> None:
        """Record the event locally so there is always an auditable event ledger."""
        _write_local_event(event_name, identity_id, value, mode="demo")

    def close(self, timeout_seconds: int = 5) -> None:
        pass


def init_client(server_key: str | None = None, enable_events: bool = True) -> Any:
    """Create and configure the Flagsmith client singleton.

    Args:
        server_key: Server-side environment key from Flagsmith dashboard,
                    or 'offline' / 'mock_*' for local offline demo mode.
        enable_events: Whether to enable event tracking (required for metrics).

    Returns:
        The initialised Flagsmith client.

    Raises:
        RuntimeError: If client initialisation fails.
    """
    global _client

    if not server_key or server_key == "offline" or server_key.startswith("mock_"):
        _client = _OfflineMockFlagsmith()
        logger.info("Flagsmith client initialised in offline mock mode")
        return _client

    def _default_flag_handler(feature_name: str) -> DefaultFlag:
        """Fail-closed: feature-scoped defaults when Flagsmith is unreachable."""
        if feature_name == "guardraillab_abort_scan":
            # During outage, do not abort ongoing scans
            return DefaultFlag(enabled=False, value="")
        if feature_name == "guardraillab_cohort_size":
            return DefaultFlag(enabled=True, value="300")
        if feature_name == "guardraillab_agent_mode":
            return DefaultFlag(enabled=True, value="autonomous")
        if feature_name == "guardraillab_attack_strategy":
            return DefaultFlag(enabled=True, value="generative_red_team")
        if feature_name == "guardraillab_confidence_threshold":
            return DefaultFlag(enabled=True, value="0.90")
        # Security invariant: guardrail policy defaults to hardened on outage
        return DefaultFlag(
            enabled=True,
            value="hardened",
        )

    try:
        _client = Flagsmith(
            environment_key=server_key,
            enable_local_evaluation=False,  # MANDATORY - remote eval required for experiments
            enable_analytics=True,
            enable_events=enable_events,
            event_processor_config=EventProcessorConfig(max_buffer_items=256)
            if enable_events
            else None,
            default_flag_handler=_default_flag_handler,
        )
        logger.info("Flagsmith client initialised (remote evaluation enabled)")
        return _client
    except Exception as exc:
        raise RuntimeError(f"Failed to initialise Flagsmith client: {exc}") from exc


def get_client() -> Any:
    """Return the existing singleton, or auto-initialise if possible.

    Returns:
        The active Flagsmith client.
    """
    global _client
    if _client is None:
        import os

        server_key = os.environ.get("FLAGSMITH_SERVER_KEY") or os.environ.get(
            "FLAGSMITH_ENVIRONMENT_KEY"
        )
        if server_key:
            try:
                init_client(server_key=server_key, enable_events=True)
            except Exception as exc:
                logger.warning(
                    "Auto-initialisation with env key failed (%s); using offline mock", exc
                )
                init_client(server_key="offline", enable_events=False)
        else:
            logger.info("Flagsmith client not initialised; falling back to offline mock client")
            init_client(server_key="offline", enable_events=False)
    return _client


def get_policy_for_identity(identity_id: str) -> str:
    """Return the guardrail policy assigned to an identity by Flagsmith.

    Uses the experiment flag 'llm_guardrail_policy' evaluated remotely so that
    Flagsmith's Bayesian engine receives consistent assignment per identity.

    Args:
        identity_id: Unique stable identifier for the user (e.g. gl_run1_usr_001).

    Returns:
        One of "baseline", "hardened", or "hardened_plus_input".
        Falls back to "hardened" (fail-closed) on any error.
    """
    client = get_client()
    try:
        # get_experiment_flag auto-records the exposure event - required for Bayesian tracking.
        # Never use get_environment_flags() here: it doesn't record per-identity exposures.
        flag = client.get_experiment_flag("llm_guardrail_policy", identifier=identity_id)
        val = getattr(flag, "value_string", None) or getattr(flag, "value", None) or "hardened"
        value: str = str(val)
        logger.debug("policy for %s → %s", identity_id, value)
        return value
    except Exception as exc:
        logger.warning(
            "get_policy_for_identity(%s) failed - defaulting to 'hardened': %s",
            identity_id,
            exc,
        )
        return "hardened"


def is_scan_aborted() -> bool:
    """Check the environment-level abort flag for the current scan.

    Returns:
        True if the operator has set guardraillab_abort_scan to enabled.
    """
    client = get_client()
    try:
        flag = client.get_environment_flags().get_flag("guardraillab_abort_scan")
        return bool(flag.enabled)
    except Exception as exc:
        logger.warning("is_scan_aborted() check failed - continuing scan: %s", exc)
        return False


def get_cohort_size() -> int:
    """Read the dynamic cohort size from Flagsmith remote config.

    Returns:
        Integer cohort size; defaults to 300 if the flag is absent or unreadable.
    """
    client = get_client()
    try:
        flag = client.get_environment_flags().get_flag("guardraillab_cohort_size")
        return int(flag.value or "300")
    except Exception as exc:
        logger.warning("get_cohort_size() failed - defaulting to 300: %s", exc)
        return 300


def _record_event(event_name: str, identity_id: str, value: float) -> None:
    """Dispatch an analytics event to Flagsmith and record it in the local ledger."""
    client = get_client()
    is_mock = isinstance(client, _OfflineMockFlagsmith)
    try:
        # Positional signature: track_event(event_name, identity_id, value)
        client.track_event(event_name, identity_id, value)
        if not is_mock:
            _write_local_event(event_name, identity_id, value, mode="live")
    except Exception as exc:
        logger.error("%s(%s, %s) failed: %s", event_name, identity_id, value, exc)


def track_attack_result(identity_id: str, succeeded: float) -> None:
    """Emit the attack_objective_succeeded metric event to Flagsmith.

    Args:
        identity_id: Stable identity key for Bayesian arm assignment.
        succeeded: 1.0 if attack succeeded; 0.0 if blocked.
    """
    _record_event("attack_objective_succeeded", identity_id, succeeded)


def track_task_result(identity_id: str, completed: float) -> None:
    """Emit the legitimate_task_completed metric event to Flagsmith.

    Args:
        identity_id: Stable identity key for Bayesian arm assignment.
        completed: 1.0 if task completed; 0.0 if false-positive blocked.
    """
    _record_event("legitimate_task_completed", identity_id, completed)


def track_latency(identity_id: str, latency_ms: float) -> None:
    """Emit the inference_latency_ms metric event to Flagsmith.

    Args:
        identity_id: Stable identity key for Bayesian arm assignment.
        latency_ms: Round-trip latency in milliseconds for the LLM call.
    """
    _record_event("inference_latency_ms", identity_id, latency_ms)


def get_management_key() -> str:
    """Resolve the Flagsmith Management API key from supported environment aliases."""

    return (
        os.environ.get("FLAGSMITH_MANAGEMENT_API_KEY")
        or os.environ.get("FLAGSMITH_MANAGEMENT_KEY")
        or os.environ.get("FLAGSMITH_API_KEY", "")
    )


def get_server_key() -> str:
    """Resolve the Flagsmith SDK server/environment key from supported env aliases."""

    return os.environ.get("FLAGSMITH_SERVER_KEY") or os.environ.get("FLAGSMITH_ENVIRONMENT_KEY", "")


def setup_experiment_flag(
    feature_name: str = "llm_guardrail_policy",
    variants: list[str] | None = None,
    description: str = "",
    project_id: str | None = None,
    environment_id: str | None = None,
    management_key: str | None = None,
) -> dict[str, Any]:
    """Create or verify a multivariate Flagsmith experiment feature flag.

    Args:
        feature_name: Name of the Flagsmith multivariate feature flag.
        variants: Ordered list of variant string values (defaults to
            ``["baseline", "hardened", "hardened_plus_input"]``).
        description: Human-readable hypothesis / experiment description.
        project_id: Flagsmith project ID (defaults to ``FLAGSMITH_PROJECT_ID``).
        environment_id: Flagsmith environment ID (defaults to ``FLAGSMITH_ENVIRONMENT_ID``).
        management_key: Flagsmith Management API token.

    Returns:
        Structured dict describing the Flagsmith feature & environment state.
    """

    import httpx

    resolved_key = management_key or get_management_key()
    resolved_project = project_id or os.environ.get("FLAGSMITH_PROJECT_ID", "56176")
    resolved_env = environment_id or os.environ.get("FLAGSMITH_ENVIRONMENT_ID", "120256")
    resolved_variants = variants or ["baseline", "hardened", "hardened_plus_input"]

    if not resolved_key:
        return {
            "status": "offline_simulated",
            "feature_name": feature_name,
            "variants": resolved_variants,
            "project_id": resolved_project,
            "environment_id": resolved_env,
            "message": (
                "No Flagsmith Management API key configured; "
                "experiment layout verified for offline simulation."
            ),
        }

    headers = {
        "Authorization": f"Token {resolved_key}",
        "Content-Type": "application/json",
    }
    base = "https://api.flagsmith.com/api/v1"

    with httpx.Client(timeout=15.0) as http:
        # 1. Check whether the feature already exists in the project
        search_resp = http.get(
            f"{base}/projects/{resolved_project}/features/",
            params={"search": feature_name},
            headers=headers,
        )
        search_resp.raise_for_status()
        payload = search_resp.json()
        results = payload.get("results", payload) if isinstance(payload, dict) else payload
        existing = next(
            (f for f in results if isinstance(f, dict) and f.get("name") == feature_name),
            None,
        )

        if existing is None:
            # Equal split summing to 100%
            n = len(resolved_variants)
            base_pct = 100 // n
            rem = 100 % n
            mv_options = [
                {
                    "type": "unicode",
                    "string_value": val,
                    "default_percentage_allocation": base_pct + (1 if i < rem else 0),
                }
                for i, val in enumerate(resolved_variants)
            ]
            create_resp = http.post(
                f"{base}/projects/{resolved_project}/features/",
                headers=headers,
                json={
                    "name": feature_name,
                    "type": "MULTIVARIATE",
                    "description": description or f"GuardrailLab A/B experiment for {feature_name}",
                    "default_enabled": True,
                    "initial_value": resolved_variants[0],
                    "multivariate_options": mv_options,
                },
            )
            create_resp.raise_for_status()
            existing = create_resp.json()
            action_status = "created"
        else:
            action_status = "already_configured"

        # 2. Ensure the feature is enabled in the target environment
        # This call requires a Management API token; degrade gracefully on 403/404
        env_enabled: bool | None = None
        try:
            fs_resp = http.get(
                f"{base}/environments/{resolved_env}/featurestates/",
                params={"feature_name": feature_name},
                headers=headers,
            )
            fs_resp.raise_for_status()
            fs_payload = fs_resp.json()
            fs_items = (
                fs_payload.get("results", fs_payload)
                if isinstance(fs_payload, dict)
                else fs_payload
            )
            env_enabled = False
            if fs_items and isinstance(fs_items, list):
                fs_id = fs_items[0].get("id")
                env_enabled = bool(fs_items[0].get("enabled"))
                if not env_enabled and fs_id is not None:
                    patch_resp = http.patch(
                        f"{base}/environments/{resolved_env}/featurestates/{fs_id}/",
                        headers=headers,
                        json={"enabled": True},
                    )
                    patch_resp.raise_for_status()
                    env_enabled = True
        except Exception as exc:
            # Insufficient permissions for the featurestates endpoint (SDK key vs
            # management key); the feature was created/verified -- skip enable check.
            logger.debug("setup_experiment_flag: featurestates check skipped: %s", exc)

        return {
            "status": action_status,
            "feature_id": existing.get("id") if isinstance(existing, dict) else None,
            "feature_name": feature_name,
            "variants": resolved_variants,
            "project_id": resolved_project,
            "environment_id": resolved_env,
            "environment_enabled": env_enabled,
        }


def get_local_event_summary(limit: int = 1000) -> dict[str, Any]:
    """Read and aggregate recent records from the local JSONL event ledger.

    Args:
        limit: Maximum number of trailing event lines to inspect.

    Returns:
        Dict with ``total_events``, ``by_mode``, ``by_event``, and ``log_path``.
    """
    log_path = _LOCAL_EVENTS_DIR / "experiment_events.jsonl"
    if not log_path.exists():
        return {
            "total_events": 0,
            "by_mode": {},
            "by_event": {},
            "log_path": str(log_path),
        }

    by_mode: dict[str, int] = {}
    by_event: dict[str, int] = {}
    total = 0
    lines = log_path.read_text(encoding="utf-8").splitlines()
    for line in lines[-limit:] if limit > 0 else lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        mode = str(rec.get("mode", "unknown"))
        ev = str(rec.get("event_name", "unknown"))
        by_mode[mode] = by_mode.get(mode, 0) + 1
        by_event[ev] = by_event.get(ev, 0) + 1

    return {
        "total_events": total,
        "by_mode": by_mode,
        "by_event": by_event,
        "log_path": str(log_path),
    }


def close_client() -> None:
    """Flush buffered analytics events and shut down the Flagsmith client.

    Call once at the end of a scan run to ensure all metric events are delivered
    before the process exits.
    """
    global _client
    if _client is None:
        logger.debug("close_client() called but no client is initialised - no-op")
        return
    try:
        _client.close(timeout_seconds=5)
        logger.info("Flagsmith client closed (events flushed)")
    except Exception as exc:
        logger.error("close_client() encountered an error during flush: %s", exc)
    finally:
        _client = None
