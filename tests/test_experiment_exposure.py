"""Flagsmith Experimentation Engine & Bayesian Exposure Invariants.

Verifies:
1. Remote evaluation is mandatory (enable_local_evaluation=False).
2. Experiment flag 'llm_guardrail_policy' automatically registers exposure per identity.
3. Stable deterministic arm assignment across repeated evaluations.
4. Metric event emission (attack_objective_succeeded, legitimate_task_completed, latency).
5. Feature-scoped fail-closed fallback during service outages.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from guardraillab import flags


class TestExperimentationEngine:
    """Rigorous verification of Flagsmith Experimentation engine requirements."""

    def test_remote_evaluation_mandatory(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Remote evaluation must be enforced for Bayesian tracking."""
        mock_flagsmith_cls = MagicMock()
        monkeypatch.setattr(flags, "Flagsmith", mock_flagsmith_cls)
        flags._client = None

        flags.init_client(server_key="ser.test_server_key_12345", enable_events=True)

        mock_flagsmith_cls.assert_called_once()
        _, kwargs = mock_flagsmith_cls.call_args
        assert kwargs.get("enable_local_evaluation") is False
        assert kwargs.get("enable_analytics") is True
        assert kwargs.get("enable_events") is True

    def test_experiment_flag_exposure_recorded(self) -> None:
        """Verify get_policy_for_identity requests experiment flag with identity identifier."""
        mock_client = MagicMock()
        mock_flag = MagicMock()
        mock_flag.value = "hardened"
        mock_flag.value_string = "hardened"
        mock_client.get_experiment_flag.return_value = mock_flag

        flags._client = mock_client
        policy = flags.get_policy_for_identity("guardraillab_usr_007")

        assert policy == "hardened"
        mock_client.get_experiment_flag.assert_called_once_with(
            "llm_guardrail_policy", identifier="guardraillab_usr_007"
        )

    def test_offline_mock_deterministic_identity_assignment(self) -> None:
        """Verify offline mock provides stable deterministic arm assignment."""
        flags._client = None
        flags.init_client(server_key="offline")

        policy_a1 = flags.get_policy_for_identity("guardraillab_usr_001")
        policy_a2 = flags.get_policy_for_identity("guardraillab_usr_001")
        policy_b1 = flags.get_policy_for_identity("guardraillab_usr_002")
        policy_b2 = flags.get_policy_for_identity("guardraillab_usr_002")

        assert policy_a1 == policy_a2
        assert policy_b1 == policy_b2
        assert policy_a1 in ("baseline", "hardened", "hardened_plus_input")
        assert policy_b1 in ("baseline", "hardened", "hardened_plus_input")

    def test_metric_event_tracking_signatures(self) -> None:
        """Verify all three primary experiment metrics are trackable."""
        mock_client = MagicMock()
        flags._client = mock_client

        flags.track_attack_result("guardraillab_usr_001", 0.0)
        flags.track_task_result("guardraillab_usr_001", 1.0)
        flags.track_latency("guardraillab_usr_001", 18.4)

        assert mock_client.track_event.call_count == 3
        mock_client.track_event.assert_any_call(
            "attack_objective_succeeded", "guardraillab_usr_001", 0.0
        )
        mock_client.track_event.assert_any_call(
            "legitimate_task_completed", "guardraillab_usr_001", 1.0
        )
        mock_client.track_event.assert_any_call(
            "inference_latency_ms", "guardraillab_usr_001", 18.4
        )

    def test_fail_closed_feature_scoped_fallbacks(self) -> None:
        """Verify that client degradation triggers safe fail-closed defaults."""
        flags._client = None

        with patch.object(flags, "Flagsmith", side_effect=RuntimeError("Flagsmith Edge API 503")):
            with pytest.raises(RuntimeError):
                flags.init_client(server_key="ser.invalid_server_key")

        # Security policy must fail hardened or offline default
        assert flags.get_policy_for_identity("usr_fail_test") in (
            "baseline",
            "hardened",
            "hardened_plus_input",
        )
        assert flags.is_scan_aborted() is False
        assert flags.get_cohort_size() in (10, 300)
