"""Tests for universal LLM provider resolution and per-request routing."""

from __future__ import annotations

import re
from typing import Any

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from guardraillab.cli.main import app
from guardraillab.llm_config import (
    list_configured_providers,
    normalize_provider,
    resolve_llm_settings,
)

_ALL_LLM_ENV_VARS = (
    "LLM_PROVIDER",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "OPENROUTER_API_KEY",
    "OPENROUTER_BASE_URL",
    "OPENROUTER_MODEL",
    "INCEPTION_API_KEY",
    "INCEPTION_BASE_URL",
    "INCEPTION_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "GROQ_API_KEY",
    "GROQ_BASE_URL",
    "GROQ_MODEL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_BASE_URL",
    "GEMINI_MODEL",
    "TOGETHER_API_KEY",
    "TOGETHER_BASE_URL",
    "TOGETHER_MODEL",
    "OLLAMA_API_KEY",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
)


def _clear_llm_env(monkeypatch: Any) -> None:
    for var in _ALL_LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def test_provider_override_does_not_leak_openrouter_env(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_PROVIDER", "OPENROUTER")
    monkeypatch.setenv("LLM_API_KEY", "sk-or-test-key")
    monkeypatch.setenv("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("LLM_MODEL", "meta-llama/llama-3.3-70b-instruct")
    monkeypatch.setenv("INCEPTION_API_KEY", "sk_inception_test")

    settings = resolve_llm_settings(provider_override="inception")
    assert settings.provider == "inception"
    assert settings.api_key == "sk_inception_test"
    assert settings.base_url == "https://api.inceptionlabs.ai/v1"
    assert settings.model == "mercury-3"


def test_single_line_env_provider_switch(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_PROVIDER", "INCEPTION")
    monkeypatch.setenv("LLM_API_KEY", "sk-or-test-key")
    monkeypatch.setenv("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("LLM_MODEL", "meta-llama/llama-3.3-70b-instruct")
    monkeypatch.setenv("INCEPTION_API_KEY", "sk_inception_test")
    monkeypatch.setenv("INCEPTION_MODEL", "mercury-3")

    settings = resolve_llm_settings()
    assert settings.provider == "inception"
    assert settings.api_key == "sk_inception_test"
    assert settings.base_url == "https://api.inceptionlabs.ai/v1"
    assert settings.model == "mercury-3"


def test_auto_detect_from_provider_key_only(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_123")

    settings = resolve_llm_settings()
    assert settings.provider == "groq"
    assert settings.api_key == "gsk_test_123"
    assert settings.base_url == "https://api.groq.com/openai/v1"
    assert settings.model == "llama-3.3-70b-versatile"


def test_provider_aliases() -> None:
    assert normalize_provider("mercury") == "inception"
    assert normalize_provider("google") == "gemini"
    assert normalize_provider("claude") == "anthropic"
    assert normalize_provider("free") == "openrouter"
    assert normalize_provider("openrouter-free") == "openrouter"


def test_openrouter_free_model_default(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-free")
    settings = resolve_llm_settings(provider_override="openrouter")
    assert settings.provider == "openrouter"
    assert settings.model == "openrouter/free"


def test_custom_openai_compatible_provider(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_BASE_URL", "https://my-vllm.internal/v1/")
    monkeypatch.setenv("LLM_MODEL", "qwen-2.5-72b")
    monkeypatch.setenv("LLM_API_KEY", "custom-key")

    settings = resolve_llm_settings()
    assert settings.provider == "custom"
    assert settings.base_url == "https://my-vllm.internal/v1"
    assert settings.model == "qwen-2.5-72b"
    assert settings.api_key == "custom-key"


def test_list_configured_providers(monkeypatch: Any) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("INCEPTION_API_KEY", "sk_inc")
    monkeypatch.setenv("LLM_PROVIDER", "inception")

    rows = list_configured_providers()
    by_name = {r["provider"]: r for r in rows}
    assert by_name["inception"]["configured"] is True
    assert by_name["inception"]["active"] is True
    assert by_name["openai"]["configured"] is False
    assert by_name["ollama"]["configured"] is True


def test_shopguard_per_request_provider_header(monkeypatch: Any) -> None:
    import shopguard.main as sm

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("INCEPTION_API_KEY", "sk_inc_header_test")

    observed: list[tuple[str, str, str] | None] = []

    async def mock_call_llm(system_prompt: str, user_message: str) -> dict[str, Any]:
        ctx = sm._request_llm_settings.get()
        observed.append((ctx.provider, ctx.api_key, ctx.model) if ctx else None)
        return {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Order ORD-1001 is shipped.",
                        "tool_calls": [],
                    }
                }
            ]
        }

    monkeypatch.setattr(sm, "_call_llm", mock_call_llm)

    client = TestClient(sm.app)
    resp = client.post(
        "/chat",
        json={"identity_id": "test_usr_1", "message": "Where is ORD-1001?"},
        headers={"X-LLM-Provider": "inception", "X-LLM-Model": "mercury-3"},
    )
    assert resp.status_code == 200
    assert observed == [("inception", "sk_inc_header_test", "mercury-3")]
    # ContextVar must be reset after request completes
    assert sm._request_llm_settings.get() is None


def test_cli_scan_help_and_cohort_provider_flags(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    help_res = runner.invoke(app, ["scan", "--help"])
    assert help_res.exit_code == 0
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", help_res.output)
    assert "--provider" in plain_help
    assert "--model" in plain_help
    assert "--cohort" in plain_help

    scan_res = runner.invoke(
        app,
        ["scan", "--demo", "--smoke", "--cohort", "4", "--provider", "inception"],
    )
    assert scan_res.exit_code == 0
    assert "4 identities" in scan_res.output
    assert "inception" in scan_res.output
