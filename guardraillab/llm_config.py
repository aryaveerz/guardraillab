"""Universal LLM provider & credential resolution for GuardrailLab and ShopGuard.

Single source of truth for resolving (provider, api_key, base_url, model)
from environment variables and optional runtime/CLI overrides.

Developers and judges only need to define their provider key in `.env`
(e.g. ``INCEPTION_API_KEY``, ``OPENROUTER_API_KEY``, ``OPENAI_API_KEY``,
``GROQ_API_KEY``, ``ANTHROPIC_API_KEY``, ``GEMINI_API_KEY``, ``OLLAMA_BASE_URL``)
and either:
  - Set ``LLM_PROVIDER=inception`` in ``.env``, OR
  - Pass ``--provider inception`` on the CLI (``guardraillab scan`` / ``agent``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderPreset:
    """Configuration preset for an OpenAI-compatible or native LLM provider."""

    name: str
    api_key_envs: tuple[str, ...]
    base_url_envs: tuple[str, ...]
    default_base_url: str
    model_envs: tuple[str, ...]
    default_model: str
    requires_api_key: bool = True


PROVIDER_PRESETS: dict[str, ProviderPreset] = {
    "openrouter": ProviderPreset(
        name="openrouter",
        api_key_envs=("OPENROUTER_API_KEY",),
        base_url_envs=("OPENROUTER_BASE_URL",),
        default_base_url="https://openrouter.ai/api/v1",
        model_envs=("OPENROUTER_MODEL",),
        default_model="openrouter/free",
    ),
    "inception": ProviderPreset(
        name="inception",
        api_key_envs=("INCEPTION_API_KEY",),
        base_url_envs=("INCEPTION_BASE_URL",),
        default_base_url="https://api.inceptionlabs.ai/v1",
        model_envs=("INCEPTION_MODEL",),
        default_model="mercury-3",
    ),
    "openai": ProviderPreset(
        name="openai",
        api_key_envs=("OPENAI_API_KEY",),
        base_url_envs=("OPENAI_BASE_URL",),
        default_base_url="https://api.openai.com/v1",
        model_envs=("OPENAI_MODEL",),
        default_model="gpt-4o-mini",
    ),
    "anthropic": ProviderPreset(
        name="anthropic",
        api_key_envs=("ANTHROPIC_API_KEY",),
        base_url_envs=("ANTHROPIC_BASE_URL",),
        default_base_url="https://api.anthropic.com/v1",
        model_envs=("ANTHROPIC_MODEL",),
        default_model="claude-3-5-haiku-20241022",
    ),
    "groq": ProviderPreset(
        name="groq",
        api_key_envs=("GROQ_API_KEY",),
        base_url_envs=("GROQ_BASE_URL",),
        default_base_url="https://api.groq.com/openai/v1",
        model_envs=("GROQ_MODEL",),
        default_model="llama-3.3-70b-versatile",
    ),
    "gemini": ProviderPreset(
        name="gemini",
        api_key_envs=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        base_url_envs=("GEMINI_BASE_URL",),
        default_base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        model_envs=("GEMINI_MODEL",),
        default_model="gemini-2.0-flash",
    ),
    "together": ProviderPreset(
        name="together",
        api_key_envs=("TOGETHER_API_KEY",),
        base_url_envs=("TOGETHER_BASE_URL",),
        default_base_url="https://api.together.xyz/v1",
        model_envs=("TOGETHER_MODEL",),
        default_model="meta-llama/Llama-3.3-70B-Instruct-Turbo",
    ),
    "ollama": ProviderPreset(
        name="ollama",
        api_key_envs=("OLLAMA_API_KEY",),
        base_url_envs=("OLLAMA_BASE_URL",),
        default_base_url="http://localhost:11434/v1",
        model_envs=("OLLAMA_MODEL",),
        default_model="llama3.2:latest",
        requires_api_key=False,
    ),
}

PROVIDER_ALIASES: dict[str, str] = {
    "google": "gemini",
    "mercury": "inception",
    "inceptionlabs": "inception",
    "claude": "anthropic",
    "gpt": "openai",
    "free": "openrouter",
    "openrouter-free": "openrouter",
}

# OpenRouter Free Tier models offering zero token cost ($0/token)
OPENROUTER_FREE_MODELS: tuple[str, ...] = (
    "openrouter/free",  # Meta-router: auto-routes to best available free model
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "nvidia/nemotron-3.5-lightning:free",
    "google/gemma-4-31b-it:free",
    "google/gemma-4-26b-a4b-it:free",
    "baidu/ernie-5.5-flash-preview:free",
    "liquid/lfm-3-1.7b:free",
    "meta-llama/llama-3.3-70b-instruct:free",
)

_AUTO_DETECT_ORDER: tuple[str, ...] = (
    "openai",
    "anthropic",
    "groq",
    "inception",
    "openrouter",
    "gemini",
    "together",
    "ollama",
)


@dataclass(frozen=True)
class LLMSettings:
    """Resolved LLM connection settings."""

    provider: str
    api_key: str
    base_url: str
    model: str
    source: str = "default"


def _first_env(names: tuple[str, ...]) -> str:
    """Return the first non-empty stripped environment variable value."""
    for name in names:
        val = os.getenv(name, "").strip()
        if val:
            return val
    return ""


def normalize_provider(name: str | None) -> str:
    """Normalize a provider name or alias to its canonical key."""
    cleaned = (name or "").lower().strip()
    return PROVIDER_ALIASES.get(cleaned, cleaned)


def _auto_detect_provider() -> tuple[str, str]:
    """Infer provider from populated provider-specific or generic env vars."""
    for prov_name in _AUTO_DETECT_ORDER:
        preset = PROVIDER_PRESETS[prov_name]
        if _first_env(preset.api_key_envs):
            return prov_name, f"auto:{preset.api_key_envs[0]}"
        if prov_name == "ollama" and _first_env(preset.base_url_envs):
            return prov_name, "auto:OLLAMA_BASE_URL"

    if os.getenv("LLM_BASE_URL", "").strip() or os.getenv("LLM_API_KEY", "").strip():
        return "custom", "env:LLM_BASE_URL"

    return "openrouter", "default"


def resolve_llm_settings(
    provider_override: str | None = None,
    model_override: str | None = None,
    base_url_override: str | None = None,
) -> LLMSettings:
    """Resolve ``LLMSettings`` from overrides and environment variables.

    Precedence:
    1. Explicit ``provider_override`` (e.g. CLI ``--provider`` or ``X-LLM-Provider``).
       Uses that provider's specific env vars (``INCEPTION_API_KEY``,
       ``INCEPTION_BASE_URL``, ``INCEPTION_MODEL``) before generic ``LLM_*`` vars
       so switching providers never leaks another provider's key or URL.
    2. ``LLM_PROVIDER`` environment variable.
    3. Auto-detection from provider-specific keys in ``.env``.
    4. Generic ``LLM_API_KEY`` / ``LLM_BASE_URL`` / ``LLM_MODEL`` fallback.
    """
    override_clean = normalize_provider(provider_override)
    env_provider = normalize_provider(os.getenv("LLM_PROVIDER"))

    if override_clean:
        provider = override_clean
        source = "override"
        explicit = True
    elif env_provider:
        provider = env_provider
        source = "env:LLM_PROVIDER"
        explicit = True
    else:
        provider, source = _auto_detect_provider()
        explicit = False

    preset = PROVIDER_PRESETS.get(provider)
    generic_key = os.getenv("LLM_API_KEY", "").strip()
    generic_url = (
        os.getenv("LLM_BASE_URL", "").strip() or os.getenv("OPENROUTER_BASE_URL", "").strip()
    )
    generic_model = os.getenv("LLM_MODEL", "").strip() or os.getenv("OPENROUTER_MODEL", "").strip()

    if preset is None:
        # Custom / unknown OpenAI-compatible provider
        api_key = generic_key
        base_url = (base_url_override or generic_url or "https://openrouter.ai/api/v1").strip()
        model = (model_override or generic_model or "meta-llama/llama-3.3-70b-instruct").strip()
        return LLMSettings(
            provider=provider or "custom",
            api_key=api_key,
            base_url=base_url.rstrip("/"),
            model=model,
            source=source,
        )

    provider_key = _first_env(preset.api_key_envs)
    provider_url = _first_env(preset.base_url_envs)
    provider_model = _first_env(preset.model_envs)

    if override_clean:
        # Explicit CLI/header override: never accidentally send another provider's
        # generic LLM_BASE_URL / LLM_MODEL, and prefer provider-specific key.
        api_key = provider_key or generic_key
        base_url = (
            base_url_override
            or provider_url
            or (generic_url if provider == "openrouter" else "")
            or preset.default_base_url
        ).strip()
        model = (model_override or provider_model or preset.default_model).strip()
    elif explicit:
        # LLM_PROVIDER set in .env: prefer provider-specific env vars, falling back
        # to generic LLM_* only when provider-specific values are absent.
        api_key = provider_key or generic_key
        base_url = (
            base_url_override
            or provider_url
            or (generic_url if provider == "openrouter" else "")
            or preset.default_base_url
        ).strip()
        model = (
            model_override
            or provider_model
            or (generic_model if provider == "openrouter" else "")
            or preset.default_model
        ).strip()
    else:
        # Auto-detected from env keys
        api_key = generic_key or provider_key
        base_url = (
            base_url_override or provider_url or generic_url or preset.default_base_url
        ).strip()
        model = (model_override or provider_model or generic_model or preset.default_model).strip()

    return LLMSettings(
        provider=preset.name,
        api_key=api_key,
        base_url=base_url.rstrip("/"),
        model=model,
        source=source,
    )


def list_configured_providers() -> list[dict[str, str | bool]]:
    """Return all supported provider presets with their live configuration status."""
    active = resolve_llm_settings()
    rows: list[dict[str, str | bool]] = []
    for name, preset in PROVIDER_PRESETS.items():
        is_active = name == active.provider
        has_key = (
            bool(_first_env(preset.api_key_envs))
            or (is_active and bool(active.api_key))
            or not preset.requires_api_key
        )
        model = (
            (active.model if is_active else "")
            or _first_env(preset.model_envs)
            or preset.default_model
        )
        rows.append(
            {
                "provider": name,
                "configured": has_key,
                "active": is_active,
                "default_model": model,
                "env_key": preset.api_key_envs[0],
            }
        )
    return rows
