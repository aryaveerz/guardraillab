"""Allow running GuardrailLab CLI via `python -m guardraillab`."""

from __future__ import annotations

from guardraillab.cli.main import app

if __name__ == "__main__":
    app()
