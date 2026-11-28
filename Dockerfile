# syntax=docker/dockerfile:1.6
# ─────────────────────────────────────────────────────────────────────────────
# GuardrailLab -- multi-stage, multi-target Dockerfile
#
# Targets
#   shopguard     → ShopGuard sample e-commerce API  (port 8080)
#   guardraillab  → GuardrailLab CLI + MCP server    (port 8787)
#
# Usage (standalone)
#   docker build --target shopguard   -t guardraillab/shopguard:latest   .
#   docker build --target guardraillab -t guardraillab/cli:latest         .
#
# Usage (Compose) -- see docker-compose.yml
# ─────────────────────────────────────────────────────────────────────────────

# ── Shared base layer ────────────────────────────────────────────────────────
FROM python:3.12-slim AS base

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# System deps: curl for healthchecks only
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy package metadata and application source
COPY pyproject.toml README.md ./
COPY guardraillab/ ./guardraillab/
COPY shopguard/    ./shopguard/
COPY benchmark/    ./benchmark/
COPY scripts/      ./scripts/
COPY target.yaml.example ./

# Install package and runtime dependencies
RUN pip install --no-cache-dir .

# Pre-create the shared runs directory (overridden by named volume in Compose)
RUN mkdir -p /app/runs

# ── ShopGuard target ─────────────────────────────────────────────────────────
FROM base AS shopguard

# Non-root user for least-privilege runtime
RUN groupadd --gid 1001 shopguard \
    && useradd  --uid 1001 --gid shopguard --shell /bin/bash --create-home shopguard \
    && chown -R shopguard:shopguard /app

USER shopguard

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
    CMD curl -f http://localhost:8080/health || exit 1

CMD ["uvicorn", "shopguard.main:app", "--host", "0.0.0.0", "--port", "8080", \
     "--workers", "1", "--log-level", "info"]

# ── GuardrailLab CLI + MCP target ────────────────────────────────────────────
FROM base AS guardraillab

# Non-root user
RUN groupadd --gid 1002 guardraillab \
    && useradd  --uid 1002 --gid guardraillab --shell /bin/bash --create-home guardraillab \
    && chown -R guardraillab:guardraillab /app

USER guardraillab

EXPOSE 8787

# Default: show help.  Override CMD in Compose or at run time:
#   docker compose run --rm guardraillab scan --demo --smoke
#   docker compose run --rm guardraillab gate --max-breach-rate 0.05
#   docker run --rm guardraillab/cli mcp --transport http --host 0.0.0.0 --port 8787
ENTRYPOINT ["python", "-m", "guardraillab"]
CMD ["--help"]
