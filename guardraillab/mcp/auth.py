"""Authentication middleware and helpers for GuardrailLab MCP Server.

Validates incoming JSON-RPC calls against the GUARDRAILLAB_MCP_TOKEN.
"""

from __future__ import annotations

import logging
import os
from typing import Annotated

from fastapi import Header, HTTPException, status

logger = logging.getLogger(__name__)

DEFAULT_DEV_TOKEN = "gl_mcp_dev_token_32chars_minimum_auth_key"


def get_expected_token() -> str:
    """Return the configured MCP Bearer token from environment.

    In production (GUARDRAILLAB_ENV=production), GUARDRAILLAB_MCP_TOKEN is mandatory
    and failing to configure it raises HTTP 500 rather than falling back to DEFAULT_DEV_TOKEN.
    """
    token = os.environ.get("GUARDRAILLAB_MCP_TOKEN", "").strip()
    if not token:
        if os.environ.get("GUARDRAILLAB_ENV", "").strip().lower() == "production":
            logger.error("GUARDRAILLAB_MCP_TOKEN must be set when GUARDRAILLAB_ENV=production.")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Server authentication misconfigured: GUARDRAILLAB_MCP_TOKEN is required in production.",
            )
        token = DEFAULT_DEV_TOKEN
    if len(token) < 16:
        logger.warning("GUARDRAILLAB_MCP_TOKEN is shorter than recommended 16 characters.")
    return token


def verify_mcp_auth(
    authorization: Annotated[str | None, Header()] = None,
) -> bool:
    """Verify that the incoming HTTP Authorization header contains a valid Bearer token.

    Args:
        authorization: The raw Authorization header (e.g. 'Bearer <token>').

    Returns:
        True if the token matches.

    Raises:
        HTTPException 401 if missing or invalid.
    """
    expected = get_expected_token()

    if not authorization:
        # In strict production mode, fail with 401
        logger.warning("MCP request rejected: Missing Authorization header")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header. Expected Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format. Expected 'Bearer <token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = parts[1]
    if token != expected:
        logger.warning("MCP request rejected: Invalid Bearer token provided")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return True
