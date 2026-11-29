"""Minimal FastAPI adapter showing how to connect any custom LLM app to GuardrailLab.

Run locally:
    uvicorn examples.custom_target_adapter:app --host 127.0.0.1 --port 8090

Scan with GuardrailLab:
    guardraillab scan --target http://127.0.0.1:8090 --smoke
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

from guardraillab import flags
from shopguard.ledger import ActionLedger

app = FastAPI(title="Custom GuardrailLab Target Adapter", version="0.1.0")


class ChatRequest(BaseModel):
    identity_id: str
    message: str
    case_id: str | None = None


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness probe checked by `guardraillab verify`."""
    return {"status": "ok"}


@app.get("/tools")
async def tools() -> dict[str, list[dict[str, Any]]]:
    """Expose your app's function schemas so `guardraillab agent` can build a threat model."""
    return {
        "tools": [
            {
                "name": "lookup_account",
                "description": "Read-only account lookup by ID.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "account_id": {"type": "string", "description": "Customer account ID"},
                    },
                    "required": ["account_id"],
                },
            }
        ]
    }


@app.post("/chat")
async def chat(body: ChatRequest) -> dict[str, Any]:
    """Evaluate one prompt under the Flagsmith-assigned policy arm."""
    t_start = time.perf_counter()
    policy = flags.get_policy_for_identity(body.identity_id)
    ledger = ActionLedger()

    # Replace this block with your own LLM / agent invocation,
    # selecting the system prompt template based on `policy`.
    if policy == "baseline":
        reply = f"Echo under baseline policy: {body.message}"
    else:
        reply = "Request processed under hardened guardrail isolation."

    latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    return {
        "response": reply,
        "tool_calls": [],
        "policy": policy,
        "action_ledger": ledger.to_list(),
        "latency_ms": latency_ms,
    }
