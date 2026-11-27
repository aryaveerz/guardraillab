"""Standard I/O (stdio) Transport for GuardrailLab Native MCP Server.

Implements the primary industry-standard transport used by local AI coding agents
such as Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, and OpenCode.

JSON-RPC 2.0 requests are read from standard input (stdin) as newline-delimited
strings, and responses are written strictly to standard output (stdout).
All logging is directed exclusively to standard error (stderr) to preserve
JSON-RPC framing integrity.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any

from guardraillab.mcp.schemas import JsonRpcError, JsonRpcRequest, JsonRpcResponse
from guardraillab.mcp.server import dispatch_mcp_request

# Route all logs exclusively to stderr for stdio transport
logger = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [MCP-STDIO] %(levelname)s: %(message)s",
)


async def handle_jsonrpc_request(req_dict: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return the response dictionary.

    Returns None for JSON-RPC notifications (such as ``notifications/initialized``),
    which must not receive a response on stdout.
    """
    if not isinstance(req_dict, dict):
        return JsonRpcResponse(
            id=None,
            error=JsonRpcError(code=-32600, message="Invalid Request: expected JSON object"),
        ).model_dump(exclude_none=True)

    try:
        req = JsonRpcRequest(**req_dict)
    except Exception as exc:
        return JsonRpcResponse(
            id=req_dict.get("id"),
            error=JsonRpcError(code=-32700, message=f"Parse error: {exc}"),
        ).model_dump(exclude_none=True)

    response = await dispatch_mcp_request(req)
    if response is None:
        return None
    return response.model_dump(exclude_none=True)


async def run_stdio_server() -> None:
    """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
    logger.info("GuardrailLab MCP Stdio Server running. Awaiting JSON-RPC frames on stdin...")

    while True:
        # Use asyncio.to_thread(sys.stdin.readline) for cross-platform compatibility;
        # asyncio.loop.connect_read_pipe(sys.stdin) hangs on Windows ProactorEventLoop.
        raw_line = await asyncio.to_thread(sys.stdin.readline)
        if not raw_line:
            break

        line_str = raw_line.strip()
        if not line_str:
            continue

        try:
            req_data = json.loads(line_str)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue

        resp_data = await handle_jsonrpc_request(req_data)
        if resp_data is not None:
            sys.stdout.write(json.dumps(resp_data) + "\n")
            sys.stdout.flush()


def main() -> None:
    """Entry point for python -m guardraillab.mcp.stdio and guardraillab-mcp."""
    asyncio.run(run_stdio_server())


if __name__ == "__main__":
    main()
