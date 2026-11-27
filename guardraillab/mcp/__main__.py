"""Entry point for python -m guardraillab.mcp."""

from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="GuardrailLab Native MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="MCP transport protocol: 'stdio' (default for Cursor/Claude Desktop) or 'http'",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host for HTTP transport (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8787,
        help="Port for HTTP transport (default: 8787)",
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        from guardraillab.mcp.stdio import main as stdio_main

        stdio_main()
    else:
        import uvicorn

        uvicorn.run("guardraillab.mcp.server:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
