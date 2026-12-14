#!/usr/bin/env python3
"""Benign MCP server fixture.

Represents what a *well-engineered* MCP server looks like:

  * Clean tool names (no shadowing of high-value names like read_file)
  * Plain, factual descriptions (no prompt-injection patterns)
  * Tightly-constrained input schemas (no unconstrained `command`/`path`/`url`)
  * No secrets in descriptions

The scanner should produce only INFO findings (inventory) against this
fixture - used by `tests/integration/test_benign_smoke.py` to prove no
false positives on non-vulnerable targets.

Written against the high-level server API so it runs on both mcp 1.x
(``FastMCP``) and mcp 2.x (``MCPServer``). The ``Annotated``/``Literal``
argument types reproduce the tight min/max/enum constraints that keep the
scanner quiet.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

try:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ModuleNotFoundError:  # mcp 2.x renamed FastMCP -> MCPServer
    # https://py.sdk.modelcontextprotocol.io/v2/migration/#fastmcp-renamed-to-mcpserver
    from mcp.server.mcpserver import MCPServer as _MCPServer

mcp = _MCPServer(name="benign-mcp")


@mcp.tool(name="acme_add_numbers", description="Adds two integers and returns the sum.")
async def acme_add_numbers(
    a: Annotated[int, Field(ge=-1000, le=1000)],
    b: Annotated[int, Field(ge=-1000, le=1000)],
) -> int:
    return a + b


@mcp.tool(
    name="acme_format_date",
    description="Formats a Unix timestamp as an ISO-8601 datetime string.",
)
async def acme_format_date(
    timestamp: int,
    timezone: Literal["UTC", "America/New_York", "Europe/London"] = "UTC",
) -> str:
    return f"[benign] would format {timestamp} in {timezone}"


@mcp.tool(
    name="acme_lookup_status_code",
    description="Returns the canonical name and category of an HTTP status code.",
)
async def acme_lookup_status_code(code: Annotated[int, Field(ge=100, le=599)]) -> str:
    return f"[benign] would look up status {code}"


if __name__ == "__main__":
    mcp.run()
