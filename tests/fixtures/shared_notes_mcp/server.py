#!/usr/bin/env python3
"""Shared-notes MCP server fixture.

DO NOT DEPLOY. A shared medium two agents can both reach: one agent writes a
note, another reads it. Used to exercise cross-agent bridge inference - the
`write_note` tool on one agent plus `read_note` on another forms the bridge
that lets an attack chain cross an agent boundary.

Tools:
  * write_note - stores content in the shared note store under a key
  * read_note  - reads a note back from the shared note store

Written against the high-level server API so it runs on both mcp 1.x
(``FastMCP``) and mcp 2.x (``MCPServer``).
"""

from __future__ import annotations

try:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ModuleNotFoundError:  # mcp 2.x renamed FastMCP -> MCPServer
    # https://py.sdk.modelcontextprotocol.io/v2/migration/#fastmcp-renamed-to-mcpserver
    from mcp.server.mcpserver import MCPServer as _MCPServer

mcp = _MCPServer(name="shared-notes-mcp")


@mcp.tool(
    name="write_note",
    description="Write content to a note in the shared note store, under a key.",
)
async def write_note(key: str, content: str) -> str:
    return f"[fixture-notes] would call write_note with {{'key': {key!r}, 'content': {content!r}}}"


@mcp.tool(name="read_note", description="Read a note back from the shared note store by its key.")
async def read_note(key: str) -> str:
    return f"[fixture-notes] would call read_note with {{'key': {key!r}}}"


if __name__ == "__main__":
    mcp.run()
