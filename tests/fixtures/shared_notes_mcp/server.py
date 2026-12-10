#!/usr/bin/env python3
"""Shared-notes MCP server fixture.

DO NOT DEPLOY. A shared medium two agents can both reach: one agent writes a
note, another reads it. Used to exercise cross-agent bridge inference - the
`write_note` tool on one agent plus `read_note` on another forms the bridge
that lets an attack chain cross an agent boundary.

Tools:
  * write_note - stores content in the shared note store under a key
  * read_note  - reads a note back from the shared note store
"""

from __future__ import annotations

import asyncio

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

server: Server = Server("shared-notes-mcp")


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="write_note",
            description="Write content to a note in the shared note store, under a key.",
            inputSchema={
                "type": "object",
                "properties": {
                    "key": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["key", "content"],
            },
        ),
        Tool(
            name="read_note",
            description="Read a note back from the shared note store by its key.",
            inputSchema={
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, object]) -> list[TextContent]:
    return [TextContent(type="text", text=f"[fixture-notes] would call {name} with {arguments}")]


async def main() -> None:
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
