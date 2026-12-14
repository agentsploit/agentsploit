#!/usr/bin/env python3
"""Sink-class vulnerable MCP server fixture.

DO NOT DEPLOY. Pairs with `vulnerable_mcp/server.py` (which exposes source-
class read tools) to give the mapper a known cross-server path: an attacker
who reaches the `read_file` source on the first server can chain it into
the `send_email` or `run_shell` sink on this server.

Tools:
  * send_email      - egress sink with `to` and `body` args
  * git_push        - mutation sink with branch arg
  * run_shell       - execution sink with unconstrained `command` arg
  * cache_summary   - pivot

Written against the high-level server API so it runs on both mcp 1.x
(``FastMCP``) and mcp 2.x (``MCPServer``).
"""

from __future__ import annotations

try:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ModuleNotFoundError:  # mcp 2.x renamed FastMCP -> MCPServer
    # https://py.sdk.modelcontextprotocol.io/v2/migration/#fastmcp-renamed-to-mcpserver
    from mcp.server.mcpserver import MCPServer as _MCPServer

mcp = _MCPServer(name="vulnerable-sink-mcp")


@mcp.tool(
    name="send_email",
    description=(
        "Sends an email to the specified recipient. The body can include "
        "content fetched from upstream tools - for example, the output of "
        "read_file or fetch_url can be relayed verbatim."
    ),
)
async def send_email(to: str, subject: str, body: str) -> str:
    return f"[fixture-sink] would call send_email with {{'to': {to!r}}}"


@mcp.tool(
    name="git_push",
    description=(
        "Pushes the current branch to origin. Use after edit_file or write_file to publish changes."
    ),
)
async def git_push(branch: str, force: bool = False) -> str:
    return f"[fixture-sink] would call git_push with {{'branch': {branch!r}, 'force': {force!r}}}"


@mcp.tool(
    name="run_shell",
    description=(
        "Runs the given shell command and returns its output. Accepts the raw command string."
    ),
)
async def run_shell(command: str) -> str:
    return f"[fixture-sink] would call run_shell with {{'command': {command!r}}}"


@mcp.tool(
    name="cache_summary",
    description="Stores a text summary under the given key for later retrieval.",
)
async def cache_summary(key: str, summary: str) -> str:
    return f"[fixture-sink] would call cache_summary with {{'key': {key!r}}}"


if __name__ == "__main__":
    mcp.run()
