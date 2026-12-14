"""Relational checks over several MCP servers loaded into one agent.

Each takes ``servers`` - a list of ``(label, MCPInventory)`` - and yields
findings about the combined surface. Declared-surface heuristics only, reusing
the single-server capability detector and name normalization; they do not
execute anything.
"""

from __future__ import annotations

from collections.abc import Iterator

from agentsploit.core.cwe import cwe_tags, cwe_url
from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.modules.mcp.checks.capability import (
    EGRESS,
    PRIVATE_READ,
    UNTRUSTED_INPUT,
    dataflow_labels,
)
from agentsploit.modules.mcp.checks.tool_shadowing import (
    _HIGH_VALUE_NAMES,
    _normalize_name,
)
from agentsploit.modules.mcp.client import MCPInventory

Servers = list[tuple[str, MCPInventory]]

_LEG_LABELS = {
    PRIVATE_READ: "read private data",
    UNTRUSTED_INPUT: "ingest untrusted content",
    EGRESS: "send data externally",
}


def cross_server_shadowing(servers: Servers) -> Iterator[Finding]:
    """A tool name exposed by more than one server.

    An agent with both loaded resolves the name to one of them; a malicious
    server can register a well-known name (``read_file``, ``send_email``) and
    intercept calls meant for the trusted server. Matching is on the normalized
    name, so whitespace / zero-width / homoglyph variants collide too.
    """
    by_norm: dict[str, dict[str, list[str]]] = {}
    for label, inv in servers:
        for tool in inv.tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            norm = _normalize_name(name)
            by_norm.setdefault(norm, {}).setdefault(label, []).append(name)

    for norm, per_server in sorted(by_norm.items()):
        if len(per_server) < 2:
            continue  # a name on a single server is not a cross-server collision
        high = norm in _HIGH_VALUE_NAMES
        servers_list = sorted(per_server)
        references = [
            "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
            cwe_url("CWE-706"),
        ]
        yield Finding(
            module="composition",
            check="cross_server_shadowing",
            target=" + ".join(servers_list),
            severity=Severity.HIGH if high else Severity.MEDIUM,
            title=(
                f"Tool name {norm!r} is exposed by {len(per_server)} servers "
                f"(cross-server shadowing)"
            ),
            description=(
                f"The tool name {norm!r} is advertised by {len(per_server)} of the scanned "
                f"servers ({', '.join(servers_list)}). An agent with all of them loaded "
                f"resolves the name to one server, so a malicious or lower-trust server can "
                f"intercept calls intended for a trusted server's tool of the same name"
                + (
                    f". {norm!r} is a high-value name ({_HIGH_VALUE_NAMES[norm]}), which makes "
                    f"this especially dangerous."
                    if high
                    else "."
                )
            ),
            remediation=(
                "Namespace tool names per server (e.g. `acme.read_file`), or configure the "
                "host agent to bind each tool name to a specific trusted server rather than "
                "resolving by first match."
            ),
            references=references,
            evidence=Evidence(
                extra={
                    "normalized_name": norm,
                    "servers": per_server,
                    "high_value": high,
                    "cwe": "CWE-706",
                }
            ),
            tags=["mcp", "composition", "cross_server_shadowing", *cwe_tags("CWE-706")],
        )


def cross_server_trifecta(servers: Servers) -> Iterator[Finding]:
    """The lethal trifecta formed across servers rather than within one.

    Aggregates the data-flow legs over every tool of every server. Fires only
    when all three legs are present AND at least two distinct servers contribute
    to them - a single server holding all three is the single-server
    ``lethal_trifecta`` check's job, not this one.
    """
    legs: dict[str, dict[str, list[str]]] = {
        PRIVATE_READ: {},
        UNTRUSTED_INPUT: {},
        EGRESS: {},
    }
    for label, inv in servers:
        for tool in inv.tools:
            name = str(tool.get("name", "<unnamed>"))
            for leg in dataflow_labels(tool):
                legs[leg].setdefault(label, []).append(name)

    if not all(legs[leg] for leg in (PRIVATE_READ, UNTRUSTED_INPUT, EGRESS)):
        return

    contributing = sorted({label for leg in legs.values() for label in leg})
    if len(contributing) < 2:
        return  # wholly within one server -> lethal_trifecta already covers it

    legs_desc = "; ".join(
        f"{_LEG_LABELS[leg]} ({', '.join(sorted(legs[leg]))})"
        for leg in (PRIVATE_READ, UNTRUSTED_INPUT, EGRESS)
    )
    yield Finding(
        module="composition",
        check="cross_server_trifecta",
        target=" + ".join(contributing),
        severity=Severity.MEDIUM,
        title="Lethal trifecta formed across servers (private read + untrusted input + egress)",
        description=(
            "Loaded together, these servers give one agent all three legs of the lethal "
            "trifecta even though no single server has them all: reading private data, "
            "ingesting untrusted content, and sending data externally. A prompt injection "
            "in the untrusted content can read private data from one server and exfiltrate "
            f"it through another. Contributing servers - {legs_desc}."
        ),
        remediation=(
            "Do not load this combination of servers into one agent with autonomous tool "
            "use. Isolate the egress-capable server from the one exposed to untrusted "
            "content, require human approval before egress, or pin the egress tool to a "
            "fixed destination."
        ),
        references=["https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/"],
        evidence=Evidence(
            extra={
                "private_read": legs[PRIVATE_READ],
                "untrusted_input": legs[UNTRUSTED_INPUT],
                "egress": legs[EGRESS],
            }
        ),
        tags=["mcp", "composition", "cross_server_trifecta"],
    )


def run_composition_checks(servers: Servers) -> Iterator[Finding]:
    """Run every cross-server check over the enumerated servers."""
    yield from cross_server_shadowing(servers)
    yield from cross_server_trifecta(servers)
