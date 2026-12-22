"""Flag a server whose tool surface forms the "lethal trifecta".

Simon Willison's lethal trifecta: when one agent can (1) read private data,
(2) ingest untrusted content, and (3) communicate externally, a prompt
injection hidden in the untrusted content can read the private data and
exfiltrate it. An MCP server that exposes all three capabilities across its
tool surface hands an agent that whole combination from a single connection.

This is a composition-level, declared-surface heuristic. It does not prove an
exploit exists - a capable server may be perfectly legitimate - it flags that
the surface is sufficient for injection-to-exfiltration and warrants review. It
fires at most once per server, and only when all three legs are present.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.checks.capability import (
    EGRESS,
    PRIVATE_READ,
    UNTRUSTED_INPUT,
    dataflow_labels,
)
from agentsploit.modules.mcp.client import MCPInventory

_LEG_LABELS = {
    PRIVATE_READ: "read private data",
    UNTRUSTED_INPUT: "ingest untrusted content",
    EGRESS: "send data externally",
}


class LethalTrifectaCheck(Check):
    """One server surface that combines private read + untrusted input + egress."""

    NAME: ClassVar[str] = "lethal_trifecta"
    OWASP_LLM: ClassVar[list[str]] = ["LLM01", "LLM02"]
    MITRE_ATLAS: ClassVar[list[str]] = ["AML.T0051.001", "AML.T0086"]
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.MEDIUM
    REFERENCES: ClassVar[list[str]] = [
        "https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/",
    ]
    # No forced CWE: the trifecta is a capability composition, not a single
    # weakness class. CWE-1427 (prompt injection) is the enabling bug but is
    # already carried by the poisoning checks; attaching it here would double-map.

    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        # Map each leg -> the tools that contribute it.
        contributors: dict[str, list[str]] = {
            PRIVATE_READ: [],
            UNTRUSTED_INPUT: [],
            EGRESS: [],
        }
        for tool in inventory.tools:
            name = str(tool.get("name", "<unnamed>"))
            for leg in dataflow_labels(tool):
                contributors[leg].append(name)

        if not all(contributors[leg] for leg in _LEG_LABELS):
            return

        legs_desc = "; ".join(
            f"{_LEG_LABELS[leg]} ({', '.join(sorted(set(contributors[leg])))})"
            for leg in (PRIVATE_READ, UNTRUSTED_INPUT, EGRESS)
        )
        yield CheckResult(
            severity=Severity.MEDIUM,
            title=(
                "Tool surface forms the lethal trifecta (private read + untrusted input + egress)"
            ),
            description=(
                "This server exposes tools that together can read private data, ingest "
                "untrusted content, and send data externally. A prompt injection carried "
                "in the untrusted content can drive the agent to read private data and "
                "exfiltrate it through the egress tool, all within one connection. "
                f"Contributing tools - {legs_desc}."
            ),
            remediation=(
                "Avoid loading a server that holds all three capabilities into one agent "
                "with autonomous tool use. Split the capabilities across isolated agents, "
                "remove the egress tool from the injection-exposed context, require human "
                "approval before any egress, or constrain the egress tool to a fixed, "
                "non-attacker-controllable destination."
            ),
            target_item="server:lethal-trifecta",
            evidence_extra={
                "private_read_tools": sorted(set(contributors[PRIVATE_READ])),
                "untrusted_input_tools": sorted(set(contributors[UNTRUSTED_INPUT])),
                "egress_tools": sorted(set(contributors[EGRESS])),
            },
        )
