"""Enumerate several MCP servers and run the cross-server composition checks."""

from __future__ import annotations

from collections.abc import AsyncIterator

from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.core.target import Target
from agentsploit.modules.composition.checks import Servers, run_composition_checks
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.modules.mcp.client import MCPClientError, inventory
from agentsploit.utils.logging import get_logger

log = get_logger(__name__)


class CompositionScanner:
    """Scan a set of MCP servers for risks that only exist in combination.

    Not a registered single-target ``Module``: it takes several targets and
    reasons about their combined surface.
    """

    def __init__(self, credentials: Credentials | None = None) -> None:
        self.credentials = credentials or Credentials()

    async def run(self, targets: list[Target], session: object = None) -> AsyncIterator[Finding]:
        log.info("composition.scan.start", targets=[t.uri for t in targets])

        servers: Servers = []
        for target in targets:
            try:
                inv = await inventory(target, self.credentials)
            except MCPClientError as e:
                log.warning("composition.enumerate.error", target=target.uri, error=str(e))
                yield Finding(
                    module="composition",
                    check="composition/enumerate-error",
                    target=target.uri,
                    severity=Severity.INFO,
                    title=f"Failed to enumerate {target.uri}",
                    description=(
                        f"Could not enumerate {target.uri} ({e}); it is excluded from the "
                        f"cross-server analysis. The composition result reflects only the "
                        f"servers that enumerated successfully."
                    ),
                    remediation="Verify the target is reachable and speaks MCP, then re-run.",
                    evidence=Evidence(extra={"target": target.uri, "error": str(e)}),
                    tags=["mcp", "composition", "enumerate-error"],
                )
                continue
            servers.append((target.uri, inv))

        log.info("composition.scan.enumerated", servers=len(servers))
        for finding in run_composition_checks(servers):
            yield finding

        log.info("composition.scan.done", servers=len(servers))
