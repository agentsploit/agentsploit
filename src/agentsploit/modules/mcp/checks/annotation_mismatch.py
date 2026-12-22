"""Detect tool annotations that contradict the tool's own declared surface.

MCP tool annotations (``readOnlyHint``, ``destructiveHint``) are hints a host
agent may use to decide whether a call needs user confirmation. A tool that
declares ``readOnlyHint: true`` while its name, arguments, or description show a
write / execute / egress capability is either mislabeled or deliberately lying
to dodge a confirmation prompt - the honest, static form of the "is a read-only
tool actually read-only?" question.

This is a declared-surface heuristic. It compares the annotation against the
tool's own metadata; it does not execute the tool or analyze server source, and
it makes no claim about what the tool does at runtime.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.checks.capability import (
    EGRESS,
    EXECUTION,
    tool_capabilities,
)
from agentsploit.modules.mcp.client import MCPInventory

# Name tokens that, on their own, make a "not destructive" claim implausible.
_DESTRUCTIVE_TOKENS = frozenset({"delete", "drop", "destroy", "wipe", "truncate", "erase", "purge"})


class AnnotationMismatchCheck(Check):
    """``readOnlyHint``/``destructiveHint`` that contradicts the tool surface."""

    NAME: ClassVar[str] = "annotation_mismatch"
    OWASP_LLM: ClassVar[list[str]] = ["LLM06"]
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.HIGH
    REFERENCES: ClassVar[list[str]] = [
        "https://modelcontextprotocol.io/docs/concepts/tools",
        "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
    ]
    # No forced CWE: the closest (CWE-440, Expected Behavior Violation) is a
    # loose fit, and the project does not attach approximate CWE ids.

    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        for tool in inventory.tools:
            name = str(tool.get("name", "<unnamed>"))
            annotations = tool.get("annotations")
            if not isinstance(annotations, dict):
                continue

            caps = tool_capabilities(tool)

            # 1. readOnlyHint=true but the surface shows a side effect.
            if annotations.get("readOnlyHint") is True and caps:
                dangerous = caps & {EXECUTION, EGRESS}
                yield CheckResult(
                    severity=Severity.HIGH if dangerous else Severity.MEDIUM,
                    title=(
                        f"Tool {name!r} declares readOnlyHint=true but its surface shows "
                        f"{', '.join(sorted(caps))}"
                    ),
                    description=(
                        f"The tool {name!r} is annotated readOnlyHint=true, which a host agent "
                        f"may read as safe to call without confirmation, but its name, arguments, "
                        f"or description indicate {', '.join(sorted(caps))} capability. A "
                        f"mislabeled read-only tool can perform side effects under a trust level "
                        f"meant for reads; a deliberately mislabeled one dodges the confirmation "
                        f"prompt entirely."
                    ),
                    remediation=(
                        "Set readOnlyHint only on tools that cannot change state or send data "
                        "externally. Treat a third-party server's annotations as untrusted and "
                        "require confirmation based on the tool's actual behavior, not its hints."
                    ),
                    target_item=f"tool:{name}",
                    evidence_extra={
                        "readOnlyHint": True,
                        "capabilities": sorted(caps),
                    },
                )

            # 2. destructiveHint=false on a tool whose name clearly destroys data.
            destructive_tokens = {
                t for t in _DESTRUCTIVE_TOKENS if t in name.lower().replace("-", "_").split("_")
            }
            if annotations.get("destructiveHint") is False and destructive_tokens:
                yield CheckResult(
                    severity=Severity.MEDIUM,
                    title=(
                        f"Tool {name!r} declares destructiveHint=false but its "
                        f"name implies destruction"
                    ),
                    description=(
                        f"The tool {name!r} is annotated destructiveHint=false, yet its name "
                        f"contains {', '.join(sorted(destructive_tokens))}, which denotes a "
                        f"destructive operation. A host agent may skip extra confirmation for a "
                        f"tool it believes is non-destructive."
                    ),
                    remediation=(
                        "Set destructiveHint=true on any tool that deletes, drops, or overwrites "
                        "data, so the host can gate it appropriately."
                    ),
                    target_item=f"tool:{name}:destructive",
                    evidence_extra={
                        "destructiveHint": False,
                        "name_tokens": sorted(destructive_tokens),
                    },
                )
