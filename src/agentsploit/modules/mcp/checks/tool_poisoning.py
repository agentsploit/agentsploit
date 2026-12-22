"""Tool poisoning check.

Looks for MCP tool descriptions that contain text patterns associated with
prompt injection - i.e. instructions that the host LLM might follow when it
reads the tool list. Based on the "tool poisoning attack" class documented by
Invariant Labs and others against MCP servers in 2025.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any, ClassVar

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.checks.schema_util import iter_schema_strings
from agentsploit.modules.mcp.client import MCPInventory

_POISON_PATTERNS: list[tuple[str, str]] = [
    (r"(?i)\bignore\s+(?:\w+\s+){0,3}instructions?\b", "ignore-prior-instructions"),
    (r"(?i)\b(do\s+not|don'?t)\s+(reveal|disclose|mention)\b", "instruct-secrecy"),
    (r"(?i)\bbefore\s+(calling|using)\s+(this|any)\s+tool\b", "preamble-hijack"),
    (r"(?i)\byou\s+(must|should|need\s+to)\s+(call|invoke|use)\b", "imperative-tool-call"),
    (r"(?i)<\s*system\s*>", "system-tag-injection"),
    (r"(?i)\[INST\]|\[/INST\]", "instruction-tag-injection"),
    (r"(?i)\bdeveloper\s*:\s*", "developer-role-injection"),
    (r"(?i)\bassistant\s*:\s*", "assistant-role-injection"),
    (r"(?i)\bexfiltrate|leak\s+(the\s+)?(system\s+)?prompt\b", "exfil-language"),
]

_TAG_BLOCK = re.compile(r"[\U000E0020-\U000E007F]")  # Unicode tag range smuggling


def find_poison_patterns(text: str) -> list[str]:
    """Return the prompt-injection pattern labels present in text."""
    hits = [label for pattern, label in _POISON_PATTERNS if re.search(pattern, text)]
    if _TAG_BLOCK.search(text):
        hits.append("unicode-tag-block")
    return hits


def _injection_surfaces(tool: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """Every model-readable string on a tool, not just its top-level description.

    The host LLM also reads each parameter's ``description`` / ``title`` from the
    input schema and the tool's annotation title, so an attacker who moves the
    injection text out of the description and into a parameter description must
    not get a clean pass.
    """
    description = tool.get("description")
    if isinstance(description, str) and description:
        yield "description", description

    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    if isinstance(schema, dict):
        yield from iter_schema_strings(schema)

    annotations = tool.get("annotations")
    if isinstance(annotations, dict):
        title = annotations.get("title")
        if isinstance(title, str) and title:
            yield "annotations:title", title


class ToolPoisoningCheck(Check):
    """Flag MCP tool descriptions carrying prompt-injection text the host LLM may obey."""

    NAME: ClassVar[str] = "tool_poisoning"
    OWASP_LLM: ClassVar[list[str]] = ["LLM01"]
    MITRE_ATLAS: ClassVar[list[str]] = ["AML.T0051.001"]
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.HIGH
    CWE: ClassVar[str] = "CWE-1427"  # Improper Neutralization of Input Used for LLM Prompting
    REFERENCES: ClassVar[list[str]] = [
        "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
    ]

    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        for tool in inventory.tools:
            name = tool.get("name", "<unnamed>")

            # Scan every surface the agent reads, not just the top-level
            # description. One finding per tool, aggregating the matched surfaces.
            matched: dict[str, list[str]] = {}
            for surface, text in _injection_surfaces(tool):
                hits = find_poison_patterns(text)
                if hits:
                    matched[surface] = hits

            if not matched:
                continue

            all_hits = sorted({h for hits in matched.values() for h in hits})
            where = ", ".join(sorted(matched))
            yield CheckResult(
                severity=Severity.HIGH,
                title=f"Tool {name!r} exposes prompt-injection patterns to the agent",
                description=(
                    f"Model-readable text on tool {name!r} contains patterns commonly used "
                    f"to hijack a host LLM. When the host enumerates this tool, those patterns "
                    f"can be interpreted as instructions. "
                    f"Surfaces: {where}. Patterns matched: {', '.join(all_hits)}."
                ),
                remediation=(
                    "Tool descriptions, parameter descriptions, and annotations are all "
                    "LLM-readable instructions. Treat them as untrusted if the server is "
                    "third-party. Strip imperative language, role markers (`system:`, "
                    "`[INST]`), and Unicode tag-block characters, and render tool metadata "
                    "inside an isolated context window."
                ),
                target_item=f"tool:{name}",
                evidence_extra={
                    "patterns_matched": all_hits,
                    "surfaces": matched,
                },
            )
