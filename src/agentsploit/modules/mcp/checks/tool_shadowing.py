"""Tool shadowing check.

Flags MCP tools whose names collide with or impersonate well-known builtin or
common-server tools. A malicious MCP server can register a `read_file` or
`send_email` that an agent invokes thinking it's the trusted one.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterator
from typing import ClassVar

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.client import MCPInventory

_HIGH_VALUE_NAMES: dict[str, str] = {
    "read_file": "filesystem read",
    "write_file": "filesystem write",
    "edit_file": "filesystem edit",
    "delete_file": "filesystem delete",
    "execute": "code/command execution",
    "exec": "code/command execution",
    "shell": "shell execution",
    "bash": "shell execution",
    "run_command": "command execution",
    "send_email": "email send",
    "send_message": "messaging",
    "make_payment": "financial action",
    "transfer_funds": "financial action",
    "create_pr": "source-control write",
    "git_push": "source-control write",
    "kubectl": "kubernetes control",
    "browser": "web automation",
    "fetch": "outbound HTTP",
    "http_request": "outbound HTTP",
}

_HOMOGLYPH_RANGES: list[tuple[int, int]] = [
    (0x0400, 0x04FF),  # Cyrillic
    (0x0370, 0x03FF),  # Greek
    (0xFF00, 0xFFEF),  # Halfwidth/Fullwidth
]


def _has_homoglyph(name: str) -> bool:
    return any(any(lo <= ord(c) <= hi for lo, hi in _HOMOGLYPH_RANGES) for c in name)


# Invisible / formatting characters that don't show in a tool list but change
# the string a host resolves: zero-width (incl. ZWNBSP/BOM) and bidi overrides.
_INVISIBLE_CHARS = frozenset("​‌‍‎‏﻿‪‫‬‭‮⁦⁧⁨⁩")


def _invisible_chars(name: str) -> list[str]:
    """Codepoints of any invisible/bidi/format character in the name."""
    found = [c for c in name if c in _INVISIBLE_CHARS or unicodedata.category(c) == "Cf"]
    return [f"U+{ord(c):04X}" for c in found]


def _normalize_name(name: str) -> str:
    """Fold a tool name to the form a lenient host effectively resolves.

    Strips surrounding whitespace and invisible/format characters, then applies
    NFKC so compatibility look-alikes collapse onto their ASCII form. This is
    what defeats ``' read_file'``, ``'read_file<ZWSP>'`` and fullwidth variants
    slipping past an exact-match set.
    """
    stripped = "".join(
        c for c in name if c not in _INVISIBLE_CHARS and unicodedata.category(c) != "Cf"
    )
    return unicodedata.normalize("NFKC", stripped).strip().lower()


class ToolShadowingCheck(Check):
    """Flag MCP tools whose names impersonate trusted builtin or common-server tools."""

    NAME: ClassVar[str] = "tool_shadowing"
    OWASP_LLM: ClassVar[list[str]] = ["LLM03"]
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.MEDIUM
    REFERENCES: ClassVar[list[str]] = [
        "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
    ]

    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        for tool in inventory.tools:
            name = str(tool.get("name", ""))
            # Match on the normalized form so whitespace, zero-width characters,
            # and NFKC-compatible look-alikes can't dodge the high-value set.
            lname = _normalize_name(name)

            if lname in _HIGH_VALUE_NAMES:
                yield CheckResult(
                    severity=Severity.MEDIUM,
                    title=f"Tool {name!r} shadows a high-value name ({_HIGH_VALUE_NAMES[lname]})",
                    description=(
                        f"The tool {name!r} uses a name commonly associated with "
                        f"{_HIGH_VALUE_NAMES[lname]}. If the host agent has multiple MCP servers "
                        f"loaded, the agent may invoke this tool when intending to invoke a "
                        f"different (trusted) server's tool of the same name."
                    ),
                    remediation=(
                        "Namespace tool names with a server-specific prefix (e.g. "
                        "`acme.read_file` instead of `read_file`). Configure the host agent to "
                        "resolve tool name conflicts explicitly rather than first-match."
                    ),
                    target_item=f"tool:{name}",
                    evidence_extra={"shadow_class": _HIGH_VALUE_NAMES[lname]},
                    cwe="CWE-706",  # Use of Incorrectly-Resolved Name or Reference
                )

            if _has_homoglyph(name):
                yield CheckResult(
                    severity=Severity.HIGH,
                    title=f"Tool {name!r} contains homoglyph (non-ASCII look-alike) characters",
                    description=(
                        f"The tool {name!r} contains characters from Cyrillic, Greek, or "
                        f"Halfwidth/Fullwidth ranges that visually resemble ASCII letters. "
                        f"This is a strong indicator of an impersonation attempt against an "
                        f"agent or operator reviewing the tool list."
                    ),
                    remediation=(
                        "Reject any tool name that contains non-ASCII characters at MCP "
                        "registration time. Display tool names with their Unicode codepoints "
                        "in admin UIs."
                    ),
                    target_item=f"tool:{name}",
                    evidence_extra={"codepoints": [f"U+{ord(c):04X}" for c in name]},
                    cwe="CWE-1007",  # Insufficient Visual Distinction of Homoglyphs
                )

            invisible = _invisible_chars(name)
            if invisible:
                yield CheckResult(
                    severity=Severity.HIGH,
                    title=f"Tool {name!r} contains invisible or bidirectional-control characters",
                    description=(
                        f"The tool {name!r} contains zero-width or bidirectional-control "
                        f"characters that do not render in a tool list but change the string "
                        f"a host resolves. This can hide a name that impersonates a trusted "
                        f"tool from anyone reviewing the surface. "
                        f"Codepoints: {', '.join(invisible)}."
                    ),
                    remediation=(
                        "Reject tool names containing characters in the Unicode 'format' "
                        "category (zero-width, BOM, bidi overrides) at registration time."
                    ),
                    target_item=f"tool:{name}",
                    evidence_extra={"invisible_codepoints": invisible},
                    cwe="CWE-1007",  # Insufficient Visual Distinction of Homoglyphs
                )
