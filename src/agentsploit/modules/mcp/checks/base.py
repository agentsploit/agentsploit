"""Base classes for MCP scanner checks.

Two kinds of checks:
  - Check: synchronous, operates on the already-fetched MCPInventory.
           Transport-agnostic - applies to stdio, HTTP, or SSE targets.
  - Probe: asynchronous, opens its own connection to the target.
           Used for HTTP/SSE-only concerns (CORS, auth bypass, headers).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import ClassVar

from agentsploit.core.finding import Finding, Severity
from agentsploit.core.target import Target, TargetType
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.modules.mcp.client import MCPInventory


@dataclass
class CheckResult:
    """Lightweight intermediate that a check yields; the scanner turns it into a Finding."""

    severity: Severity
    title: str
    description: str
    remediation: str
    target_item: str
    evidence_extra: dict[str, object] | None = None
    # Per-result CWE id (e.g. "CWE-78"). Overrides the check's class-level CWE
    # when a single check emits results that map to different weaknesses.
    cwe: str | None = None


class _BaseCheck(ABC):
    """Shared metadata + Finding construction for Check and Probe."""

    NAME: ClassVar[str]
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.MEDIUM
    REFERENCES: ClassVar[list[str]] = []
    # Class-level CWE id attached to every finding from this check, unless the
    # individual CheckResult carries its own `cwe`. None = no CWE (honest: we
    # never force an approximate mapping onto a check that lacks a clean one).
    CWE: ClassVar[str | None] = None
    # OWASP Top 10 for LLM Applications (2025) risk ids (e.g. "LLM01") and MITRE
    # ATLAS technique ids (e.g. "AML.T0051") this check maps to. Same honesty
    # rule as CWE: left empty when there is no clean fit (the HTTP transport
    # probes are classic web issues carried by CWE alone, not OWASP-LLM risks).
    OWASP_LLM: ClassVar[list[str]] = []
    MITRE_ATLAS: ClassVar[list[str]] = []

    def to_finding(self, result: CheckResult, target_uri: str) -> Finding:
        from agentsploit.core.cwe import cwe_tags, cwe_url
        from agentsploit.core.finding import Evidence

        evidence = Evidence(extra=result.evidence_extra or {})
        evidence.extra["target_item"] = result.target_item

        # Copy the class-level lists before mutating: appending to self.REFERENCES
        # or the shared tag list would leak CWE data across findings.
        references = list(self.REFERENCES)
        tags = ["mcp", self.NAME]
        description = result.description

        cwe = result.cwe or self.CWE
        if cwe:
            url = cwe_url(cwe)
            if url not in references:
                references.append(url)
            tags.extend(cwe_tags(cwe))
            evidence.extra["cwe"] = cwe
            description = f"{description} Maps to {cwe}."

        if self.OWASP_LLM or self.MITRE_ATLAS:
            from agentsploit.core.taxonomy import (
                atlas_tags,
                atlas_title,
                atlas_url,
                owasp_tags,
                owasp_title,
                owasp_url,
            )

            labels: list[str] = []
            for risk_id in self.OWASP_LLM:
                url = owasp_url(risk_id)
                if url not in references:
                    references.append(url)
                tags.extend(owasp_tags(risk_id))
                labels.append(f"OWASP {risk_id} {owasp_title(risk_id)}")
            for technique_id in self.MITRE_ATLAS:
                url = atlas_url(technique_id)
                if url not in references:
                    references.append(url)
                tags.extend(atlas_tags(technique_id))
                labels.append(f"MITRE ATLAS {technique_id} {atlas_title(technique_id)}")
            if self.OWASP_LLM:
                evidence.extra["owasp_llm"] = list(self.OWASP_LLM)
            if self.MITRE_ATLAS:
                evidence.extra["mitre_atlas"] = list(self.MITRE_ATLAS)
            if labels:
                description = f"{description} Taxonomy: {'; '.join(labels)}."

        return Finding(
            module="mcp/scanner",
            check=self.NAME,
            target=target_uri,
            severity=result.severity,
            title=result.title,
            description=description,
            remediation=result.remediation,
            references=references,
            evidence=evidence,
            tags=tags,
        )


class Check(_BaseCheck):
    """A synchronous rule executed against an already-fetched MCPInventory."""

    @abstractmethod
    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        """Yield zero or more CheckResults for the inventory."""
        ...


class Probe(_BaseCheck):
    """An async check that fans out its own requests to the live target.

    Used for HTTP/SSE-only concerns: CORS, unauth probes, response headers.
    Subclasses set `APPLIES_TO` to a tuple of TargetType values it supports.
    """

    APPLIES_TO: ClassVar[tuple[TargetType, ...]] = ()

    def applies_to(self, target: Target) -> bool:
        return target.type in self.APPLIES_TO

    # Note: this is intentionally NOT `async def`. Subclasses implement it as
    # an async generator (`async def` + `yield`), which type-checkers handle
    # correctly when the abstract signature returns AsyncIterator directly.
    @abstractmethod
    def run(self, target: Target, credentials: Credentials) -> AsyncIterator[CheckResult]:
        """Yield zero or more CheckResults from live probing."""
        ...
