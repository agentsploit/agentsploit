"""Module base class - every attack capability inherits from this."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from enum import StrEnum
from typing import TYPE_CHECKING, ClassVar

from pydantic import BaseModel, Field

from agentsploit.core.target import TargetType

if TYPE_CHECKING:
    from agentsploit.core.finding import Finding
    from agentsploit.core.session import Session
    from agentsploit.core.target import Target


class Category(StrEnum):
    """Module categories - mirrors Metasploit's aux/exploit/payload split."""

    SCANNER = "scanner"
    PAYLOAD = "payload"
    EXPLOIT = "exploit"
    RECON = "recon"


class ModuleMeta(BaseModel):
    """Metadata block shown in `list-modules` and embedded in findings."""

    name: str
    category: Category
    description: str
    author: str = "AgentSploit Contributors"
    references: list[str] = Field(default_factory=list)
    supported_targets: list[TargetType] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    owasp_llm: list[str] = Field(default_factory=list)
    """OWASP LLM Top 10 (2025) ids this module exercises, e.g. ["LLM01"]."""
    mitre_atlas: list[str] = Field(default_factory=list)
    """MITRE ATLAS technique ids this module exercises, e.g. ["AML.T0051"]."""

    def expanded_references(self) -> list[str]:
        """References plus the canonical OWASP/ATLAS URLs for this module's taxonomy.

        Explicit ``references`` come first; taxonomy URLs are appended without
        duplication so a module that already lists a framework URL by hand does
        not get it twice.
        """
        from agentsploit.core.taxonomy import taxonomy_references

        out = list(self.references)
        for url in taxonomy_references(self.owasp_llm, self.mitre_atlas):
            if url not in out:
                out.append(url)
        return out

    def taxonomy_tags(self) -> list[str]:
        """OWASP + ATLAS tags for this module's taxonomy (empty if unmapped)."""
        from agentsploit.core.taxonomy import taxonomy_tags

        return taxonomy_tags(self.owasp_llm, self.mitre_atlas)


class Module(ABC):
    """Abstract base for all AgentSploit modules.

    Subclasses must:
      1. Set `META` as a class attribute
      2. Implement `run()` as an async generator that yields findings

    The framework guarantees that `run()` is only called for targets that
    have already passed the engagement's Authorization.check().
    """

    META: ClassVar[ModuleMeta]

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if not hasattr(cls, "META") or not isinstance(cls.META, ModuleMeta):
            return  # abstract intermediate class
        from agentsploit.core.registry import registry

        registry.register(cls)

    @abstractmethod
    def run(self, target: Target, session: Session) -> AsyncIterator[Finding]:
        """Execute the module against a target, yielding findings as they're discovered."""
        ...

    def supports(self, target: Target) -> bool:
        """Whether this module can operate on the given target type."""
        return not self.META.supported_targets or target.type in self.META.supported_targets
