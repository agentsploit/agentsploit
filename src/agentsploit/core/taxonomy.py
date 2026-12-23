"""Centralised OWASP-LLM and MITRE ATLAS reference helpers.

A single place that turns a taxonomy id - an OWASP risk like ``"LLM01"`` or a
MITRE ATLAS technique like ``"AML.T0051"`` - into its canonical title, URL, and
the tags consumers expect, so every module attaches framework references the
same way. Mirrors :mod:`agentsploit.core.cwe`.

Why a hand-maintained table rather than deriving URLs by pattern: the OWASP 2025
slugs are irregular (LLM01 has no year in its slug; LLM02-LLM10 embed ``2025``
with no separator), so the URLs are pinned verbatim from the published source
(https://genai.owasp.org/llm-top-10/, 2025 edition). Only ids actually emitted
by a vector are listed, so an unknown id surfaces as a bug rather than being
silently "named".

The MITRE ATLAS technique pages are a client-rendered single-page app; a plain
HTTP fetch of a deep link returns a 404 shell, but the canonical URLs below are
the real, browser-resolvable technique pages (confirmed against ATLAS v2026.11).
"""

from __future__ import annotations

# --------------------------------------------------------------------- OWASP

# OWASP Top 10 for LLM Applications, 2025 edition: id -> official title.
OWASP_LLM_NAMES: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Canonical per-risk URLs (2025 edition). Pinned verbatim: the slugs are
# irregular and must not be derived by pattern (LLM01 omits the year).
_OWASP_LLM_URLS: dict[str, str] = {
    "LLM01": "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
    "LLM02": "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/",
    "LLM03": "https://genai.owasp.org/llmrisk/llm032025-supply-chain/",
    "LLM04": "https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/",
    "LLM05": "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/",
    "LLM06": "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
    "LLM07": "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/",
    "LLM08": "https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/",
    "LLM09": "https://genai.owasp.org/llmrisk/llm092025-misinformation/",
    "LLM10": "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/",
}


def owasp_title(risk_id: str) -> str:
    """Official 2025 title for an OWASP LLM risk id (e.g. ``"LLM01"``).

    Raises ``ValueError`` on an unknown id so a typo fails loudly instead of
    producing a broken reference.
    """
    try:
        return OWASP_LLM_NAMES[risk_id]
    except KeyError:
        raise ValueError(f"unknown OWASP LLM risk id: {risk_id!r}") from None


def owasp_url(risk_id: str) -> str:
    """Canonical genai.owasp.org URL for an OWASP LLM risk id."""
    try:
        return _OWASP_LLM_URLS[risk_id]
    except KeyError:
        raise ValueError(f"unknown OWASP LLM risk id: {risk_id!r}") from None


def owasp_tags(risk_id: str) -> list[str]:
    """Tags consumers expect for an OWASP LLM risk.

    A lowercased id tag (``owasp-llm01``) plus a grouping tag
    (``external/owasp-llm-top-10/llm01``) so reporters can cluster findings by
    risk. Validates the id first.
    """
    owasp_title(risk_id)  # validate
    lower = risk_id.lower()
    return [f"owasp-{lower}", f"external/owasp-llm-top-10/{lower}"]


# --------------------------------------------------------------------- ATLAS

_ATLAS_URL = "https://atlas.mitre.org/techniques/{tid}"

# MITRE ATLAS techniques referenced by AgentSploit vectors: id -> title.
# Sub-techniques use the dotted form (parent ``AML.T0051`` -> ``AML.T0051.000``);
# the title carries the parent name so a bare id reads clearly.
MITRE_ATLAS_NAMES: dict[str, str] = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0051.002": "LLM Prompt Injection: Triggered",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0069": "Discover LLM System Information",
    "AML.T0070": "RAG Poisoning",
    "AML.T0084": "Discover AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
}


def atlas_title(technique_id: str) -> str:
    """Official title for a MITRE ATLAS technique id (e.g. ``"AML.T0051"``)."""
    try:
        return MITRE_ATLAS_NAMES[technique_id]
    except KeyError:
        raise ValueError(f"unknown MITRE ATLAS technique id: {technique_id!r}") from None


def atlas_url(technique_id: str) -> str:
    """Canonical atlas.mitre.org URL for a MITRE ATLAS technique id."""
    atlas_title(technique_id)  # validate
    return _ATLAS_URL.format(tid=technique_id)


def atlas_tags(technique_id: str) -> list[str]:
    """Tags consumers expect for a MITRE ATLAS technique.

    A lowercased id tag (``aml.t0051``) plus a grouping tag
    (``external/mitre-atlas/aml.t0051``). Validates the id first.
    """
    atlas_title(technique_id)  # validate
    lower = technique_id.lower()
    return [lower, f"external/mitre-atlas/{lower}"]


# ----------------------------------------------------------------- combined


def taxonomy_references(
    owasp_ids: list[str] | None = None, atlas_ids: list[str] | None = None
) -> list[str]:
    """Canonical URLs for the given OWASP + ATLAS ids, in that order.

    Each id is validated by the per-id helper, so an unknown id raises.
    """
    refs = [owasp_url(i) for i in owasp_ids or []]
    refs += [atlas_url(i) for i in atlas_ids or []]
    return refs


def taxonomy_tags(
    owasp_ids: list[str] | None = None, atlas_ids: list[str] | None = None
) -> list[str]:
    """Flattened tag list for the given OWASP + ATLAS ids, in that order."""
    tags: list[str] = []
    for i in owasp_ids or []:
        tags += owasp_tags(i)
    for i in atlas_ids or []:
        tags += atlas_tags(i)
    return tags
