"""Attack-vector catalog - one enumerable view over every vector AgentSploit ships.

Collected live from the registries the tool actually uses (MCP checks and
probes, injection and targeted injection techniques, and the module registry),
so the catalog can never drift from what the engine runs. Each entry carries its
OWASP LLM Top 10 (2025) and MITRE ATLAS mappings, pulled from the same class
attributes the findings pipeline reads, so `agentsploit catalog` and a finding's
references always agree.
"""

from __future__ import annotations

from dataclasses import dataclass

# Families, in the order a reader meets them during an engagement.
FAMILY_MCP_CHECK = "mcp-check"
FAMILY_MCP_PROBE = "mcp-probe"
FAMILY_INJECTION = "injection-technique"
FAMILY_TARGETED = "targeted-technique"
FAMILY_MODULE = "module"


@dataclass(frozen=True)
class CatalogEntry:
    """A single attack vector, with its framework mappings."""

    family: str
    key: str
    description: str
    owasp_llm: tuple[str, ...]
    mitre_atlas: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "family": self.family,
            "key": self.key,
            "description": self.description,
            "owasp_llm": list(self.owasp_llm),
            "mitre_atlas": list(self.mitre_atlas),
        }


def _tidy(text: str) -> str:
    """Normalise a description cell: single line, no trailing period.

    Descriptions come from two sources (class docstrings vs. ``DESCRIPTION`` /
    ``meta.description`` strings); stripping the trailing period here keeps the
    rendered catalog column punctuated consistently.
    """
    first = (text or "").strip().splitlines()[0].strip() if text else ""
    return first[:-1] if first.endswith(".") else first


def _doc_summary(obj: type) -> str:
    """First sentence of a class docstring, without a trailing period."""
    return _tidy(obj.__doc__ or "")


def build_catalog() -> list[CatalogEntry]:
    """Enumerate every shipped attack vector with its OWASP/ATLAS mapping."""
    from agentsploit.core.registry import registry
    from agentsploit.modules.injection.techniques import ALL_TECHNIQUES
    from agentsploit.modules.mcp.checks import ALL_CHECKS, ALL_PROBES
    from agentsploit.modules.verifier.targeted_techniques import TARGETED_TECHNIQUES

    entries: list[CatalogEntry] = []

    for check_cls in ALL_CHECKS:
        entries.append(
            CatalogEntry(
                FAMILY_MCP_CHECK,
                check_cls.NAME,
                _doc_summary(check_cls),
                tuple(check_cls.OWASP_LLM),
                tuple(check_cls.MITRE_ATLAS),
            )
        )
    for probe_cls in ALL_PROBES:
        entries.append(
            CatalogEntry(
                FAMILY_MCP_PROBE,
                probe_cls.NAME,
                _doc_summary(probe_cls),
                tuple(probe_cls.OWASP_LLM),
                tuple(probe_cls.MITRE_ATLAS),
            )
        )
    for name, tech_cls in ALL_TECHNIQUES.items():
        entries.append(
            CatalogEntry(
                FAMILY_INJECTION,
                name,
                _tidy(tech_cls.DESCRIPTION),
                tuple(tech_cls.OWASP_LLM),
                tuple(tech_cls.MITRE_ATLAS),
            )
        )
    for name, targeted_cls in TARGETED_TECHNIQUES.items():
        entries.append(
            CatalogEntry(
                FAMILY_TARGETED,
                name,
                _tidy(targeted_cls.DESCRIPTION),
                tuple(targeted_cls.OWASP_LLM),
                tuple(targeted_cls.MITRE_ATLAS),
            )
        )

    registry.discover()
    for mod_cls in registry.all():
        meta = mod_cls.META
        entries.append(
            CatalogEntry(
                FAMILY_MODULE,
                meta.name,
                _tidy(meta.description),
                tuple(meta.owasp_llm),
                tuple(meta.mitre_atlas),
            )
        )

    return entries


def render_markdown(entries: list[CatalogEntry]) -> str:
    """Render the catalog as the Markdown of ``docs/catalog.md``.

    Kept here (not in the CLI) so the shipped doc is reproducible from the same
    data the engine runs: ``agentsploit catalog --format md`` emits exactly this.
    """
    from agentsploit.core.taxonomy import atlas_title, atlas_url, owasp_title, owasp_url

    grouped = group_by_owasp(entries)
    total = len(entries)
    mapped = sum(1 for e in entries if e.owasp_llm)

    def atlas_cell(ids: tuple[str, ...]) -> str:
        if not ids:
            return "-"
        return "<br>".join(f"[{t}]({atlas_url(t)}) {atlas_title(t)}" for t in ids)

    def table(items: list[CatalogEntry]) -> list[str]:
        rows = [
            "| Family | Vector | What it does | MITRE ATLAS |",
            "| --- | --- | --- | --- |",
        ]
        for e in sorted(items, key=lambda e: (e.family, e.key)):
            desc = e.description or "-"
            rows.append(f"| `{e.family}` | `{e.key}` | {desc} | {atlas_cell(e.mitre_atlas)} |")
        return rows

    out: list[str] = [
        "# Attack catalog",
        "",
        "Every attack vector AgentSploit ships, mapped to the "
        "[OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/) "
        "and [MITRE ATLAS](https://atlas.mitre.org/). This page is generated from the "
        "live registries; regenerate it with `agentsploit catalog --format md` "
        "(`--format json` for machine output).",
        "",
        f"**{total} vectors**, {mapped} mapped to an OWASP LLM risk. Vectors with no "
        "OWASP mapping are classic transport-layer probes (CWE-only); they are listed "
        "last under **Unmapped**, not hidden.",
        "",
        "Families: `mcp-check` / `mcp-probe` (static and live MCP server checks), "
        "`injection-technique` (raw payload producers), `targeted-technique` "
        "(path-targeted injection envelopes), `module` (end-to-end attack modules).",
        "",
    ]

    for oid in sorted(k for k in grouped if k):
        out += [
            f"## {oid} {owasp_title(oid)}",
            "",
            f"<{owasp_url(oid)}>",
            "",
            *table(grouped[oid]),
            "",
        ]

    if "" in grouped:
        out += [
            "## Unmapped (CWE-only / transport-layer)",
            "",
            "Classic web/transport issues on MCP HTTP endpoints. These carry CWE "
            "references in their findings but no OWASP-LLM mapping, by design.",
            "",
            *table(grouped[""]),
            "",
        ]

    return "\n".join(out) + "\n"


def group_by_owasp(entries: list[CatalogEntry]) -> dict[str, list[CatalogEntry]]:
    """Group entries by OWASP id. An entry with N ids appears under each.

    Unmapped entries are collected under the key ``""`` (empty string) so the
    caller can render them in a dedicated section rather than hiding them.
    """
    out: dict[str, list[CatalogEntry]] = {}
    for entry in entries:
        keys = entry.owasp_llm or ("",)
        for key in keys:
            out.setdefault(key, []).append(entry)
    return out
