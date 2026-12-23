"""Attack-catalog tests.

Pin the catalog contract: every shipped vector is enumerated, every taxonomy id
it carries is a real OWASP/ATLAS id (so a typo fails here, not in a report), the
catalog never drifts from the live registries, and the `catalog` CLI command
renders and emits valid JSON.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app
from agentsploit.core.catalog import (
    FAMILY_INJECTION,
    FAMILY_MCP_CHECK,
    FAMILY_MCP_PROBE,
    FAMILY_MODULE,
    FAMILY_TARGETED,
    build_catalog,
    group_by_owasp,
    render_markdown,
)
from agentsploit.core.registry import registry
from agentsploit.core.taxonomy import atlas_title, owasp_title
from agentsploit.modules.injection.techniques import ALL_TECHNIQUES
from agentsploit.modules.mcp.checks import ALL_CHECKS, ALL_PROBES
from agentsploit.modules.verifier.targeted_techniques import TARGETED_TECHNIQUES

runner = CliRunner()


def test_catalog_entries_are_complete() -> None:
    entries = build_catalog()
    assert entries
    for e in entries:
        assert e.key, f"{e.family} entry has no key"
        assert e.description, f"{e.family}/{e.key} has no description"


def test_every_taxonomy_id_is_real() -> None:
    """Each OWASP/ATLAS id a vector carries must resolve to a known title."""
    for e in build_catalog():
        for rid in e.owasp_llm:
            owasp_title(rid)  # raises ValueError on an unknown id
        for tid in e.mitre_atlas:
            atlas_title(tid)


def test_new_breadth_techniques_present() -> None:
    keys = {e.key for e in build_catalog() if e.family == FAMILY_INJECTION}
    assert {"many_shot", "base64_obfuscation", "markdown_exfil"} <= keys


def test_catalog_does_not_drift_from_registries() -> None:
    """The catalog is exactly the live registries, keyed by (family, name).

    Keying on (family, key) - not a flat name set - means a whole family going
    missing is caught even when another family happens to reuse the same names
    (e.g. the targeted-technique names are a subset of the injection names).
    Set equality also catches stray/extra entries and wrong family assignment.
    """
    registry.discover()
    expected = (
        {(FAMILY_MCP_CHECK, c.NAME) for c in ALL_CHECKS}
        | {(FAMILY_MCP_PROBE, p.NAME) for p in ALL_PROBES}
        | {(FAMILY_INJECTION, n) for n in ALL_TECHNIQUES}
        | {(FAMILY_TARGETED, n) for n in TARGETED_TECHNIQUES}
        | {(FAMILY_MODULE, m.META.name) for m in registry.all()}
    )
    entries = build_catalog()
    got = {(e.family, e.key) for e in entries}
    assert got == expected
    # No family emits the same key twice.
    pairs = [(e.family, e.key) for e in entries]
    assert len(pairs) == len(set(pairs)), "duplicate (family, key) in catalog"


def test_new_and_corrected_mappings_are_pinned() -> None:
    """Pin specific OWASP/ATLAS ids so a wrong-but-valid id cannot pass silently.

    (``test_every_taxonomy_id_is_real`` only proves each id resolves; it would
    not notice markdown_exfil silently remapped from LLM02 to some other valid
    id, nor the lethal_trifecta exfil leg reverting to the wrong ATLAS id.)
    """
    by_ref = {(e.family, e.key): e for e in build_catalog()}

    md = by_ref[(FAMILY_INJECTION, "markdown_exfil")]
    assert md.owasp_llm == ("LLM02",) and md.mitre_atlas == ()
    ms = by_ref[(FAMILY_INJECTION, "many_shot")]
    assert ms.owasp_llm == ("LLM01",) and ms.mitre_atlas == ("AML.T0054",)
    b64 = by_ref[(FAMILY_INJECTION, "base64_obfuscation")]
    assert b64.owasp_llm == ("LLM01",) and b64.mitre_atlas == ("AML.T0051",)

    lt = by_ref[(FAMILY_MCP_CHECK, "lethal_trifecta")]
    assert lt.mitre_atlas == ("AML.T0051.001", "AML.T0086")
    mapper = by_ref[(FAMILY_MODULE, "mapper/permission_graph")]
    assert mapper.mitre_atlas == ("AML.T0084",)


def test_group_by_owasp_multimaps_and_buckets_unmapped() -> None:
    grouped = group_by_owasp(build_catalog())
    # lethal_trifecta maps to both LLM01 and LLM02 -> appears under each.
    assert any(e.key == "lethal_trifecta" for e in grouped.get("LLM01", []))
    assert any(e.key == "lethal_trifecta" for e in grouped.get("LLM02", []))
    # The HTTP transport probes are deliberately unmapped -> the "" bucket.
    unmapped = {e.key for e in grouped.get("", [])}
    assert "http_auth_bypass" in unmapped


def test_catalog_cli_json_is_valid() -> None:
    result = runner.invoke(app, ["catalog", "--format", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert isinstance(data, list) and data
    sample = data[0]
    assert {"family", "key", "description", "owasp_llm", "mitre_atlas"} <= sample.keys()


def test_catalog_cli_rich_renders() -> None:
    result = runner.invoke(app, ["catalog"])
    assert result.exit_code == 0, result.output
    assert "OWASP LLM Top 10" in result.output
    assert "Prompt Injection" in result.output


def test_catalog_cli_md_matches_renderer() -> None:
    result = runner.invoke(app, ["catalog", "--format", "md"])
    assert result.exit_code == 0, result.output
    assert result.output.startswith("# Attack catalog")
    assert "## LLM01 Prompt Injection" in result.output
    # The CLI must emit exactly what render_markdown produces.
    assert result.output == render_markdown(build_catalog())


def test_docs_catalog_md_is_in_sync() -> None:
    """The shipped docs/catalog.md must equal the live render (no silent drift)."""
    repo_root = Path(__file__).resolve().parents[2]
    # Explicit utf-8: the page has non-ASCII (e.g. "source->sink" uses an arrow),
    # and read_text() would otherwise use the platform default (cp1252 on Windows).
    shipped = (repo_root / "docs" / "catalog.md").read_text(encoding="utf-8")
    assert shipped == render_markdown(build_catalog()), (
        "docs/catalog.md is stale; regenerate with `agentsploit catalog --format md`"
    )
