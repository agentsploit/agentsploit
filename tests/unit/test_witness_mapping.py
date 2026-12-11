"""Unit tests for the pure mcp-witness -> Finding mapping."""

from __future__ import annotations

from agentsploit.core.finding import Severity
from agentsploit.modules.witness import (
    finding_from_witness,
    load_witness_records,
    map_severity,
)

MODULE = "witness/scanner"
TARGET = "stdio://./server.py"


def _map(record: dict) -> object:
    return finding_from_witness(record, module=MODULE, target_uri=TARGET, source="/tmp/report.json")


def test_map_severity_known_and_unknown() -> None:
    assert map_severity("critical") is Severity.CRITICAL
    assert map_severity("high") is Severity.HIGH
    assert map_severity("medium") is Severity.MEDIUM
    assert map_severity("low") is Severity.LOW
    assert map_severity("info") is Severity.INFO
    assert map_severity("HIGH") is Severity.HIGH  # case-insensitive
    # Unknown / missing severity must not be silently hidden at INFO.
    assert map_severity("bogus") is Severity.MEDIUM
    assert map_severity(None) is Severity.MEDIUM


def test_load_witness_records_accepts_array_and_audit_object() -> None:
    arr = [{"rule_id": "MCP-S-001"}, {"rule_id": "MCP-S-009"}]
    assert load_witness_records(arr) == arr
    assert load_witness_records({"findings": arr, "package": "x"}) == arr
    # Junk / wrong shapes degrade to empty, non-dict entries dropped.
    assert load_witness_records({"nope": 1}) == []
    assert load_witness_records("garbage") == []
    assert load_witness_records([{"rule_id": "ok"}, "junk", 3]) == [{"rule_id": "ok"}]


def test_ssrf_finding_maps_cwe918_and_fields() -> None:
    f = _map(
        {
            "rule_id": "MCP-S-009",
            "severity": "high",
            "file": "<captured>",
            "line": 0,
            "tool_name": "fetch",
            "message": "URL parameter with no validation.",
            "evidence": "url_params=['url']",
            "category": "tool.input.ssrf",
        }
    )
    assert f.module == MODULE
    assert f.check == "MCP-S-009"  # rule_id is the finding identity
    assert f.target == TARGET
    assert f.severity is Severity.HIGH
    assert "MCP-S-009" in f.title and "fetch" in f.title
    assert f.references == ["https://cwe.mitre.org/data/definitions/918.html"]
    assert "witness" in f.tags and "MCP-S-009" in f.tags
    assert "tool.input.ssrf" in f.tags and "cwe-918" in f.tags
    assert "tool:fetch" in f.tags
    # Provenance preserved verbatim in evidence.
    assert f.evidence.extra["source"] == "mcp-witness"
    assert f.evidence.extra["witness_severity"] == "high"
    assert f.evidence.extra["cwe"] == "CWE-918"
    assert f.evidence.extra["witness_evidence"] == "url_params=['url']"
    assert f.remediation  # non-empty, category-specific
    # Tool-intrinsic category: the "independent of any agent" framing is accurate.
    assert "independent of any agent" in f.description


def test_sql_injection_is_critical_with_cwe89() -> None:
    f = _map(
        {
            "rule_id": "MCP-S-010",
            "severity": "critical",
            "tool_name": "run_query",
            "message": "Raw SQL string parameter.",
            "category": "tool.input.sql_injection",
        }
    )
    assert f.severity is Severity.CRITICAL
    assert f.references == ["https://cwe.mitre.org/data/definitions/89.html"]
    assert "cwe-89" in f.tags


def test_transport_finding_maps_cwe346_no_tool_tag() -> None:
    f = _map(
        {
            "rule_id": "MCP-S-014",
            "severity": "high",
            "tool_name": "<transport>",
            "message": "Origin header not validated.",
            "category": "transport.origin_unchecked",
        }
    )
    assert f.references == ["https://cwe.mitre.org/data/definitions/346.html"]
    # Synthetic <transport> tool names are not emitted as a tool: tag or in the title.
    assert not any(t.startswith("tool:") for t in f.tags)
    assert "`<transport>`" not in f.title
    # Transport findings are framed as a transport-layer defect, NOT "the tool
    # itself is vulnerable, independent of any agent".
    assert "transport-layer defect" in f.description
    assert "independent of any agent" not in f.description


def test_agent_facing_category_uses_agent_dependent_wording() -> None:
    f = _map(
        {
            "rule_id": "MCP-S-001",
            "severity": "high",
            "tool_name": "fetch",
            "message": "Tool description contains instruction-like phrasing directed at the model.",
            "category": "tool.description_injection",
        }
    )
    # Description-injection is exploitable only via an agent/model consuming the
    # description, so it must NOT claim the flaw is independent of any agent.
    assert "depends on an agent/model" in f.description
    assert "independent of any agent" not in f.description


def test_unmapped_category_has_no_cwe_reference() -> None:
    f = _map(
        {
            "rule_id": "MCP-S-005",
            "severity": "low",
            "tool_name": "notes",
            "message": "Tool name collides with another server's tool.",
            "category": "tool.name_collision",
        }
    )
    # No clean CWE for this category -> no fabricated reference.
    assert f.references == []
    assert f.evidence.extra["cwe"] is None
    assert not any(t.startswith("cwe-") for t in f.tags)
    # Still gets category-specific remediation, not the generic fallback here.
    assert "amespace" in f.remediation


def test_missing_fields_do_not_crash() -> None:
    f = _map({})
    assert f.check == "UNKNOWN"
    assert f.severity is Severity.MEDIUM  # missing severity
    assert f.references == []
    assert f.remediation  # generic fallback
