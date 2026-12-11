"""End-to-end tests for the mcp-witness wire-in (WitnessScanner).

Ingest mode is fully offline (fixture report). Live mode enumerates a real
stdio fixture server but injects a stub analyzer, so the external mcp-witness
tool is never required.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsploit.core import Session, Target, registry
from agentsploit.core.finding import Severity
from agentsploit.modules.witness import WitnessAnalyzerError, WitnessScanner

pytestmark = pytest.mark.integration

FIXTURE_REPORT = Path(__file__).parent.parent / "fixtures" / "witness" / "sample-report.json"


def _fixture_uri() -> str:
    server = Path(__file__).parent.parent / "fixtures" / "vulnerable_mcp" / "server.py"
    return f"stdio://{server}"


async def _collect(scanner: WitnessScanner, target: Target, session: Session) -> list:
    out = []
    async for f in scanner.run(target, session):
        session.add(f)
        out.append(f)
    return out


def test_witness_module_is_registered() -> None:
    registry.discover()
    cls = registry.get("witness/scanner")
    assert cls is WitnessScanner


async def test_ingest_mode_maps_every_record(session: Session) -> None:
    target = Target.parse("stdio://./server.py")
    scanner = WitnessScanner(report_path=FIXTURE_REPORT)
    findings = await _collect(scanner, target, session)

    expected = json.loads(FIXTURE_REPORT.read_text())
    assert len(findings) == len(expected)
    # Every finding is attributed to witness and carries the rule id as the check.
    assert all("witness" in f.tags for f in findings)
    checks = {f.check for f in findings}
    assert {"MCP-S-001", "MCP-S-009", "MCP-S-010", "MCP-S-011"} <= checks
    # Severities carried through (the SQLi/command-injection rows are critical).
    by_check = {f.check: f for f in findings}
    assert by_check["MCP-S-010"].severity is Severity.CRITICAL
    assert by_check["MCP-S-009"].severity is Severity.HIGH
    # No INFO status rows in a clean ingest.
    assert all(f.check != "witness/report" for f in findings)


async def test_ingest_bad_report_yields_info_not_crash(session: Session, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{ not valid json", encoding="utf-8")
    scanner = WitnessScanner(report_path=bad)
    findings = await _collect(scanner, Target.parse("stdio://./server.py"), session)
    assert len(findings) == 1
    assert findings[0].check == "witness/report"
    assert findings[0].severity is Severity.INFO


async def test_live_mode_enumerates_and_runs_injected_analyzer(session: Session) -> None:
    """Live path: enumerate the fixture server, write captured tools, analyze."""
    seen_paths: list[Path] = []

    def fake_analyzer(captured_path: Path) -> list[dict]:
        seen_paths.append(captured_path)
        payload = json.loads(captured_path.read_text())
        assert "tools" in payload and isinstance(payload["tools"], list)
        return [
            {
                "rule_id": "MCP-S-001",
                "severity": "high",
                "tool_name": payload["tools"][0]["name"] if payload["tools"] else "x",
                "message": "injected",
                "category": "tool.description_injection",
            }
        ]

    scanner = WitnessScanner(analyzer=fake_analyzer)
    findings = await _collect(scanner, Target.parse(_fixture_uri()), session)

    assert len(findings) == 1
    assert findings[0].check == "MCP-S-001"
    # The captured tool surface was written to the session artifact dir.
    assert seen_paths and seen_paths[0].name == "witness-captured-tools.json"
    assert seen_paths[0].exists()


async def test_live_mode_without_analyzer_degrades_gracefully(session: Session) -> None:
    """When mcp-witness is NOT installed (analyzer returns None), emit an INFO row."""
    scanner = WitnessScanner(analyzer=lambda _p: None)
    findings = await _collect(scanner, Target.parse(_fixture_uri()), session)
    assert len(findings) == 1
    assert findings[0].check == "witness/unavailable"
    assert findings[0].severity is Severity.INFO
    # Even with no analysis, the captured tool surface is persisted for the user.
    assert (session.artifact_dir / "witness-captured-tools.json").exists()


async def test_live_mode_analyzer_failure_is_distinct_from_unavailable(session: Session) -> None:
    """A present-but-failing analyzer (timeout/bad output) must NOT be reported
    as 'not installed' - it gets its own analyze_failed row with the real cause."""

    def boom(_p: Path) -> list[dict]:
        raise WitnessAnalyzerError("mcp-witness-analyze failed to run: timed out after 120s")

    scanner = WitnessScanner(analyzer=boom)
    findings = await _collect(scanner, Target.parse(_fixture_uri()), session)
    assert len(findings) == 1
    assert findings[0].check == "witness/analyze_failed"
    assert findings[0].check != "witness/unavailable"
    assert "timed out" in findings[0].description


async def test_live_transport_failure_yields_info(session: Session) -> None:
    scanner = WitnessScanner(analyzer=lambda _p: [])
    # A stdio target pointing at a nonexistent script -> enumeration fails.
    findings = await _collect(scanner, Target.parse("stdio://./does-not-exist.py"), session)
    assert len(findings) == 1
    assert findings[0].check == "witness/transport"
    assert findings[0].severity is Severity.INFO
