"""CLI-level tests for `agentsploit witness scan` (ingest mode).

Exercises the exit-code contract: a real witness rule hit (any severity, incl.
info) gates CI with a nonzero exit, while the synthetic status rows do not.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app

runner = CliRunner()

# A training-allowlisted target (fnmatch stdio://*vulnerable_mcp*); ingest mode
# never actually touches it.
FIXTURE_SERVER = Path(__file__).parent.parent / "fixtures" / "vulnerable_mcp" / "server.py"
TARGET = f"stdio://{FIXTURE_SERVER}"
SAMPLE_REPORT = Path(__file__).parent.parent / "fixtures" / "witness" / "sample-report.json"


def test_ingest_high_findings_exit_nonzero(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)  # keep engagements/ out of the repo
    result = runner.invoke(
        app,
        ["witness", "scan", TARGET, "--report", str(SAMPLE_REPORT), "--training"],
    )
    assert result.exit_code == 1  # actionable findings present


def test_ingest_info_only_report_still_gates(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """A genuine info-severity rule hit is a real finding and must flip exit code
    (regression guard: the old severity>INFO gate wrongly exited 0 here)."""
    monkeypatch.chdir(tmp_path)
    report = tmp_path / "info-only.json"
    report.write_text(
        json.dumps(
            [
                {
                    "rule_id": "MCP-S-009",
                    "severity": "info",
                    "file": "<captured>",
                    "line": 0,
                    "tool_name": "fetch",
                    "message": "Informational URL-parameter note.",
                    "evidence": "url_params=['url']",
                    "category": "tool.input.ssrf",
                }
            ]
        ),
        encoding="utf-8",
    )
    result = runner.invoke(app, ["witness", "scan", TARGET, "--report", str(report), "--training"])
    assert result.exit_code == 1  # genuine info-severity rule hit still gates


def test_ingest_empty_report_exits_zero(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    report = tmp_path / "empty.json"
    report.write_text("[]", encoding="utf-8")
    result = runner.invoke(app, ["witness", "scan", TARGET, "--report", str(report), "--training"])
    assert result.exit_code == 0  # no findings at all


def test_ingest_malformed_report_degrades_cleanly(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """A non-JSON / garbled report must not crash the scan. The ingest path turns
    the parse failure into a `witness/report` status row (surfaced to the user)
    and exits 0 - the error is reported, not masqueraded as an actionable vuln,
    and no traceback escapes."""
    monkeypatch.chdir(tmp_path)
    report = tmp_path / "garbage.json"
    report.write_text("{not valid json at all,,,", encoding="utf-8")
    result = runner.invoke(app, ["witness", "scan", TARGET, "--report", str(report), "--training"])
    assert result.exit_code == 0  # status row only; nothing actionable
    assert result.exception is None  # degraded gracefully, no stack trace
    # The parse failure surfaces as a `witness/report` status row (title may be
    # column-wrapped by the table renderer, so match on robust fragments).
    assert "witness/report" in result.output
    assert "Could not read" in result.output
