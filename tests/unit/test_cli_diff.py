"""CLI-level tests for `agentsploit diff` (the cross-run regression gate)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app

runner = CliRunner()


def _fd(check: str, title: str, severity: int) -> dict:
    return {
        "module": "m",
        "check": check,
        "target": "t",
        "title": title,
        "severity": severity,
        "description": "d",
        "remediation": "r",
    }


def _session(root: Path, sid: str, findings: list[dict]) -> None:
    sdir = root / "eng" / sid
    sdir.mkdir(parents=True)
    (sdir / "session.json").write_text(
        json.dumps({"session_id": sid, "engagement_id": "eng", "findings": findings}),
        encoding="utf-8",
    )


def _run(root: Path, *args: str):  # type: ignore[no-untyped-def]
    return runner.invoke(app, ["diff", *args, "--engagement-dir", str(root)])


def test_new_finding_fails_gate(tmp_path: Path) -> None:
    _session(tmp_path, "base", [_fd("c1", "A", 3)])
    _session(tmp_path, "head", [_fd("c1", "A", 3), _fd("c2", "B", 4)])
    result = _run(tmp_path, "base", "head")
    assert result.exit_code == 1  # B is new


def test_identical_runs_pass_gate(tmp_path: Path) -> None:
    _session(tmp_path, "base", [_fd("c1", "A", 3)])
    _session(tmp_path, "head", [_fd("c1", "A", 3)])
    result = _run(tmp_path, "base", "head")
    assert result.exit_code == 0


def test_only_resolved_passes_gate(tmp_path: Path) -> None:
    _session(tmp_path, "base", [_fd("c1", "A", 3), _fd("c2", "B", 2)])
    _session(tmp_path, "head", [_fd("c1", "A", 3)])
    result = _run(tmp_path, "base", "head")
    assert result.exit_code == 0  # B resolved, nothing new


def test_min_severity_filters_low_regressions(tmp_path: Path) -> None:
    _session(tmp_path, "base", [])
    _session(tmp_path, "head", [_fd("c1", "low-new", 1)])
    # default gate (min 0) fails on the new low finding
    assert _run(tmp_path, "base", "head").exit_code == 1
    # with --min-severity 3, a low regression no longer trips the gate
    assert _run(tmp_path, "base", "head", "--min-severity", "3").exit_code == 0


def test_escalation_fails_gate(tmp_path: Path) -> None:
    _session(tmp_path, "base", [_fd("c1", "same", 1)])  # low
    _session(tmp_path, "head", [_fd("c1", "same", 4)])  # critical, same identity
    assert _run(tmp_path, "base", "head").exit_code == 1  # escalation is a regression


def test_json_output(tmp_path: Path) -> None:
    _session(tmp_path, "base", [])
    _session(tmp_path, "head", [_fd("c1", "A", 3)])
    result = _run(tmp_path, "base", "head", "--format", "json")
    assert '"added"' in result.stdout
    assert '"A"' in result.stdout


def test_unresolvable_session_exits_2(tmp_path: Path) -> None:
    _session(tmp_path, "base", [])
    result = _run(tmp_path, "base", "does-not-exist")
    assert result.exit_code == 2  # loader error, distinct from the 0/1 gate codes


def test_non_numeric_severity_does_not_crash(tmp_path: Path) -> None:
    """A drifted/hand-edited manifest with a string severity must degrade to
    INFO, not crash the renderer or the gate with an uncaught ValueError."""
    drifted = _fd("c1", "drifted", 0)
    drifted["severity"] = "high"  # non-numeric, as a renamed/legacy schema might write
    _session(tmp_path, "base", [])
    _session(tmp_path, "head", [drifted])
    # rich render path
    rich = _run(tmp_path, "base", "head")
    assert rich.exit_code == 1  # still counts as a new finding (severity_int -> 0 >= 0)
    # json path
    js = _run(tmp_path, "base", "head", "--format", "json")
    assert js.exit_code == 1
    # with a min-severity above 0 the drifted (->0) finding no longer trips the gate
    assert _run(tmp_path, "base", "head", "--min-severity", "2").exit_code == 0


def test_out_write_failure_exits_2(tmp_path: Path) -> None:
    """--out to an unwritable path yields a clean exit 2, not a traceback."""
    _session(tmp_path, "base", [])
    _session(tmp_path, "head", [_fd("c1", "A", 3)])
    bad = tmp_path / "no-such-dir" / "out.json"  # parent does not exist
    result = _run(tmp_path, "base", "head", "--format", "json", "--out", str(bad))
    assert result.exit_code == 2
