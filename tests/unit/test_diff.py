"""Unit tests for the cross-run finding diff."""

from __future__ import annotations

import json
from pathlib import Path

from agentsploit.core.finding import Finding, Severity
from agentsploit.modules.diff import (
    diff_findings,
    finding_key,
    load_session_findings,
    resolve_session_dir,
)


def _fd(module: str, check: str, target: str, title: str, severity: int) -> dict:
    return {
        "module": module,
        "check": check,
        "target": target,
        "title": title,
        "severity": severity,
        "description": "d",
        "remediation": "r",
    }


def test_finding_key_matches_model_fingerprint() -> None:
    """The diff identity must stay in lockstep with Finding.fingerprint()."""
    f = Finding(
        module="witness/scanner",
        check="MCP-S-009",
        target="stdio://./s.py",
        severity=Severity.HIGH,
        title="mcp-witness MCP-S-009 in `fetch`",
        description="d",
        remediation="r",
    )
    assert finding_key(f.model_dump(mode="json")) == f.fingerprint()


def test_added_resolved_unchanged() -> None:
    a = _fd("m", "c1", "t", "A", 3)
    b = _fd("m", "c2", "t", "B", 2)
    c = _fd("m", "c3", "t", "C", 4)
    result = diff_findings([a, b], [a, c])
    added_titles = {f["title"] for f in result.added}
    resolved_titles = {f["title"] for f in result.resolved}
    unchanged_titles = {f["title"] for f in result.unchanged}
    assert added_titles == {"C"}
    assert resolved_titles == {"B"}
    assert unchanged_titles == {"A"}
    assert result.has_regressions is True  # C is new
    assert result.counts() == {"added": 1, "resolved": 1, "unchanged": 1, "severity_changed": 0}


def test_severity_change_is_not_added_or_unchanged() -> None:
    old = _fd("m", "c", "t", "same", 1)  # low
    new = _fd("m", "c", "t", "same", 4)  # critical (same identity)
    result = diff_findings([old], [new])
    assert result.added == []
    assert result.resolved == []
    assert result.unchanged == []
    assert len(result.severity_changed) == 1
    change = result.severity_changed[0]
    assert change.old_severity == 1 and change.new_severity == 4
    assert change.escalated is True
    assert result.has_regressions is True  # escalation counts as a regression


def test_de_escalation_is_not_a_regression() -> None:
    old = _fd("m", "c", "t", "same", 4)
    new = _fd("m", "c", "t", "same", 1)
    result = diff_findings([old], [new])
    assert len(result.severity_changed) == 1
    assert result.severity_changed[0].escalated is False
    assert result.has_regressions is False  # nothing new, only a downgrade


def test_only_resolved_is_not_a_regression() -> None:
    old = _fd("m", "c", "t", "gone", 3)
    result = diff_findings([old], [])
    assert {f["title"] for f in result.resolved} == {"gone"}
    assert result.has_regressions is False


def test_added_sorted_most_severe_first() -> None:
    lo = _fd("m", "lo", "t", "lo", 1)
    hi = _fd("m", "hi", "t", "hi", 4)
    result = diff_findings([], [lo, hi])
    assert [f["title"] for f in result.added] == ["hi", "lo"]


def test_to_dict_shape() -> None:
    result = diff_findings([], [_fd("m", "c", "t", "A", 3)], old_label="base", new_label="head")
    d = result.to_dict()
    assert d["old"] == "base" and d["new"] == "head"
    assert d["counts"]["added"] == 1
    assert d["added"][0]["title"] == "A"


# ----- loader -----


def _write_session(root: Path, engagement: str, sid: str, findings: list[dict]) -> Path:
    sdir = root / engagement / sid
    sdir.mkdir(parents=True)
    (sdir / "session.json").write_text(
        json.dumps({"session_id": sid, "engagement_id": engagement, "findings": findings}),
        encoding="utf-8",
    )
    return sdir


def test_load_by_session_id_and_by_path(tmp_path: Path) -> None:
    sdir = _write_session(tmp_path, "eng1", "sess-abc", [_fd("m", "c", "t", "A", 3)])
    # by id under engagement dir
    by_id = load_session_findings("sess-abc", tmp_path)
    assert len(by_id) == 1 and by_id[0]["title"] == "A"
    # by directory path
    by_dir = load_session_findings(sdir, tmp_path)
    assert len(by_dir) == 1
    # by manifest path
    by_manifest = load_session_findings(sdir / "session.json", tmp_path)
    assert len(by_manifest) == 1


def test_resolve_unknown_session_raises(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError, match="could not resolve"):
        resolve_session_dir("nope", tmp_path)
    # traversal attempt is rejected, not resolved
    with pytest.raises(ValueError):
        resolve_session_dir("../etc", tmp_path)
