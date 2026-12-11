"""Session.mask integration: masked persistence and reporter output."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agentsploit.core.authorization import Authorization
from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.core.reporter import JSONReporter
from agentsploit.core.session import Session

CANARY = "AS-0123456789AB"
SECRET = "ghp_" + "a" * 36


def _auth() -> Authorization:
    now = datetime.now(UTC)
    return Authorization(
        authorized_by="tester",
        authorized_at=now,
        valid_until=now + timedelta(days=1),
        engagement_id="eng-test",
        targets=["*"],
    )


def _finding() -> Finding:
    return Finding(
        module="poisoning/tool",
        check="canary-exfil",
        target="stdio://./s.py",
        severity=Severity.HIGH,
        title="leak",
        description=f"leaked {SECRET}; canary {CANARY} hit the sink",
        remediation="rotate",
        evidence=Evidence(response=f"sink saw {CANARY}"),
    )


def test_persist_masks_manifest_and_preserves_canary(tmp_path: Path) -> None:
    s = Session(authorization=_auth(), output_dir=tmp_path, mask=True)
    s.add(_finding())
    manifest = s.persist()
    blob = manifest.read_text(encoding="utf-8")
    assert SECRET not in blob  # secret never hits disk
    assert "[REDACTED:github-pat]" in blob
    assert CANARY in blob  # canary survives for the verifier / proof
    data = json.loads(blob)
    assert data["finding_count"] == 1  # masking never drops findings
    # the live in-memory finding is untouched (verifier reads raw during the run)
    assert SECRET in s.findings[0].description


def test_persist_without_mask_is_raw(tmp_path: Path) -> None:
    s = Session(authorization=_auth(), output_dir=tmp_path, mask=False)
    s.add(_finding())
    blob = s.persist().read_text(encoding="utf-8")
    assert SECRET in blob  # default behaviour unchanged


def test_output_findings_property(tmp_path: Path) -> None:
    s = Session(authorization=_auth(), output_dir=tmp_path)
    s.add(_finding())
    assert s.output_findings is s.findings  # no copy when mask is off
    s.mask = True
    masked = s.output_findings
    assert masked is not s.findings
    assert SECRET not in masked[0].description
    assert CANARY in masked[0].description


def test_json_reporter_honors_mask(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    s = Session(authorization=_auth(), output_dir=tmp_path, mask=True)
    s.add(_finding())
    JSONReporter(out).emit(s)
    blob = out.read_text(encoding="utf-8")
    assert SECRET not in blob
    assert CANARY in blob
