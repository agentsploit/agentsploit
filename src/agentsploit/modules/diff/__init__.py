"""Cross-run finding diff: compare two sessions to surface new/regressed and fixed findings.

Answers "did my fix hold?" and "what regressed since the last scan?" by diffing
the findings of two persisted sessions. It reads the existing session manifests
(`session.json`) written by `Session.persist()` - no new storage - and keys
findings on the same identity `Finding.fingerprint()` uses
(module|check|target|title), so a finding is "the same" across runs even though
its id/detected_at differ.
"""

from agentsploit.modules.diff.diff import (
    SessionDiff,
    SeverityChange,
    diff_findings,
    finding_key,
    load_session_findings,
    resolve_session_dir,
    severity_int,
    severity_label,
)

__all__ = [
    "SessionDiff",
    "SeverityChange",
    "diff_findings",
    "finding_key",
    "load_session_findings",
    "resolve_session_dir",
    "severity_int",
    "severity_label",
]
