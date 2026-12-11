"""Pure cross-run diff over persisted session findings."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Finding dicts are the model_dump(mode="json") shape written by
# Session.persist() into session.json's "findings" list. We work on dicts (not
# reconstructed Finding models) so the diff tolerates ADDITIVE schema drift -
# unknown/extra fields and a missing or non-numeric severity are handled without
# crashing. It is NOT immune to breaking drift: identity keys on the
# module/check/target/title field names (see finding_key), so renaming any of
# those between versions would mis-match otherwise-identical findings.
FindingDict = dict[str, Any]

_SEVERITY_LABELS = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def finding_key(f: FindingDict) -> str:
    """Stable cross-run identity for a finding.

    Mirrors ``Finding.fingerprint()`` exactly (sha256 of
    ``module|check|target|title`` truncated to 16 hex chars) so the same logical
    finding matches across runs regardless of its per-run ``id``/``detected_at``.
    A unit test asserts this stays in lockstep with ``Finding.fingerprint()``.
    """
    key = f"{f.get('module', '')}|{f.get('check', '')}|{f.get('target', '')}|{f.get('title', '')}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def severity_int(f: FindingDict) -> int:
    """Severity as an int, tolerant of a missing or non-numeric value (→ 0).

    Used everywhere a finding's severity is read - including the CLI gate and
    renderer - so a drifted/hand-edited manifest degrades to INFO rather than
    crashing on ``int("high")``.
    """
    sev = f.get("severity", 0)
    try:
        return int(sev)
    except (TypeError, ValueError):
        return 0


def severity_label(level: int) -> str:
    return _SEVERITY_LABELS.get(level, str(level))


@dataclass(frozen=True)
class SeverityChange:
    """A finding present in both runs whose severity changed."""

    old: FindingDict
    new: FindingDict

    @property
    def old_severity(self) -> int:
        return severity_int(self.old)

    @property
    def new_severity(self) -> int:
        return severity_int(self.new)

    @property
    def escalated(self) -> bool:
        return self.new_severity > self.old_severity


@dataclass
class SessionDiff:
    """Result of diffing an old run against a new run.

    ``added`` = new or regressed (in new, not old - may be a first-ever finding,
    not necessarily a regression of something previously fixed).
    ``resolved`` = fixed (in old, not new).
    ``unchanged`` = same identity and same severity in both.
    ``severity_changed`` = same identity, different severity.
    """

    old_label: str
    new_label: str
    added: list[FindingDict] = field(default_factory=list)
    resolved: list[FindingDict] = field(default_factory=list)
    unchanged: list[FindingDict] = field(default_factory=list)
    severity_changed: list[SeverityChange] = field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        """New findings, or escalations of an existing one."""
        return bool(self.added) or any(c.escalated for c in self.severity_changed)

    def counts(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "resolved": len(self.resolved),
            "unchanged": len(self.unchanged),
            "severity_changed": len(self.severity_changed),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "old": self.old_label,
            "new": self.new_label,
            "counts": self.counts(),
            "added": self.added,
            "resolved": self.resolved,
            "severity_changed": [
                {
                    "old_severity": c.old_severity,
                    "new_severity": c.new_severity,
                    "escalated": c.escalated,
                    "finding": c.new,
                }
                for c in self.severity_changed
            ],
            "unchanged": self.unchanged,
        }


def _index(findings: list[FindingDict]) -> dict[str, FindingDict]:
    """Index findings by identity. On a collision within one run, the last
    finding wins (duplicates within a single run are not meaningful to a diff)."""
    return {finding_key(f): f for f in findings}


def diff_findings(
    old: list[FindingDict],
    new: list[FindingDict],
    *,
    old_label: str = "old",
    new_label: str = "new",
) -> SessionDiff:
    """Diff two lists of finding dicts by cross-run identity."""
    old_idx = _index(old)
    new_idx = _index(new)

    result = SessionDiff(old_label=old_label, new_label=new_label)

    for key, nf in new_idx.items():
        if key not in old_idx:
            result.added.append(nf)
            continue
        of = old_idx[key]
        if severity_int(of) != severity_int(nf):
            result.severity_changed.append(SeverityChange(old=of, new=nf))
        else:
            result.unchanged.append(nf)

    for key, of in old_idx.items():
        if key not in new_idx:
            result.resolved.append(of)

    # Most-severe first within each bucket for stable, readable output.
    result.added.sort(key=severity_int, reverse=True)
    result.resolved.sort(key=severity_int, reverse=True)
    result.severity_changed.sort(key=lambda c: c.new_severity, reverse=True)
    return result


# ----- loading persisted sessions --------------------------------------------


def resolve_session_dir(ref: str | Path, engagement_dir: str | Path = "engagements") -> Path:
    """Resolve a session reference to its on-disk directory.

    ``ref`` may be a session directory, a path to a ``session.json``, or a bare
    ``session_id`` to look up under ``engagement_dir`` (layout
    ``<engagement_dir>/<engagement_id>/<session_id>/``).
    """
    p = Path(ref)
    if p.is_dir() and (p / "session.json").exists():
        return p
    if p.is_file() and p.name == "session.json":
        return p.parent

    sid = str(ref)
    if "/" in sid or "\\" in sid or ".." in sid:
        raise ValueError(f"could not resolve session {ref!r} (not a dir/manifest path)")

    root = Path(engagement_dir)
    if root.exists():
        for engagement in sorted(root.iterdir()):
            candidate = engagement / sid
            if engagement.is_dir() and (candidate / "session.json").exists():
                return candidate
    raise ValueError(f"could not resolve session {ref!r} under {engagement_dir}")


def load_session_findings(
    ref: str | Path, engagement_dir: str | Path = "engagements"
) -> list[FindingDict]:
    """Load the findings list from a session's manifest."""
    session_dir = resolve_session_dir(ref, engagement_dir)
    manifest = json.loads((session_dir / "session.json").read_text(encoding="utf-8"))
    findings = manifest.get("findings", []) if isinstance(manifest, dict) else []
    return [f for f in findings if isinstance(f, dict)]
