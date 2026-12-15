"""CLI exit-code contract for `scan mcp` and the `manifest capture` output path.

Regression guards for two fixes:
  * `scan mcp` must gate on severity (exit 1 only on CRITICAL/HIGH, per
    docs/cli-reference.md), NOT on mere presence of findings. The scanner always
    emits an INFO `mcp/inventory` sentinel, so a presence-based gate made exit 0
    unreachable for every reachable server (clean == critical == error).
  * `manifest capture --out <path-in-missing-dir>` must create the parent
    directory instead of crashing with FileNotFoundError after a full scan.

All tests monkeypatch `inventory` so no real stdio subprocess is spawned
(spawning one is what triggers the macOS teardown flake, issue #34).
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app
from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.client import MCPInventory

runner = CliRunner()

FIXTURE = Path(__file__).parent.parent / "fixtures" / "benign_mcp" / "server.py"
TARGET = f"stdio://{FIXTURE}"  # training-allowlisted


async def _fake_inventory(target, credentials=None):  # type: ignore[no-untyped-def]
    return MCPInventory(tools=[{"name": "x"}])


def _check_yielding(severity: Severity) -> type[Check]:
    class _C(Check):
        NAME = "synthetic"

        def run(self, inventory: MCPInventory):  # type: ignore[no-untyped-def]
            yield CheckResult(
                severity=severity,
                title="synthetic finding",
                description="d",
                remediation="r",
                target_item="tool:x",
            )

    return _C


def _patch_scanner(monkeypatch, checks):  # type: ignore[no-untyped-def]
    from agentsploit.modules.mcp import scanner as scanner_mod

    monkeypatch.setattr(scanner_mod, "inventory", _fake_inventory)
    monkeypatch.setattr(scanner_mod, "ALL_CHECKS", checks)
    monkeypatch.setattr(scanner_mod, "ALL_PROBES", [])


def test_scan_mcp_clean_server_exits_zero(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Only the always-present INFO inventory sentinel -> exit 0 (the bug: it
    used to exit 1, making a clean server indistinguishable from a flagged one)."""
    monkeypatch.chdir(tmp_path)
    _patch_scanner(monkeypatch, [])
    result = runner.invoke(app, ["scan", "mcp", TARGET, "--training"])
    assert result.exit_code == 0


def test_scan_mcp_high_finding_exits_one(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    _patch_scanner(monkeypatch, [_check_yielding(Severity.HIGH)])
    result = runner.invoke(app, ["scan", "mcp", TARGET, "--training"])
    assert result.exit_code == 1


def test_scan_mcp_medium_only_exits_zero(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Documented contract: exit 1 is for CRITICAL/HIGH only; a MEDIUM-only scan
    exits 0 (findings still appear in the report/SARIF and the Action's fail-on)."""
    monkeypatch.chdir(tmp_path)
    _patch_scanner(monkeypatch, [_check_yielding(Severity.MEDIUM)])
    result = runner.invoke(app, ["scan", "mcp", TARGET, "--training"])
    assert result.exit_code == 0


def test_manifest_capture_creates_missing_out_dir(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """`--out` into a not-yet-existing directory writes the file instead of
    crashing with FileNotFoundError after the (expensive) scan."""
    monkeypatch.chdir(tmp_path)
    from agentsploit.modules.mcp import checks as checks_mod
    from agentsploit.modules.mcp import client as client_mod

    monkeypatch.setattr(client_mod, "inventory", _fake_inventory)
    monkeypatch.setattr(checks_mod, "ALL_CHECKS", [])
    monkeypatch.setattr(checks_mod, "ALL_PROBES", [])

    out = tmp_path / "missing" / "sub" / "baseline.json"
    result = runner.invoke(app, ["manifest", "capture", TARGET, "--training", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert out.is_file()


def test_scan_composition_malformed_uri_is_clean_error(tmp_path: Path) -> None:
    """A malformed URI in the targets file must produce a clean BadParameter
    (exit 2), not an uncaught ValueError traceback out of Target.parse."""
    auth = tmp_path / "auth.yaml"
    auth.write_text(
        "authorized_by: me\n"
        "authorized_at: 2026-01-01T00:00:00Z\n"
        "valid_until: 2099-01-01T00:00:00Z\n"
        "engagement_id: e\n"
        "targets:\n  - '*'\n",
        encoding="utf-8",
    )
    targets = tmp_path / "targets.yaml"
    targets.write_text("targets:\n  - garbage-not-a-uri\n  - another-bad-entry\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", "composition", str(targets), "--auth", str(auth)])
    assert result.exit_code == 2, result.output
    assert not isinstance(result.exception, ValueError)  # not a raw crash


def test_manifest_capture_runs_http_probes_before_pinning(monkeypatch, tmp_path: Path) -> None:
    """Regression for the capture overclaim: the dirty-baseline gate must also
    evaluate the transport probes (not just ALL_CHECKS). A probe-flagged server
    must be refused (exit 1) without --accept-findings, proving probe results
    reach the gate."""
    monkeypatch.chdir(tmp_path)
    from agentsploit.core.target import TargetType
    from agentsploit.modules.mcp import checks as checks_mod
    from agentsploit.modules.mcp import client as client_mod
    from agentsploit.modules.mcp.checks.base import Probe

    class _FlaggingProbe(Probe):
        NAME = "synthetic-probe"
        APPLIES_TO = (TargetType.MCP_STDIO,)  # so it fires against the stdio fixture

        async def run(self, target, credentials):  # type: ignore[no-untyped-def]
            yield CheckResult(
                severity=Severity.CRITICAL,
                title="probe flagged the server",
                description="d",
                remediation="r",
                target_item="transport",
            )

    monkeypatch.setattr(client_mod, "inventory", _fake_inventory)
    monkeypatch.setattr(checks_mod, "ALL_CHECKS", [])
    monkeypatch.setattr(checks_mod, "ALL_PROBES", [_FlaggingProbe])

    out = tmp_path / "baseline.json"
    # Without --accept-findings: must refuse to pin (probe flagged it).
    refused = runner.invoke(app, ["manifest", "capture", TARGET, "--training", "--out", str(out)])
    assert refused.exit_code == 1, refused.output
    assert not out.exists()
    # With --accept-findings: pins anyway and records the probe finding.
    accepted = runner.invoke(
        app, ["manifest", "capture", TARGET, "--training", "--out", str(out), "--accept-findings"]
    )
    assert accepted.exit_code == 0, accepted.output
    assert out.is_file()
