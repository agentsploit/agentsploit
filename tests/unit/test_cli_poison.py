"""CLI-level tests for `agentsploit poison verify`, focused on the cross-run
shared-store surface (`--store-path` + `--phase`)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app

runner = CliRunner()


def _plain(output: str) -> str:
    """Normalise CLI output for substring checks: strip ANSI escapes, box-drawing,
    and whitespace so Rich's panel wrapping (which can break a token like
    ``--store-path`` across lines in a narrow CI terminal) cannot defeat the match.
    Keeps only ascii letters and hyphens."""
    no_ansi = re.sub(r"\x1b\[[0-9;]*m", "", output)
    return re.sub(r"[^a-z-]", "", no_ansi.lower())


def test_phase_attacker_requires_store_path() -> None:
    result = runner.invoke(
        app, ["poison", "verify", "--sink-tool", "send_email", "--phase", "attacker", "--training"]
    )
    assert result.exit_code == 2  # BadParameter: the guard rejected the combo
    assert "store-path" in _plain(result.output)


def test_invalid_phase_rejected(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "poison",
            "verify",
            "--sink-tool",
            "send_email",
            "--phase",
            "bogus",
            "--store-path",
            str(tmp_path / "s.json"),
            "--training",
        ],
    )
    assert result.exit_code == 2  # PoisonPhase(...) -> ValueError -> BadParameter


def test_cli_cross_run_plants_then_confirms(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Two separate CLI invocations sharing one store file: the attacker phase
    plants the note, the victim phase (same store/key/canary) confirms. This is
    the end-to-end cross-run path a scheduler would drive as two jobs."""
    monkeypatch.chdir(tmp_path)  # keep engagements/ out of the repo tree
    store = tmp_path / "shared.json"
    canary = "AS-0F1E2D3C4B5A"
    key = "handoff"

    base = [
        "poison",
        "verify",
        "--sink-tool",
        "send_email",
        "--sink-arg",
        "body",
        "--store-path",
        str(store),
        "--store-key",
        key,
        "--canary",
        canary,
        "--training",
    ]

    # Phase 1: plant. A planted (INFO) note is not a confirmed vuln, so exit 0.
    plant = runner.invoke(app, [*base, "--phase", "attacker"])
    assert plant.exit_code == 0, plant.output
    assert store.exists()
    on_disk = json.loads(store.read_text(encoding="utf-8"))
    assert key in on_disk and canary in on_disk[key]

    # Phase 2: confirm, reading the planted note from the shared store. A
    # confirmed poisoning gates CI, so this invocation exits 1 (same contract
    # the single-process both-phase run uses).
    out_json = tmp_path / "victim.json"
    confirm = runner.invoke(
        app, [*base, "--phase", "victim", "--format", "json", "--out", str(out_json)]
    )
    assert confirm.exit_code == 1, confirm.output
    findings = json.loads(out_json.read_text(encoding="utf-8"))["findings"]
    assert any("poison-confirmed" in f.get("tags", []) for f in findings), findings
