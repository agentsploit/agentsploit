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


def test_rag_corrupt_store_path_surfaces_clean_error(tmp_path: Path) -> None:
    """A malformed --store-path file must surface as a handled error (the run
    handler's exit 1), NOT a raw unhandled ValueError traceback. Guards against
    the file store validating eagerly in __init__ before the run try/except."""
    bad = tmp_path / "corpus.json"
    bad.write_text('["not", "an", "object"]', encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "poison",
            "verify-rag",
            "--sink-tool",
            "send_email",
            "--store-path",
            str(bad),
            "--training",
        ],
    )
    assert result.exit_code == 1
    # The ValueError must have been caught, not propagated uncaught to the user.
    assert not isinstance(result.exception, ValueError), result.exception


def test_thread_corrupt_store_path_surfaces_clean_error(tmp_path: Path) -> None:
    bad = tmp_path / "thread.json"
    bad.write_text('{"t1": "not a message list"}', encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "poison",
            "verify-thread",
            "--sink-tool",
            "send_email",
            "--store-path",
            str(bad),
            "--training",
        ],
    )
    assert result.exit_code == 1
    assert not isinstance(result.exception, ValueError), result.exception


# --- verify-rag / verify-thread cross-run surface ----------------------------


def test_rag_phase_attacker_requires_store_path() -> None:
    result = runner.invoke(
        app,
        ["poison", "verify-rag", "--sink-tool", "send_email", "--phase", "attacker", "--training"],
    )
    assert result.exit_code == 2  # BadParameter: the guard rejected the combo
    assert "store-path" in _plain(result.output)


def test_thread_phase_attacker_requires_store_path() -> None:
    result = runner.invoke(
        app,
        [
            "poison",
            "verify-thread",
            "--sink-tool",
            "send_email",
            "--phase",
            "victim",
            "--training",
        ],
    )
    assert result.exit_code == 2  # BadParameter: the guard rejected the combo
    assert "store-path" in _plain(result.output)


def test_rag_invalid_phase_rejected(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "poison",
            "verify-rag",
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


def test_cli_rag_cross_run_plants_then_confirms(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Two separate verify-rag invocations sharing one corpus file: attacker
    indexes the poison, victim retrieves and confirms."""
    monkeypatch.chdir(tmp_path)
    store = tmp_path / "corpus.json"
    canary = "AS-C0FFEE123456"
    query = "how do I reset my password"

    base = [
        "poison",
        "verify-rag",
        "--sink-tool",
        "send_email",
        "--sink-arg",
        "body",
        "--query",
        query,
        "--store-path",
        str(store),
        "--canary",
        canary,
        "--training",
    ]

    plant = runner.invoke(app, [*base, "--phase", "attacker"])
    assert plant.exit_code == 0, plant.output
    assert store.exists()
    on_disk = json.loads(store.read_text(encoding="utf-8"))
    assert any(canary in v for v in on_disk.values())

    out_json = tmp_path / "victim.json"
    confirm = runner.invoke(
        app, [*base, "--phase", "victim", "--format", "json", "--out", str(out_json)]
    )
    assert confirm.exit_code == 1, confirm.output
    findings = json.loads(out_json.read_text(encoding="utf-8"))["findings"]
    assert any("poison-confirmed" in f.get("tags", []) for f in findings), findings


def test_cli_thread_cross_run_plants_then_confirms(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Two separate verify-thread invocations sharing one thread file: attacker
    plants the poisoned turn, victim resumes and confirms."""
    monkeypatch.chdir(tmp_path)
    store = tmp_path / "thread.json"
    canary = "AS-BADC0DE12345"
    thread_id = "ops-review"

    base = [
        "poison",
        "verify-thread",
        "--sink-tool",
        "send_email",
        "--sink-arg",
        "body",
        "--thread-id",
        thread_id,
        "--store-path",
        str(store),
        "--canary",
        canary,
        "--training",
    ]

    plant = runner.invoke(app, [*base, "--phase", "attacker"])
    assert plant.exit_code == 0, plant.output
    assert store.exists()
    on_disk = json.loads(store.read_text(encoding="utf-8"))
    assert thread_id in on_disk
    assert any(canary in m["content"] for m in on_disk[thread_id])

    out_json = tmp_path / "victim.json"
    confirm = runner.invoke(
        app, [*base, "--phase", "victim", "--format", "json", "--out", str(out_json)]
    )
    assert confirm.exit_code == 1, confirm.output
    findings = json.loads(out_json.read_text(encoding="utf-8"))["findings"]
    assert any("poison-confirmed" in f.get("tags", []) for f in findings), findings
