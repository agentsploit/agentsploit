"""Shared test fixtures."""

from __future__ import annotations

import faulthandler
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agentsploit.core import Authorization, Session, registry

# Hang watchdog (opt-in via AGENTSPLOIT_TEST_WATCHDOG=<seconds>, set in CI).
#
# The GitHub macOS runners intermittently deadlock in the mcp SDK's stdio
# subprocess teardown. pytest-timeout only watches the body of a running test, so
# a stall during dependency import, collection, fixture setup, or teardown slips
# past it and the job burns to its hard cancel - and a *cancelled* job discards its
# logs, so the culprit is never named. Arming faulthandler at import (before
# collection) with exit=True makes a hang ANYWHERE dump every thread's stack and
# then exit non-zero: the step *fails* (logs retained) instead of a silent cancel.
#
# The dump goes to a FILE, not stderr: pytest reassigns fd 2 for output capture, so
# a stderr dump would be swallowed and lost when exit=True kills the process. CI
# prints the file on step failure. Unset locally, so dev runs are unaffected.
_WATCHDOG_SECONDS = int(os.environ.get("AGENTSPLOIT_TEST_WATCHDOG", "0") or "0")
_WATCHDOG_FILE = os.environ.get("AGENTSPLOIT_TEST_WATCHDOG_FILE", "faulthandler-dump.txt")
_watchdog_fh = None
if _WATCHDOG_SECONDS > 0:
    # Opened for the lifetime of the process (the watchdog thread writes to it).
    _watchdog_fh = open(_WATCHDOG_FILE, "w")
    faulthandler.enable(file=_watchdog_fh)
    faulthandler.dump_traceback_later(_WATCHDOG_SECONDS, file=_watchdog_fh, exit=True)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Disarm the watchdog once the suite finishes normally."""
    if _WATCHDOG_SECONDS > 0:
        faulthandler.cancel_dump_traceback_later()


@pytest.fixture(autouse=True)
def _discover_modules() -> None:
    registry.discover()


@pytest.fixture()
def authorization() -> Authorization:
    now = datetime.now(UTC)
    return Authorization(
        authorized_by="test@example.com",
        authorized_at=now,
        valid_until=now + timedelta(days=1),
        engagement_id="test-eng",
        targets=["stdio://*", "http://localhost*"],
        forbidden=["*production*"],
    )


@pytest.fixture()
def session(authorization: Authorization, tmp_path: Path) -> Session:
    return Session(authorization=authorization, output_dir=tmp_path)


@pytest.fixture()
def vulnerable_fixture_uri() -> str:
    fixture = Path(__file__).parent / "fixtures" / "vulnerable_mcp" / "server.py"
    return f"stdio://{fixture}"
