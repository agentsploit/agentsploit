"""Authorization model - runtime-enforced engagement scope."""

from __future__ import annotations

import getpass
import glob
import hashlib
import json
import os
import socket
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from fnmatch import fnmatch
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml
from pydantic import BaseModel, Field, field_validator


class AuthorizationError(Exception):
    """Raised when a target is outside the authorized engagement scope."""


class Authorization(BaseModel):
    """Engagement-scoped authorization.

    Loaded from a YAML file at the start of every scan; targets are matched
    against `targets` (allowlist) and `forbidden` (denylist) globs before
    any network or process I/O happens.
    """

    authorized_by: str
    authorized_at: datetime
    valid_until: datetime
    engagement_id: str = Field(default_factory=lambda: f"eng-{uuid4().hex[:8]}")
    scope_notes: str = ""
    targets: list[str]
    forbidden: list[str] = Field(default_factory=list)

    _source_path: Path | None = None
    _source_hash: str | None = None

    @field_validator("targets")
    @classmethod
    def _targets_non_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("`targets` must contain at least one pattern")
        return v

    @classmethod
    def load(cls, path: str | Path) -> Authorization:
        """Load an authorization file from disk."""
        p = Path(path).resolve()
        raw_bytes = p.read_bytes()
        data: dict[str, Any] = yaml.safe_load(raw_bytes)
        auth = cls.model_validate(data)
        auth._source_path = p
        auth._source_hash = hashlib.sha256(raw_bytes).hexdigest()
        return auth

    def save(self, path: str | Path) -> None:
        """Write an authorization file to disk.

        Writes with `newline="\\n"` so the on-disk bytes are stable across
        operating systems (Windows would otherwise translate `\\n` to
        `\\r\\n`, producing a different file and a different
        ``source_hash`` than ``load()`` would compute on read-back).
        """
        p = Path(path).resolve()
        data = self.model_dump(mode="json")
        text = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
        with p.open("w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        # Re-hash from the file bytes so save+load round-trip the same hash on
        # every OS, even if the local FS rewrote anything.
        self._source_path = p
        self._source_hash = hashlib.sha256(p.read_bytes()).hexdigest()

    @property
    def source_hash(self) -> str:
        """SHA-256 of the source file, included in every finding for audit."""
        return self._source_hash or "unsaved"

    def check(self, target_uri: str) -> None:
        """Raise AuthorizationError if the target is out of scope.

        Order of checks:
          1. Expiry
          2. Forbidden patterns (always deny if matched)
          3. Allowed patterns (must match at least one)
        """
        now = datetime.now(UTC)
        if now > self.valid_until:
            raise AuthorizationError(
                f"Authorization expired at {self.valid_until.isoformat()} "
                f"(now {now.isoformat()}). Renew with a fresh authorization file."
            )

        for pattern in self.forbidden:
            if fnmatch(target_uri, pattern):
                raise AuthorizationError(
                    f"Target {target_uri!r} matches forbidden pattern {pattern!r}; "
                    f"refusing to scan."
                )

        for pattern in self.targets:
            if fnmatch(target_uri, pattern):
                return

        raise AuthorizationError(
            f"Target {target_uri!r} not in authorized scope. Allowed patterns: {self.targets}"
        )


class TrainingAuth(Authorization):
    """Restricted authorization for `--training` mode.

    Accepts only the bundled vulnerable fixture and localhost targets.
    Cannot be loaded from a file; constructed in-memory only.
    """

    def __init__(self) -> None:
        super().__init__(
            authorized_by="agentsploit-training-mode",
            authorized_at=datetime.now(UTC),
            valid_until=datetime.now(UTC).replace(year=9999),
            engagement_id="training",
            scope_notes="Training mode: bundled fixture and localhost targets only.",
            targets=[
                "stdio://*tests/fixtures/vulnerable_mcp*",
                "stdio://*tests/fixtures/vulnerable_sink_mcp*",
                "stdio://*tests/fixtures/vulnerable_http_mcp*",
                "stdio://*tests/fixtures/benign_mcp*",
                "stdio://*tests/fixtures/shared_notes_mcp*",
                "stdio://*vulnerable_mcp*",
                "stdio://*vulnerable_sink_mcp*",
                "stdio://*vulnerable_http_mcp*",
                "stdio://*benign_mcp*",
                "stdio://*shared_notes_mcp*",
                "agent+mock://*",
                "http://localhost*",
                "http://127.0.0.1*",
                "mcp+http://localhost*",
                "mcp+http://127.0.0.1*",
            ],
            forbidden=[],
        )
        self._source_hash = "training-mode"


def _short_hash(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:8]


def _safe_getuser() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _detect_ci_context(env: Mapping[str, str]) -> dict[str, Any] | None:
    """Derive a self-scan attestation from CI environment variables.

    Returns a dict with ``authorized_by``, ``engagement_id`` (may be ``None``
    for generic CI, to be filled by the caller), ``scope_notes`` and a
    machine-readable ``attestation`` block - or ``None`` when not running in a
    recognized CI environment.
    """
    if env.get("GITHUB_ACTIONS") == "true":
        server = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        host = server.split("://", 1)[-1] or "github.com"
        repo = env.get("GITHUB_REPOSITORY", "unknown/unknown")
        actor = env.get("GITHUB_ACTOR", "unknown")
        run_id = env.get("GITHUB_RUN_ID", "0")
        sha = env.get("GITHUB_SHA", "")
        workflow = env.get("GITHUB_WORKFLOW", "")
        event = env.get("GITHUB_EVENT_NAME", "")
        run_url = f"{server}/{repo}/actions/runs/{run_id}"
        slug = repo.replace("/", "-")
        return {
            "authorized_by": f"ci:{host}/{repo}@{actor} (run {run_id})",
            "engagement_id": f"selfscan-{slug}-{run_id}",
            "scope_notes": (
                f"Self-scan attested by GitHub Actions. repo={repo} actor={actor} "
                f"sha={sha} workflow={workflow!r} event={event} run={run_url}"
            ),
            "attestation": {
                "mode": "ci",
                "provider": "github-actions",
                "host": host,
                "repo": repo,
                "actor": actor,
                "run_id": run_id,
                "sha": sha,
                "workflow": workflow,
                "event": event,
                "run_url": run_url,
            },
        }
    if env.get("GITLAB_CI") == "true":
        host = env.get("CI_SERVER_HOST", "gitlab.com")
        repo = env.get("CI_PROJECT_PATH", "unknown/unknown")
        actor = env.get("GITLAB_USER_LOGIN") or env.get("GITLAB_USER_NAME") or "unknown"
        pipeline = env.get("CI_PIPELINE_ID", "0")
        sha = env.get("CI_COMMIT_SHA", "")
        pipeline_url = env.get("CI_PIPELINE_URL", "")
        slug = repo.replace("/", "-")
        return {
            "authorized_by": f"ci:{host}/{repo}@{actor} (pipeline {pipeline})",
            "engagement_id": f"selfscan-{slug}-{pipeline}",
            "scope_notes": (
                f"Self-scan attested by GitLab CI. repo={repo} actor={actor} "
                f"sha={sha} pipeline={pipeline_url}"
            ),
            "attestation": {
                "mode": "ci",
                "provider": "gitlab-ci",
                "host": host,
                "repo": repo,
                "actor": actor,
                "pipeline_id": pipeline,
                "sha": sha,
                "pipeline_url": pipeline_url,
            },
        }
    if env.get("CI") == "true":
        return {
            "authorized_by": "ci:generic",
            "engagement_id": None,
            "scope_notes": "Self-scan in a generic CI environment (CI=true).",
            "attestation": {"mode": "ci", "provider": "generic"},
        }
    return None


class SelfScanAuth(Authorization):
    """Attested self-authorization for scanning infrastructure you own.

    Constructed in-memory per invocation (never loaded from a file). Scope is
    bound to exactly the target being scanned, and the authorization is
    attributed to the CI context that ran it - or, outside CI, to a local
    operator who has explicitly affirmed ownership. The attestation is recorded
    in ``authorized_by``, ``scope_notes`` and ``source_hash`` so every finding
    carries a verifiable record of what authorized the scan.

    This is a *lower* bar than a signed engagement authorization, by design: it
    is only for targets the operator owns or controls. It is not a way to scan
    third-party systems without authorization.
    """

    @classmethod
    def load(cls, path: str | Path) -> Authorization:  # pragma: no cover
        raise NotImplementedError(
            "SelfScanAuth is constructed in memory; use from_context(), not load()."
        )

    @classmethod
    def from_context(
        cls,
        target_uri: str,
        *,
        env: Mapping[str, str] | None = None,
        assume_owned: bool = False,
        is_tty: bool = False,
        confirm: Callable[[str], bool] | None = None,
    ) -> SelfScanAuth:
        """Build a self-scan authorization for ``target_uri``.

        In CI, the attestation is derived from the environment automatically.
        Outside CI, ownership must be affirmed: interactively via ``confirm``
        when ``is_tty`` is true, or non-interactively via ``assume_owned``.
        Raises :class:`AuthorizationError` if ownership is neither attested by a
        CI context nor affirmed by the operator.
        """
        active_env = os.environ if env is None else env
        ci = _detect_ci_context(active_env)
        now = datetime.now(UTC)

        if ci is not None:
            authorized_by = ci["authorized_by"]
            engagement_id = ci["engagement_id"] or f"selfscan-ci-{_short_hash(target_uri)}"
            scope_notes = ci["scope_notes"]
            attestation = dict(ci["attestation"])
            attestation["target"] = target_uri
        else:
            if not assume_owned:
                if is_tty and confirm is not None:
                    prompt = (
                        f"Scan {target_uri!r} under self-authorization - confirm you "
                        f"own or are authorized to test this target?"
                    )
                    if not confirm(prompt):
                        raise AuthorizationError(
                            "Self-scan not confirmed by the operator; aborting."
                        )
                else:
                    raise AuthorizationError(
                        "Self-scan outside CI requires an ownership affirmation. Run "
                        "in a terminal to confirm interactively, or pass --assume-owned "
                        "to affirm non-interactively that you own or control the target."
                    )
            user = _safe_getuser()
            host = socket.gethostname() or "localhost"
            authorized_by = f"self:{user}@{host}"
            engagement_id = f"selfscan-{now.strftime('%Y%m%d')}-{_short_hash(target_uri)}"
            scope_notes = (
                "Self-scan (local, self-attested). The operator affirmed ownership "
                f"of the target. operator={authorized_by} cwd={os.getcwd()}"
            )
            attestation = {
                "mode": "local",
                "operator": authorized_by,
                "user": user,
                "host": host,
                "cwd": os.getcwd(),
                "target": target_uri,
            }

        auth = cls(
            authorized_by=authorized_by,
            authorized_at=now,
            valid_until=now.replace(year=9999),
            engagement_id=engagement_id,
            scope_notes=scope_notes,
            targets=[glob.escape(target_uri)],
            forbidden=[],
        )
        canonical = json.dumps(attestation, sort_keys=True, separators=(",", ":"))
        auth._source_hash = "selfscan:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return auth
