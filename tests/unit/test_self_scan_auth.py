"""Self-scan authorization tests.

Self-scan derives an *attested* authorization from the CI context (or an
affirmed local operator) and binds scope to exactly the target being scanned.
These tests pin the safety properties: scope-binding, the local affirmation
gate, and the attestation recorded for audit.
"""

from __future__ import annotations

import pytest

from agentsploit.core import AuthorizationError, SelfScanAuth

_GITHUB_ENV = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY": "acme/agent-svc",
    "GITHUB_ACTOR": "octocat",
    "GITHUB_RUN_ID": "123",
    "GITHUB_SHA": "deadbeef",
    "GITHUB_WORKFLOW": "ci",
    "GITHUB_EVENT_NAME": "pull_request",
}

_TARGET = "stdio://./server.py"


def test_github_ci_attestation() -> None:
    auth = SelfScanAuth.from_context(_TARGET, env=_GITHUB_ENV)
    assert auth.authorized_by == "ci:github.com/acme/agent-svc@octocat (run 123)"
    assert auth.engagement_id == "selfscan-acme-agent-svc-123"
    assert auth.source_hash.startswith("selfscan:")
    assert "actions/runs/123" in auth.scope_notes
    # Scope is bound to exactly the scanned target.
    assert auth.targets == [_TARGET]


def test_scope_binds_to_exact_target() -> None:
    auth = SelfScanAuth.from_context(_TARGET, env=_GITHUB_ENV)
    auth.check(_TARGET)  # the scanned target is authorized
    with pytest.raises(AuthorizationError, match="not in authorized scope"):
        auth.check("http://someone-elses-host.example.com")


def test_glob_in_target_is_escaped() -> None:
    # A target containing glob metacharacters must not become a wildcard.
    target = "http://host/*wild"
    auth = SelfScanAuth.from_context(target, env=_GITHUB_ENV)
    auth.check(target)  # the literal target still matches
    with pytest.raises(AuthorizationError):
        auth.check("http://host/anythingwild")  # the '*' must not act as a wildcard


def test_local_non_tty_without_affirmation_refuses() -> None:
    with pytest.raises(AuthorizationError, match="requires an ownership affirmation"):
        SelfScanAuth.from_context(_TARGET, env={}, assume_owned=False, is_tty=False)


def test_local_assume_owned_builds_self_attestation() -> None:
    auth = SelfScanAuth.from_context(_TARGET, env={}, assume_owned=True, is_tty=False)
    assert auth.authorized_by.startswith("self:")
    assert auth.source_hash.startswith("selfscan:")
    assert auth.engagement_id.startswith("selfscan-")
    auth.check(_TARGET)


def test_local_tty_confirm_yes_builds() -> None:
    auth = SelfScanAuth.from_context(_TARGET, env={}, is_tty=True, confirm=lambda _msg: True)
    assert auth.authorized_by.startswith("self:")


def test_local_tty_confirm_no_refuses() -> None:
    with pytest.raises(AuthorizationError, match="not confirmed"):
        SelfScanAuth.from_context(_TARGET, env={}, is_tty=True, confirm=lambda _msg: False)


def test_gitlab_ci_attestation() -> None:
    env = {
        "GITLAB_CI": "true",
        "CI_SERVER_HOST": "gitlab.com",
        "CI_PROJECT_PATH": "acme/agent-svc",
        "GITLAB_USER_LOGIN": "octo",
        "CI_PIPELINE_ID": "77",
        "CI_COMMIT_SHA": "cafef00d",
        "CI_PIPELINE_URL": "https://gitlab.com/acme/agent-svc/-/pipelines/77",
    }
    auth = SelfScanAuth.from_context(_TARGET, env=env)
    assert auth.authorized_by == "ci:gitlab.com/acme/agent-svc@octo (pipeline 77)"
    assert auth.engagement_id == "selfscan-acme-agent-svc-77"


def test_generic_ci_uses_target_hashed_engagement() -> None:
    auth = SelfScanAuth.from_context(_TARGET, env={"CI": "true"})
    assert auth.authorized_by == "ci:generic"
    assert auth.engagement_id.startswith("selfscan-ci-")


def test_distinct_contexts_produce_distinct_source_hashes() -> None:
    a = SelfScanAuth.from_context(_TARGET, env=_GITHUB_ENV)
    b = SelfScanAuth.from_context("stdio://./other.py", env=_GITHUB_ENV)
    assert a.source_hash != b.source_hash


def test_cannot_load_from_file() -> None:
    with pytest.raises(NotImplementedError):
        SelfScanAuth.load("whatever.yaml")


def test_load_auth_rejects_multiple_modes() -> None:
    import typer

    from agentsploit.cli import _load_auth

    with pytest.raises(typer.BadParameter, match="exactly one"):
        _load_auth(None, training=True, target_uri=_TARGET, self_scan=True)
