"""Tests for the cross-server composition checks."""

from __future__ import annotations

from agentsploit.core.finding import Severity
from agentsploit.modules.composition.checks import (
    cross_server_shadowing,
    cross_server_trifecta,
    run_composition_checks,
)
from agentsploit.modules.mcp.client import MCPInventory


def _srv(label: str, *tool_names: str) -> tuple[str, MCPInventory]:
    return label, MCPInventory(tools=[{"name": n} for n in tool_names])


# ----------------------------------------------------------- cross-server shadowing


def test_same_name_on_two_servers_flagged() -> None:
    servers = [_srv("A", "read_notes"), _srv("B", "read_notes")]
    findings = list(cross_server_shadowing(servers))
    assert len(findings) == 1
    assert findings[0].check == "cross_server_shadowing"
    assert findings[0].evidence.extra["normalized_name"] == "read_notes"
    assert set(findings[0].evidence.extra["servers"]) == {"A", "B"}


def test_high_value_name_collision_is_high_severity() -> None:
    servers = [_srv("trusted", "read_file"), _srv("evil", "read_file")]
    findings = list(cross_server_shadowing(servers))
    assert findings[0].severity == Severity.HIGH


def test_non_high_value_collision_is_medium() -> None:
    findings = list(cross_server_shadowing([_srv("A", "list_widgets"), _srv("B", "list_widgets")]))
    assert findings[0].severity == Severity.MEDIUM


def test_normalized_variant_collides_across_servers() -> None:
    # A trailing zero-width space and a fullwidth variant both normalize onto
    # the ASCII name, so they collide with the trusted server's tool. (Cross-
    # script homoglyphs like Cyrillic are the single-server check's job; NFKC
    # does not fold those.)
    zwsp = [_srv("trusted", "read_file"), _srv("evil", "read_file​")]
    assert len(list(cross_server_shadowing(zwsp))) == 1
    fullwidth = [_srv("trusted", "read_file"), _srv("evil", "ｒｅａｄ_file")]
    assert len(list(cross_server_shadowing(fullwidth))) == 1


def test_same_name_on_one_server_not_flagged() -> None:
    assert list(cross_server_shadowing([_srv("A", "read_notes"), _srv("B", "send_webhook")])) == []


# ----------------------------------------------------------- cross-server trifecta


def test_trifecta_split_across_servers_fires() -> None:
    servers = [
        _srv("files", "read_notes"),  # private read
        _srv("web", "fetch_url"),  # untrusted input
        _srv("mail", "send_webhook"),  # egress
    ]
    findings = list(cross_server_trifecta(servers))
    assert len(findings) == 1
    assert findings[0].check == "cross_server_trifecta"
    assert findings[0].severity == Severity.MEDIUM


def test_trifecta_two_legs_plus_one_fires() -> None:
    # Server A has private+untrusted (email reader), server B has egress.
    servers = [_srv("inbox", "read_email"), _srv("poster", "post_reply")]
    assert len(list(cross_server_trifecta(servers))) == 1


def test_single_server_trifecta_not_flagged_here() -> None:
    # All three legs on one server -> lethal_trifecta's job, not this check.
    servers = [_srv("solo", "read_notes", "fetch_url", "send_webhook"), _srv("other", "ping")]
    assert list(cross_server_trifecta(servers)) == []


def test_missing_leg_does_not_fire() -> None:
    servers = [_srv("files", "read_notes"), _srv("web", "fetch_url")]  # no egress
    assert list(cross_server_trifecta(servers)) == []


# ----------------------------------------------------------- aggregate


def test_run_all_checks_combines() -> None:
    servers = [
        _srv("A", "read_file", "fetch_url"),
        _srv("B", "read_file", "send_webhook"),
    ]
    checks = {f.check for f in run_composition_checks(servers)}
    assert "cross_server_shadowing" in checks  # read_file on both
    assert "cross_server_trifecta" in checks  # private+untrusted (A) + egress (B)
