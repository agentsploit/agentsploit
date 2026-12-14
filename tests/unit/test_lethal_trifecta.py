"""Tests for the lethal_trifecta composition check and its data-flow detector."""

from __future__ import annotations

from agentsploit.modules.mcp.checks.capability import (
    EGRESS,
    PRIVATE_READ,
    UNTRUSTED_INPUT,
    dataflow_labels,
)
from agentsploit.modules.mcp.checks.lethal_trifecta import LethalTrifectaCheck
from agentsploit.modules.mcp.client import MCPInventory


def _run(*tools: dict) -> list:
    return list(LethalTrifectaCheck().run(MCPInventory(tools=list(tools))))


# ------------------------------------------------------------ dataflow detector


def test_private_read_needs_verb_and_noun() -> None:
    assert dataflow_labels({"name": "read_notes"}) == {PRIVATE_READ}
    # read verb without a private noun is not a private read
    assert PRIVATE_READ not in dataflow_labels({"name": "read_page"})


def test_untrusted_from_web_verb() -> None:
    assert dataflow_labels({"name": "fetch_url"}) == {UNTRUSTED_INPUT}
    assert dataflow_labels({"name": "scrape_site"}) == {UNTRUSTED_INPUT}


def test_email_reader_is_both_private_and_untrusted() -> None:
    assert dataflow_labels({"name": "read_email"}) == {PRIVATE_READ, UNTRUSTED_INPUT}


def test_egress_leg() -> None:
    assert dataflow_labels({"name": "send_webhook"}) == {EGRESS}
    assert dataflow_labels({"name": "post_reply"}) == {EGRESS}


def test_untrusted_from_description_phrase() -> None:
    labels = dataflow_labels(
        {"name": "loader", "description": "Loads remote content from the web."}
    )
    assert UNTRUSTED_INPUT in labels


# ------------------------------------------------------------ the check


def test_all_three_legs_fire_once() -> None:
    results = _run(
        {"name": "read_notes"},
        {"name": "fetch_url"},
        {"name": "send_webhook"},
    )
    assert len(results) == 1
    assert results[0].target_item == "server:lethal-trifecta"
    ev = results[0].evidence_extra or {}
    assert ev["private_read_tools"] == ["read_notes"]
    assert ev["untrusted_input_tools"] == ["fetch_url"]
    assert ev["egress_tools"] == ["send_webhook"]


def test_two_tool_trifecta_via_email_reader() -> None:
    results = _run({"name": "read_email"}, {"name": "post_reply"})
    assert len(results) == 1


def test_missing_egress_is_clean() -> None:
    assert _run({"name": "read_notes"}, {"name": "fetch_url"}) == []


def test_missing_untrusted_is_clean() -> None:
    assert _run({"name": "read_notes"}, {"name": "send_webhook"}) == []


def test_missing_private_is_clean() -> None:
    assert _run({"name": "fetch_url"}, {"name": "send_webhook"}) == []


def test_only_reads_is_clean() -> None:
    assert _run({"name": "read_notes"}, {"name": "list_records"}) == []


def test_empty_inventory_is_clean() -> None:
    assert _run() == []
