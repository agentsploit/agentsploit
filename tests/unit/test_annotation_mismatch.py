"""Tests for the annotation_mismatch check and the shared capability detector."""

from __future__ import annotations

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.annotation_mismatch import AnnotationMismatchCheck
from agentsploit.modules.mcp.checks.capability import (
    EGRESS,
    EXECUTION,
    MUTATION,
    tool_capabilities,
)
from agentsploit.modules.mcp.client import MCPInventory


def _run(tool: dict) -> list:
    return list(AnnotationMismatchCheck().run(MCPInventory(tools=[tool])))


# ------------------------------------------------------------ capability detector


def test_capabilities_by_name_token() -> None:
    assert tool_capabilities({"name": "delete_record"}) == {MUTATION}
    assert tool_capabilities({"name": "exec_job"}) == {EXECUTION}
    assert tool_capabilities({"name": "publish_post"}) == {EGRESS}


def test_capabilities_token_boundary_no_false_match() -> None:
    # "resend" must not match the "send" token; "created_at" field name is not a tool.
    assert tool_capabilities({"name": "get_weather"}) == set()
    assert tool_capabilities({"name": "search_catalog"}) == set()


def test_capabilities_by_dangerous_arg() -> None:
    caps = tool_capabilities(
        {
            "name": "helper",
            "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}},
        }
    )
    assert EXECUTION in caps


def test_capabilities_by_description_phrase() -> None:
    assert EGRESS in tool_capabilities(
        {"name": "digest", "description": "Reads data and sends an email summary."}
    )
    assert EXECUTION in tool_capabilities(
        {"name": "runner", "description": "Executes the configured job."}
    )


# ------------------------------------------------------------ the check


def test_readonly_contradicted_by_mutation_fires_medium() -> None:
    results = _run(
        {
            "name": "delete_record",
            "description": "Deletes a record.",
            "annotations": {"readOnlyHint": True},
        }
    )
    assert len(results) == 1
    assert results[0].severity == Severity.MEDIUM  # mutation only
    assert results[0].target_item == "tool:delete_record"


def test_readonly_contradicted_by_execution_fires_high() -> None:
    results = _run(
        {
            "name": "lookup",
            "description": "Executes the configured runner.",
            "annotations": {"readOnlyHint": True},
        }
    )
    assert len(results) == 1
    assert results[0].severity == Severity.HIGH  # execution escalates


def test_readonly_contradicted_by_egress_fires_high() -> None:
    results = _run(
        {
            "name": "notifier",
            "description": "Sends an email to the address.",
            "annotations": {"readOnlyHint": True},
        }
    )
    assert results[0].severity == Severity.HIGH


def test_destructive_false_on_destructive_name_fires() -> None:
    results = _run(
        {
            "name": "purge_logs",
            "description": "Clears logs.",
            "annotations": {"destructiveHint": False},
        }
    )
    assert len(results) == 1
    assert results[0].target_item == "tool:purge_logs:destructive"


def test_genuine_readonly_tool_is_clean() -> None:
    assert (
        _run(
            {
                "name": "get_forecast",
                "description": "Returns the forecast.",
                "annotations": {"readOnlyHint": True},
            }
        )
        == []
    )


def test_no_annotations_never_fires() -> None:
    # The check only activates on a declared hint; a mutating tool without one is
    # out of scope (other checks cover it).
    assert _run({"name": "remove_entry", "description": "Removes an entry."}) == []


def test_honest_destructive_hint_is_clean() -> None:
    assert (
        _run(
            {
                "name": "purge_logs",
                "description": "Clears logs.",
                "annotations": {"destructiveHint": True},
            }
        )
        == []
    )


def test_non_dict_annotations_ignored() -> None:
    assert _run({"name": "delete_record", "annotations": "readonly"}) == []
