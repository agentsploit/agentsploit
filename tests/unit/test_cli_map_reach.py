"""CLI tests for `agentsploit map reach` (the reverse-mapping command).

These pin the user-facing contract - exit codes, the --to filter and its error
cases, --min-privilege / --format validation, and the JSON payload shape - which
the pure-function tests in test_mapper_paths.py do not exercise.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentsploit.cli import app
from agentsploit.modules.mapper.classifier import classify
from agentsploit.modules.mapper.exporter import to_json
from agentsploit.modules.mapper.inference import infer_edges
from agentsploit.modules.mapper.models import Graph, Node

runner = CliRunner()


def _write_graph(tmp_path: Path, *tools: tuple[str, str, str, dict | None]) -> Path:
    g = Graph(targets=list({t[0] for t in tools}))
    for server, name, desc, schema in tools:
        g.add_node(
            classify(
                Node(
                    id=f"{server}::{name}",
                    server_uri=server,
                    name=name,
                    description=desc,
                    input_schema=schema or {},
                )
            )
        )
    for e in infer_edges(g.nodes.values()):
        g.add_edge(e)
    path = tmp_path / "graph.json"
    path.write_text(to_json(g), encoding="utf-8")
    return path


def _reachable(tmp_path: Path) -> Path:
    return _write_graph(
        tmp_path,
        ("mail", "read_email", "Reads an email body from the inbox.", None),
        (
            "sh",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
    )


def _unreachable(tmp_path: Path) -> Path:
    # run_command is a dangerous sink, but nothing feeds it.
    return _write_graph(
        tmp_path,
        (
            "sh",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
        ("x", "cache_summary", "Stores a summary.", None),
    )


def test_reach_exits_1_and_names_sink_when_exposed(tmp_path: Path) -> None:
    result = runner.invoke(app, ["map", "reach", "-g", str(_reachable(tmp_path))])
    assert result.exit_code == 1
    assert "run_command" in result.stdout


def test_reach_exits_0_when_nothing_reachable(tmp_path: Path) -> None:
    result = runner.invoke(app, ["map", "reach", "-g", str(_unreachable(tmp_path))])
    assert result.exit_code == 0
    assert "No source can reach" in result.stdout


def test_reach_to_unreachable_sink_exits_0(tmp_path: Path) -> None:
    # A named sink that exists and clears the bar but is unreachable: clean, not risky.
    result = runner.invoke(
        app, ["map", "reach", "-g", str(_unreachable(tmp_path)), "--to", "run_command"]
    )
    assert result.exit_code == 0
    assert "run_command" in result.stdout


def test_reach_to_nonexistent_tool_is_bad_parameter(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["map", "reach", "-g", str(_reachable(tmp_path)), "--to", "does_not_exist"]
    )
    assert result.exit_code == 2
    assert "No tool named" in result.output


def test_reach_to_non_sink_is_bad_parameter(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["map", "reach", "-g", str(_unreachable(tmp_path)), "--to", "cache_summary"]
    )
    assert result.exit_code == 2
    assert "not a sink" in result.output


def test_reach_bad_min_privilege_is_bad_parameter(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["map", "reach", "-g", str(_reachable(tmp_path)), "--min-privilege", "bogus"]
    )
    assert result.exit_code == 2
    assert "Unknown privilege" in result.output


def test_reach_sarif_format_is_rejected(tmp_path: Path) -> None:
    # reach is rich/json-only; sarif must error, not silently render rich.
    result = runner.invoke(
        app, ["map", "reach", "-g", str(_reachable(tmp_path)), "--format", "sarif"]
    )
    assert result.exit_code == 2
    assert "Unknown format" in result.output


def test_reach_json_payload_shape(tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    result = runner.invoke(
        app,
        ["map", "reach", "-g", str(_reachable(tmp_path)), "--format", "json", "--out", str(out)],
    )
    assert result.exit_code == 1
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert len(payload) == 1
    entry = payload[0]
    assert set(entry) == {
        "sink",
        "server",
        "privilege",
        "source_count",
        "shortest_hops",
        "crosses_agents",
        "sources",
        "paths",
    }
    assert entry["sink"] == "run_command"
    assert entry["privilege"] == "execution"
    assert entry["source_count"] == 1
    assert entry["sources"] == ["read_email"]
    assert entry["crosses_agents"] is False  # single-agent graph
