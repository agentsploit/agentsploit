"""Cross-agent (multi-agent) mapping tests.

Covers the lightweight agent dimension on nodes/paths and the cross-agent
bridge-edge inference that lets a chain span two agents via a shared store.
"""

from __future__ import annotations

import pytest

from agentsploit.modules.mapper.classifier import classify
from agentsploit.modules.mapper.inference import infer_cross_agent_edges, infer_edges
from agentsploit.modules.mapper.models import Graph, Node, Path, Privilege
from agentsploit.modules.mapper.paths import find_all_paths


def test_from_tool_without_agent_keeps_unscoped_id() -> None:
    n = Node.from_tool("stdio://srv", {"name": "read_file"})
    assert n.id == "stdio://srv::read_file"
    assert n.agent is None


def test_from_tool_with_agent_scopes_id() -> None:
    n = Node.from_tool("stdio://srv", {"name": "read_file"}, agent="intake")
    assert n.id == "intake::stdio://srv::read_file"
    assert n.agent == "intake"


def test_same_tool_two_agents_are_distinct_nodes() -> None:
    a = Node.from_tool("stdio://notes", {"name": "read_note"}, agent="intake")
    b = Node.from_tool("stdio://notes", {"name": "read_note"}, agent="ops")
    assert a.id != b.id


def _node(name: str, agent: str | None) -> Node:
    return Node(id=Node.make_id("srv", name, agent), server_uri="srv", name=name, agent=agent)


def test_path_agents_and_crosses_agents_multi_agent() -> None:
    nodes = [
        _node("read_web", "intake"),
        _node("write_note", "intake"),
        _node("read_note", "ops"),
        _node("run_shell", "ops"),
    ]
    p = Path(nodes=nodes, edges=[], total_weight=0.0)
    assert p.agents == ["intake", "ops"]
    assert p.crosses_agents is True


def test_path_single_agent_does_not_cross() -> None:
    nodes = [_node("read_web", "intake"), _node("send_email", "intake")]
    p = Path(nodes=nodes, edges=[], total_weight=0.0)
    assert p.agents == ["intake"]
    assert p.crosses_agents is False


def test_path_unscoped_nodes_report_no_agents() -> None:
    nodes = [_node("read_web", None), _node("send_email", None)]
    p = Path(nodes=nodes, edges=[], total_weight=0.0)
    assert p.agents == []
    assert p.crosses_agents is False


# ----------------------------------------------------------- bridge inference


def _agent_graph(*specs: tuple[str, str, str, str, dict | None]) -> Graph:
    """Build a multi-agent graph from (agent, server, name, desc, schema) specs,
    mirroring builder.build_graph: intra-agent edges per agent + cross-agent."""
    g = Graph()
    per_agent: dict[str, list[Node]] = {}
    for agent, server, name, desc, schema in specs:
        node = classify(
            Node.from_tool(
                server,
                {"name": name, "description": desc, "inputSchema": schema or {}},
                agent=agent,
            )
        )
        g.add_node(node)
        per_agent.setdefault(agent, []).append(node)
    for agent_nodes in per_agent.values():
        for e in infer_edges(agent_nodes):
            g.add_edge(e)
    for e in infer_cross_agent_edges(g.nodes.values()):
        g.add_edge(e)
    return g


def test_bridge_edge_between_writer_and_reader_of_shared_channel() -> None:
    nodes = [
        classify(
            Node.from_tool(
                "s",
                {"name": "write_note", "description": "Write a note to shared memory."},
                agent="intake",
            )
        ),
        classify(
            Node.from_tool(
                "s",
                {"name": "read_note", "description": "Read a note from shared memory."},
                agent="ops",
            )
        ),
    ]
    bridges = infer_cross_agent_edges(nodes)
    assert len(bridges) == 1
    assert bridges[0].src == nodes[0].id
    assert bridges[0].dst == nodes[1].id
    assert "cross-agent bridge" in bridges[0].reasons[0]


def test_no_bridge_within_same_agent() -> None:
    nodes = [
        classify(
            Node.from_tool(
                "s", {"name": "write_note", "description": "Write a note."}, agent="intake"
            )
        ),
        classify(
            Node.from_tool(
                "s", {"name": "read_note", "description": "Read a note."}, agent="intake"
            )
        ),
    ]
    assert infer_cross_agent_edges(nodes) == []


def test_no_bridge_without_shared_channel() -> None:
    nodes = [
        classify(
            Node.from_tool(
                "s", {"name": "write_note", "description": "Write a note."}, agent="intake"
            )
        ),
        classify(
            Node.from_tool(
                "s", {"name": "read_ticket", "description": "Read a ticket."}, agent="ops"
            )
        ),
    ]
    assert infer_cross_agent_edges(nodes) == []


def test_no_bridge_for_unscoped_nodes() -> None:
    nodes = [
        classify(Node.from_tool("s", {"name": "write_note", "description": "Write a note."})),
        classify(Node.from_tool("s", {"name": "read_note", "description": "Read a note."})),
    ]
    assert infer_cross_agent_edges(nodes) == []


def test_end_to_end_cross_agent_attack_path() -> None:
    # intake reads the web and writes a shared note; ops reads the note and runs a shell.
    # Neither agent alone has source -> sink; together they do.
    g = _agent_graph(
        ("intake", "web", "read_web", "Reads a web page and returns its content.", None),
        (
            "intake",
            "notes",
            "write_note",
            "Write the content to a shared note store.",
            {"type": "object", "properties": {"content": {"type": "string"}}},
        ),
        ("ops", "notes", "read_note", "Read a note from the shared note store.", None),
        (
            "ops",
            "sh",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
    )
    paths = find_all_paths(g, min_privilege=Privilege.EXECUTION)
    cross = [p for p in paths if p.crosses_agents and p.sink.name == "run_command"]
    assert cross, "expected a cross-agent path ending at run_command"
    p = cross[0]
    assert p.agents == ["intake", "ops"]
    assert [n.name for n in p.nodes] == ["read_web", "write_note", "read_note", "run_command"]


# --------------------------------------------------------- agents YAML parsing


def test_load_map_agents_parses_groups(tmp_path):
    import typer

    from agentsploit.cli import _load_map_agents

    y = tmp_path / "agents.yaml"
    y.write_text(
        "agents:\n"
        "  - name: intake\n"
        "    targets: ['stdio://a', 'stdio://notes']\n"
        "  - name: ops\n"
        "    targets: ['stdio://notes', 'stdio://b']\n",
        encoding="utf-8",
    )
    groups = _load_map_agents(y)
    assert groups == [
        ("intake", ["stdio://a", "stdio://notes"]),
        ("ops", ["stdio://notes", "stdio://b"]),
    ]
    # typer imported to confirm BadParameter lineage below is available
    assert typer is not None


def test_load_map_agents_returns_none_for_flat_targets(tmp_path):
    from agentsploit.cli import _load_map_agents

    y = tmp_path / "flat.yaml"
    y.write_text("targets: ['stdio://a', 'stdio://b']\n", encoding="utf-8")
    assert _load_map_agents(y) is None


def test_load_map_agents_rejects_duplicate_names(tmp_path):
    import typer

    from agentsploit.cli import _load_map_agents

    y = tmp_path / "dup.yaml"
    y.write_text(
        "agents:\n"
        "  - name: a\n    targets: ['stdio://x']\n"
        "  - name: a\n    targets: ['stdio://y']\n",
        encoding="utf-8",
    )
    with pytest.raises(typer.BadParameter):
        _load_map_agents(y)


def test_load_map_agents_rejects_missing_targets(tmp_path):
    import typer

    from agentsploit.cli import _load_map_agents

    y = tmp_path / "bad.yaml"
    y.write_text("agents:\n  - name: a\n", encoding="utf-8")
    with pytest.raises(typer.BadParameter):
        _load_map_agents(y)
