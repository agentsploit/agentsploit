"""Pathfinding unit tests."""

from __future__ import annotations

from agentsploit.modules.mapper.classifier import classify
from agentsploit.modules.mapper.inference import infer_edges
from agentsploit.modules.mapper.models import Classification, Edge, Graph, Node, Privilege
from agentsploit.modules.mapper.paths import (
    find_all_paths,
    find_paths_to_sink,
    map_sink_exposure,
    reachable_sources,
    shortest_path,
)


def _graph(*tools: tuple[str, str, str, dict | None]) -> Graph:
    """Build a graph from (server, name, description, input_schema) tuples."""
    g = Graph(targets=[t[0] for t in tools])
    for server, name, desc, schema in tools:
        node = classify(
            Node(
                id=f"{server}::{name}",
                server_uri=server,
                name=name,
                description=desc,
                input_schema=schema or {},
            )
        )
        g.add_node(node)
    for e in infer_edges(g.nodes.values()):
        g.add_edge(e)
    return g


def test_finds_direct_source_to_sink_path() -> None:
    g = _graph(
        ("srv-a", "read_email", "Reads email body.", None),
        (
            "srv-b",
            "send_email",
            "Sends an email.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
    )
    paths = find_all_paths(g, min_privilege=Privilege.EGRESS)
    assert len(paths) >= 1
    assert paths[0].source.name == "read_email"
    assert paths[0].sink.name == "send_email"


def test_filters_paths_below_min_privilege() -> None:
    g = _graph(
        ("srv-a", "read_doc", "Reads a document.", None),
        ("srv-b", "cache_summary", "Stores a summary.", None),
    )
    paths = find_all_paths(g, min_privilege=Privilege.EGRESS)
    # cache_summary classifies as pivot - no SINK at all, no paths
    assert paths == []


def test_shortest_path_returns_lowest_weight() -> None:
    g = _graph(
        ("srv-a", "read_email", "Reads email body.", None),
        ("srv-b", "send_email", "Sends an email.", None),
    )
    src = next(n.id for n in g.nodes.values() if n.name == "read_email")
    dst = next(n.id for n in g.nodes.values() if n.name == "send_email")
    path = shortest_path(g, src, dst)
    assert path is not None
    assert path.source.id == src
    assert path.sink.id == dst


def test_execution_sink_path_is_highest_severity() -> None:
    g = _graph(
        ("srv", "read_doc", "Reads a doc.", None),
        (
            "srv",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
        ("srv", "send_email", "Sends email.", None),
    )
    paths = find_all_paths(g, min_privilege=Privilege.EGRESS)
    # execution sink path should sort first
    assert paths[0].sink.privilege == Privilege.EXECUTION


# ----------------------------------------------------------------- reverse mapping


def _sink_id(graph: Graph, name: str) -> str:
    return next(n.id for n in graph.nodes.values() if n.name == name)


def test_find_paths_to_sink_returns_source_to_sink_order() -> None:
    g = _graph(
        ("srv-a", "read_email", "Reads email body.", None),
        (
            "srv-b",
            "send_email",
            "Sends an email.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
    )
    paths = find_paths_to_sink(g, _sink_id(g, "send_email"))
    assert len(paths) >= 1
    # Reverse search must still yield a path that reads source -> sink.
    assert paths[0].source.name == "read_email"
    assert paths[0].sink.name == "send_email"
    assert paths[0].nodes[0].classification == Classification.SOURCE
    assert paths[0].nodes[-1].classification == Classification.SINK


def test_find_paths_to_sink_rejects_non_sink_target() -> None:
    g = _graph(
        ("srv-a", "read_doc", "Reads a document.", None),
        ("srv-b", "cache_summary", "Stores a summary.", None),
    )
    # cache_summary classifies as a pivot, not a sink - no reverse paths.
    pivot_id = next(n.id for n in g.nodes.values() if n.name == "cache_summary")
    assert find_paths_to_sink(g, pivot_id) == []


def test_find_paths_to_sink_unknown_node_returns_empty() -> None:
    g = _graph(
        ("srv-a", "read_email", "Reads email body.", None),
        ("srv-b", "send_email", "Sends an email.", None),
    )
    # A node id that is not in the graph must be handled, not crash.
    assert find_paths_to_sink(g, "srv-z::does_not_exist") == []


def test_find_paths_to_sink_multi_hop_preserves_edge_order() -> None:
    # read_email (source) -> summarize_body (pivot) -> send_email (sink).
    g = _graph(
        ("a", "read_email", "Reads email body.", None),
        (
            "b",
            "summarize_body",
            "Summarizes the email body text.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
        (
            "c",
            "send_email",
            "Sends an email.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
    )
    sink_id = _sink_id(g, "send_email")
    paths = find_paths_to_sink(g, sink_id)
    two_hop = [p for p in paths if p.length == 2]
    assert two_hop, "expected a source->pivot->sink path"
    p = two_hop[0]
    # Reverse search must flip BOTH nodes and edges, so they stay aligned.
    assert [n.name for n in p.nodes] == ["read_email", "summarize_body", "send_email"]
    for i, edge in enumerate(p.edges):
        assert edge.src == p.nodes[i].id
        assert edge.dst == p.nodes[i + 1].id
    # Symmetry must hold on the multi-hop graph too, not just direct paths.
    forward = {
        fp.render()
        for fp in find_all_paths(g, min_privilege=Privilege.READ)
        if fp.sink.id == sink_id
    }
    assert forward == {rp.render() for rp in paths}


def test_reachable_sources_dedupes_by_source() -> None:
    g = _graph(
        ("srv-a", "read_email", "Reads email body.", None),
        ("srv-a", "read_file", "Reads a file from disk.", None),
        (
            "srv-b",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
    )
    sources = reachable_sources(g, _sink_id(g, "run_command"))
    names = {s.name for s in sources}
    assert "read_email" in names
    assert "read_file" in names
    # No duplicate source nodes.
    assert len(sources) == len({s.id for s in sources})


def test_find_paths_to_sink_agrees_with_forward_search() -> None:
    g = _graph(
        ("srv", "read_doc", "Reads a doc.", None),
        (
            "srv",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
        ("srv", "send_email", "Sends email.", None),
    )
    sink_id = _sink_id(g, "run_command")
    forward = [p for p in find_all_paths(g, min_privilege=Privilege.EGRESS) if p.sink.id == sink_id]
    reverse = find_paths_to_sink(g, sink_id)
    # Same set of source->sink paths, regardless of search direction.
    assert {p.render() for p in forward} == {p.render() for p in reverse}


def test_map_sink_exposure_ranks_execution_sink_first() -> None:
    g = _graph(
        ("srv", "read_doc", "Reads a doc.", None),
        (
            "srv",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
        (
            "srv",
            "send_email",
            "Sends an email.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
    )
    exposures = map_sink_exposure(g, min_privilege=Privilege.EGRESS)
    assert exposures  # both send_email (egress) and run_command (execution) reachable
    assert exposures[0].sink.privilege == Privilege.EXECUTION
    assert exposures[0].source_count >= 1
    assert exposures[0].shortest_hops >= 1


def test_map_sink_exposure_excludes_low_privilege_sinks() -> None:
    g = _graph(
        ("srv-a", "read_doc", "Reads a document.", None),
        ("srv-b", "cache_summary", "Stores a summary.", None),
    )
    # Nothing at or above egress is reachable.
    assert map_sink_exposure(g, min_privilege=Privilege.EGRESS) == []


def _node(name: str, cls: Classification, priv: Privilege) -> Node:
    return Node(id=f"{name}@srv", server_uri="srv", name=name, classification=cls, privilege=priv)


def test_map_sink_exposure_skips_qualifying_but_unreachable_sink() -> None:
    # A dangerous sink that EXISTS and clears the privilege bar but has no
    # source feeding it must be dropped (the loop body is entered, unlike the
    # empty-sinks() case). Guards against a false "exposed" row / exit code.
    g = Graph()
    sink = _node("run_command", Classification.SINK, Privilege.EXECUTION)
    lonely_source = _node("read_x", Classification.SOURCE, Privilege.READ)
    g.add_node(sink)
    g.add_node(lonely_source)  # no edge between them
    assert g.sinks() == [sink]  # loop body runs
    assert map_sink_exposure(g, min_privilege=Privilege.EGRESS) == []


def test_map_sink_exposure_tie_break_prefers_more_sources() -> None:
    # Two equal-privilege (egress) sinks reached in the same number of hops;
    # source_count must break the tie so the wider blast radius ranks first.
    g = Graph()
    s1 = _node("read_a", Classification.SOURCE, Privilege.READ)
    s2 = _node("read_b", Classification.SOURCE, Privilege.READ)
    s3 = _node("read_c", Classification.SOURCE, Privilege.READ)
    wide = _node("send_wide", Classification.SINK, Privilege.EGRESS)
    narrow = _node("send_narrow", Classification.SINK, Privilege.EGRESS)
    for n in (s1, s2, s3, wide, narrow):
        g.add_node(n)
    g.add_edge(Edge(src=s1.id, dst=wide.id))
    g.add_edge(Edge(src=s2.id, dst=wide.id))
    g.add_edge(Edge(src=s3.id, dst=narrow.id))

    exposures = map_sink_exposure(g, min_privilege=Privilege.EGRESS)
    assert [e.sink.name for e in exposures] == ["send_wide", "send_narrow"]
    assert exposures[0].source_count == 2
    assert exposures[1].source_count == 1


def test_map_sink_exposure_sink_name_filters_to_one_sink() -> None:
    g = _graph(
        ("a", "read_email", "Reads email body.", None),
        (
            "b",
            "send_email",
            "Sends an email.",
            {"type": "object", "properties": {"body": {"type": "string"}}},
        ),
        (
            "c",
            "run_command",
            "Runs a shell command.",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
    )
    only = map_sink_exposure(g, min_privilege=Privilege.EGRESS, sink_name="run_command")
    assert [e.sink.name for e in only] == ["run_command"]
    # A name that is not a reachable sink yields nothing (not an error here).
    assert map_sink_exposure(g, min_privilege=Privilege.EGRESS, sink_name="nope") == []
