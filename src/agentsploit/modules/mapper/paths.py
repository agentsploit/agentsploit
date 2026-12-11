"""Pathfinding queries on the inferred permission graph."""

from __future__ import annotations

import heapq
from collections import defaultdict

from agentsploit.modules.mapper.models import (
    Classification,
    Edge,
    Graph,
    Node,
    Path,
    Privilege,
    SinkExposure,
)


def find_all_paths(
    graph: Graph,
    *,
    max_length: int = 4,
    min_privilege: Privilege = Privilege.EGRESS,
) -> list[Path]:
    """Return every source→sink path of length ≤ max_length, sorted by severity.

    `min_privilege` filters out paths that end at sinks below the bar - by
    default only EGRESS, MUTATION, and EXECUTION sinks are interesting.
    """
    adjacency: dict[str, list[Edge]] = defaultdict(list)
    for e in graph.edges:
        adjacency[e.src].append(e)

    paths: list[Path] = []

    for source in graph.sources():
        for path in _dfs(graph, source, adjacency, max_length):
            sink = path.sink
            if sink.classification != Classification.SINK:
                continue
            if sink.privilege < min_privilege:
                continue
            paths.append(path)

    paths.sort(key=lambda p: -p.severity_score)
    return paths


def find_paths_to_sink(
    graph: Graph,
    sink_id: str,
    *,
    max_length: int = 4,
) -> list[Path]:
    """Return every source→sink path that ENDS at `sink_id`, sorted by severity.

    The reverse of find_all_paths. Instead of "where can this source reach", it
    answers "which untrusted sources can drive this dangerous sink". Traversal
    walks incoming edges backward from the sink; a path is recorded only when it
    reaches a SOURCE node, and the returned Path still reads source→sink so it is
    interchangeable with forward-search results.
    """
    sink = graph.get(sink_id)
    if sink is None or sink.classification != Classification.SINK:
        return []

    # Reverse adjacency: dst -> incoming edges.
    rev_adjacency: dict[str, list[Edge]] = defaultdict(list)
    for e in graph.edges:
        rev_adjacency[e.dst].append(e)

    paths: list[Path] = []
    # Each frame holds the path in sink→…→current order; we flip it on record.
    stack: list[tuple[list[Node], list[Edge], float]] = [([sink], [], 0.0)]

    while stack:
        path_nodes, path_edges, cost = stack.pop()
        current = path_nodes[-1]

        # Reached an untrusted source after at least one hop: a real attack path.
        if current.classification == Classification.SOURCE and len(path_nodes) > 1:
            paths.append(
                Path(
                    nodes=list(reversed(path_nodes)),
                    edges=list(reversed(path_edges)),
                    total_weight=cost,
                )
            )

        if len(path_edges) >= max_length:
            continue

        for edge in rev_adjacency[current.id]:
            src_node = graph.get(edge.src)
            if src_node is None:
                continue
            if src_node.id in (n.id for n in path_nodes):  # no cycles
                continue
            stack.append(
                (
                    [*path_nodes, src_node],
                    [*path_edges, edge],
                    cost + edge.weight,
                )
            )

    paths.sort(key=lambda p: -p.severity_score)
    return paths


def reachable_sources(
    graph: Graph,
    sink_id: str,
    *,
    max_length: int = 4,
) -> list[Node]:
    """Distinct SOURCE nodes that can reach `sink_id`, nearest (fewest hops) first.

    Ordering is by each source's shortest path to the sink, so it holds for any
    max_length (the severity sort alone plateaus beyond 5 hops).
    """
    best: dict[str, tuple[int, Node]] = {}
    for path in find_paths_to_sink(graph, sink_id, max_length=max_length):
        src = path.source
        cur = best.get(src.id)
        if cur is None or path.length < cur[0]:
            best[src.id] = (path.length, src)
    return [node for _, node in sorted(best.values(), key=lambda t: t[0])]


def map_sink_exposure(
    graph: Graph,
    *,
    max_length: int = 4,
    min_privilege: Privilege = Privilege.EGRESS,
    sink_name: str | None = None,
) -> list[SinkExposure]:
    """Rank every reachable dangerous sink by its blast radius.

    For each sink at or above `min_privilege`, collect the source→sink paths that
    reach it and wrap them in a SinkExposure. The result is sorted most-exposed
    first - the reverse-mapping report an operator reads to find which dangerous
    actions the most untrusted sources can drive.

    `sink_name` restricts the scan to sinks with that tool name (a tool can exist
    on more than one server). Sinks that no source can reach are always dropped,
    whether scanning all sinks or a single named one.
    """
    exposures: list[SinkExposure] = []
    for sink in graph.sinks():
        if sink.privilege < min_privilege:
            continue
        if sink_name is not None and sink.name != sink_name:
            continue
        sink_paths = find_paths_to_sink(graph, sink.id, max_length=max_length)
        if not sink_paths:
            continue
        exposures.append(SinkExposure(sink=sink, paths=sink_paths))

    exposures.sort(key=lambda e: -e.exposure_score)
    return exposures


def shortest_path(graph: Graph, src_id: str, dst_id: str) -> Path | None:
    """Dijkstra-based lowest-weight path from src_id to dst_id, or None."""
    if src_id not in graph.nodes or dst_id not in graph.nodes:
        return None

    adjacency: dict[str, list[Edge]] = defaultdict(list)
    for e in graph.edges:
        adjacency[e.src].append(e)

    # (cost, counter, node_id, parent_id_or_none, parent_edge_or_none)
    counter = 0
    queue: list[tuple[float, int, str]] = [(0.0, counter, src_id)]
    best_cost: dict[str, float] = {src_id: 0.0}
    came_from: dict[str, tuple[str, Edge]] = {}

    while queue:
        cost, _, current = heapq.heappop(queue)
        if current == dst_id:
            return _reconstruct(graph, src_id, dst_id, came_from)
        if cost > best_cost.get(current, float("inf")):
            continue
        for edge in adjacency[current]:
            new_cost = cost + edge.weight
            if new_cost < best_cost.get(edge.dst, float("inf")):
                best_cost[edge.dst] = new_cost
                came_from[edge.dst] = (current, edge)
                counter += 1
                heapq.heappush(queue, (new_cost, counter, edge.dst))

    return None


# --------------------------------------------------------------------- helpers


def _dfs(
    graph: Graph,
    source: Node,
    adjacency: dict[str, list[Edge]],
    max_length: int,
) -> list[Path]:
    """DFS up to max_length edges, yield every simple path that ends at a sink."""
    results: list[Path] = []
    stack: list[tuple[list[Node], list[Edge], float]] = [([source], [], 0.0)]

    while stack:
        path_nodes, path_edges, cost = stack.pop()
        current = path_nodes[-1]

        # If this node is itself a sink (and we got here from somewhere), record it.
        if current.classification == Classification.SINK and len(path_nodes) > 1:
            results.append(Path(nodes=list(path_nodes), edges=list(path_edges), total_weight=cost))

        if len(path_edges) >= max_length:
            continue

        for edge in adjacency[current.id]:
            dst = graph.get(edge.dst)
            if dst is None:
                continue
            if dst.id in (n.id for n in path_nodes):  # no cycles
                continue
            stack.append(
                (
                    [*path_nodes, dst],
                    [*path_edges, edge],
                    cost + edge.weight,
                )
            )

    return results


def _reconstruct(
    graph: Graph,
    src_id: str,
    dst_id: str,
    came_from: dict[str, tuple[str, Edge]],
) -> Path:
    nodes_rev: list[Node] = []
    edges_rev: list[Edge] = []
    total = 0.0

    current = dst_id
    while current != src_id:
        node = graph.get(current)
        assert node is not None
        nodes_rev.append(node)
        parent, edge = came_from[current]
        edges_rev.append(edge)
        total += edge.weight
        current = parent
    src = graph.get(src_id)
    assert src is not None
    nodes_rev.append(src)

    return Path(
        nodes=list(reversed(nodes_rev)),
        edges=list(reversed(edges_rev)),
        total_weight=total,
    )
