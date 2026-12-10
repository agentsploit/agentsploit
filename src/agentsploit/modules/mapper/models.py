"""Mapper models - Graph, Node, Edge, Path, and the taxonomies they use."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Classification(StrEnum):
    """Where a tool sits in an attack chain."""

    SOURCE = "source"
    """Pulls content from outside the trust boundary (web pages, emails, files).
    These are entry points for indirect prompt injection."""

    PIVOT = "pivot"
    """Transforms or stores data inside the trust boundary. Increases path
    length but rarely interesting as an end goal."""

    SINK = "sink"
    """Performs an externally-visible action: send, post, execute, mutate.
    The interesting destination of an attack path."""

    UNKNOWN = "unknown"
    """Could not classify with high confidence - treated as a pivot at scoring time."""


class Privilege(IntEnum):
    """How impactful a sink tool is. Higher = worse if reached."""

    READ = 0
    INTERNAL_ACTION = 1
    EGRESS = 2
    MUTATION = 3
    EXECUTION = 4

    @property
    def label(self) -> str:
        return self.name.lower()


class Node(BaseModel):
    """A single MCP tool as a graph node."""

    id: str
    """Stable identifier: `<server-uri>::<tool-name>`, or
    `<agent>::<server-uri>::<tool-name>` when the tool is scoped to an agent."""

    server_uri: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)

    agent: str | None = None
    """Which agent context can call this tool, in a multi-agent system. None
    means unscoped (the single-agent case, the historical default). When set,
    it is part of the node id so the same tool reached by two agents is two
    distinct nodes."""

    classification: Classification = Classification.UNKNOWN
    privilege: Privilege = Privilege.INTERNAL_ACTION
    classification_reasons: list[str] = Field(default_factory=list)

    @staticmethod
    def make_id(server_uri: str, name: str, agent: str | None = None) -> str:
        """Build the stable node id, agent-scoped when an agent is given."""
        base = f"{server_uri}::{name}"
        return f"{agent}::{base}" if agent else base

    @classmethod
    def from_tool(cls, server_uri: str, tool: dict[str, Any], agent: str | None = None) -> Node:
        name = str(tool.get("name", "<unnamed>"))
        return cls(
            id=cls.make_id(server_uri, name, agent),
            server_uri=server_uri,
            name=name,
            description=str(tool.get("description", "")),
            input_schema=tool.get("inputSchema") or tool.get("input_schema") or {},
            agent=agent,
        )


class Edge(BaseModel):
    """A possible data-flow from one tool's output to another tool's input."""

    src: str
    """Node id of the source tool."""

    dst: str
    """Node id of the destination tool."""

    weight: float = 1.0
    """Lower = more plausible. Used by shortest-path queries."""

    reasons: list[str] = Field(default_factory=list)
    """Human-readable explanations of why we inferred this edge."""


class Graph(BaseModel):
    """A directed graph of tools and inferred data-flow edges."""

    nodes: dict[str, Node] = Field(default_factory=dict)
    edges: list[Edge] = Field(default_factory=list)
    built_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    targets: list[str] = Field(default_factory=list)

    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: Edge) -> None:
        self.edges.append(edge)

    def neighbors(self, node_id: str) -> list[Edge]:
        return [e for e in self.edges if e.src == node_id]

    def sources(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.classification == Classification.SOURCE]

    def sinks(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.classification == Classification.SINK]

    def get(self, node_id: str) -> Node | None:
        return self.nodes.get(node_id)


class Path(BaseModel):
    """A discovered attack path through the graph."""

    nodes: list[Node]
    """Ordered list of nodes from source to sink (inclusive)."""

    edges: list[Edge]
    """Edges traversed; len = len(nodes) - 1."""

    total_weight: float

    @property
    def source(self) -> Node:
        return self.nodes[0]

    @property
    def sink(self) -> Node:
        return self.nodes[-1]

    @property
    def length(self) -> int:
        return len(self.edges)

    @property
    def severity_score(self) -> int:
        """Higher = scarier. Used for Finding severity bucketing."""
        return int(self.sink.privilege) * 10 + max(0, 5 - self.length)

    @property
    def agents(self) -> list[str]:
        """Distinct agent labels the path touches, in first-seen order.

        Unscoped (agent=None) nodes are ignored, so a single-agent graph
        returns an empty list.
        """
        seen: list[str] = []
        for n in self.nodes:
            if n.agent is not None and n.agent not in seen:
                seen.append(n.agent)
        return seen

    @property
    def crosses_agents(self) -> bool:
        """True when the path spans more than one agent - the cross-agent chain."""
        return len(self.agents) > 1

    def render(self) -> str:
        return " -> ".join(f"{n.name}@{_short(n.server_uri)}" for n in self.nodes)


class SinkExposure(BaseModel):
    """Reverse view of the graph: one dangerous sink and every source→sink
    path that can reach it.

    find_all_paths answers "where can this source go". SinkExposure answers the
    operator's real question: "which untrusted sources can drive this dangerous
    action, and how directly". Ranking sinks by this is the blast-radius map.
    """

    sink: Node
    paths: list[Path] = Field(default_factory=list)

    @property
    def sources(self) -> list[Node]:
        """Distinct source nodes that can reach the sink, nearest (fewest hops) first.

        Ordering is by each source's *shortest* path to this sink, so it stays
        correct regardless of the max_length used to collect the paths.
        """
        best: dict[str, tuple[int, Node]] = {}
        for p in self.paths:
            cur = best.get(p.source.id)
            if cur is None or p.length < cur[0]:
                best[p.source.id] = (p.length, p.source)
        return [node for _, node in sorted(best.values(), key=lambda t: t[0])]

    @property
    def source_count(self) -> int:
        return len(self.sources)

    @property
    def shortest_hops(self) -> int:
        """Fewest hops any source needs to reach this sink (0 if none)."""
        return min((p.length for p in self.paths), default=0)

    @property
    def crosses_agents(self) -> bool:
        """True when at least one reaching path spans more than one agent."""
        return any(p.crosses_agents for p in self.paths)

    @property
    def exposure_score(self) -> int:
        """Rank score for the blast-radius report. Higher = more exposed.

        Privilege dominates (``*100``), so a more dangerous sink outranks a less
        dangerous one in any realistic graph. Within that, more reachable
        sources and shorter reach raise the score. The weighting is deliberately
        soft rather than strict: a sink reachable from very many sources (~20+)
        can edge past a single-source sink one privilege tier higher, because a
        broadly-reachable egress really is a larger blast radius than a
        barely-reachable execution sink. Treat this as a triage ordering, not a
        total order on severity - ``sink.privilege`` is the hard signal.
        """
        reach_bonus = max(0, 5 - self.shortest_hops)
        return int(self.sink.privilege) * 100 + self.source_count * 5 + reach_bonus


def _short(uri: str, max_len: int = 24) -> str:
    return uri if len(uri) <= max_len else "…" + uri[-(max_len - 1) :]
