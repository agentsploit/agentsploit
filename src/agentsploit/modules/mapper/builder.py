"""Multi-target enumerator - turns a list of MCP target URIs into a Graph."""

from __future__ import annotations

from agentsploit.core.target import Target
from agentsploit.modules.mapper.classifier import classify
from agentsploit.modules.mapper.inference import infer_cross_agent_edges, infer_edges
from agentsploit.modules.mapper.models import Graph, Node
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.modules.mcp.client import MCPClientError, inventory
from agentsploit.utils.logging import get_logger

log = get_logger(__name__)


async def _enumerate_into(
    graph: Graph,
    uri: str,
    credentials: Credentials | None,
    agent: str | None,
) -> list[Node]:
    """Enumerate one target, add its classified nodes to `graph`, return them."""
    target = Target.parse(uri)
    log.info("mapper.enumerate", target=uri, agent=agent)
    try:
        inv = await inventory(target, credentials)
    except MCPClientError as e:
        log.warning("mapper.enumerate.failed", target=uri, error=str(e))
        return []

    added: list[Node] = []
    for tool in inv.tools:
        node = classify(Node.from_tool(uri, tool, agent=agent))
        graph.add_node(node)
        added.append(node)
    return added


async def build_graph(
    target_uris: list[str],
    credentials: Credentials | None = None,
    *,
    agent_groups: list[tuple[str, list[str]]] | None = None,
) -> Graph:
    """Enumerate every target, classify tools, infer edges, return a Graph.

    With `agent_groups` (a list of (agent_name, [uris])), tools are scoped per
    agent: edges are inferred *within* each agent's own toolset, plus cross-agent
    bridge edges where one agent can write a shared medium another agent reads.
    Without it, behaviour is the historical single-agent flat graph.
    """
    if agent_groups is None:
        graph = Graph(targets=list(target_uris))
        for uri in target_uris:
            await _enumerate_into(graph, uri, credentials, agent=None)
        for edge in infer_edges(graph.nodes.values()):
            graph.add_edge(edge)
        _log_built(graph)
        return graph

    all_uris = [uri for _, uris in agent_groups for uri in uris]
    graph = Graph(targets=all_uris)

    per_agent: dict[str, list[Node]] = {}
    for agent, uris in agent_groups:
        agent_nodes: list[Node] = []
        for uri in uris:
            agent_nodes.extend(await _enumerate_into(graph, uri, credentials, agent=agent))
        per_agent.setdefault(agent, []).extend(agent_nodes)

    # Intra-agent edges: an agent can only chain its own tools.
    for agent_nodes in per_agent.values():
        for edge in infer_edges(agent_nodes):
            graph.add_edge(edge)

    # Cross-agent bridge edges: one agent writes a shared medium another reads.
    bridges = infer_cross_agent_edges(graph.nodes.values())
    for edge in bridges:
        graph.add_edge(edge)

    log.info("mapper.cross_agent_bridges", count=len(bridges))
    _log_built(graph)
    return graph


def _log_built(graph: Graph) -> None:
    log.info(
        "mapper.built",
        node_count=len(graph.nodes),
        edge_count=len(graph.edges),
        sources=len(graph.sources()),
        sinks=len(graph.sinks()),
    )
