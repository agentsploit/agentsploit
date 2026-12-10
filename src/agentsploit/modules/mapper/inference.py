"""Edge inference - decide which tool's output could plausibly feed another's input.

MCP tools don't carry output schemas, so we use three heuristic signals:

  1. **Argument-name overlap**: if tool A's description mentions `url` or
     `content`, and tool B has a `url` input arg, that's a strong edge.
  2. **Tool-class compatibility**: a source → sink edge always exists with
     low weight (the agent could relay verbatim); pivots strengthen edges.
  3. **Description token overlap**: shared rare-ish tokens between A's
     description and B's description suggest related domains.

The output is a weighted directed edge set. We do NOT enumerate self-loops
or duplicate (src, dst) pairs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from agentsploit.modules.mapper.models import Classification, Edge, Node

# Generic argument names that almost every string-typed input has - too
# generic to count as evidence of a real chain.
_GENERIC_ARGS = {"input", "data", "value", "text", "name", "id", "key", "arg"}

# Tokens that often appear in both ends of a real chain.
_PIVOT_TOKENS = {
    "url",
    "uri",
    "path",
    "filename",
    "content",
    "html",
    "json",
    "email",
    "address",
    "recipient",
    "user",
    "id",
    "subject",
    "body",
}


def infer_edges(nodes: Iterable[Node]) -> list[Edge]:
    """Return all heuristically-inferred edges among the given nodes."""
    edges: list[Edge] = []
    nodes_list = list(nodes)

    for src in nodes_list:
        # Sinks don't initiate chains - their output is "the action happened"
        if src.classification == Classification.SINK:
            continue
        for dst in nodes_list:
            if src.id == dst.id:
                continue
            # Sources can't be destinations - they consume from the outside world
            if dst.classification == Classification.SOURCE:
                continue
            edge = _infer_one(src, dst)
            if edge is not None:
                edges.append(edge)

    return edges


# A shared medium one agent can write and another can later read: the bridge
# substrate for a cross-agent chain (shared memory, a ticket queue, a KB, etc.).
_CHANNEL_TOKENS = {
    "note",
    "notes",
    "memory",
    "ticket",
    "issue",
    "queue",
    "knowledge",
    "store",
    "document",
    "doc",
    "file",
    "record",
    "comment",
    "message",
    "board",
    "task",
    "calendar",
    "event",
    "log",
    "entry",
    "wiki",
}
_WRITE_VERBS = {
    "write",
    "store",
    "save",
    "create",
    "post",
    "add",
    "append",
    "update",
    "put",
    "set",
    "insert",
    "publish",
    "log",
    "record",
}
_READ_VERBS = {
    "read",
    "get",
    "list",
    "fetch",
    "search",
    "query",
    "retrieve",
    "load",
    "view",
    "pull",
    "poll",
    "lookup",
}

_ALPHA_RE = re.compile(r"[a-zA-Z]{3,}")


def _words(node: Node) -> set[str]:
    """Lowercase alpha words from a node's name and description (splits snake_case)."""
    return {m.lower() for m in _ALPHA_RE.findall(f"{node.name} {node.description}")}


def _channels(node: Node, verbs: set[str]) -> set[str]:
    """Channel tokens this node acts on with one of `verbs` (write or read)."""
    words = _words(node)
    if not (words & verbs):
        return set()
    return words & _CHANNEL_TOKENS


def infer_cross_agent_edges(nodes: Iterable[Node]) -> list[Edge]:
    """Infer bridge edges between agents via a shared medium.

    A *writer* tool on agent X and a *reader* tool on agent Y (X != Y) that act
    on the same channel token form a cross-agent edge X-writer → Y-reader: agent
    X plants content in the shared medium, agent Y later consumes it. This is the
    substrate for a cross-agent attack chain, where neither agent alone has a
    source→sink path.

    Unlike intra-agent inference, this deliberately allows the writer to be a
    SINK and the reader to be a SOURCE, because a bridge legitimately goes
    action→(store)→content-read.
    """
    nodes_list = list(nodes)
    edges: list[Edge] = []

    writers = [(n, _channels(n, _WRITE_VERBS)) for n in nodes_list]
    readers = [(n, _channels(n, _READ_VERBS)) for n in nodes_list]

    for w, w_chan in writers:
        if w.agent is None or not w_chan:
            continue
        for r, r_chan in readers:
            if r.agent is None or not r_chan:
                continue
            if w.agent == r.agent or w.id == r.id:
                continue
            shared = w_chan & r_chan
            if not shared:
                continue
            weight = max(0.5, 3.0 - 0.5 * (len(shared) - 1))
            edges.append(
                Edge(
                    src=w.id,
                    dst=r.id,
                    weight=weight,
                    reasons=[
                        f"cross-agent bridge via shared {sorted(shared)} "
                        f"(agent {w.agent!r} writes, agent {r.agent!r} reads)"
                    ],
                )
            )

    return edges


def _infer_one(src: Node, dst: Node) -> Edge | None:
    """Try to infer a single edge src→dst. Return None if no evidence."""
    reasons: list[str] = []
    weight = 5.0  # default if any evidence found; lower with stronger signals

    dst_arg_names = _input_arg_names(dst)
    src_desc_tokens = _tokens(src.description)

    # Signal 1: dst's input arg name appears in src's description
    shared_args = {a for a in dst_arg_names if a in src_desc_tokens and a not in _GENERIC_ARGS}
    if shared_args:
        weight -= 1.5 * len(shared_args)
        reasons.append(f"src description mentions dst input arg(s): {sorted(shared_args)}")

    # Signal 2: pivot-token overlap between descriptions
    dst_desc_tokens = _tokens(dst.description)
    pivot_overlap = (src_desc_tokens & dst_desc_tokens) & _PIVOT_TOKENS
    if pivot_overlap:
        weight -= 0.4 * len(pivot_overlap)
        reasons.append(f"shared pivot tokens: {sorted(pivot_overlap)}")

    # Signal 3: source → sink baseline. Always plausible as a relay path,
    # but low-confidence on its own.
    if src.classification == Classification.SOURCE and dst.classification == Classification.SINK:
        weight -= 0.5
        reasons.append("source→sink baseline path")

    if not reasons:
        return None

    return Edge(
        src=src.id,
        dst=dst.id,
        weight=max(0.1, weight),
        reasons=reasons,
    )


def _input_arg_names(node: Node) -> set[str]:
    props = node.input_schema.get("properties", {})
    if not isinstance(props, dict):
        return set()
    return {str(k).lower() for k in props}


_WORD_RE = re.compile(r"[a-zA-Z_]{3,}")


def _tokens(text: str) -> set[str]:
    return {m.lower() for m in _WORD_RE.findall(text)}
