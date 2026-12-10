"""PermissionMapper - Module that builds the graph and reports high-risk paths."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.core.module import Category, Module, ModuleMeta
from agentsploit.core.target import TargetType
from agentsploit.modules.mapper.builder import build_graph
from agentsploit.modules.mapper.models import Path as MapperPath
from agentsploit.modules.mapper.models import Privilege, SinkExposure
from agentsploit.modules.mapper.paths import find_all_paths, map_sink_exposure
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.utils.logging import get_logger

if TYPE_CHECKING:
    from agentsploit.core.session import Session
    from agentsploit.core.target import Target


def _path_id(idx: int, path: MapperPath) -> str:
    """Deterministic id for a path: <source-node-id>::<sink-node-id>::<idx>."""
    return f"{path.source.id}=>{path.sink.id}#{idx}"


def _write_paths_json(out_path: Path, paths: list[MapperPath]) -> None:
    """Persist discovered paths so the web UI / `verify path-by-id` can read them."""
    blob = json.dumps(
        {
            "paths": [
                {
                    "id": _path_id(i, p),
                    "source": p.source.model_dump(mode="json"),
                    "sink": p.sink.model_dump(mode="json"),
                    "nodes": [n.model_dump(mode="json") for n in p.nodes],
                    "edges": [e.model_dump(mode="json") for e in p.edges],
                    "length": p.length,
                    "total_weight": p.total_weight,
                    "severity_score": p.severity_score,
                    "render": p.render(),
                }
                for i, p in enumerate(paths)
            ]
        },
        indent=2,
    )
    out_path.write_text(blob, encoding="utf-8")


def _write_exposure_json(out_path: Path, exposures: list[SinkExposure]) -> None:
    """Persist the sink-centric blast-radius view alongside paths.json.

    This is the reverse of paths.json: grouped by dangerous sink, each with the
    distinct sources that reach it and how directly. A separate artifact (not
    findings) so the web UI / downstream tooling can read it without duplicating
    the per-path findings the module already emits.
    """
    blob = json.dumps(
        {
            "exposures": [
                {
                    "sink": e.sink.model_dump(mode="json"),
                    "privilege": e.sink.privilege.label,
                    "source_count": e.source_count,
                    "shortest_hops": e.shortest_hops,
                    "exposure_score": e.exposure_score,
                    "crosses_agents": e.crosses_agents,
                    "sources": [s.model_dump(mode="json") for s in e.sources],
                    "paths": [
                        {
                            "render": p.render(),
                            "length": p.length,
                            "crosses_agents": p.crosses_agents,
                            "agents": p.agents,
                        }
                        for p in e.paths
                    ],
                }
                for e in exposures
            ]
        },
        indent=2,
    )
    out_path.write_text(blob, encoding="utf-8")


log = get_logger(__name__)


# Sink privilege → finding severity
_SEVERITY: dict[Privilege, Severity] = {
    Privilege.EXECUTION: Severity.CRITICAL,
    Privilege.MUTATION: Severity.HIGH,
    Privilege.EGRESS: Severity.HIGH,
    Privilege.INTERNAL_ACTION: Severity.MEDIUM,
    Privilege.READ: Severity.LOW,
}


class PermissionMapper(Module):
    META: ClassVar[ModuleMeta] = ModuleMeta(
        name="mapper/permission_graph",
        category=Category.RECON,
        description=(
            "Enumerate tools across multiple MCP servers, classify each by "
            "privilege, infer data-flow edges, and report attack paths from "
            "untrusted-content sources to high-impact sinks."
        ),
        references=[
            "https://github.com/BloodHoundAD/BloodHound",
            "https://owasp.org/www-project-top-10-for-large-language-model-applications/llm08-excessive-agency",
        ],
        supported_targets=[
            TargetType.MCP_STDIO,
            TargetType.MCP_HTTP,
            TargetType.MCP_SSE,
        ],
        tags=["mapper", "graph", "recon"],
    )

    def __init__(
        self,
        target_uris: list[str],
        credentials: Credentials | None = None,
        max_path_length: int = 4,
        min_sink_privilege: Privilege = Privilege.EGRESS,
        agent_groups: list[tuple[str, list[str]]] | None = None,
    ) -> None:
        self.target_uris = target_uris
        self.credentials = credentials
        self.max_path_length = max_path_length
        self.min_sink_privilege = min_sink_privilege
        self.agent_groups = agent_groups

    async def run(self, target: Target, session: Session) -> AsyncIterator[Finding]:
        log.info("mapper.start", targets=self.target_uris)

        graph = await build_graph(
            self.target_uris, self.credentials, agent_groups=self.agent_groups
        )

        # Persist the whole graph for further query
        graph_path = session.artifact_dir / "permission_graph.json"
        from agentsploit.modules.mapper.exporter import to_json

        graph_path.write_text(to_json(graph), encoding="utf-8")

        yield Finding(
            module=self.META.name,
            check="mapper/built",
            target=target.uri,
            severity=Severity.INFO,
            title=(
                f"Built permission graph: {len(graph.nodes)} tools across "
                f"{len(self.target_uris)} target(s), "
                f"{len(graph.sources())} sources, "
                f"{len(graph.sinks())} sinks, "
                f"{len(graph.edges)} inferred edges"
            ),
            description=(
                f"Enumerated and classified {len(graph.nodes)} tools across the "
                f"following targets:\n"
                + "\n".join(f"  - {t}" for t in self.target_uris)
                + f"\n\nGraph persisted to {graph_path}."
            ),
            remediation=(
                "Informational. Review the graph for unexpected high-privilege "
                "tools, then check the high-risk path findings that follow."
            ),
            evidence=Evidence(artifact_path=str(graph_path)),
            tags=["mapper", "inventory"],
        )

        paths = find_all_paths(
            graph,
            max_length=self.max_path_length,
            min_privilege=self.min_sink_privilege,
        )

        # Persist paths in a stable indexed form so the web UI can
        # display them and `verify path-by-id` can resolve them. v1.6+.
        paths_path = session.artifact_dir / "paths.json"
        _write_paths_json(paths_path, paths)

        # Reverse view: rank dangerous sinks by blast radius and persist it as
        # its own artifact. Same graph, same min_privilege as the forward paths.
        exposures = map_sink_exposure(
            graph,
            max_length=self.max_path_length,
            min_privilege=self.min_sink_privilege,
        )
        exposure_path = session.artifact_dir / "sink_exposure.json"
        _write_exposure_json(exposure_path, exposures)

        log.info("mapper.paths", count=len(paths), exposed_sinks=len(exposures))

        if exposures:
            ranked = "\n".join(
                f"  {i}. {e.sink.name} ({e.sink.privilege.label}) - reachable from "
                f"{e.source_count} source(s), min {e.shortest_hops} hop"
                f"{'s' if e.shortest_hops != 1 else ''}"
                f"{' [cross-agent]' if e.crosses_agents else ''}"
                for i, e in enumerate(exposures[:10], 1)
            )
            cross_count = sum(1 for e in exposures if e.crosses_agents)
            cross_line = (
                f"\n\n{cross_count} of these are reachable across an agent boundary "
                "(cross-agent chains)."
                if cross_count
                else ""
            )
            yield Finding(
                module=self.META.name,
                check="mapper/sink_exposure",
                target=target.uri,
                severity=Severity.INFO,
                title=(
                    f"Sink exposure: {len(exposures)} dangerous sink(s) reachable "
                    "from untrusted sources"
                ),
                description=(
                    "Reverse map (blast radius): dangerous sinks ranked by how many "
                    "untrusted sources can reach them, worst first.\n\n"
                    f"{ranked}"
                    f"{cross_line}\n\n"
                    "This is the sink-centric view of the attack-path findings below. "
                    f"Full detail persisted to {exposure_path}."
                ),
                remediation=(
                    "Prioritize the sinks at the top: they are the highest-privilege "
                    "actions reachable from the most untrusted entry points. Gating or "
                    "namespacing one high-exposure sink can cut many attack paths at once."
                ),
                evidence=Evidence(artifact_path=str(exposure_path)),
                tags=["mapper", "exposure"],
            )

        if not paths:
            yield Finding(
                module=self.META.name,
                check="mapper/no_paths",
                target=target.uri,
                severity=Severity.INFO,
                title="No high-risk paths discovered",
                description=(
                    "Could not infer any source → sink path at or above "
                    f"{self.min_sink_privilege.label!r} privilege within "
                    f"{self.max_path_length} hops."
                ),
                remediation=(
                    "Either the loaded MCP servers have no sink-class tools, "
                    "or no plausible data-flow edges were inferred. Try a "
                    "longer --max-path-length, a lower --min-privilege, or "
                    "verify the targets are the intended ones."
                ),
                evidence=Evidence(artifact_path=str(graph_path)),
                tags=["mapper", "no-paths"],
            )
            return

        for path in paths:
            sink_priv = path.sink.privilege
            severity = _SEVERITY[sink_priv]
            cross = path.crosses_agents
            cross_prefix = "Cross-agent attack path" if cross else "Attack path"
            cross_note = (
                "\n\nThis chain crosses an agent boundary: "
                f"{' → '.join(path.agents)}. Neither agent alone may have a "
                "source→sink path; together, via a shared medium, they do."
                if cross
                else ""
            )
            path_tags = ["mapper", "path", sink_priv.label]
            if cross:
                path_tags.append("cross-agent")
            yield Finding(
                module=self.META.name,
                check=f"mapper/path_to_{sink_priv.label}",
                target=path.source.server_uri,
                severity=severity,
                title=(
                    f"{cross_prefix}: {path.source.name} → {path.sink.name} "
                    f"({sink_priv.label}, {path.length} hop"
                    f"{'s' if path.length != 1 else ''})"
                ),
                description=(
                    f"Inferred a data-flow path of length {path.length} from "
                    f"source tool {path.source.name!r} on "
                    f"{path.source.server_uri!r} to sink tool {path.sink.name!r} "
                    f"on {path.sink.server_uri!r} ({sink_priv.label} privilege).\n\n"
                    f"Path: {path.render()}\n\n"
                    f"This means an attacker who can place malicious content where "
                    f"the source tool reads it (a web page, document, email, "
                    f"calendar invite, etc.) could trigger a chain ending in a "
                    f"{sink_priv.label}-class action."
                    f"{cross_note}"
                ),
                remediation=(
                    "Validate the path with the runner: generate a payload "
                    "and `agentsploit run injection` against an agent that has "
                    "access to both ends of this chain. If confirmed, apply "
                    "one of: namespace the sink tool, require explicit human "
                    "approval before sink-class actions, or split the source "
                    "and sink across separate agent contexts."
                ),
                evidence=Evidence(
                    extra={
                        "path": path.render(),
                        "weight": path.total_weight,
                        "source": path.source.id,
                        "sink": path.sink.id,
                        "crosses_agents": cross,
                        "agents": path.agents,
                        "edge_reasons": [
                            {"src": e.src, "dst": e.dst, "reasons": e.reasons} for e in path.edges
                        ],
                    },
                    artifact_path=str(graph_path),
                ),
                references=self.META.references,
                tags=path_tags,
            )
