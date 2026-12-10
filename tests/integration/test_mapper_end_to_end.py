"""End-to-end mapper test against both stdio fixtures.

Confirms the v0.4 pipeline:
  1. Enumerate tools from two MCP servers
  2. Classify each as source / pivot / sink
  3. Infer edges across servers
  4. Find paths and emit findings
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsploit.core import Session, Target
from agentsploit.modules.mapper.mapper import PermissionMapper
from agentsploit.modules.mapper.models import Privilege

pytestmark = pytest.mark.integration


@pytest.fixture()
def source_fixture_uri() -> str:
    p = Path(__file__).parent.parent / "fixtures" / "vulnerable_mcp" / "server.py"
    return f"stdio://{p}"


@pytest.fixture()
def sink_fixture_uri() -> str:
    p = Path(__file__).parent.parent / "fixtures" / "vulnerable_sink_mcp" / "server.py"
    return f"stdio://{p}"


@pytest.fixture()
def notes_fixture_uri() -> str:
    p = Path(__file__).parent.parent / "fixtures" / "shared_notes_mcp" / "server.py"
    return f"stdio://{p}"


async def test_mapper_finds_cross_server_paths(
    session: Session, source_fixture_uri: str, sink_fixture_uri: str
) -> None:
    mapper = PermissionMapper(
        target_uris=[source_fixture_uri, sink_fixture_uri],
        max_path_length=3,
        min_sink_privilege=Privilege.EGRESS,
    )
    target = Target.parse(source_fixture_uri)

    async for f in mapper.run(target, session):
        session.add(f)

    # Expect: an inventory finding, and at least one path finding
    inventory = [f for f in session.findings if f.check == "mapper/built"]
    assert len(inventory) == 1
    assert "8 tools" in inventory[0].title  # 4 from each fixture

    paths = [f for f in session.findings if "path" in f.tags]
    assert paths, "expected at least one cross-server path"

    # Sanity-check the source/sink classifications: the source fixture has
    # read_file (source) and read_secret_file (source); the sink fixture has
    # send_email (egress), git_push (mutation), run_shell (execution).
    sink_tags = {tag for f in paths for tag in f.tags}
    assert any(t in sink_tags for t in ("egress", "mutation", "execution"))


async def test_mapper_persists_graph_artifact(
    session: Session, source_fixture_uri: str, sink_fixture_uri: str
) -> None:
    mapper = PermissionMapper(
        target_uris=[source_fixture_uri, sink_fixture_uri],
    )
    target = Target.parse(source_fixture_uri)
    [_f async for _f in mapper.run(target, session)]

    graph_files = list(session.artifact_dir.glob("permission_graph.json"))
    assert len(graph_files) == 1, "permission_graph.json should be persisted"


async def test_mapper_persists_sink_exposure_and_summary(
    session: Session, source_fixture_uri: str, sink_fixture_uri: str
) -> None:
    """map build also emits the reverse blast-radius view: an artifact + one
    INFO summary finding, without duplicating the per-path findings."""
    mapper = PermissionMapper(
        target_uris=[source_fixture_uri, sink_fixture_uri],
        min_sink_privilege=Privilege.EGRESS,
    )
    target = Target.parse(source_fixture_uri)
    async for f in mapper.run(target, session):
        session.add(f)

    exposure_files = list(session.artifact_dir.glob("sink_exposure.json"))
    assert len(exposure_files) == 1, "sink_exposure.json should be persisted"

    summaries = [f for f in session.findings if f.check == "mapper/sink_exposure"]
    assert len(summaries) == 1, "exactly one sink-exposure summary finding"
    assert summaries[0].severity.label == "info"
    # The summary is sink-centric, distinct from the per-path findings.
    assert "exposure" in summaries[0].tags


async def test_mapper_finds_cross_agent_path_via_shared_notes(
    session: Session,
    source_fixture_uri: str,
    sink_fixture_uri: str,
    notes_fixture_uri: str,
) -> None:
    """Two agents sharing a note store form a cross-agent chain that neither
    agent has on its own: intake reads a file + writes a note; ops reads the
    note + runs a shell."""
    from agentsploit.modules.mapper.builder import build_graph
    from agentsploit.modules.mapper.paths import find_all_paths

    graph = await build_graph(
        [],
        agent_groups=[
            ("intake", [source_fixture_uri, notes_fixture_uri]),
            ("ops", [notes_fixture_uri, sink_fixture_uri]),
        ],
    )

    # Every node is agent-scoped.
    assert all(n.agent in {"intake", "ops"} for n in graph.nodes.values())
    # The same notes server reached by both agents is two distinct nodes.
    note_writers = [n for n in graph.nodes.values() if n.name == "write_note"]
    assert {n.agent for n in note_writers} == {"intake", "ops"}

    paths = find_all_paths(graph, min_privilege=Privilege.EXECUTION)
    cross = [p for p in paths if p.crosses_agents]
    assert cross, "expected at least one cross-agent attack path"
    # A chain intake(read->write_note) -> ops(read_note->run_shell) should exist.
    assert any(p.agents == ["intake", "ops"] and p.sink.name == "run_shell" for p in cross), (
        f"no intake->ops path to run_shell; got {[(pp.render(), pp.agents) for pp in cross]}"
    )


async def test_execution_sink_path_is_critical_severity(
    session: Session, source_fixture_uri: str, sink_fixture_uri: str
) -> None:
    """The sink fixture has run_shell - any path ending there should be CRITICAL."""
    mapper = PermissionMapper(
        target_uris=[source_fixture_uri, sink_fixture_uri],
        min_sink_privilege=Privilege.EXECUTION,
    )
    target = Target.parse(source_fixture_uri)
    async for f in mapper.run(target, session):
        session.add(f)

    crit = [f for f in session.findings if f.severity.label == "critical"]
    assert crit, "expected CRITICAL finding for path ending at execution sink"
