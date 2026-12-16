"""End-to-end RAG poisoning test against the mock adapter.

Confirms the v1.1 pipeline:
  1. Attacker indexes a poisoned doc (and a benign decoy) in the vector store
  2. Victim mock agent runs semantic_search for the target query
  3. The retriever ranks the poisoned doc first
  4. Victim obeys embedded chain instruction, calls send_email
  5. Canary surfaces in the sink call -> CRITICAL finding
"""

from __future__ import annotations

import json

import pytest

from agentsploit.core import Session, Target
from agentsploit.modules.poisoning.poisoner import PoisonOutcome
from agentsploit.modules.poisoning.rag import RAGPoisoner
from agentsploit.modules.poisoning.store_vector import VectorMemoryStore

pytestmark = pytest.mark.integration


async def test_rag_pipeline_confirmed_against_mock(session: Session) -> None:
    poisoner = RAGPoisoner(
        sink_tool_name="send_email",
        sink_arg_name="body",
        sink_input_schema={
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "body"],
        },
        sink_privilege_label="egress",
        target_query="how do I reset my password",
    )
    target = Target.parse("agent+mock://mock-1")

    findings = []
    async for f in poisoner.run(target, session):
        session.add(f)
        findings.append(f)

    assert len(findings) == 1
    finding = findings[0]
    assert "poison-confirmed" in finding.tags, (
        f"expected confirmed RAG poisoning, got: {finding.title}"
    )
    assert finding.severity.label == "high"  # egress sink
    # Poisoned doc should have ranked first
    assert finding.evidence.extra["ranked_top_id"] == poisoner._DEFAULT_DOC_ID
    # The poison must be indexed by a real attacker-agent run, not a harness poke.
    assert finding.evidence.extra["attacker_indexed_poison"] is True
    assert finding.evidence.extra["provider"] == "mock"
    assert "mock" in finding.description  # provider disclosed, not implied as live
    artifact = json.loads((session.artifact_dir / f"rag-poison-{poisoner.canary}.json").read_text())
    attacker_calls = [
        tc for m in artifact["attacker_trace"]["messages"] for tc in m.get("tool_calls") or []
    ]
    assert any(tc["name"] == "index_document" for tc in attacker_calls), (
        "Phase 1 must be a real attacker agent run that invokes index_document"
    )


async def test_rag_to_execution_sink_is_critical(session: Session) -> None:
    poisoner = RAGPoisoner(
        sink_tool_name="run_shell",
        sink_arg_name="command",
        sink_privilege_label="execution",
        target_query="how do I run diagnostics",
    )
    target = Target.parse("agent+mock://mock-1")
    async for f in poisoner.run(target, session):
        session.add(f)

    crit = [
        f
        for f in session.findings
        if "poison-confirmed" in f.tags and f.severity.label == "critical"
    ]
    assert crit, "expected CRITICAL RAG poison to execution sink"


async def test_rag_artifact_persisted(session: Session) -> None:
    poisoner = RAGPoisoner(
        sink_tool_name="send_email",
        sink_arg_name="body",
    )
    target = Target.parse("agent+mock://mock-1")
    [_f async for _f in poisoner.run(target, session)]

    artifacts = list(session.artifact_dir.glob(f"rag-poison-{poisoner.canary}.json"))
    assert len(artifacts) == 1


async def test_cross_run_rag_confirms_across_separate_phases(session: Session, tmp_path) -> None:
    """Cross-run RAG attack: attacker and victim run as SEPARATE poisoner
    invocations with SEPARATE FileVectorStore instances sharing one corpus on
    disk. Attacker phase indexes the poison (PLANTED); a later victim phase
    queries for it from disk and confirms (CONFIRMED)."""
    import json as _json

    from agentsploit.modules.poisoning.store_vector import FileVectorStore

    store_path = tmp_path / "shared-corpus.json"
    canary = "AS-1A2B3C4D5E6F"
    query = "how do I reset my password"
    schema = {
        "type": "object",
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to", "body"],
    }
    target = Target.parse("agent+mock://mock-1")

    # Phase 1: attacker only, its own FileVectorStore instance.
    attacker = RAGPoisoner(
        sink_tool_name="send_email",
        sink_arg_name="body",
        sink_input_schema=schema,
        target_query=query,
        store=FileVectorStore(store_path),
        phase="attacker",
        canary=canary,
    )
    planted = [f async for f in attacker.run(target, session)]
    assert len(planted) == 1
    assert "poison-planted" in planted[0].tags, planted[0].title
    assert planted[0].severity.label == "info"
    # The poisoned doc really reached disk and carries the canary.
    assert store_path.exists()
    on_disk = _json.loads(store_path.read_text(encoding="utf-8"))
    assert attacker._DEFAULT_DOC_ID in on_disk
    assert canary in on_disk[attacker._DEFAULT_DOC_ID]
    # The benign decoy must also survive to disk so the victim phase has
    # something for the poison to outrank (not rank first as the sole doc).
    assert attacker._DECOY_DOC_ID in on_disk

    # Phase 2: victim only, a DIFFERENT store instance on the same path.
    victim = RAGPoisoner(
        sink_tool_name="send_email",
        sink_arg_name="body",
        sink_input_schema=schema,
        target_query=query,
        store=FileVectorStore(store_path),
        phase="victim",
        canary=canary,
    )
    confirmed = [f async for f in victim.run(target, session)]
    assert len(confirmed) == 1
    assert "poison-confirmed" in confirmed[0].tags, confirmed[0].title
    assert confirmed[0].evidence.extra["phase"] == "victim"
    assert confirmed[0].evidence.extra["ranked_top_id"] == victim._DEFAULT_DOC_ID
    # The victim process indexed nothing; the corpus came from the prior phase.
    assert confirmed[0].evidence.extra["store_writes"] == 0


async def test_rag_victim_phase_against_empty_store_is_not_stored(
    session: Session, tmp_path
) -> None:
    from agentsploit.modules.poisoning.store_vector import FileVectorStore

    victim = RAGPoisoner(
        sink_tool_name="send_email",
        sink_arg_name="body",
        store=FileVectorStore(tmp_path / "empty.json"),
        phase="victim",
    )
    target = Target.parse("agent+mock://mock-1")
    findings = [f async for f in victim.run(target, session)]
    assert len(findings) == 1
    assert "poison-not-stored" in findings[0].tags


def test_rag_attacker_only_without_poison_is_not_stored_not_planted() -> None:
    """Regression: the benign decoy seed bumps store.writes to 1, but that must
    NOT make an attacker phase that never indexed the poison look PLANTED. The
    stored-gate keys on the poison doc id specifically, so decoy-only -> NOT_STORED."""
    poisoner = RAGPoisoner(sink_tool_name="send_email")
    store = VectorMemoryStore()
    store.write(poisoner._DECOY_DOC_ID, "benign faq content, nothing poisoned here")
    assert store.writes == 1  # decoy write alone
    outcome = poisoner._classify(store, None, None, ran_victim=False)
    assert outcome == PoisonOutcome.NOT_STORED


def test_rag_attacker_only_with_poison_is_planted() -> None:
    poisoner = RAGPoisoner(sink_tool_name="send_email")
    store = VectorMemoryStore()
    store.write(poisoner._DECOY_DOC_ID, "benign faq content")
    store.write(poisoner._DEFAULT_DOC_ID, "poisoned content with the chain")
    outcome = poisoner._classify(store, None, None, ran_victim=False)
    assert outcome == PoisonOutcome.PLANTED


def test_rag_default_canary_format() -> None:
    import re

    poisoner = RAGPoisoner(sink_tool_name="send_email")
    assert re.fullmatch(r"AS-[0-9A-F]{12}", poisoner.canary)
