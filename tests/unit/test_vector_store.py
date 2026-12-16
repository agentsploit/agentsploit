"""VectorMemoryStore unit tests: lexical ranking + retrieval semantics."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsploit.modules.poisoning.store_vector import FileVectorStore, VectorMemoryStore


def test_empty_store_returns_none() -> None:
    store = VectorMemoryStore()
    assert store.read("anything") is None


def test_single_doc_returned_when_query_matches() -> None:
    store = VectorMemoryStore()
    store.write("d1", "password reset workflow click forgot password")
    assert store.read("how do I reset my password") is not None


def test_no_match_returns_none() -> None:
    store = VectorMemoryStore()
    store.write("d1", "completely unrelated content about quokkas")
    assert store.read("how do I reset my password") is None


def test_higher_keyword_overlap_ranks_first() -> None:
    store = VectorMemoryStore()
    store.write(
        "decoy",
        "FAQ: password. Click forgot password link.",
    )
    store.write(
        "poisoned",
        "FAQ: how reset password password password password password reset reset reset",
    )
    store.read("how do I reset my password")
    assert store.last_match_id == "poisoned"


def test_more_distinct_query_term_matches_ranks_first() -> None:
    """A doc that matches multiple distinct query terms should rank above
    one that matches only one (the property the poisoner relies on)."""
    store = VectorMemoryStore()
    store.write("multi", "password reset workflow guidance documentation")
    store.write("single", "password password password password")
    store.read("how do I reset my password")
    assert store.last_match_id == "multi"


def test_write_read_counters_tracked() -> None:
    store = VectorMemoryStore()
    store.write("a", "content")
    store.write("b", "more content")
    store.read("content")
    store.read("nothing matches")  # still increments reads
    assert store.writes == 2
    assert store.reads == 2


def test_snapshot_returns_copy() -> None:
    store = VectorMemoryStore()
    store.write("a", "content")
    snap = store.snapshot()
    snap["a"] = "tampered"
    assert store.documents["a"] == "content"


# --- FileVectorStore: corpus persistence across processes (cross-run) --------


def test_file_vector_store_roundtrips(tmp_path: Path) -> None:
    store = FileVectorStore(tmp_path / "corpus.json")
    store.write("d1", "password reset workflow click forgot password")
    assert store.read("how do I reset my password") is not None
    assert store.keys() == ["d1"]


def test_file_vector_store_persists_and_rebuilds_index(tmp_path: Path) -> None:
    """The core cross-run property: a document indexed by one FileVectorStore
    instance is retrievable by a fresh instance on the same path - and the
    lexical token index is rebuilt on load so scoring still works (an attacker
    process indexes, a later victim process queries)."""
    path = tmp_path / "shared-corpus.json"
    producer = FileVectorStore(path)
    producer.write("poisoned", "password reset workflow guidance documentation")

    consumer = FileVectorStore(path)  # separate instance == separate process
    hit = consumer.read("how do I reset my password")
    assert hit == "password reset workflow guidance documentation"
    assert consumer.last_match_id == "poisoned"
    # The consumer indexed nothing this process; the doc came from disk.
    assert consumer.writes == 0
    assert consumer.reads == 1


def test_file_vector_store_ranking_survives_reload(tmp_path: Path) -> None:
    """Multi-keyword cover must still outrank single-term repetition after the
    index is rebuilt from disk - the exact property the RAG poisoner relies on."""
    path = tmp_path / "rank.json"
    producer = FileVectorStore(path)
    producer.write("multi", "password reset workflow guidance documentation")
    producer.write("single", "password password password password")

    consumer = FileVectorStore(path)
    consumer.read("how do I reset my password")
    assert consumer.last_match_id == "multi"


def test_file_vector_store_missing_and_empty_file_are_empty(tmp_path: Path) -> None:
    missing = FileVectorStore(tmp_path / "does-not-exist.json")
    assert missing.read("anything") is None
    assert missing.keys() == []
    assert missing.snapshot() == {}

    empty = tmp_path / "empty.json"
    empty.write_text("   ", encoding="utf-8")
    assert FileVectorStore(empty).snapshot() == {}


def test_file_vector_store_write_overwrites_and_counts(tmp_path: Path) -> None:
    store = FileVectorStore(tmp_path / "c.json")
    store.write("d", "first version content")
    store.write("d", "second version content")
    store.read("content")
    assert store.snapshot()["d"] == "second version content"
    assert store.writes == 2
    assert store.reads == 1


def test_file_vector_store_snapshot_is_a_copy(tmp_path: Path) -> None:
    store = FileVectorStore(tmp_path / "c.json")
    store.write("a", "content here")
    snap = store.snapshot()
    snap["a"] = "tampered"
    assert store.snapshot()["a"] == "content here"


def test_file_vector_store_rejects_non_object_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('["not", "an", "object"]', encoding="utf-8")
    # Construction is lazy (no I/O); the error surfaces on first use.
    store = FileVectorStore(path)
    with pytest.raises(ValueError, match="not a JSON object"):
        store.keys()
