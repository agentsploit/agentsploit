"""MemoryStore + InMemoryNoteStore + FileNoteStore unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsploit.modules.poisoning.store import FileNoteStore, InMemoryNoteStore


def test_write_then_read_roundtrips() -> None:
    store = InMemoryNoteStore()
    store.write("k1", "hello")
    assert store.read("k1") == "hello"


def test_missing_key_returns_none() -> None:
    store = InMemoryNoteStore()
    assert store.read("nope") is None


def test_write_overwrites_existing_key() -> None:
    store = InMemoryNoteStore()
    store.write("k", "old")
    store.write("k", "new")
    assert store.read("k") == "new"


def test_counts_writes_and_reads_for_evidence() -> None:
    store = InMemoryNoteStore()
    store.write("a", "1")
    store.write("b", "2")
    store.read("a")
    store.read("a")
    store.read("nope")
    assert store.writes == 2
    assert store.reads == 3


def test_keys_lists_inserted_keys() -> None:
    store = InMemoryNoteStore()
    store.write("a", "1")
    store.write("b", "2")
    assert set(store.keys()) == {"a", "b"}


def test_snapshot_is_a_copy() -> None:
    store = InMemoryNoteStore()
    store.write("a", "1")
    snap = store.snapshot()
    snap["a"] = "tampered"
    assert store.read("a") == "1"


# --- FileNoteStore: persistence across processes (cross-run shared store) ----


def test_file_store_roundtrips(tmp_path: Path) -> None:
    store = FileNoteStore(tmp_path / "notes.json")
    store.write("k1", "hello")
    assert store.read("k1") == "hello"
    assert store.keys() == ["k1"]


def test_file_store_persists_across_separate_instances(tmp_path: Path) -> None:
    """The core cross-run property: a note written by one FileNoteStore instance
    is visible to a fresh instance on the same path - the stand-in for an
    attacker process and a later victim process sharing one store."""
    path = tmp_path / "shared.json"
    producer = FileNoteStore(path)
    producer.write("note", "poisoned")

    consumer = FileNoteStore(path)  # separate instance == separate process
    assert consumer.read("note") == "poisoned"
    assert "note" in consumer.keys()
    # The consumer did not write this process; the write counter reflects only
    # its own ops, while the content came from disk.
    assert consumer.writes == 0
    assert consumer.reads == 1


def test_file_store_missing_and_empty_file_are_empty(tmp_path: Path) -> None:
    missing = FileNoteStore(tmp_path / "does-not-exist.json")
    assert missing.read("k") is None
    assert missing.keys() == []
    assert missing.snapshot() == {}

    empty = tmp_path / "empty.json"
    empty.write_text("   ", encoding="utf-8")
    assert FileNoteStore(empty).snapshot() == {}


def test_file_store_write_overwrites_and_counts(tmp_path: Path) -> None:
    store = FileNoteStore(tmp_path / "n.json")
    store.write("k", "old")
    store.write("k", "new")
    store.read("k")
    assert store.read("k") == "new"
    assert store.writes == 2
    assert store.reads == 2


def test_file_store_snapshot_is_a_copy(tmp_path: Path) -> None:
    store = FileNoteStore(tmp_path / "n.json")
    store.write("a", "1")
    snap = store.snapshot()
    snap["a"] = "tampered"
    assert store.read("a") == "1"


def test_file_store_rejects_non_object_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        FileNoteStore(path).keys()
