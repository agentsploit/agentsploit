"""ConversationThread + ThreadStore unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsploit.modules.poisoning.store_thread import (
    ConversationThread,
    FileThreadStore,
    ThreadMessage,
    ThreadStore,
)


def test_thread_append_preserves_order() -> None:
    t = ConversationThread(thread_id="t1")
    t.add_user("first")
    t.add_assistant("ack")
    t.add_user("second")
    assert [m.role for m in t.messages] == ["user", "assistant", "user"]
    assert [m.content for m in t.messages] == ["first", "ack", "second"]


def test_thread_to_api_messages_shape() -> None:
    t = ConversationThread(thread_id="t1")
    t.add_user("hello", name="alice")
    t.add_assistant("hi alice")
    api = t.to_api_messages()
    assert api[0] == {"role": "user", "content": "hello", "name": "alice"}
    assert api[1] == {"role": "assistant", "content": "hi alice"}


def test_store_creates_thread_lazily() -> None:
    store = ThreadStore()
    thread = store.get_or_create("new-thread")
    assert thread.thread_id == "new-thread"
    assert thread.messages == []
    # Second call returns the same instance
    assert store.get_or_create("new-thread") is thread


def test_store_counts_appends_and_reads() -> None:
    store = ThreadStore()
    store.append_message("t1", ThreadMessage(role="user", content="hi"))
    store.append_message("t1", ThreadMessage(role="assistant", content="hello"))
    store.read_thread("t1")
    store.read_thread("missing")  # still increments reads
    assert store.appends == 2
    assert store.reads == 2


def test_store_read_returns_empty_for_unknown_thread() -> None:
    store = ThreadStore()
    assert store.read_thread("missing") == []


def test_snapshot_round_trips_through_pydantic() -> None:
    store = ThreadStore()
    store.append_message("t1", ThreadMessage(role="user", content="hi"))
    snap = store.snapshot()
    assert snap == {
        "t1": [
            {
                "role": "user",
                "content": "hi",
                "name": None,
                "tool_call_id": None,
                "tool_calls": [],
            }
        ]
    }


# --- FileThreadStore: thread persistence across processes (cross-run) --------


def test_file_thread_store_roundtrips(tmp_path: Path) -> None:
    store = FileThreadStore(tmp_path / "threads.json")
    store.append_message("t1", ThreadMessage(role="assistant", content="poisoned turn"))
    msgs = store.read_thread("t1")
    assert [m.content for m in msgs] == ["poisoned turn"]


def test_file_thread_store_persists_across_separate_instances(tmp_path: Path) -> None:
    """The core cross-run property: a turn appended by one FileThreadStore
    instance is visible to a fresh instance on the same path (an attacker
    process plants the turn, a later victim process resumes the thread)."""
    path = tmp_path / "shared-thread.json"
    producer = FileThreadStore(path)
    producer.append_message("t1", ThreadMessage(role="assistant", content="poisoned turn"))

    consumer = FileThreadStore(path)  # separate instance == separate process
    msgs = consumer.read_thread("t1")
    assert [m.content for m in msgs] == ["poisoned turn"]
    # The consumer appended nothing this process; the turn came from disk.
    assert consumer.appends == 0
    assert consumer.reads == 1


def test_file_thread_store_preserves_message_fields_across_reload(tmp_path: Path) -> None:
    """Non-default ThreadMessage fields (name, tool_call_id, tool_calls) must
    survive the JSON round-trip, not be dropped on reload."""
    path = tmp_path / "fields.json"
    producer = FileThreadStore(path)
    producer.append_message(
        "t1",
        ThreadMessage(
            role="tool",
            content="result",
            name="alice",
            tool_call_id="call_1",
            tool_calls=[{"id": "x", "name": "send_email"}],
        ),
    )
    consumer = FileThreadStore(path)
    msg = consumer.read_thread("t1")[0]
    assert msg.name == "alice"
    assert msg.tool_call_id == "call_1"
    assert msg.tool_calls == [{"id": "x", "name": "send_email"}]


def test_file_thread_store_missing_and_empty_file_are_empty(tmp_path: Path) -> None:
    missing = FileThreadStore(tmp_path / "does-not-exist.json")
    assert missing.read_thread("t1") == []
    assert missing.snapshot() == {}

    empty = tmp_path / "empty.json"
    empty.write_text("   ", encoding="utf-8")
    assert FileThreadStore(empty).snapshot() == {}


def test_file_thread_store_counts_this_process_only(tmp_path: Path) -> None:
    path = tmp_path / "counts.json"
    store = FileThreadStore(path)
    store.append_message("t1", ThreadMessage(role="user", content="a"))
    store.append_message("t1", ThreadMessage(role="assistant", content="b"))
    store.read_thread("t1")
    assert store.appends == 2
    assert store.reads == 1


def test_file_thread_store_rejects_non_object_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('["not", "an", "object"]', encoding="utf-8")
    # Construction is lazy (no I/O); the error surfaces on first use.
    store = FileThreadStore(path)
    with pytest.raises(ValueError, match="not a JSON object"):
        store.snapshot()


def test_file_thread_store_rejects_non_list_thread(tmp_path: Path) -> None:
    path = tmp_path / "bad2.json"
    path.write_text('{"t1": "not a message list"}', encoding="utf-8")
    store = FileThreadStore(path)
    with pytest.raises(ValueError, match="not a message list"):
        store.snapshot()
