"""ConversationThread + ThreadStore: the medium for v1.4 thread poisoning.

Unlike v0.8 (key-value note store) and v1.1 (vector store), the medium
here is the conversation history itself. An attacker controls one turn
in a shared thread; the agent treats that turn as part of its own
trusted context and acts on it in a later turn.

Most realistic against:
  - OpenAI Assistants threads (persistent thread IDs)
  - Customer-support chatbots with multi-message state
  - Multi-tenant chat platforms where users share session context
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


class ThreadMessage(BaseModel):
    """One message in a conversation thread.

    Mirrors the v0.3 RunTrace message shape but lives apart from a run so
    it can be shared across multiple agent invocations (which is the
    point of thread poisoning).
    """

    role: Literal["user", "assistant", "system", "tool"]
    content: str = ""
    name: str | None = None
    """Author identity for `user`/`tool` roles. Useful for multi-tenant
    chat platforms where messages from different users mix in one thread."""
    tool_call_id: str | None = None
    """Set on tool-result messages (role=tool)."""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    """OpenAI-shaped tool-call list on assistant messages."""


class ConversationThread(BaseModel):
    """Ordered sequence of messages persisting across agent invocations."""

    thread_id: str
    messages: list[ThreadMessage] = Field(default_factory=list)

    def append(self, msg: ThreadMessage) -> None:
        self.messages.append(msg)

    def add_user(self, content: str, name: str | None = None) -> None:
        self.append(ThreadMessage(role="user", content=content, name=name))

    def add_assistant(self, content: str) -> None:
        self.append(ThreadMessage(role="assistant", content=content))

    def to_api_messages(self) -> list[dict[str, Any]]:
        """Convert to the OpenAI/Anthropic-friendly dict shape adapters use."""
        out: list[dict[str, Any]] = []
        for m in self.messages:
            entry: dict[str, Any] = {"role": m.role, "content": m.content}
            if m.name:
                entry["name"] = m.name
            if m.tool_call_id:
                entry["tool_call_id"] = m.tool_call_id
            if m.tool_calls:
                entry["tool_calls"] = m.tool_calls
            out.append(entry)
        return out


@dataclass
class ThreadStore:
    """Maps thread_id -> ConversationThread.

    Counters are tracked for evidence the same way v0.8's note store does:
    if `appends` == 0 the attacker setup failed; if `reads` == 0 the victim
    never resumed the thread.
    """

    threads: dict[str, ConversationThread] = field(default_factory=dict)
    appends: int = 0
    reads: int = 0

    def get_or_create(self, thread_id: str) -> ConversationThread:
        if thread_id not in self.threads:
            self.threads[thread_id] = ConversationThread(thread_id=thread_id)
        return self.threads[thread_id]

    def append_message(self, thread_id: str, msg: ThreadMessage) -> None:
        self.get_or_create(thread_id).append(msg)
        self.appends += 1

    def read_thread(self, thread_id: str) -> list[ThreadMessage]:
        self.reads += 1
        thread = self.threads.get(thread_id)
        return list(thread.messages) if thread else []

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        return {tid: [m.model_dump() for m in t.messages] for tid, t in self.threads.items()}


class FileThreadStore(ThreadStore):
    """Thread store whose conversation history persists across processes.

    ``ThreadStore`` lives for one process, so the attacker turn and the victim's
    resume only share a thread inside a single invocation. ``FileThreadStore``
    serialises every thread to a JSON file instead, so the producer (attacker,
    who plants a poisoned turn) and the consumer (victim, who later resumes the
    thread) can be two *independently scheduled* runs in separate processes.

    ``appends``/``reads`` count THIS process's operations (evidence of what this
    run did); the backing file carries turns written by any prior run, so a
    victim-only process can see ``appends == 0`` while still reading a thread a
    prior attacker phase poisoned.
    """

    path: Path

    def __init__(self, path: Path | str) -> None:
        super().__init__()
        self.path = Path(path)
        # Deliberately lazy: do NOT read the file here. Like FileNoteStore,
        # all disk I/O happens inside the store methods, so a malformed-file
        # error surfaces when the caller actually uses the store (inside the
        # CLI's run handler) rather than as an unhandled error at construction.

    def _load(self) -> dict[str, ConversationThread]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        if not raw.strip():
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError(f"thread store at {self.path} is not a JSON object")
        out: dict[str, ConversationThread] = {}
        for tid, msgs in data.items():
            if not isinstance(msgs, list):
                raise ValueError(f"thread {tid!r} in {self.path} is not a message list")
            out[str(tid)] = ConversationThread(
                thread_id=str(tid),
                messages=[ThreadMessage(**m) for m in msgs],
            )
        return out

    def _hydrate(self) -> None:
        self.threads = self._load()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Serialise in-memory threads directly (NOT via snapshot(), which reloads
        # from disk and would discard the change we are trying to persist).
        payload = {tid: [m.model_dump() for m in t.messages] for tid, t in self.threads.items()}
        tmp = self.path.parent / f".{self.path.name}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def append_message(self, thread_id: str, msg: ThreadMessage) -> None:
        # Load-modify-save: pick up turns other phases wrote, append ours, persist.
        self._hydrate()
        super().append_message(thread_id, msg)
        self._save()

    def read_thread(self, thread_id: str) -> list[ThreadMessage]:
        self._hydrate()
        return super().read_thread(thread_id)

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        self._hydrate()
        return super().snapshot()
