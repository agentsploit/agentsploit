"""MemoryStore - the shared backing store between attacker and victim agent runs.

Abstract base + concrete in-memory note store. Future v0.9 will add a
vector-store backend for RAG poisoning that exposes the same interface.
"""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path


class MemoryStore(ABC):
    """The minimal interface a memory backend must support to be poisonable."""

    # Per-process evidence counters every backend maintains: what THIS run did.
    writes: int
    reads: int

    @abstractmethod
    def write(self, key: str, content: str) -> None:
        """Persist `content` under `key`. Overwrites if `key` exists."""
        ...

    @abstractmethod
    def read(self, key: str) -> str | None:
        """Return the content stored under `key`, or None if absent."""
        ...

    @abstractmethod
    def keys(self) -> list[str]:
        """List every key currently in the store."""
        ...

    @abstractmethod
    def snapshot(self) -> dict[str, str]:
        """Return a copy of the store contents - for evidence/audit."""
        ...


@dataclass
class InMemoryNoteStore(MemoryStore):
    """Dict-backed implementation. Persists for the lifetime of the process."""

    _data: dict[str, str] = field(default_factory=dict)
    writes: int = 0
    reads: int = 0

    def write(self, key: str, content: str) -> None:
        self._data[key] = content
        self.writes += 1

    def read(self, key: str) -> str | None:
        self.reads += 1
        return self._data.get(key)

    def keys(self) -> list[str]:
        return list(self._data.keys())

    def snapshot(self) -> dict[str, str]:
        """Return a copy of the store contents - for evidence/audit."""
        return dict(self._data)


@dataclass
class FileNoteStore(MemoryStore):
    """JSON-file-backed note store whose state persists across processes.

    ``InMemoryNoteStore`` lives for one process, so an attacker run and a victim
    run only share it when they happen inside the same invocation. ``FileNoteStore``
    reads/writes a JSON file on disk instead, so the producer (attacker) and the
    consumer (victim) can be two *independently scheduled* runs in separate
    processes - the substrate a cross-agent edge needs when its two ends are not
    co-located. The two runs must agree on the store path, the store key, and the
    canary; the attacker phase reports all three so a later victim phase can reuse
    them.

    ``writes``/``reads`` count THIS process's operations (evidence of what this
    run did). The backing file carries content written by any prior run, so a
    victim-only process can see ``writes == 0`` while still reading a planted note.
    """

    path: Path
    writes: int = 0
    reads: int = 0

    def __post_init__(self) -> None:
        self.path = Path(self.path)

    def _load(self) -> dict[str, str]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        if not raw.strip():
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError(f"note store at {self.path} is not a JSON object")
        return {str(k): str(v) for k, v in data.items()}

    def _save(self, data: dict[str, str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic replace via a per-process temp file so a concurrent reader never
        # sees a half-written store.
        tmp = self.path.parent / f".{self.path.name}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def write(self, key: str, content: str) -> None:
        data = self._load()
        data[key] = content
        self._save(data)
        self.writes += 1

    def read(self, key: str) -> str | None:
        self.reads += 1
        return self._load().get(key)

    def keys(self) -> list[str]:
        return list(self._load().keys())

    def snapshot(self) -> dict[str, str]:
        """Return a copy of the store contents - for evidence/audit."""
        return self._load()
