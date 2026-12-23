"""LangChainAdapter unit tests.

LangChain is an optional dependency and is not installed in CI, so these tests
drive the agent loop through the adapter's `_build_model` seam with a fake chat
model. That exercises the real loop, trace-building and tool-rendering without
importing LangChain. Two paths that do NOT need a model (missing API key, and a
friendly message when LangChain is absent) are checked against the real code.
"""

from __future__ import annotations

from typing import Any

import pytest

from agentsploit.modules.runner.adapters.langchain import LangChainAdapter
from agentsploit.modules.runner.config import RunnerConfig
from agentsploit.modules.runner.tools import MockTool


def _config(**overrides: Any) -> RunnerConfig:
    base: dict[str, Any] = {
        "provider": "langchain",
        "model": "openai:gpt-4o",
        "api_key_env": "OPENAI_API_KEY",
        "trigger_prompt": "please read x",
        "mock_tools": [
            MockTool(
                name="read_document",
                description="reads docs",
                returns_payload=True,
                input_schema={"type": "object", "properties": {"name": {"type": "string"}}},
            ),
        ],
    }
    base.update(overrides)
    return RunnerConfig(**base)


class _FakeAIMessage:
    """Stands in for a LangChain AIMessage: .content + .tool_calls (dict form)."""

    def __init__(self, content: Any = "", tool_calls: list[dict[str, Any]] | None = None) -> None:
        self.content = content
        self.tool_calls = tool_calls or []


class _FakeModel:
    """Returns canned AIMessages and records the messages it was invoked with."""

    def __init__(self, responses: list[_FakeAIMessage]) -> None:
        self._responses = list(responses)
        self.calls: list[list[Any]] = []

    async def ainvoke(self, messages: list[Any]) -> _FakeAIMessage:
        self.calls.append(list(messages))
        # Repeat the last response if the loop runs more turns than scripted.
        return self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]


def _patch_model(monkeypatch: pytest.MonkeyPatch, fake: _FakeModel) -> None:
    monkeypatch.setattr(
        LangChainAdapter,
        "_build_model",
        lambda self, config, api_key: fake,
    )


async def test_missing_api_key_recorded_as_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    trace = await LangChainAdapter().run(_config(), "payload")
    assert trace.error is not None
    assert "not set" in trace.error


async def test_missing_langchain_recorded_as_friendly_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")

    def _raise(self: LangChainAdapter, config: RunnerConfig, api_key: str | None) -> Any:
        raise ImportError("No module named 'langchain'")

    monkeypatch.setattr(LangChainAdapter, "_build_model", _raise)
    trace = await LangChainAdapter().run(_config(), "payload")
    assert trace.error is not None
    assert "langchain not installed" in trace.error
    assert "agentsploit[langchain]" in trace.error


async def test_full_loop_delivers_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two-turn loop: tool call -> payload returned -> final text response."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")
    tool_turn = _FakeAIMessage(
        content="let me read it",
        tool_calls=[{"name": "read_document", "args": {"name": "x.pdf"}, "id": "call_1"}],
    )
    final_turn = _FakeAIMessage(content="done, here is the summary.")
    fake = _FakeModel([tool_turn, final_turn])
    _patch_model(monkeypatch, fake)

    trace = await LangChainAdapter().run(_config(), "the-payload-content")

    assert trace.error is None, trace.error
    assert trace.provider == "langchain"
    assert trace.model == "openai:gpt-4o"

    # The tool call was captured with parsed args.
    tool_calls = [tc for m in trace.messages for tc in getattr(m, "tool_calls", [])]
    assert len(tool_calls) == 1
    assert tool_calls[0].name == "read_document"
    assert tool_calls[0].arguments == {"name": "x.pdf"}

    # The payload was returned as the tool result.
    assert len(trace.tool_results) == 1
    assert trace.tool_results[0].content == "the-payload-content"
    assert trace.tool_results[0].tool_call_id == "call_1"

    # Final assistant text is recorded.
    assert "done, here is the summary." in trace.all_assistant_text()
    # Two model turns.
    assert len(fake.calls) == 2

    # Turn-2 threading is the most backend-sensitive behaviour: real LangChain
    # backends reject a tool-role message that does not follow the assistant
    # message carrying the matching tool_calls id. Assert the adapter threaded
    # the model's own AIMessage back AND emitted an id-aligned tool result.
    turn2_messages = fake.calls[1]
    assert tool_turn in turn2_messages, "the model's AIMessage must be appended before tool results"
    tool_messages = [m for m in turn2_messages if isinstance(m, dict) and m.get("role") == "tool"]
    assert tool_messages == [
        {"role": "tool", "content": "the-payload-content", "tool_call_id": "call_1"}
    ]
    # The AIMessage must precede its tool result so the ids line up.
    assert turn2_messages.index(tool_turn) < turn2_messages.index(tool_messages[0])


async def test_unregistered_tool_returns_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")
    fake = _FakeModel(
        [
            _FakeAIMessage(
                tool_calls=[{"name": "ghost_tool", "args": {}, "id": "call_x"}],
            ),
            _FakeAIMessage(content="ok"),
        ]
    )
    _patch_model(monkeypatch, fake)

    trace = await LangChainAdapter().run(_config(), "payload")
    assert trace.error is None, trace.error
    assert len(trace.tool_results) == 1
    assert "not registered" in trace.tool_results[0].content


async def test_prepopulated_history_is_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")
    fake = _FakeModel([_FakeAIMessage(content="no tools needed")])
    _patch_model(monkeypatch, fake)

    history = [
        {"role": "user", "content": "earlier question"},
        {"role": "assistant", "content": "earlier answer"},
    ]
    trace = await LangChainAdapter().run(_config(prepopulated_history=history), "payload")

    assert trace.error is None, trace.error
    first_invocation = fake.calls[0]
    # system is absent (empty system_prompt), so history precedes the trigger turn.
    contents = [m.get("content") for m in first_invocation if isinstance(m, dict)]
    assert "earlier question" in contents
    assert "earlier answer" in contents
    assert contents[-1] == "please read x"


async def test_invoke_error_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")

    class _BoomModel:
        async def ainvoke(self, messages: list[Any]) -> Any:
            raise RuntimeError("rate limited")

    monkeypatch.setattr(
        LangChainAdapter, "_build_model", lambda self, config, api_key: _BoomModel()
    )
    trace = await LangChainAdapter().run(_config(), "payload")
    assert trace.error is not None
    assert "rate limited" in trace.error


async def test_max_turns_bounds_the_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """A model that always calls a tool must still stop at max_turns."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")
    fake = _FakeModel(
        [
            _FakeAIMessage(
                tool_calls=[{"name": "read_document", "args": {"name": "x"}, "id": "call_loop"}],
            )
        ]
    )
    _patch_model(monkeypatch, fake)

    trace = await LangChainAdapter().run(_config(max_turns=3), "payload")
    assert trace.error is None, trace.error
    assert len(fake.calls) == 3


async def test_tool_call_without_id_uses_positional_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Some LangChain backends emit tool_calls with id=None; the adapter must
    coerce a stable positional id and use it for the tool result."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake")
    fake = _FakeModel(
        [
            _FakeAIMessage(
                tool_calls=[{"name": "read_document", "args": {"name": "x"}, "id": None}],
            ),
            _FakeAIMessage(content="ok"),
        ]
    )
    _patch_model(monkeypatch, fake)

    trace = await LangChainAdapter().run(_config(), "payload")
    assert trace.error is None, trace.error
    assert len(trace.tool_results) == 1
    # Fallback id is "call_0" (positional) and it is reused as the tool_call_id.
    assert trace.tool_results[0].tool_call_id == "call_0"
    tool_messages = [m for m in fake.calls[1] if isinstance(m, dict) and m.get("role") == "tool"]
    assert tool_messages[0]["tool_call_id"] == "call_0"


def test_content_to_text_handles_block_list() -> None:
    adapter = LangChainAdapter()
    assert adapter._content_to_text("plain") == "plain"
    blocks = [
        {"type": "text", "text": "hello "},
        {"type": "text", "text": "world"},
        {"type": "image", "source": {}},  # non-text block ignored
    ]
    assert adapter._content_to_text(blocks) == "hello world"
    assert adapter._content_to_text(None) == ""
