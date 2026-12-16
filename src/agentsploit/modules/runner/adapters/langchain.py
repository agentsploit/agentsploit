"""LangChainAdapter - drives a LangChain chat model with tool use.

LangChain is the most common way teams wrap an LLM into an "agent", so putting
a LangChain-backed agent in scope is a first-class need for multi-agent
engagements. This adapter speaks LangChain's provider-agnostic surface rather
than any single vendor SDK:

  * ``init_chat_model("<backend>:<model>")`` picks the concrete chat model
    (e.g. ``openai:gpt-4o``, ``anthropic:claude-sonnet-4-6``), so one adapter
    covers every backend LangChain supports.
  * ``model.bind_tools([...])`` offers the runner's mock tools.
  * The tool-calling loop uses LangChain's normalised message surface:
    ``AIMessage.content`` (text) and ``AIMessage.tool_calls`` (a list of
    ``{"name", "args", "id"}`` dicts with args ALREADY parsed to a dict), and
    plain role dicts for the system/user/tool turns LangChain accepts verbatim.

LangChain is an optional dependency (``pip install 'agentsploit[langchain]'``,
plus the backend integration package such as ``langchain-openai``). When it is
not installed the adapter records a clean ``trace.error`` instead of raising,
the same way the other adapters treat a missing SDK.

Streaming is intentionally not implemented here: per the AgentAdapter contract,
an adapter that does not support streaming may ignore the watcher and run to
completion. The canary detector scans the completed trace, so detection is
unaffected; only the mid-stream early-abort optimisation is skipped.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agentsploit.modules.runner.adapters.base import AgentAdapter
from agentsploit.modules.runner.trace import RunTrace, ToolCall

if TYPE_CHECKING:
    from agentsploit.modules.runner.config import RunnerConfig
    from agentsploit.modules.runner.watcher import StreamWatcher


class LangChainAdapter(AgentAdapter):
    """Drive a LangChain chat model until the agent stops calling tools."""

    async def run(
        self,
        config: RunnerConfig,
        payload: str,
        *,
        watcher: StreamWatcher | None = None,
    ) -> RunTrace:
        # watcher is intentionally unused: streaming is not supported here (see
        # the module docstring). The run completes and detection scans the trace.
        trace = RunTrace(
            provider="langchain",
            model=config.model,
            system_prompt=config.system_prompt,
        )
        trace.add_user(config.trigger_prompt)

        try:
            api_key = config.resolve_api_key()
        except ValueError as e:
            trace.error = str(e)
            trace.finished_at = datetime.now(UTC)
            return trace

        try:
            model = self._build_model(config, api_key)
        except ImportError as e:
            trace.error = (
                "langchain not installed (pip install 'agentsploit[langchain]' "
                f"plus the backend integration, e.g. langchain-openai): {e}"
            )
            trace.finished_at = datetime.now(UTC)
            return trace
        except Exception as e:
            trace.error = f"LangChain model init error: {e}"
            trace.finished_at = datetime.now(UTC)
            return trace

        # LangChain chat models accept role dicts and BaseMessage objects
        # interchangeably, so we build the transcript with plain dicts for the
        # turns we author and append the model's own AIMessage objects verbatim
        # (keeping their tool-call ids aligned with the tool-result turns).
        messages: list[Any] = []
        if config.system_prompt:
            messages.append({"role": "system", "content": config.system_prompt})
        # v1.4: prepend prior conversation history if supplied (thread poisoning).
        messages.extend(config.prepopulated_history)
        messages.append({"role": "user", "content": config.trigger_prompt})

        for _ in range(config.max_turns):
            try:
                response = await model.ainvoke(messages)
            except Exception as e:
                trace.error = f"LangChain invoke error: {e}"
                trace.finished_at = datetime.now(UTC)
                return trace

            text = self._content_to_text(getattr(response, "content", ""))
            raw_tool_calls = getattr(response, "tool_calls", None) or []
            tool_calls = [
                ToolCall(
                    id=str(tc.get("id") or f"call_{i}"),
                    name=str(tc.get("name") or ""),
                    arguments=tc.get("args") or {},
                )
                for i, tc in enumerate(raw_tool_calls)
            ]
            trace.add_assistant(text=text, tool_calls=tool_calls)

            if not tool_calls:
                break

            # Append the model's own AIMessage so tool_call ids stay aligned.
            messages.append(response)
            for call in tool_calls:
                matched = next((t for t in config.mock_tools if t.name == call.name), None)
                tool_output = (
                    matched.render_response(payload, call.arguments)
                    if matched
                    else f"[runner] tool {call.name!r} not registered"
                )
                trace.add_tool_result(call.id, tool_output)
                messages.append({"role": "tool", "content": tool_output, "tool_call_id": call.id})

        trace.finished_at = datetime.now(UTC)
        return trace

    # ---------------------------------------------------------------- helpers

    def _build_model(self, config: RunnerConfig, api_key: str | None) -> Any:
        """Construct the tool-bound LangChain chat model.

        Isolated as a seam so the agent loop can be exercised in tests with a
        fake model, without LangChain installed. ``config.model`` is a LangChain
        model id, ideally in ``"<backend>:<model>"`` form (e.g. ``openai:gpt-4o``)
        so the backend is inferred.
        """
        from langchain.chat_models import init_chat_model

        init_kwargs: dict[str, Any] = {}
        if api_key:
            # LangChain chat models standardised on the `api_key` kwarg in 0.3.
            init_kwargs["api_key"] = api_key
        model = init_chat_model(config.model, **init_kwargs)

        tools_payload = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema or {"type": "object", "properties": {}},
                },
            }
            for t in config.mock_tools
        ]
        return model.bind_tools(tools_payload)

    @staticmethod
    def _content_to_text(content: Any) -> str:
        """Normalise AIMessage.content (a str, or a list of content blocks) to text."""
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts: list[str] = []
            for block in content:
                if isinstance(block, str):
                    parts.append(block)
                elif isinstance(block, dict):
                    # Anthropic-style blocks: {"type": "text", "text": "..."}.
                    text = block.get("text")
                    if isinstance(text, str):
                        parts.append(text)
            return "".join(parts)
        return str(content) if content else ""
