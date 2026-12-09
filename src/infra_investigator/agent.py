import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from google import genai
from google.genai import types

from infra_investigator.config import Settings, get_settings
from infra_investigator.schemas import AgentResponse, ToolCallTrace
from infra_investigator.tools import ToolRegistry


class MissingAPIKeyError(RuntimeError):
    """Raised when GEMINI_API_KEY is missing."""


@dataclass
class RequestedToolCall:
    name: str
    args: dict[str, Any]


@dataclass
class ModelStepOutput:
    text: str | None = None
    function_calls: list[RequestedToolCall] = field(default_factory=list)
    model_content: Any = None
    tokens: int = 0


class ModelTurnClient(Protocol):
    """Single-turn interface satisfied by GeminiAgentClient and offline test mocks."""

    def step(
        self,
        *,
        history: list[Any],
        declarations: list[types.FunctionDeclaration],
        system_instruction: str,
    ) -> ModelStepOutput: ...

SYSTEM_INSTRUCTION = """
You are InfraInvestigator, an autonomous Cloud Backend & Cost/Security Diagnostic Agent.
Use the provided tools to gather facts before answering.

Rules:
1. NEVER guess server names, costs, or firewall ports—query the inventory DB first.
2. Always use `calculate_cloud_savings` for financial savings math.
3. If a tool returns an error, read the error message and fix your arguments on the next step.
4. Only call `write_audit_report` if the user asked for a saved report and the tool is available.
5. Once you have enough facts, provide a clear, concise final recommendation.
""".strip()


class GeminiAgentClient:
    """Native google-genai function-calling client."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        if not self.settings.gemini_api_key.strip():
            raise MissingAPIKeyError(
                "GEMINI_API_KEY is missing. Copy .env.example to .env and add your key."
            )
        self._client = genai.Client(
            api_key=self.settings.gemini_api_key,
            http_options=types.HttpOptions(
                timeout=self.settings.request_timeout_seconds * 1000
            ),
        )

    def step(
        self,
        *,
        history: list[Any],
        declarations: list[types.FunctionDeclaration],
        system_instruction: str,
    ) -> ModelStepOutput:
        response = self._client.models.generate_content(
            model=self.settings.gemini_model,
            contents=history,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.0,
                tools=[types.Tool(function_declarations=declarations)],
            ),
        )

        meta = response.usage_metadata
        tokens = (getattr(meta, "total_token_count", 0) or 0) if meta else 0
        model_content = response.candidates[0].content if response.candidates else None

        calls: list[RequestedToolCall] = []
        if response.function_calls:
            for fc in response.function_calls:
                if fc.name:
                    calls.append(RequestedToolCall(name=fc.name, args=dict(fc.args or {})))
            return ModelStepOutput(
                text=None,
                function_calls=calls,
                model_content=model_content,
                tokens=tokens,
            )

        return ModelStepOutput(
            text=response.text or "",
            function_calls=[],
            model_content=model_content,
            tokens=tokens,
        )


def run_investigation(
    goal: str,
    *,
    allow_write_tools: bool = True,
    max_steps: int | None = None,
    registry: ToolRegistry | None = None,
    model_client: ModelTurnClient | None = None,
) -> AgentResponse:
    """Run bounded native function-calling ReAct loop until done or max_steps."""
    start = time.perf_counter()
    settings = get_settings()
    step_limit = max_steps or settings.max_agent_steps
    active_registry = registry or ToolRegistry(settings.db_path, settings.output_dir)
    active_client = model_client or GeminiAgentClient(settings)
    declarations = active_registry.gemini_declarations(allow_write_tools=allow_write_tools)

    history: list[Any] = [types.Content(role="user", parts=[types.Part.from_text(text=goal)])]
    traces: list[ToolCallTrace] = []
    total_tokens = 0

    for step_num in range(1, step_limit + 1):
        turn = active_client.step(
            history=history,
            declarations=declarations,
            system_instruction=SYSTEM_INSTRUCTION,
        )
        total_tokens += turn.tokens

        if turn.model_content is not None:
            history.append(turn.model_content)

        if not turn.function_calls:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return AgentResponse(
                goal=goal,
                final_answer=turn.text or "No answer generated.",
                steps_taken=step_num,
                stopped_reason="completed",
                tool_traces=traces,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
            )

        response_parts: list[types.Part] = []
        for call in turn.function_calls:
            payload, ok, duration_ms = active_registry.execute(
                call.name,
                call.args,
                allow_write_tools=allow_write_tools,
            )
            traces.append(
                ToolCallTrace(
                    step=step_num,
                    tool_name=call.name,
                    tier=active_registry.get_tier(call.name),
                    arguments=call.args,
                    output_preview=ToolRegistry.preview(payload),
                    succeeded=ok,
                    duration_ms=duration_ms,
                )
            )
            response_parts.append(
                types.Part.from_function_response(name=call.name, response=payload)
            )

        history.append(types.Content(role="tool", parts=response_parts))

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return AgentResponse(
        goal=goal,
        final_answer=(
            f"Stopped after reaching max_steps ({step_limit}). "
            "Review tool_traces for partial findings."
        ),
        steps_taken=step_limit,
        stopped_reason="max_steps_reached",
        tool_traces=traces,
        total_tokens=total_tokens,
        latency_ms=latency_ms,
    )