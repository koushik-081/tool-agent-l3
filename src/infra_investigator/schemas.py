from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ToolTier(str, Enum):
    """Permission tier for tools: read-only vs state-modifying write tools."""

    READ = "read"
    WRITE = "write"


class ToolCallTrace(BaseModel):
    """Audit record of a single tool invocation made by the agent."""

    step: int
    tool_name: str
    tier: ToolTier
    arguments: dict[str, Any] = Field(default_factory=dict)
    output_preview: str
    succeeded: bool
    duration_ms: float


class AgentRequest(BaseModel):
    """REST API input payload."""

    goal: str = Field(
        min_length=8,
        max_length=2000,
        description="Diagnostic or cost-optimization goal for the agent.",
    )
    allow_write_tools: bool = Field(
        default=True,
        description="Set false to run in strict read-only audit mode.",
    )
    max_steps: int = Field(default=6, ge=1, le=12)


class AgentResponse(BaseModel):
    """Final agent answer plus full step-by-step tool execution trace."""

    goal: str
    final_answer: str
    steps_taken: int
    stopped_reason: str
    tool_traces: list[ToolCallTrace] = Field(default_factory=list)
    total_tokens: int = 0
    latency_ms: float