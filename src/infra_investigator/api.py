from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException

from infra_investigator.agent import (
    GeminiAgentClient,
    MissingAPIKeyError,
    ModelTurnClient,
    run_investigation,
)
from infra_investigator.config import get_settings
from infra_investigator.schemas import AgentRequest, AgentResponse
from infra_investigator.tools import ToolRegistry

app = FastAPI(
    title="InfraInvestigator API",
    version="0.1.0",
    description="Layer 3: Tool-using cloud cost & security diagnostic agent.",
)


def get_registry() -> ToolRegistry:
    settings = get_settings()
    return ToolRegistry(settings.db_path, settings.output_dir)


def get_model_client() -> ModelTurnClient:
    try:
        return GeminiAgentClient()
    except MissingAPIKeyError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok", "service": "infra-investigator"}


@app.post("/investigate", response_model=AgentResponse)
def investigate_endpoint(
    payload: AgentRequest,
    registry: Annotated[ToolRegistry, Depends(get_registry)],
    model_client: Annotated[ModelTurnClient, Depends(get_model_client)],
) -> AgentResponse:
    """Run a bounded multi-step tool investigation against cloud inventory & web docs."""
    try:
        return run_investigation(
            payload.goal,
            allow_write_tools=payload.allow_write_tools,
            max_steps=payload.max_steps,
            registry=registry,
            model_client=model_client,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Agent execution failed: {exc}") from exc