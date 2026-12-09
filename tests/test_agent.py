from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from google.genai import types

from infra_investigator.agent import (
    ModelStepOutput,
    RequestedToolCall,
    run_investigation,
)
from infra_investigator.api import app, get_model_client, get_registry
from infra_investigator.tools import ToolRegistry


class ScriptedModelClient:
    """Offline mock model that replays scripted turns to test loop & self-correction."""

    def __init__(self, turns: list[ModelStepOutput]) -> None:
        self._turns = list(turns)
        self._idx = 0
        self.received_histories: list[list[Any]] = []

    def step(
        self,
        *,
        history: list[Any],
        declarations: list[types.FunctionDeclaration],
        system_instruction: str,
    ) -> ModelStepOutput:
        self.received_histories.append(list(history))
        if self._idx < len(self._turns):
            out = self._turns[self._idx]
            self._idx += 1
            return out
        return ModelStepOutput(text="Fallback done.", tokens=10)


def test_tool_registry_blocks_path_traversal_and_read_only_writes(tmp_path: Path) -> None:
    registry = ToolRegistry(tmp_path / "inv.db", tmp_path / "output")

    # Path traversal blocked
    payload, ok, _ = registry.execute(
        "write_audit_report",
        {"filename": "../../etc/evil.md", "markdown_content": "# Should not write"},
        allow_write_tools=True,
    )
    assert ok is False
    assert "Invalid filename" in payload["error"]

    # Read-only mode blocks valid write
    payload2, ok2, _ = registry.execute(
        "write_audit_report",
        {"filename": "audit.md", "markdown_content": "# Valid markdown report"},
        allow_write_tools=False,
    )
    assert ok2 is False
    assert "blocked in read-only mode" in payload2["error"]

    # Allowed write succeeds strictly inside output/
    payload3, ok3, _ = registry.execute(
        "write_audit_report",
        {"filename": "audit.md", "markdown_content": "# Valid markdown report"},
        allow_write_tools=True,
    )
    assert ok3 is True
    assert (tmp_path / "output" / "audit.md").exists()


def test_agent_multi_step_loop_and_error_self_correction(tmp_path: Path) -> None:
    registry = ToolRegistry(tmp_path / "inv.db", tmp_path / "output")
    scripted = ScriptedModelClient(
        [
            # Turn 1: model passes invalid max_cpu_pct=-5 -> tool returns validation error
            ModelStepOutput(
                function_calls=[
                    RequestedToolCall(
                        name="query_cloud_inventory",
                        args={"env": "staging", "max_cpu_pct": -5},
                    )
                ],
                tokens=40,
            ),
            # Turn 2: model self-corrects and also calls savings calculator
            ModelStepOutput(
                function_calls=[
                    RequestedToolCall(
                        name="query_cloud_inventory",
                        args={"env": "staging", "max_cpu_pct": 10.0},
                    ),
                    RequestedToolCall(
                        name="calculate_cloud_savings",
                        args={"current_monthly_inr": 42500, "reduction_pct": 50, "months": 12},
                    ),
                ],
                tokens=60,
            ),
            # Turn 3: model finishes
            ModelStepOutput(
                text=(
                    "Found 2 idle staging nodes (42,500 INR/mo). "
                    "50% downsize saves 21,250 INR/mo."
                ),
                tokens=50,
            ),
        ]
    )

    res = run_investigation(
        "Find idle staging servers and calculate 50% savings.",
        registry=registry,
        model_client=scripted,
        max_steps=6,
    )

    assert res.stopped_reason == "completed"
    assert res.steps_taken == 3
    assert res.total_tokens == 150
    assert len(res.tool_traces) == 3
    assert res.tool_traces[0].succeeded is False
    assert res.tool_traces[1].succeeded is True
    assert res.tool_traces[2].succeeded is True
    assert "21,250 INR/mo" in res.final_answer


def test_agent_stops_safely_at_max_steps(tmp_path: Path) -> None:
    registry = ToolRegistry(tmp_path / "inv.db", tmp_path / "output")
    looping = ScriptedModelClient(
        [
            ModelStepOutput(
                function_calls=[
                    RequestedToolCall(name="check_open_firewall_rules", args={"port": 22})
                ],
                tokens=20,
            )
            for _ in range(5)
        ]
    )

    res = run_investigation(
        "Check SSH firewall rules",
        registry=registry,
        model_client=looping,
        max_steps=2,
    )

    assert res.stopped_reason == "max_steps_reached"
    assert res.steps_taken == 2
    assert len(res.tool_traces) == 2


def test_api_investigate_endpoint_offline(tmp_path: Path) -> None:
    registry = ToolRegistry(tmp_path / "inv.db", tmp_path / "output")
    scripted = ScriptedModelClient(
        [
            ModelStepOutput(
                function_calls=[
                    RequestedToolCall(
                        name="check_open_firewall_rules",
                        args={"cidr_filter": "0.0.0.0/0"},
                    )
                ],
                tokens=30,
            ),
            ModelStepOutput(
                text=(
                    "Exposed ports found: SSH (22) on stg-worker-01 "
                    "and Redis (6379) on dev-cache-01."
                ),
                tokens=40,
            ),
        ]
    )

    app.dependency_overrides[get_registry] = lambda: registry
    app.dependency_overrides[get_model_client] = lambda: scripted
    try:
        client = TestClient(app)
        assert client.get("/health").status_code == 200

        resp = client.post(
            "/investigate",
            json={
                "goal": "Check open 0.0.0.0/0 firewall rules",
                "allow_write_tools": False,
                "max_steps": 5,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["stopped_reason"] == "completed"
        assert body["tool_traces"][0]["tool_name"] == "check_open_firewall_rules"
        assert "Redis (6379)" in body["final_answer"]
    finally:
        app.dependency_overrides.clear()