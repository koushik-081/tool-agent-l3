# Layer 3 — InfraInvestigator (`tool-agent-l3`)

Part of an 8-layer AI Engineering progression. **Layer 3** implements a **native SDK Tool-Using Agent (ReAct / Function-Calling Loop)** without black-box agent frameworks—combining SQLite cloud inventory tools, live web lookups, deterministic billing math, and permission-tiered report writing.

## Architecture
```text
User Goal ──► [Bounded Agent Loop (max_steps)] ◄──► Gemini (FunctionDeclaration)
                       │
                       ▼
              [ToolRegistry (tools.py)]
               ├─ [READ]  query_cloud_inventory   (parameterized SQLite)
               ├─ [READ]  check_open_firewall_rules
               ├─ [READ]  calculate_cloud_savings (exact Python math)
               ├─ [READ]  search_web_docs         (DuckDuckGo)
               └─ [WRITE] write_audit_report      (path-guarded output/)
```

## What This Layer Teaches
- **Manual Function Calling Loop:** Passing `parameters_json_schema` declarations to `google-genai`, executing tools, and feeding `role="tool"` `from_function_response` parts back to Gemini
- **Self-Correction on Tool Errors:** Validation errors are serialized back to the model so it fixes bad arguments on the next turn
- **Backend Safety Guardrails:** `READ` vs `WRITE` permission tiers (`--read-only`), parameterized SQL (SQL-injection safe), path-traversal blocking, and bounded `max_steps`

## Quick Start

```bash
uv sync
cp .env.example .env
# Add your GEMINI_API_KEY to .env
uv run python -m infra_investigator.seed_db
```

### Run Offline Linter & Tests
```bash
uv run ruff check .
uv run pytest -v
```

### Run Live Agent (CLI)
```bash
uv run python -m infra_investigator.cli \
  "Find idle staging servers under 10% CPU, calculate 50% downsizing savings over 12 months, check exposed SSH/Redis firewall ports, and write staging_audit.md."
```

### Run FastAPI Server
```bash
uv run uvicorn infra_investigator.api:app --reload
# Open http://127.0.0.1:8000/docs