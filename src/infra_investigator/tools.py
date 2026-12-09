import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from duckduckgo_search import DDGS
from google.genai import types
from pydantic import BaseModel, Field

from infra_investigator.schemas import ToolTier
from infra_investigator.seed_db import ensure_seeded_db


class InventoryQueryArgs(BaseModel):
    """Arguments for querying the cloud servers inventory DB."""

    env: Literal["dev", "staging", "prod"] | None = Field(
        default=None, description="Optional environment filter."
    )
    tenant: str | None = Field(
        default=None, description="Optional tenant name filter (e.g., alpha, beta)."
    )
    max_cpu_pct: float | None = Field(
        default=None, ge=0.0, le=100.0, description="Find servers at or below this CPU %."
    )


class FirewallCheckArgs(BaseModel):
    """Arguments for inspecting server firewall rules."""

    cidr_filter: str | None = Field(
        default="0.0.0.0/0",
        description="CIDR block to match (e.g. 0.0.0.0/0 for internet-exposed rules).",
    )
    port: int | None = Field(default=None, ge=1, le=65535, description="Optional port filter.")


class SavingsCalcArgs(BaseModel):
    """Arguments for deterministic monthly/annual cloud savings math."""

    current_monthly_inr: int = Field(ge=0, description="Current total monthly spend in INR.")
    reduction_pct: float = Field(gt=0.0, le=90.0, description="Percentage cost reduction (1-90).")
    months: int = Field(default=12, ge=1, le=60, description="Projection period in months.")


class WebSearchArgs(BaseModel):
    """Arguments for searching live public technical docs or EOL/CVE info."""

    query: str = Field(min_length=3, max_length=200, description="Search keywords.")
    max_results: int = Field(default=3, ge=1, le=5)


class WriteReportArgs(BaseModel):
    """Arguments for saving a markdown audit report inside output/."""

    filename: str = Field(
        min_length=3,
        max_length=80,
        description="Plain .md filename only (no slashes or '..'), e.g. staging_audit.md.",
    )
    markdown_content: str = Field(min_length=10, description="Full markdown report body.")


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    description: str
    tier: ToolTier
    args_model: type[BaseModel]
    handler: Callable[[Any], dict[str, Any]]


class ToolRegistry:
    """Safe toolbox with schema validation, READ/WRITE tiers, and path guards."""

    def __init__(self, db_path: str | Path, output_dir: str | Path) -> None:
        self.db_path = ensure_seeded_db(db_path)
        self.output_dir = Path(output_dir)
        self._tools: dict[str, RegisteredTool] = {}
        self._register_defaults()

    def _register(self, tool: RegisteredTool) -> None:
        self._tools[tool.name] = tool

    def _register_defaults(self) -> None:
        self._register(
            RegisteredTool(
                name="query_cloud_inventory",
                description=(
                    "Query cloud servers in SQLite by env, tenant, or max_cpu_pct "
                    "to find idle or oversized machines and their monthly INR cost."
                ),
                tier=ToolTier.READ,
                args_model=InventoryQueryArgs,
                handler=self._query_cloud_inventory,
            )
        )
        self._register(
            RegisteredTool(
                name="check_open_firewall_rules",
                description=(
                    "Inspect firewall rules joined with server info to find risky "
                    "ports (e.g., 22, 6379) exposed to 0.0.0.0/0."
                ),
                tier=ToolTier.READ,
                args_model=FirewallCheckArgs,
                handler=self._check_open_firewall_rules,
            )
        )
        self._register(
            RegisteredTool(
                name="calculate_cloud_savings",
                description="Calculate exact monthly and multi-month INR savings.",
                tier=ToolTier.READ,
                args_model=SavingsCalcArgs,
                handler=self._calculate_cloud_savings,
            )
        )
        self._register(
            RegisteredTool(
                name="search_web_docs",
                description="Search live web docs for OS end-of-life dates or CVE notices.",
                tier=ToolTier.READ,
                args_model=WebSearchArgs,
                handler=self._search_web_docs,
            )
        )
        self._register(
            RegisteredTool(
                name="write_audit_report",
                description="Write a markdown audit report inside the sandboxed output/ folder.",
                tier=ToolTier.WRITE,
                args_model=WriteReportArgs,
                handler=self._write_audit_report,
            )
        )

    def _query_cloud_inventory(self, args: InventoryQueryArgs) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if args.env is not None:
            clauses.append("env = ?")
            params.append(args.env)
        if args.tenant is not None:
            clauses.append("tenant = ?")
            params.append(args.tenant)
        if args.max_cpu_pct is not None:
            clauses.append("cpu_avg_pct <= ?")
            params.append(args.max_cpu_pct)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM servers {where_sql} ORDER BY monthly_cost_inr DESC"

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(row) for row in conn.execute(sql, params).fetchall()]

        total_cost = sum(r["monthly_cost_inr"] for r in rows)
        return {"count": len(rows), "total_monthly_cost_inr": total_cost, "servers": rows}

    def _check_open_firewall_rules(self, args: FirewallCheckArgs) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if args.cidr_filter is not None:
            clauses.append("f.cidr = ?")
            params.append(args.cidr_filter)
        if args.port is not None:
            clauses.append("f.port = ?")
            params.append(args.port)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT f.rule_id, f.server_id, s.name AS server_name, s.env, "
            "f.port, f.cidr, f.protocol, f.action "
            "FROM firewall_rules f JOIN servers s ON f.server_id = s.server_id "
            f"{where_sql} ORDER BY f.port"
        )
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(row) for row in conn.execute(sql, params).fetchall()]
        return {"count": len(rows), "rules": rows}

    def _calculate_cloud_savings(self, args: SavingsCalcArgs) -> dict[str, Any]:
        monthly_savings = round(args.current_monthly_inr * (args.reduction_pct / 100.0), 2)
        new_monthly = round(args.current_monthly_inr - monthly_savings, 2)
        total_savings = round(monthly_savings * args.months, 2)
        return {
            "current_monthly_inr": args.current_monthly_inr,
            "reduction_pct": args.reduction_pct,
            "monthly_savings_inr": monthly_savings,
            "new_monthly_inr": new_monthly,
            "months": args.months,
            "projected_total_savings_inr": total_savings,
        }

    def _search_web_docs(self, args: WebSearchArgs) -> dict[str, Any]:
        with DDGS() as ddgs:
            items = ddgs.text(keywords=args.query, max_results=args.max_results)
        results = [
            {
                "title": item.get("title", ""),
                "url": item.get("href", ""),
                "snippet": item.get("body", ""),
            }
            for item in items
        ]
        return {"query": args.query, "results": results}

    def _write_audit_report(self, args: WriteReportArgs) -> dict[str, Any]:
        name = args.filename.strip()
        if "/" in name or "\\" in name or ".." in name or not name.endswith(".md"):
            raise ValueError(
                "Invalid filename: must be a plain .md filename inside output/ (no paths)."
            )
        base_dir = self.output_dir.resolve()
        base_dir.mkdir(parents=True, exist_ok=True)
        target = (base_dir / name).resolve()
        if target.parent != base_dir:
            raise ValueError("Path traversal blocked.")
        target.write_text(args.markdown_content, encoding="utf-8")
        return {"written_path": str(target), "bytes": len(args.markdown_content.encode("utf-8"))}

    def get_tier(self, tool_name: str) -> ToolTier:
        tool = self._tools.get(tool_name)
        return tool.tier if tool else ToolTier.READ

    def gemini_declarations(self, *, allow_write_tools: bool) -> list[types.FunctionDeclaration]:
        decls: list[types.FunctionDeclaration] = []
        for tool in self._tools.values():
            if tool.tier == ToolTier.WRITE and not allow_write_tools:
                continue
            decls.append(
                types.FunctionDeclaration(
                    name=tool.name,
                    description=tool.description,
                    parameters_json_schema=tool.args_model.model_json_schema(),
                )
            )
        return decls

    def execute(
        self,
        tool_name: str,
        raw_args: dict[str, Any],
        *,
        allow_write_tools: bool = True,
    ) -> tuple[dict[str, Any], bool, float]:
        """Validate arguments, enforce permission tier, run tool, and measure ms."""
        start = time.perf_counter()
        tool = self._tools.get(tool_name)
        if tool is None:
            ms = round((time.perf_counter() - start) * 1000, 2)
            return {"error": f"Unknown tool '{tool_name}'."}, False, ms

        if tool.tier == ToolTier.WRITE and not allow_write_tools:
            ms = round((time.perf_counter() - start) * 1000, 2)
            return {"error": f"Tool '{tool_name}' is blocked in read-only mode."}, False, ms

        try:
            validated = tool.args_model.model_validate(raw_args)
            result = tool.handler(validated)
            ms = round((time.perf_counter() - start) * 1000, 2)
            return result, True, ms
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - start) * 1000, 2)
            return {"error": f"{type(exc).__name__}: {exc}"}, False, ms

    @staticmethod
    def preview(payload: dict[str, Any], limit: int = 240) -> str:
        text = json.dumps(payload, ensure_ascii=False)
        return text if len(text) <= limit else f"{text[:limit]}..."