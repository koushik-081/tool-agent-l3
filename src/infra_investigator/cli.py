import argparse
import sys

from infra_investigator.agent import MissingAPIKeyError, run_investigation


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run InfraInvestigator tool-using agent on a cloud backend goal."
    )
    parser.add_argument("goal", help="Diagnostic or cost question for the agent.")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Disable WRITE tools (blocks write_audit_report).",
    )
    parser.add_argument("--max-steps", type=int, default=6, help="Maximum agent loop turns.")
    parser.add_argument("--json", action="store_true", help="Print raw JSON output.")
    args = parser.parse_args()

    try:
        result = run_investigation(
            args.goal,
            allow_write_tools=not args.read_only,
            max_steps=args.max_steps,
        )
    except MissingAPIKeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    if args.json:
        print(result.model_dump_json(indent=2))
        return

    print(f"\nGoal: {result.goal}")
    print(
        f"Status: {result.stopped_reason} | Steps: {result.steps_taken} | "
        f"Tokens: {result.total_tokens} | Latency: {result.latency_ms} ms\n"
    )

    if result.tool_traces:
        print("Tool Execution Trace:")
        for tr in result.tool_traces:
            status = "OK" if tr.succeeded else "ERR"
            print(
                f"  [Step {tr.step}] [{tr.tier.value.upper()}] {tr.tool_name}({tr.arguments}) "
                f"-> {status} ({tr.duration_ms} ms)"
            )
            print(f"     {tr.output_preview}")

    print(f"\nFinal Answer:\n{result.final_answer}\n")


if __name__ == "__main__":
    main()