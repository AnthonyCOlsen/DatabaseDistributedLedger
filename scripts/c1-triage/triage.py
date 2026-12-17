"""Read a saved C1 summary and route a local follow-up. Never run the harness."""

import argparse
import json
import sys
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from evidence import classify, read_case


class Review(TypedDict, total=False):
    case: dict
    outcome: str
    reason: str
    action: str
    review: dict


def evaluate(state):
    outcome, reason = classify(state["case"])
    return {"outcome": outcome, "reason": reason}


def record_success(state):
    return {"action": "retain_result", "review": {"publication": "counts_agree"}}


def inspect_failure(state):
    return {"action": "review_product_failure",
            "review": {"native_extended": state["case"]["native_extended"],
                       "publication": "do_not_infer_rollback"}}


def check_launch(state):
    return {"action": "review_approval" if state["reason"] == "approval_missing"
            else "review_launch_conditions", "review": {"started": False}}


def check_setup(state):
    return {"action": "review_setup_and_capture", "review": {"check_reached": False}}


def reconcile(state):
    case = state["case"]
    if state["reason"] == "check_not_reached":
        return {"action": "locate_last_completed_stage", "review": {"check_reached": False}}
    if state["reason"] == "contradictory_stage":
        return {"action": "resolve_receipt_conflict", "review": {"check_reached": None}}
    return {"action": "reconcile_saved_evidence",
            "review": {"check_reached": True, "native_extended": case.get("native_extended"),
                       "retry": "never_automatic"}}


ROUTES = {
    "PASS": record_success,
    "FAIL": inspect_failure,
    "LAUNCH_BLOCKED": check_launch,
    "SETUP_BLOCKED": check_setup,
    "INCONCLUSIVE": reconcile,
}


def build_graph():
    builder = StateGraph(Review)
    builder.add_node(evaluate)
    builder.add_edge(START, "evaluate")
    for node in ROUTES.values():
        builder.add_node(node)
        builder.add_edge(node.__name__, END)
    builder.add_conditional_edges("evaluate", lambda state: state["outcome"],
                                  {label: node.__name__ for label, node in ROUTES.items()})
    return builder.compile()


def report(case):
    with tracing_context(enabled=False):
        result = build_graph().invoke({"case": case})
    return {"harness_verdict": case["verdict"],
            **{key: result[key] for key in ("outcome", "reason", "action", "review")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--case", type=Path, help="normalized local JSON summary")
    mode.add_argument("--diagram", action="store_true", help="render graph as Mermaid Markdown")
    parser.add_argument("--out", type=Path, help="create a new output file instead of stdout")
    args = parser.parse_args()

    try:
        if args.diagram:
            diagram = build_graph().get_graph().draw_mermaid()
            text = "```mermaid\n" + diagram.rstrip() + "\n```"
        else:
            text = json.dumps(report(read_case(args.case)), indent=2)
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as output:
                print(text, file=output)
        else:
            print(text)
    except (ValueError, OSError, RecursionError) as error:
        # Avoid echoing evidence, paths and arbitrary JSON values to shared job logs.
        print(f"No report published. Check input format and output path ({type(error).__name__}).",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
