"""Conservative triage of one saved, normalized C1 observation. No test execution."""

import json
import re
from pathlib import Path
from uuid import UUID

BLOCKS = {
    "APPROVAL_BLOCKED": ("LAUNCH_BLOCKED", "approval_missing"),
    "LAUNCH_BLOCKED": ("LAUNCH_BLOCKED", "launch_prevented"),
    "SETUP_STOPPED": ("SETUP_BLOCKED", "setup_stopped"),
    "CHECK_NOT_REACHED": ("INCONCLUSIVE", "check_not_reached"),
}
BOUNDARIES = {"COMMIT_STARTED", "COMMIT_FINISHED", "COMMIT_RETURN_OVERRIDDEN"}
MAX_BYTES = 2 * 1024 * 1024


def require(condition, problem):
    if not condition:
        raise ValueError(problem)


def unique_keys(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def invalid_number(_):
    raise ValueError("non-finite number")


def valid_id(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return parsed.int != 0 and str(parsed) == value


def positive_count(value):
    return (isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,18}", value)
            and int(value) < 2**63)


def native_code(value):
    return type(value) is int and 0 <= value <= 2**31 - 1


def read_case(path: Path) -> dict:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "input exceeds 2 MiB")
    case = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_keys,
                      parse_constant=invalid_number)
    require(isinstance(case, dict) and type(case.get("format")) is int
            and case["format"] == 1, "expected C1 summary format 1")
    require(case.get("stage") in (*BLOCKS, "COMMIT_REACHED"), "unknown stage")
    require(case.get("verdict") in ("NOT_RUN", "INCONCLUSIVE", "PASS", "FAIL"),
            "unknown harness verdict")
    require(isinstance(case.get("events"), list), "expected an events array")
    if case["stage"] == "COMMIT_REACHED":
        require(valid_id(case.get("attempt_id")), "missing or invalid attempt_id")
    for key in ("attempt_id", "request_id"):
        require(case.get(key) is None or valid_id(case[key]), "invalid correlation ID")
    require(case.get("native_extended") is None or native_code(case["native_extended"]),
            "invalid caller result")
    for item in case["events"]:
        require(isinstance(item, dict) and isinstance(item.get("event"), str),
                "invalid event")
        if item["event"] in BOUNDARIES:
            require(valid_id(item.get("attempt_id")), "unbound COMMIT event")
    return case


def selected(case):
    """Filter before examining outcomes. Never join attempts by time or request alone."""
    seen = {}
    for item in case["events"]:
        if item["event"] not in BOUNDARIES or item.get("attempt_id") != case["attempt_id"]:
            continue
        if not valid_id(item.get("record_id")):
            return {}, "invalid_record_id"
        key = item["record_id"]
        if key in seen and json.dumps(seen[key], sort_keys=True) != json.dumps(item, sort_keys=True):
            return {}, "conflicting_record"
        seen[key] = item

    events = {}
    for item in seen.values():
        name = item["event"]
        if name == "COMMIT_RETURN_OVERRIDDEN":
            return {}, "return_overridden"
        if name in events:
            return {}, "ambiguous_boundary"
        if (type(item.get("schema_version")) is not int or item["schema_version"] not in (2, 3, 4)
                or item.get("evidence_origin") != "OBSERVED"
                or item.get("component") != "SQLITE_FORK"):
            return {}, "unsupported_observation"
        if not all(valid_id(item.get(k)) for k in ("connection_id", "writer_id")):
            return {}, "missing_identity"
        if item.get("request_id") is not None and item["request_id"] != case.get("request_id"):
            return {}, "request_mismatch"
        details = item.get("details")
        if not isinstance(details, dict) or details.get("boundary") != "EXPLICIT_COMMIT":
            return {}, "unexpected_boundary"
        seq = item.get("sequence")
        if not positive_count(seq):
            return {}, "invalid_sequence"
        events[name] = item
    return events, None


def classify(case):
    """Return a routing label and a stable reason. A harness verdict is never inferred."""
    verdict = case["verdict"]
    native = case.get("native_extended")
    if case["stage"] in BLOCKS:
        if verdict != "NOT_RUN" or native is not None or any(
            e["event"] in BOUNDARIES and e.get("attempt_id") == case.get("attempt_id")
            for e in case["events"]
        ):
            return "INCONCLUSIVE", "contradictory_stage"
        return BLOCKS[case["stage"]]

    events, issue = selected(case)
    if issue:
        return "INCONCLUSIVE", issue
    if "COMMIT_STARTED" not in events or "COMMIT_FINISHED" not in events:
        return "INCONCLUSIVE", "missing_boundary"
    start, finish = events["COMMIT_STARTED"], events["COMMIT_FINISHED"]
    if any(start[k] != finish[k] for k in ("writer_id", "connection_id", "schema_version")):
        return "INCONCLUSIVE", "identity_mismatch"
    if int(start["sequence"]) >= int(finish["sequence"]):
        return "INCONCLUSIVE", "sequence_mismatch"
    details = finish["details"]
    if native is None:
        return "INCONCLUSIVE", "caller_return_unknown"
    decision = details.get("native_extended")
    if not native_code(decision) or native != decision:
        return "INCONCLUSIVE", "return_mismatch"
    if native not in (0, 101):
        if (verdict == "FAIL" and details.get("result") == "FAILURE"
                and details.get("terminal_reason") in (
                    "NATIVE_FAILURE", "OPERATION_LIMIT", "RESOURCE_LIMIT", "AUTHORITY_FAILURE",
                    "RECOVERY_REQUIRED", "STORAGE_FAILURE", "OVERALL_COMMIT_LIMIT", "EVENT_LOG_FAILURE"
                )):
            return "FAIL", "confirmed_native_error"
        return "INCONCLUSIVE", "native_error_without_confirmed_failure"
    if verdict != "PASS":
        return "INCONCLUSIVE", "no_matching_pass"
    if (details.get("result") != "SUCCESS" or details.get("terminal_reason") != "COMPLETED"
            or details.get("publication_state") != "COMPLETE"):
        return "INCONCLUSIVE", "completion_unconfirmed"
    if not case.get("request_id") or finish.get("request_id") != case["request_id"]:
        return "INCONCLUSIVE", "request_unconfirmed"
    count = details.get("required_count")
    if (not positive_count(count) or details.get("durable_count") != count
            or details.get("acknowledged_count") != count):
        return "INCONCLUSIVE", "coverage_unconfirmed"
    return "PASS", "corroborated_completion"
