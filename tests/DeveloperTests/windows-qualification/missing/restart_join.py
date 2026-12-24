"""Inactive QAC02 companion. Pure joins only. Never owns or starts a process.

Input snapshots are already-qualified SERVICE JSONL originals, LF included, one
copy per record. Supply the retained union through each time boundary, including
records captured before permitted rotation. The caller must independently
establish each writer, lifecycle, time, byte continuity, health and coverage.
This module does not attest these inputs or issue a verdict.
"""
import json
from binding import require, nonzero
from owned_image import checkpoint


def _index(lines):
    result = {}
    for line in lines:
        require(type(line) is bytes and line.endswith(b"\n") and
                line.count(b"\n") == 1, "incomplete SERVICE original")
        row = json.loads(line.decode("utf-8"))
        require(row["sink"] == "SERVICE", "wrong sink")
        key = nonzero(row["record_id"])
        require(key not in result, "ambiguous record")
        result[key] = (line, row)
    return result


def restart_events(previous, through_ready, previous_writer, next_writer, *, drained=None):
    """Compare immutable captures. Never select the latest row by file or clock order."""
    old, new = nonzero(previous_writer), nonzero(next_writer)
    require(old != new, "reused HOST writer")
    before, ready = _index(previous), _index(through_ready)
    end = ready if drained is None else _index(drained)
    for first, later in ((before, ready), (ready, end)):
        require(all(later.get(k) == original for k, original in first.items()),
                "lost or changed retained original")
    require(all(row["writer_id"] != new for _, row in before.values()),
            "writer predates restart")

    def subset(records):
        return {k: r for k, (_, r) in records.items()
                if r["component"] == "LEDGER_SERVICE" and r["evidence_origin"] == "OBSERVED"
                and r["event"] in {"COMPONENT_STARTED", "COMPONENT_READY", "COMPONENT_STOPPED"}}

    def check(rows, writer, stopped):
        expected = ["COMPONENT_STARTED", "COMPONENT_READY"]
        if stopped:
            expected.append("COMPONENT_STOPPED")
        events = sorted(rows.values(), key=lambda r: int(r["sequence"]))
        require([r["event"] for r in events] == expected and
                all(r["writer_id"] == writer for r in events) and
                all(int(a["sequence"]) < int(b["sequence"]) for a,b in zip(events,events[1:]))
                and events[1]["details"] == {"ready_scope":"HOST"}, "unbound HOST events")
        if stopped:
            require(events[2]["details"] == {"reason":"CLEAN_SHUTDOWN"}, "unclean HOST stop")
        return tuple(r["record_id"] for r in events)

    first = subset(before)
    check({k:r for k,r in first.items() if r["writer_id"] == old}, old, True)
    def fresh(view):
        return {k:r for k,r in subset(view).items() if k not in before}
    pair = check(fresh(ready), new, False)
    if drained is None:
        return pair
    triple = check(fresh(end), new, True)
    require(triple[:2] == pair, "changed restart")
    return triple


def graded_cut(lease, grade_input, original_status, expected_checkpoint, old_blocks, runner):
    """Read-only bridge for the stopped observer, after independently witnessed
    clean baseline stop. Invoke once inside lease.read, in place of the ordinary
    call to lease.grade in that separate fixture. No SCM or cleanup authority.
    """
    lease.grade(grade_input)
    verified = runner.checks.verified_history(lease.root, lease.target, lease.verifier)
    require(verified == old_blocks and runner.history_digest(verified) == grade_input["history"],
            "different original blocks")
    cut = checkpoint(lease.target, original_status)
    require(original_status["projection"]["applied_checkpoint"] == expected_checkpoint and
            cut[3] == len(verified) - 1, "unmatched applied count in fixed sample")
    return cut, tuple(grade_input["image"])
