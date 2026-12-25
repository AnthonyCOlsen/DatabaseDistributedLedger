"""One reviewed Windows replay case per clean runner. No SCM service or fallback."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owner_preflight import Hold, digest, inspect, need
from replay_evidence import document
from replay_owner import OwnerLease, Review, helper_inventory, package_binding
from replay_predecessor import Rundown, predecessor
from replay_reservation import offline, reservation
from replay_trial import CASES, trial

CONFIG = b'{"version":1,"enabled_hooks":["REPLAY_HOLD"]}'
stage = "INPUT"


# One failure line before the reservation holder unwinds. Inspect only known
# supervisor call sites. No exception text, paths, frames, IDs or peer data
# are printed. A worker read can rethrow with its original frames attached.
_TRIAL_SITES = {
    "replay_trial": {"trial": "ENTRY", "open_actor": "OPEN", "exchange": "EXCHANGE",
                     "expect": "CONTROL_REPLY", "before_recovery_open": "RECOVERY_STATUS",
                     "finish": "CLIENT_CLOSE"},
    "replay_host": {"check_route": "ROUTE", "profile_bytes": "PROFILE",
                    "foreground": "HOST_ENTRY", "start": "HOST_LAUNCH", "receipt": "HOST_RECEIPT",
                    "interrupt": "INTERRUPT", "close": "HOST_CLOSE"},
    "windows_channel": {"private_channel": "CHANNEL_CREATE", "launch_options": "CHANNEL_INHERIT",
                        "send": "CONTROL_SEND", "receive": "CONTROL_READ", "require_quiet": "QUIET",
                        "disconnect": "DISCONNECT", "expect_expiry": "EXPIRY"},
    "replay_lease": {"verify_build": "BUILD", "before_host": "HOST_LOG",
                     "verify_host": "HOST_VERIFY", "before_client": "CLIENT_PREPARE",
                     "require_client": "CLIENT_VERIFY", "verify_fresh_read": "CONTROL_OPEN"},
    "replay_owner": {"before_host": "HOST_PREPARE", "before_client": "CLIENT_PREPARE",
                     "_route": "ROUTE_PROBE", "_observe": "ACTOR_PROBE", "attribution": "MODULES"},
    "replay_predecessor": {"__call__": "CLR_OBSERVE"},
    "runner": {"verified_history": "HISTORY", "first_open": "OPEN_CLOCK"},
    "controller": {"client": "CLIENT_LAUNCH", "message": "CLIENT_SIGNAL",
                   "manage": "MANAGEMENT", "ready": "READINESS", "inventory": "INVENTORY"},
    "replay_evidence": {"parse_notice": "NOTICE", "predecessor_evidence": "PREDECESSOR",
                        "paused": "PAUSED", "settled": "SETTLED", "witness": "WITNESS",
                        "committed_candidate": "CANDIDATE", "confirmation": "WITNESS",
                        "pending_ticket": "CHECKPOINT", "service_rows": "CHECKPOINT",
                        "original_checkpoint": "CHECKPOINT", "completion": "COMPLETION",
                        "restart_baseline": "ORDER", "settlement_order": "ORDER"},
}
_PREDICATES = {
    "not the pinned synthetic predecessor": "HISTORY_CHANGED", "changed scope": "ROUTE_CHANGED",
    "host response framing": "FRAMING", "host receipt": "BINDING", "host startup failed": "EXIT",
    "single healthy host required": "HEALTH", "host binding": "RUNTIME",
    "helper failure": "HELPER_EXIT", "unconfirmed protected route": "ROUTE_REPLY",
    "CLR proof or shutdown missing": "CLR_RESULT", "incomplete client signal": "INCOMPLETE",
    "control reply": "REPLY", "missing original durable admission": "ADMISSION",
    "not retired": "RETIRE", "wrong blocked status": "STATUS", "missing fresh OPEN refusal": "BUSY",
    "unsettled trial": "UNSETTLED", "lost holder": "HOLDER_LOST",
}

# Exact, local refusal reasons only. Never print exception text or record fields.
_SETTLEMENT_REASONS = {
    "local path": "PATH", "redirected path": "REDIRECTED", "directory required": "DIRECTORY",
    "ordinary distinct file required": "FILE_TYPE", "file binding": "FILE_BINDING",
    "file size": "FILE_SIZE", "file length changed": "LENGTH_CHANGED", "file changed": "IDENTITY_CHANGED",
    "shorter segment": "TRUNCATED", "changed log prefix": "PREFIX_CHANGED",
    "unstable segment": "UNSTABLE", "ambiguous segment": "AMBIGUOUS_SEGMENT",
    "missing log segment": "MISSING_SEGMENT", "segment inventory": "INVENTORY_CHANGED",
    "invalid log record": "INVALID_RECORD",
    "partial log": "INCOMPLETE_LINE", "duplicate evidence member": "DUPLICATE_MEMBER",
    "missing checkpoint": "MISSING", "multiple checkpoints": "MULTIPLE",
    "checkpoint event": "EVENT", "checkpoint origin": "ORIGIN", "checkpoint component": "COMPONENT",
    "checkpoint sink": "SINK", "checkpoint database": "DATABASE", "checkpoint replay": "REPLAY",
    "checkpoint writer": "WRITER", "checkpoint record": "RECORD", "checkpoint location": "LOCATION",
    "checkpoint generation": "GENERATION", "checkpoint id": "CHECKPOINT_ID",
    "checkpoint history": "HISTORY_REVISION", "checkpoint count": "APPLIED_VALUE",
    "competing recovery": "COMPETING_RECOVERY",
    "missing completion": "MISSING", "multiple completions": "MULTIPLE",
    "completion replay": "REPLAY", "completion generation": "GENERATION", "completion database": "DATABASE",
    "completion location": "LOCATION", "completion checkpoint": "CHECKPOINT_ID",
    "restart writer": "RESTART_WRITER", "restart start": "START_CARDINALITY",
    "initial recovery count": "BASELINE_CARDINALITY",
    "restart attribution": "ATTRIBUTION", "sequence": "SEQUENCE", "counter": "COUNTER_FORMAT",
    "ambiguous restart sequence": "AMBIGUOUS_SEQUENCE", "changed restart": "START_CHANGED",
    "ambiguous recovery report": "RECOVERY_REPORT", "recovery count": "RECOVERY_COUNT",
    "recovery phase": "RECOVERY_PHASE", "checkpoint must precede completion": "PHASE_ORDER",
}


def first_failure(error):
    site = "TRIAL"
    trace = error.__traceback__
    for _ in range(48):
        if trace is None:
            break
        frame = trace.tb_frame
        sites = _TRIAL_SITES.get(frame.f_globals.get("__name__"), {})
        site = sites.get(frame.f_code.co_name, site)
        trace = trace.tb_next
    if isinstance(error, asyncio.CancelledError):
        reason = "CANCELLED"
    elif isinstance(error, TimeoutError):
        reason = "TIMEOUT"
    elif isinstance(error, OSError):
        reason = {5: "ACCESS_DENIED", 6: "INVALID_HANDLE", 87: "PARAMETER",
                  109: "BROKEN_PIPE", 231: "PIPE_BUSY", 232: "NO_DATA",
                  233: "NOT_CONNECTED"}.get(getattr(error, "winerror", None), "OS_ERROR")
    elif type(error) in (Hold, RuntimeError):
        reason = "REFUSED"
        if len(error.args) == 1 and type(error.args[0]) is str and len(error.args[0]) <= 64:
            reason = _PREDICATES.get(error.args[0], reason)
            if type(error) is Hold and site in ("CHECKPOINT", "COMPLETION", "ORDER"):
                if site == "CHECKPOINT" and error.args[0] == "counter":
                    return site, "APPLIED_FORMAT"
                reason = _SETTLEMENT_REASONS.get(error.args[0], reason)
    else:
        reason = {KeyError: "FIELD", ValueError: "VALUE", TypeError: "TYPE", AttributeError: "ATTRIBUTE",
                  EOFError: "EOF"}.get(type(error), "OTHER")
    return site, reason


@asynccontextmanager
async def trial_report():
    try:
        yield
    except BaseException as error:
        if stage in ("TRIAL_BEFORE", "TRIAL_AFTER", "TRIAL_RELEASE", "TRIAL_CANCEL",
                     "TRIAL_TIMEOUT", "TRIAL_DISCONNECT"):
            try:
                print("HOLD TRIAL_FIRST", *first_failure(error), flush=True)
            except Exception:
                pass  # A failed diagnostic must not displace the trial error.
        raise


def expected_build(checkout, revision, pin):
    need(re.fullmatch("[0-9a-f]{40}", revision) and re.fullmatch("[0-9a-f]{64}", pin), "pins")
    root = checkout / "artifacts/replay-foreground"
    receipt = root / "build.json"
    need(digest(receipt) == pin, "build receipt")
    data = document(receipt, 2*1024*1024)
    need(set(data) == {"manifest", "package", "checks", "seed", "probe", "observer"}, "build fields")
    for name in ("seed", "probe", "observer"):
        need(helper_inventory(root / name) == {name + ".exe": data[name]}, "tool identity")
    for name, folder in (("package", "package"), ("checks", "replay-checks")):
        need(helper_inventory(root / folder) == data[name], "build identity")
    manifest = checkout / "artifacts/wal-pilot/package-manifest.json"
    need(digest(manifest) == data["manifest"], "stock receipt")
    stock = document(manifest, 2*1024*1024)
    need(Path(stock["sourceRoot"]) == checkout, "checkout")
    package_binding(stock, data["package"], data["checks"])
    need(digest(receipt) == pin, "build continuity")
    review = Review(revision, data["manifest"], data["probe"], data["package"], data["checks"],
                    hashlib.sha256(CONFIG).hexdigest(), ())
    return root, review, data["seed"], data["observer"]


async def exercise(checkout, case, config, bundle, verifier):
    global stage
    root, reviewed, writer, observer_pin = bundle
    need(case in CASES and digest(config) == reviewed.config, "case or config")
    package = root / "package"
    checks = root / "replay-checks"
    stage = "RESERVATION"
    async with reservation(checkout, package, checks, config, reviewed) as scope:
        stage = "OFFLINE"
        fixture, target, genesis, bound = await offline(
            scope, checkout, package, checks, config, reviewed, root / "probe/probe.exe", verifier)
        async with trial_report(), scope.actors():
            observer = Rundown(root / "observer/observer.exe", observer_pin,
                               package / "UserDimensions.Ledger.dll", bound.package["userdimensions.ledger.dll"],
                               deadline=scope.deadline)
            stage = "PREDECESSOR"
            history, position = await predecessor(
                scope, fixture, target, genesis, bound, package, config, checks,
                root / "seed/seed.exe", writer, observer, verifier, scope.deadline)
            stage = "OWNER"
            lease = OwnerLease(fixture, package, config, target, history, position, verifier, scope.deadline,
                               approval=bound, pipe=scope.profile["pipe_name"], checks=checks, collect_clr=observer)
            await lease.prepare()
            stage = "TRIAL_" + case
            outcome, replay = await trial(lease, case)
            need(outcome == case and replay and lease.used and not observer.pending and not lease.pending_read,
                 "unsettled trial")
        stage = "REMOVAL"
    need(scope.state == "removed", "holder exit")
    print("PASS", case, "VERIFIED_PREDECESSOR ORIGINAL_REPLAY TYPED_6 HISTORY_UNCHANGED SCOPE_REMOVED")
    if case in ("BEFORE", "AFTER"):
        print("PASS", case, "OWNED_EXIT VERIFIED_RESTART ORIGINAL_CHECKPOINT_ONCE")


def main(args):
    global stage
    need(os.name == "nt" and len(args) == 3 and sys.flags.isolated and sys.dont_write_bytecode, "invocation")
    case, revision, pin = args
    checkout = Path.cwd()
    need(HERE == checkout / "tests/DeveloperTests/windows-qualification/hosted", "wrong checkout")
    stage = "BUILD"
    bundle = expected_build(checkout, revision, pin)
    if case == "CHECK_BUILD":
        print("PASS BUILD_INVENTORY")
        return
    stage = "RELEASE"
    run = os.environ["GITHUB_RUN_ID"]
    need(case in CASES and os.environ["UDDL_REPLAY_CASE"] == case and
         os.environ["UDDL_REPLAY_RESERVATION"] == "REVIEWED_DISPOSABLE_ONCE" and
         os.environ["GITHUB_SHA"] == revision and re.fullmatch("[1-9][0-9]*", run), "unreleased")
    config = Path(os.environ["RUNNER_TEMP"]) / ("uddl-config-" + run) / "uddl.test.config.json"
    inspect(config.parent, True)
    stage = "VERIFIER"
    verifier = runpy.run_path(str(HERE.parent / "openssl_verifier.py"))["bound_tool"]()
    verifier.check_vector()
    asyncio.run(exercise(checkout, case, config, bundle, verifier))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        print("HOLD", stage, "CLEANUP_UNCONFIRMED" if getattr(error, "__notes__", ()) else "FAILED")
        sys.exit(1)
