"""One reviewed Windows replay case per clean runner. No SCM service or fallback."""
import asyncio
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owner_preflight import digest, inspect, need
from replay_evidence import document
from replay_owner import OwnerLease, Review, helper_inventory, package_binding
from replay_predecessor import Rundown, predecessor
from replay_reservation import offline, reservation
from replay_trial import CASES, trial

CONFIG = b'{"version":1,"enabled_hooks":["REPLAY_HOLD"]}'
stage = "INPUT"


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
        async with scope.actors():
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
