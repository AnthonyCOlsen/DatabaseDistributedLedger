"""Windows foreground trials for Plan 19.3 and 19.3.1.

Called only by the reviewed owner of a pre-provisioned, single-target,
six-row synthetic fixture. No installed-service or machine setup path.
"""
import asyncio
import time
from uuid import uuid4

from controller import client, inventory, manage, message, ready, startup_remaining
from owner_preflight import need
from replay_evidence import parse_notice, paused, predecessor_evidence, restart_baseline, settled
from replay_host import check_route, foreground, remaining

CASES = ("RELEASE", "CANCEL", "DISCONNECT", "TIMEOUT", "BEFORE", "AFTER")


async def expect(channel, deadline, verb, run):
    need(await channel.receive(128, deadline) == f"{verb} {run}", "control reply")


async def exchange(lease, host, actor, original, prior, case, route):
    channel = host.control
    run, replay = str(uuid4()), str(uuid4())
    need(run != replay and case in CASES, "one control case required")
    # Start conservatively before host acceptance. No operation renews this budget.
    deadline = time.monotonic() + 120
    async with asyncio.timeout(remaining(deadline)):
        channel.send(f"ARM {run} {replay}", deadline)
        await expect(channel, deadline, "ARMED", run)
        ack = await manage(lease, "instance", "replay", "--replay-id", replay, timeout=remaining(deadline))
        need(ack["operation"] == "instance.replay" and ack["disposition"] == "admitted"
             and ack["request_durable"] is True and ack["replay_id"] == ack["replay"]["replay_id"] == replay,
             "missing original durable admission")
        need(await message(actor, "retire", timeout=remaining(deadline)) == "retired", "not retired")
        await expect(channel, deadline, "HELD", run)
        state = await manage(lease, "status", "--replay-id", replay, timeout=remaining(deadline))
        projection = state["projection"]
        item = state["replay_lookup"]["replay"]
        need(item["replay_id"] == replay and item["state"] == "running" and
             projection["generation"] is None and
             projection["read_gate"] == {"state": "blocked", "reason": "REPLAY_IN_PROGRESS"},
             "wrong blocked status")
        need(await message(actor, "probe", timeout=remaining(deadline)) == "busy", "missing fresh OPEN refusal")
        need(host.child.poll() is None and actor.returncode is None, "lost trial owner")
        channel.require_quiet(deadline)
        if case in ("RELEASE", "CANCEL"):
            channel.send(f"{case} {run}", deadline)
            await expect(channel, deadline, {"RELEASE": "RELEASED", "CANCEL": "CANCELED"}[case], run)
        elif case == "DISCONNECT":
            channel.disconnect()
        elif case in ("BEFORE", "AFTER"):
            channel.send(f"{case} {run}", deadline)
            notice = await channel.receive(640, deadline)
            cut = parse_notice(notice, case, run, replay, original)
            need(cut.writer == lease.service_writer, "unattributed checkpoint writer")
            evidence = await lease.read(paused, lease.fixture, lease.target, prior, cut)
            need(await lease.read(check_route, lease) == route and actor.returncode is None,
                 "scope or application changed")
            await host.interrupt(deadline)
            return replay, cut, evidence
    if case == "TIMEOUT":
        # No release, cancellation or EOF from the supervisor. Allow only a
        # bounded observation margin for host acceptance and scheduling.
        await channel.expect_expiry(deadline, deadline + 5)
    return replay, None, None


async def check_settlement(lease, cut, evidence, progress, *, closed=False):
    # Publish the new snapshot only after the bounded worker has succeeded.
    lease.recovery_log = await lease.read(settled, lease.fixture, lease.target, cut, evidence,
                                          progress, lease.restart, lease.recovery_log, closed)


async def before_recovery_open(lease, cut, evidence):
    state = await manage(lease, "status", "--replay-id", cut.replay)
    projection, lookup = state["projection"], state["replay_lookup"]
    item = lookup["replay"]
    need(lookup["result"] == "found" and item["replay_id"] == cut.replay and
         item["state"] in ("running", "pending", "completed"), "original replay unavailable")
    if item["state"] == "completed":
        need(projection["read_gate"]["state"] == "open" and projection["state"] == "ready" and
             item["result_generation"] == projection["generation"] == cut.generation,
             "completion before confirmed recovery")
        await check_settlement(lease, cut, evidence, projection["applied_checkpoint"])
        return True
    need(projection["read_gate"]["state"] == "blocked" and projection["state"] != "ready"
         and projection["generation"] is None and item["result_generation"] is None, "early admission")
    return False


async def open_actor(lease, actor, startup, history, replay=None, cut=None, evidence=None, completed=False):
    first = await message(actor, timeout=startup_remaining(startup))
    need(first in ("reconstruct", "opened"), "unexpected initial OPEN")
    need(not cut or completed or first == "reconstruct", "unconfirmed recovery ordering")
    position = await ready(lease, len(history) - 1, replay, startup_deadline=startup)
    if cut:
        await check_settlement(lease, cut, evidence, position)
    if first == "reconstruct":
        need(await message(actor, "ready", timeout=startup_remaining(startup)) == "opened", "fresh OPEN")
    await lease.require_client("recover" if cut else "hold", actor, position["generation"])
    expected = "verified" if cut else "prepared"
    need(await message(actor, "verify", timeout=startup_remaining(startup)) == expected, "typed rows")
    return position


async def finish(actor, command):
    need(await message(actor, command, timeout=30) == "closed", "close failed")


async def trial(lease, case):
    """One new fixture per call. No retry or fallback to a normal host."""
    need(case in CASES and not lease.used, "fresh fixture required")
    lease.used = True
    async with asyncio.timeout_at(lease.deadline):
        route = await lease.read(check_route, lease)
        history = await lease.verified_history()
        need(history == lease.original_history, "not the pinned synthetic predecessor")
        async with foreground(lease, route, armed=True) as first:
            async with client(lease, "hold") as (actor, startup):
                original = await open_actor(lease, actor, startup, history)
                prior = (await lease.read(inventory, lease.root, True),
                         await lease.read(predecessor_evidence, lease.fixture, lease.target, original))
                need(original == lease.original_position and await lease.verified_history() == history,
                     "predecessor changed")
                rid, cut, evidence = await exchange(lease, first, actor, original, prior, case, route)
                if cut:
                    need(await lease.read(paused, lease.fixture, lease.target, prior, cut) == evidence,
                         "uncertain interruption ordering")
                else:
                    resumed = await ready(lease, len(history) - 1, rid)
                    need(resumed["generation"] != original["generation"] and
                         resumed["history_revision"] == original["history_revision"], "did not resume")
                await finish(actor, "abandon")
            if not cut:
                # Separate admission and cleanup controls are never crash proofs.
                await lease.verify_fresh_read(resumed, rid)
                need(await lease.verified_history() == history, "history changed")
                return case, rid
        need(await lease.read(paused, lease.fixture, lease.target, prior, cut) == evidence and
             await lease.verified_history() == history, "retained boundary changed")
        async with foreground(lease, route, armed=False) as second:
            need(second.child is not first.child and second.control is None, "restart scope")
            lease.restart = restart_baseline(cut, lease.service_writer, lease.service_start)
            lease.recovery_log = None
            completed = await before_recovery_open(lease, cut, evidence)
            async with client(lease, "recover") as (actor, startup):
                recovered = await open_actor(lease, actor, startup, history, rid, cut, evidence, completed)
                need(recovered["history_revision"] == original["history_revision"] and
                     await lease.read(inventory, lease.root, True) == evidence.candidate, "replacement changed")
                await finish(actor, "close")
        await check_settlement(lease, cut, evidence, recovered, closed=True)
        need(await lease.read(inventory, lease.root, False) == evidence.candidate
             and await lease.verified_history() == history and await lease.read(check_route, lease) == route,
             "post-recovery continuity")
        await lease.verify_build()
        return case, rid
