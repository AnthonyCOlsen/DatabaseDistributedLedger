"""Private paired exercise. Only the reviewed hosted owner can release it."""
import asyncio
from contextlib import AsyncExitStack
from dataclasses import replace
from itertools import combinations
import json
from uuid import UUID, uuid4

from controller import client, ready, manage, message, startup_window, startup_remaining, inventory, StartupIncomplete
from evidence import publication_test, row_effects
import owner_preflight as checks
from owner_preflight import need
from pair_watch import mark, verify_archive
from ntfs_pair import FS

TAGS = ("ABC", "DEF")


def unique(items):
    return len(set(items)) == 2


def membership(meta, host, rows, rid, sid):
    members = meta["members"]
    need([r["tag"] for r in members] == list(TAGS) and
         host["registry_id"] == rid and host["service_principal"] == sid and
         len(host["locations"]) == 2 and len(rows) == 2, "paired scope")
    locations = {r["target_digest"]: r["location_id"] for r in host["locations"]}
    need(len(locations) == 2 and unique([UUID(k) for k in locations.values()])
         and all(UUID(k).int for k in locations.values()), "locations")
    for field in ("instance_guid", "public_key_hex", "genesis_sha512"):
        need(unique([target[field] for target, _ in rows]), "reused target")
    for (_, digest), entry in zip(rows, members, strict=True):
        p = entry["provision"]
        need(p["ok"] is True and p["operation"] == "service.provision"
             and p["registry_id"] == rid and p["target_digest"] == digest
             and p["outcome"] == "provisioned" and p["activation"] == "not_started"
             and p["publication"] == "not_implied", "target not provisioned")
    need(set(locations) == {key for _, key in rows}, "different membership")
    return locations


def bind(leases, api):
    a, d = leases
    need(a.base == d.base and a.fixture == d.fixture and a.root.name == "ABC", "unexpected pair")
    d.root = a.root.parent / "DEF"
    d.fixture = replace(a.fixture, root=d.root, service=a.fixture.service.parent / "control",
                        checkpoint=a.fixture.checkpoint.parent / "control")
    def read(name):
        path = a.state / name
        checks.inspect(path)
        return json.loads(path.read_bytes())
    meta = read("binding.json")
    host = read("eventlog-host.v1.json")
    rows = []
    inputs = []
    ids = []
    for lease, member in zip(leases, meta["members"], strict=True):
        f = lease.fixture
        lease.target = api.bind_target(lease.root, member["identity"], member["genesis"])
        need(lease.target["public_key_hex"] == lease.target["ledger_id_hex"], "foreign genesis")
        lease.binding = api.target_digest(lease.target)
        rows.append((lease.target, lease.binding))
        single = checks.registry_input(lease.root, f.service, f.checkpoint, lease.target,
                                       f.service_sid, f.registry_id)
        need(read("singleton-" + lease.root.name + ".json") == single, "different singleton")
        inputs.append(single)
        ids.extend(checks.inspect(path, True) for path in (f.root, f.service, f.checkpoint))
    need(len(set(ids)) == 6, "cross-target root alias")
    locations = membership(meta, host, rows, f.registry_id, f.service_sid)
    combined = dict(inputs[0], databases=[x["databases"][0] for x in inputs])
    need(read("input.json") == combined, "different pair")
    api.published(a.fixture, combined, meta["receipt"])
    for lease in leases:
        lease.bound_location = locations[lease.binding]
        lease.projectors = {x.fixture.service / "sqlite3.projector.dll" for x in leases}
        lease.bind_host()
    need(a.registry_pin == d.registry_pin and a.pair.keys() == d.pair.keys() and
         all(a.pair[k] != d.pair[k] for k in a.pair), "projector identity")


async def open_writer(stack, lease):
    writer, deadline = await stack.enter_async_context(client(lease, "writer"))
    async with startup_window(deadline):
        first = await message(writer, timeout=startup_remaining(deadline))
        if first == "startup 14/14 PROJECTOR_UNAVAILABLE":
            raise StartupIncomplete(first)
        if first == "reconstruct":
            await ready(lease, 0, startup_deadline=deadline)
            first = await message(writer, "ready", timeout=startup_remaining(deadline))
        need(first == "opened", "authenticated OPEN")
        cp = await ready(lease, 0, startup_deadline=deadline)
        await lease.require_client("writer", writer, cp["generation"])
    return writer


async def seed(lease, writer, genesis):
    cfg = await manage(lease, "config", "set", "--name", "projection_delay_seconds", "--value", "0")
    need(cfg["durable"] and cfg["projection"]["projection_delay_seconds"] == 0, "delay")
    need(await message(writer, "seed") == "schema", "schema")
    schema = await lease.verified_history()
    need(genesis.items() < schema.items(), "missing signed schema")
    await ready(lease, len(schema)-1)
    need(await message(writer, "insert") == "inserted", "insert")
    history = await lease.verified_history()
    lease.batches = [await lease.read(row_effects, schema, history)]
    return history, await ready(lease, len(history)-1)


async def pin(stack, lease, cp, signal):
    reader, deadline = await stack.enter_async_context(client(lease, "reader"))
    async with startup_window(deadline):
        need(await message(reader, timeout=startup_remaining(deadline)) == signal, "active cursor")
        await lease.require_client("reader", reader, cp["generation"])
    return reader


async def stable(lease, history, cp, rid=None):
    need(await ready(lease, len(history)-1, rid) == cp and
         await lease.verified_history() == history, "history or checkpoint changed")
    await lease.recheck_package()


def check_status(lease, data, cp, rid, *, closed=False, prior=None):
    p = data["projection"]
    generation = cp["generation"]
    need(data["target"] == lease.target and p["last_completed_generation"] == generation,
         "target or historical generation changed")
    latest = p["replay"]
    if latest is not None:
        need(UUID(latest["replay_id"]).int and latest["state"] == "completed" and
             latest["result_generation"] == generation, "latest replay changed")
    if rid is not None:
        lookup = data["replay_lookup"]
        need(latest is not None and latest["replay_id"] == rid and
             lookup["result"] == "found" and lookup["replay_id"] == rid and
             lookup["replay"] == latest, "replay lookup changed")
    if closed:
        need(latest == prior, "different replay after close")
    if p["state"] == "ready":
        need(p["read_gate"] == {"state": "open", "reason": None} and
             p["projector"]["availability"] == "available" and p["generation"] == generation and
             type(p["applied_count"]) is int and p["applied_count"] == cp["applied_event_count"] and
             type(p["applied_checkpoint"]["applied_event_count"]) is int and
             p["applied_checkpoint"] == cp, "live checkpoint changed")
    else:
        need(closed and p["state"] == "unavailable" and
             p["projector"]["availability"] == "application_offline" and
             p["read_gate"] == {"state": "blocked", "reason": "PROJECTOR_UNAVAILABLE"} and
             p["generation"] is None and p["applied_checkpoint"] is None and p["applied_count"] is None,
             "unexpected post-close state")
    return latest


async def verify_identity(lease, history):
    need(await lease.verified_history() == history and
         await lease.read(inventory, lease.root, True) == lease.image, "history or image changed")
    await lease.recheck_package()


async def final_live(lease, history, cp, rid=None):
    data = await ready(lease, len(history)-1, rid, include_status=True)
    latest = check_status(lease, data, cp, rid)
    await verify_identity(lease, history)
    return latest


async def after_close(lease, history, cp, prior, api, rid=None):
    # One authenticated observation. No waiting for an application owner to return.
    args = ("--replay-id", rid) if rid is not None else ()
    api.stamp("ABC_QUERY" if rid else "DEF_QUERY")
    data = await manage(lease, "status", *args)
    api.stamp("ABC_REPLY" if rid else "DEF_REPLY")
    check_status(lease, data, cp, rid, closed=True, prior=prior)
    await verify_identity(lease, history)


async def exercise(leases, api):
    a, d = leases
    api.controller.append_stage = "PAIR_BINDINGS"
    before = [x.retain() for x in leases]
    genesis = []
    for x in leases:
        await x.require_owned_host_ready()
        h = await x.verified_history()
        need(len(h) == 1, "preexisting history")
        genesis.append(h)  # verified_history verifies the genesis hash and signer
    async with AsyncExitStack() as stack:
        api.controller.append_stage = "ABC_WRITER_OPEN"
        aw = await open_writer(stack, a)
        api.controller.append_stage = "DEF_WRITER_OPEN"
        dw = await open_writer(stack, d)
        api.controller.append_stage = "WRITER_IDENTITIES"
        need(a.writer != d.writer and aw.pid != dw.pid, "aliased writers")
        api.controller.append_stage = "NTFS_STARTUP"
        await mark(a.base, "startup")
        api.controller.append_stage = "ABC_SEED"
        base, acp = await seed(a, aw, genesis[0])
        api.controller.append_stage = "DEF_SEED"
        ctrl, dcp = await seed(d, dw, genesis[1])
        api.controller.append_stage = "DEF_READER_PIN"
        dr = await pin(stack, d, dcp, "control-pinned")
        api.controller.append_stage = "ABC_READER_PIN"
        ar = await pin(stack, a, acp, "pinned")
        api.controller.append_stage = "ACTOR_IDENTITIES"
        need(len({aw.pid, dw.pid, dr.pid, ar.pid}) == 4 and
             len({a.writer, d.writer, a.reader_writer, d.reader_writer}) == 4, "aliased actors")
        api.controller.append_stage = "INITIAL_LAYOUT"
        first = [await x.read(inventory, x.root, True) for x in leases]
        api.controller.append_stage = "APPEND_COMMIT"
        need(await message(aw, "append") == "committed", "append")
        api.controller.append_stage = "APPEND_HISTORY"
        history = await a.verified_history()
        api.controller.append_stage = "APPEND_EFFECTS"
        a.batches.append(await a.read(row_effects, base, history))
        api.controller.append_stage = "APPEND_STATUS"
        updated = await ready(a, len(history)-1)
        api.controller.append_stage = "APPEND_CHECKPOINT"
        need(updated["generation"] == acp["generation"] and
             updated["history_revision"] != acp["history_revision"], "append progress")
        api.controller.append_stage = "SNAPSHOTS"
        need(await message(ar, "appended") == "snapshots", "ABC snapshots")
        api.controller.append_stage = "COMMIT_LAYOUT"
        need([await x.read(inventory, x.root, True) for x in leases] == first, "commit layout")
        api.controller.append_stage = "DEF_COMMIT_STABLE"
        await stable(d, ctrl, dcp)
        api.controller.append_stage = "NTFS_ORDINARY"
        await mark(a.base, "ordinary")
        api.controller.append_stage = "REPLAY_REQUEST"
        rid = str(uuid4())
        ack = await manage(a, "instance", "replay", "--replay-id", rid)
        api.controller.append_stage = "REPLAY_ACK"
        need(ack["request_durable"] is True and ack["replay_id"] == rid, "replay ACK")
        api.controller.append_stage = "ABC_SUBSCRIBER_RETIRE"
        need(await message(ar, "retire") == "retired", "old reader")
        api.controller.append_stage = "REPLAY_STATUS"
        replayed = await ready(a, len(history)-1, rid)
        api.controller.append_stage = "REPLAY_CHECKPOINT"
        need(replayed["generation"] != updated["generation"] and
             replayed["history_revision"] == updated["history_revision"], "replay checkpoint")
        api.controller.append_stage = "ABC_REOPEN"
        need(await message(ar, "reopen") == "reopened", "fresh ABC typed read")
        api.controller.append_stage = "DEF_SUBSCRIBER_VERIFY"
        need(await message(dr, "verify") == "control-fresh", "DEF cursor and fresh typed read")
        api.controller.append_stage = "DEF_REPLAY_STABLE"
        await stable(d, ctrl, dcp)
        api.controller.append_stage = "ABC_REPLAY_STABLE"
        await stable(a, history, replayed, rid)
        api.controller.append_stage = "ABC_REOPEN_VERIFY"
        await a.verify_reopened(replayed, history, rid)
        api.controller.append_stage = "REPLAY_LAYOUT"
        d.image = await d.read(inventory, d.root, True)
        need(a.image != first[0] and d.image == first[1], "wrong replacement")
        api.controller.append_stage = "NTFS_REPLAY"
        await mark(a.base, "replay")
        api.controller.append_stage = "DEF_FINAL_STABLE"
        control = await final_live(d, ctrl, dcp)
        need(control is None or control["replay_id"] != rid, "foreign control replay")
        api.controller.append_stage = "ABC_FINAL_STABLE"
        completed = await final_live(a, history, replayed, rid)
        api.stamp("CLOSE_BEGIN")
        for reader in (ar, dr):
            api.controller.append_stage = "ABC_READER_CLOSE" if reader is ar else "DEF_READER_CLOSE"
            need(await message(reader, "close") == "closed", "close reader")
        for writer in (aw, dw):
            api.controller.append_stage = "ABC_WRITER_CLOSE" if writer is aw else "DEF_WRITER_CLOSE"
            need(await message(writer, "finish") == "finished", "finish writer")
        api.controller.append_stage = "CLIENT_WAIT"
    api.stamp("CLOSE_EXITED")
    api.controller.append_stage = "DEF_CLOSED_STATUS"
    await after_close(d, ctrl, dcp, control, api)
    api.controller.append_stage = "ABC_CLOSED_STATUS"
    await after_close(a, history, replayed, completed, api, rid)
    api.controller.append_stage = "RESOURCE_CHECK"
    need(before == [x.retain() for x in leases], "resource drift")
    return dict(replay=rid, checkpoints=[acp, updated, replayed, dcp], targets=[
        dict(pins=x.retain(), writer=x.writer, reader=x.reader_writer, image=x.image,
             binding=x.binding, history=api.history_digest(h), effects=[sorted(b) for b in x.batches])
        for x, h in zip(leases, (history, ctrl), strict=True)])


def grade(leases, api, result):
    trace = verify_archive(leases[0].base)
    receipts, batches = [], []
    for x, saved, n in zip(leases, result["targets"], (2,1), strict=True):
        need(saved["binding"] == x.binding and saved["pins"] == json.loads(json.dumps(x.retain())),
             "different registration")
        signed = checks.verified_history(x.root, x.target, x.verifier)
        need(api.history_digest(signed) == saved["history"], "history after stop")
        need(list(inventory(x.root, False)) == saved["image"] and
             tuple(trace["close"][x.root.name][:2]) == FS().identity(x.root.with_suffix(".DLDB")), "image after stop")
        need(len(saved["effects"]) == n, "batch count")
        for batch in saved["effects"]:
            effects = set(batch)
            need(len(batch) == len(effects) == 3 and effects <= signed.keys(), "signed coverage")
            batches.append(effects)
            receipts.append(publication_test(x.root, x.target, x.service_eventlog,
                                             effects, saved["writer"], x.host_id, x.bound_location))
        x.verify_files()
    for i, j in combinations(range(3), 2):
        api.disjoint((receipts[i], receipts[j]), (batches[i], batches[j]))
