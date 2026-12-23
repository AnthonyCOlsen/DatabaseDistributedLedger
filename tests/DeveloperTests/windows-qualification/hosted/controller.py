"""Single managed fixture, with SCM ownership held by the outer controller."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
import os
import re
import stat
import time
from uuid import UUID, uuid4

from evidence import check, publication_test, row_effects


def inventory(root, live):
    main = root.with_suffix(".DLDB")
    check(set(root.parent.iterdir()) == {root, main}, "unexpected database sibling")
    seen = set()

    def inspect(path, directory=False):
        st = path.lstat()
        check(not st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "redirected path")
        check(stat.S_ISDIR(st.st_mode) if directory else
              stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "invalid file kind or link")
        identity = st.st_dev, st.st_ino
        check(st.st_ino and identity not in seen, "ambiguous file identity")
        seen.add(identity)
        return identity

    inspect(root.parent, True)
    inspect(root, True)
    image = inspect(main)
    for child in ("BLK", "STAT", "eventlog", ".uddl-wal-stages"):
        inspect(root / child, True)
    check(not any((root / ".uddl-wal-stages").iterdir()), "unresolved stage")
    names = {p.name.casefold() for p in root.iterdir()}
    pair = [root / (main.name + suffix) for suffix in ("-wal", "-shm")]
    present = [p for p in pair if p.name.casefold() in names]
    print("layout", "live" if live else "stopped", "image", image, "companions", len(present))
    check((main.name + "-journal").casefold() not in names, "rollback journal")
    check(len(present) == 2 or (not live and not present), "incomplete companion pair")
    for side in present:
        inspect(side)
    return image


class StartupIncomplete(RuntimeError):
    pass


async def diagnostics(stream, role):
    # Drain continuously. Keep only numeric codes and fixed, known tokens.
    prefix = bytearray()
    total = 0
    try:
        while chunk := await stream.read(4096):
            total += len(chunk)
            prefix.extend(chunk[:8192 - len(prefix)])
    finally:
        codes = re.findall(rb"(?m)^native (\d{1,5}/\d{1,5}) ", prefix)[:16]
        tokens = [t for t in ("PROJECTOR_UNAVAILABLE", "REPLAY_IN_PROGRESS",
                               "REPLAY_CONNECTION_RETIRED", "EVENT_LOG_UNAVAILABLE")
                  if t.encode() in prefix]
        print(role, "stderr bytes", total, "truncated", total > len(prefix),
              "codes", [c.decode() for c in codes], "tokens", tokens)


@asynccontextmanager
async def supervise(proc, role):
    drain = asyncio.create_task(diagnostics(proc.stderr, role))
    first = None
    try:
        yield proc
    except BaseException as error:
        first = error
        raise
    finally:
        secondary = None
        try:
            if proc.stdin:
                proc.stdin.close()
            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), 10)
                except TimeoutError:
                    proc.terminate()  # Only this owned client or CLI.
                    await asyncio.wait_for(proc.wait(), 10)
        except BaseException as error:
            secondary = error
        print(role, "exit", proc.returncode)
        try:
            await asyncio.wait_for(drain, 5)
        except BaseException as error:
            if secondary is None:
                secondary = error
            else:
                secondary.add_note("Diagnostic drain failed " + type(error).__name__)
        if secondary is not None:
            if first is None:
                raise secondary
            first.add_note("Client cleanup incomplete " + type(secondary).__name__)


async def message(proc, command=None, *, timeout=60):
    if command:
        proc.stdin.write((command + "\n").encode("ascii"))
        await proc.stdin.drain()
    line = await asyncio.wait_for(proc.stdout.readline(), timeout)
    check(line.endswith(b"\n"), "incomplete client signal")
    return line.decode("ascii").rstrip("\r\n")


@asynccontextmanager
async def client(lease, mode):
    earliest = await lease.before_client(mode)
    # The lease verifies the fresh synthetic target, package, and isolated client
    # directory before either process starts. No fallback to a system SQLite.
    proc = await asyncio.create_subprocess_exec(
        str(lease.client), str(lease.root.with_suffix(".DLDB")), mode,
        str(lease.package / "sqlite3.dll"), cwd=lease.package,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE)
    async with supervise(proc, mode):
        # Native QPC timestamp sampled at the first OPEN, never reset on reconstruction.
        # The marker is sent AFTER sqlite3_open_v2 returns. Until then the
        # real start is unknown. Bound collection by the controller deadline,
        # never subtract process launch time from the native OPEN allowance.
        try:
            async with asyncio.timeout_at(lease.deadline):
                marker = await message(proc, timeout=None)
        except TimeoutError as error:
            raise StartupIncomplete("controller deadline before native OPEN clock") from error
        deadline = lease.first_open(mode, earliest, marker)
        yield proc, deadline
        proc.stdin.close()
        check(await asyncio.wait_for(proc.wait(), 30) == 0, "native shutdown")


async def manage(lease, *args, timeout=45):
    proc = await asyncio.create_subprocess_exec(
        str(lease.package / "ledgerctl.exe"), "--instance-root", str(lease.root), *args,
        cwd=lease.package, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    async with supervise(proc, args[0]):
        async with asyncio.timeout(timeout):
            raw = bytearray()
            while chunk := await proc.stdout.read(8192):
                check(len(raw) + len(chunk) <= 1048576, "management response too large")
                raw.extend(chunk)
            await proc.wait()
    reply = json.loads(raw)
    if proc.returncode or not reply.get("ok"):
        code = reply.get("code")
        print(args[0], code if code in ("REPLAY_IN_PROGRESS", "PROJECTOR_UNAVAILABLE",
              "SERVICE_OPERATION_REQUIRED", "PROJECTION_RECOVERY_REQUIRED") else "REDACTED")
        raise RuntimeError("management failure, do not retry mutations")
    check(reply["ok"] and reply["data"]["target"] == lease.target, "management binding")
    return reply["data"]


def startup_remaining(deadline):
    remaining = deadline - time.perf_counter()
    if remaining <= 0:
        raise StartupIncomplete("controller has no remaining OPEN observation time")
    return remaining


async def ready(lease, count, rid=None, *, startup_deadline=None):
    args = ("--replay-id", rid) if rid else ()
    budget = 240 if startup_deadline is None else startup_remaining(startup_deadline)
    async with asyncio.timeout(budget):
        while True:
            poll = 45 if startup_deadline is None else startup_remaining(startup_deadline)
            state = await manage(lease, "status", *args, timeout=poll)
            p = state["projection"]
            cp = p["applied_checkpoint"]
            check(p["state"] != "failed", "projection failed")
            completed = True
            if rid:
                item = state["replay_lookup"]["replay"]
                check(item and item["replay_id"] == rid and item["state"] != "failed", "replay failed")
                completed = item["state"] == "completed" and item["result_generation"] == p["generation"]
            if (completed and p["state"] == "ready" and p["read_gate"]["state"] == "open"
                    and cp and cp["generation"] == p["generation"] and p["generation"]
                    and cp["applied_event_count"] == p["applied_count"] == count):
                return cp
            await asyncio.sleep(0.25)


@asynccontextmanager
async def startup_window(deadline):
    try:
        async with asyncio.timeout(startup_remaining(deadline)):
            yield
            startup_remaining(deadline)  # Reject a late response even if cancellation was delayed.
    except TimeoutError as error:
        raise StartupIncomplete("controller timed out awaiting startup evidence") from error


async def exercise(lease, batches):
    check(os.name == "nt" and lease.root.is_absolute() and lease.package.is_absolute() and
          lease.client.is_absolute() and lease.root.name == "ABC", "Windows synthetic ABC only")
    check(lease.target["instance_root"] == str(lease.root) and
          lease.target["database_path"] == str(lease.root.with_suffix(".DLDB")), "wrong target")
    await lease.require_owned_host_ready()
    genesis = await lease.verified_history()
    check(len(genesis) == 1 and hashlib.sha512(next(iter(genesis.values()))).hexdigest()
          == lease.target["genesis_sha512"], "fresh synthetic genesis required")
    async with client(lease, "writer") as (writer, deadline):
        async with startup_window(deadline):
            start = await message(writer, timeout=startup_remaining(deadline))
            if start == "startup 14/14 PROJECTOR_UNAVAILABLE":
                print("INCOMPLETE", start)
                raise StartupIncomplete(start)
            if start == "reconstruct":
                await ready(lease, 0, startup_deadline=deadline)
                start = await message(writer, "ready", timeout=startup_remaining(deadline))
            check(start == "opened", "authenticated open")
            initial = await ready(lease, 0, startup_deadline=deadline)
            await lease.require_client("writer", writer, initial["generation"])
        cfg = await manage(lease, "config", "set", "--name", "projection_delay_seconds", "--value", "0")
        check(cfg["durable"] and cfg["projection"]["projection_delay_seconds"] == 0, "projection delay")
        check(await message(writer, "seed") == "schema", "schema commit")
        schema = await lease.verified_history()
        check(genesis.items() < schema.items(), "schema missing")
        await ready(lease, len(schema) - 1)
        check(await message(writer, "insert") == "inserted", "baseline insert")
        before = await lease.verified_history()
        batches.append(await lease.read(row_effects, schema, before))
        old = await ready(lease, len(before) - 1)
        async with client(lease, "reader") as (reader, deadline):
            async with startup_window(deadline):
                check(await message(reader, timeout=startup_remaining(deadline)) == "pinned",
                      "active cursor required")
                await lease.require_client("reader", reader, old["generation"])
            original = await lease.read(inventory, lease.root, True)
            check(await message(writer, "append") == "committed", "append failed")
            history = await lease.verified_history()
            batches.append(await lease.read(row_effects, before, history))
            updated = await ready(lease, len(history) - 1)
            check(updated["generation"] == old["generation"] and
                  updated["history_revision"] != old["history_revision"], "append replaced snapshot")
            check(await message(reader, "appended") == "snapshots", "old and fresh snapshot mismatch")
            check(await lease.read(inventory, lease.root, True) == original, "ordinary COMMIT replaced image")
            rid = str(uuid4())
            ack = await manage(lease, "instance", "replay", "--replay-id", rid)
            check(ack["request_durable"] and ack["replay_id"] == rid, "replay ACK")
            check(await message(reader, "retire") == "retired", "old reader not retired")
            replayed = await ready(lease, len(history) - 1, rid)
            check(replayed["generation"] != updated["generation"] and
                  replayed["history_revision"] == updated["history_revision"], "replay continuity")
            check(await message(reader, "reopen") == "reopened", "fresh typed read failed")
            check(await lease.read(inventory, lease.root, True) != original, "replay did not replace image")
            check(await lease.verified_history() == history, "changed signed history")
            await lease.verify_reopened(replayed, history, rid)
            check(await message(reader, "close") == "closed", "reader close")
        check(await message(writer, "finish") == "finished", "application owner lost")
