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
from append_session import across_append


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


# One writer per exercise process. Only the outer OPEN_WRITER hold may expose these labels.
writer_stage = "LAUNCH"
writer_native = "NO_RESULT"
writer_clock = "CLOCK_0"
writer_exit = "EXIT_X"
writer_status = None
writer_bridge = None
BRIDGE_CODES = frozenset("NATIVE_CALL_INVALID|NATIVE_ADAPTER_FAILURE|READ_BARRIER_UNAVAILABLE|PROJECTION_FENCE_UNAVAILABLE|REPLAY_FAILED|REPLAY_IN_PROGRESS|SERVICE_RESPONSE_INVALID|EVENT_LOG_PERSISTENCE_FAILED|MULTIPLE|CONFIG_FAILED|NONE|OTHER".split("|"))
writer_log_suffix = False
OPEN_CODES = frozenset("PROJECTOR_UNAVAILABLE PROJECTOR_NOT_INSTALLED REPLAY_IN_PROGRESS REPLAY_RECOVERY_REQUIRED "
                       "PROJECTION_RECOVERY_REQUIRED RECOVERY_REQUIRED REPLAY_REOPEN_REQUIRED PROJECTION_LEASE_UNRESOLVED "
                       "SERVICE_BINDING_MISMATCH SERVICE_RESPONSE_INVALID SERVICE_OPERATION_REQUIRED "
                       "EVENT_LOG_UNAVAILABLE EVENT_LOG_PERSISTENCE_FAILED AUTHENTICATION_FAILED NATIVE_TARGET_UNAVAILABLE "
                       "REPLAY_FAILED PROJECTION_UNAVAILABLE NATIVE_ADAPTER_FAILURE CLIENT_BINDING_UNAVAILABLE "
                       "PROJECTION_FENCE_UNAVAILABLE READ_BARRIER_UNAVAILABLE NATIVE_CALL_INVALID RESOURCE_LIMIT "
                       "IDENTITY_MISMATCH SIGNING_IDENTITY_UNAVAILABLE LOCATION_IDENTITY_UNAVAILABLE SQL_LOGIC_ERROR".split())


def bridge_open(prefix):
    # The native test emits at most one fixed summary, never the callback text.
    rows = re.findall(rb"(?m)^bridge ([0-9]{1,5}) ([A-Z_]{1,40})\r?\n", prefix)
    if len(rows) != 1 or len(re.findall(rb"(?m)^bridge ", prefix)) != 1:
        return None
    rc, token = rows[0]
    code = token.decode("ascii")
    if int(rc) > 65535 or code not in BRIDGE_CODES:
        return None
    return f"BRIDGE RC_{int(rc)} {code}"


def native_open(prefix):
    global writer_log_suffix
    writer_log_suffix = False
    # Only complete records from the pinned native client's bounded stderr prefix.
    rows = re.findall(rb"(?m)^native ([0-9]{1,2})/([0-9]{1,5}|-1) ([^\r\n]*)\r?\n", prefix)
    if (not rows or len(rows) != len(re.findall(rb"(?m)^native ", prefix)) or len(rows) > 2
            or (len(rows) == 2 and (writer_stage == "FIRST_RESPONSE"
                or rows[0] != (b"5", b"5", b"UDDL: REPLAY_IN_PROGRESS")))):
        return "NO_RESULT"
    primary, extended, message = rows[-1]
    rc, ext = int(primary), int(extended)
    if rc > 28 or ext > 65535 or (ext != -1 and (ext & 255) != rc):
        return "NO_RESULT"
    # Only the exact first-OPEN diagnostic trailer from sqlite3UddlLogResult.
    trailer = b"; EVENT_LOG_PERSISTENCE_FAILED publication_state=UNKNOWN next_action=WAIT_REPAIR"
    if message.endswith(trailer) and message.count(b";") == 1:
        message = message[:-len(trailer)]
        writer_log_suffix = True
    code = "UNKNOWN"
    if message == b"SQL logic error":
        code = "SQL_LOGIC_ERROR"
    elif message == b"UDDL: native target unavailable":
        code = "NATIVE_TARGET_UNAVAILABLE"
    elif message == (b"UDDL: PROJECTOR_UNAVAILABLE. Close the failed handle and "
                     b"open a fresh connection when the projection is ready."):
        code = "PROJECTOR_UNAVAILABLE"
    elif message.startswith(b"UDDL: "):
        value = message[6:].decode("ascii", "replace")
        if rc == 14:
            refusal = re.fullmatch(r"initial open refused \(([A-Z0-9_]{1,79})\)", value)
            if refusal:
                value = refusal.group(1)
        if value in OPEN_CODES and value not in ("SQL_LOGIC_ERROR", "NATIVE_TARGET_UNAVAILABLE"):
            code = value
    return f"RC_{rc}_{ext if ext >= 0 else 'NONE'} {code}"


# Ordered calls between the pinned reader's two barriers. No message text leaves this parser.
SNAP_CALLS = (
    ("FRESH_OPEN", "OPEN", 0), ("FRESH_PREPARE", "PREPARE", 0),
    *((f"FRESH_ROW_{i}", "STEP", 100) for i in range(1, 7)),
    ("FRESH_DONE", "STEP", 101), ("FRESH_FINALIZE", "FINALIZE", 0), ("FRESH_CLOSE", "CLOSE", 0),
    ("HELD_ROW_2", "STEP", 100), ("HELD_ROW_3", "STEP", 100), ("HELD_DONE", "STEP", 101),
    ("HELD_FINALIZE", "FINALIZE", 0), ("HELD_CLOSE", "CLOSE", 0),
    ("RETAINED_OPEN", "OPEN", 0), ("RETAINED_PREPARE", "PREPARE", 0),
)
snapshot_result = "UNKNOWN UNKNOWN NO_RC"
snapshot_exit = "UNCONFIRMED"
snapshot_detail = "UNKNOWN MS_UNAVAILABLE"
BUSY_REASONS = frozenset("READ_BARRIER_UNAVAILABLE REPLAY_IN_PROGRESS PROJECTION_LEASE_UNRESOLVED "
                         "PROJECTION_CHECKPOINT_CHANGED GENERATION_UNAVAILABLE DATABASE_LOCKED".split())


def snapshot_trace(prefix):
    global snapshot_detail
    snapshot_detail = "UNKNOWN MS_UNAVAILABLE"
    unknown = "UNKNOWN UNKNOWN NO_RC"
    lines = prefix.splitlines(keepends=True)
    events = [line.rstrip(b"\r\n") for line in lines if line.startswith(b"snap")]
    if (not events or len(events) > 2 * len(SNAP_CALLS) or not prefix.endswith(b"\n")):
        return unknown
    for i, (stage, operation, expected) in enumerate(SNAP_CALLS, 1):
        if events[2*i-2] != f"snap {i} {operation}".encode():
            return unknown
        if len(events) == 2*i-1:
            return f"{stage} NO_RETURN NO_RC"
        m = re.fullmatch(rb"snaprc ([1-9][0-9]?) ([0-9]{1,5}) ([A-Z_]{1,40}) (-1|[0-9]{1,6})", events[2*i-1])
        if not m or int(m[1]) != i or int(m[2]) > 65535:
            return unknown
        rc = int(m[2])
        if len(events) != 2*i:
            if rc != expected:
                return unknown
            continue
        token = m[3].decode("ascii")
        if operation != "STEP" or (rc & 255) != 5 or token not in BUSY_REASONS:
            token = "UNKNOWN"
        elapsed = int(m[4])
        snapshot_detail = token + (" MS_UNAVAILABLE" if elapsed < 0 else f" MS_{elapsed}")
        reason = "RETURNED" if rc == expected else "UNEXPECTED_RC"
        # CHECK uses the same client.c prefix for both included files.
        # These snapshot.c assertion lines are unique within the named operation.
        failures = re.findall(rb"(?m)^client[.]c:([0-9]{1,3}): ", prefix)
        if len(failures) == 1 and rc == expected:
            line = int(failures[0])
            if expected == 100:
                reason = {15: "INTEGER_TYPE", 16: "INTEGER_VALUE", 17: "TEXT_TYPE",
                          18: "TEXT_SIZE", 19: "TEXT_VALUE", 20: "BLOB_TYPE_SIZE",
                          21: "BLOB_VALUE"}.get(line, reason)
            elif operation == "OPEN" and line == 21:
                reason = "OPEN_RESULT"
            elif stage == "FRESH_OPEN" and line == 45:
                reason = "READONLY"
        return f"{stage} {reason} RC_{rc}"
    return unknown


async def diagnostics(stream, role):
    global writer_native, writer_stage, writer_bridge, snapshot_result
    # Drain continuously. Keep only numeric codes and fixed, known tokens.
    prefix = bytearray()
    total = 0
    try:
        while chunk := await stream.read(4096):
            total += len(chunk)
            prefix.extend(chunk[:8192 - len(prefix)])
    finally:
        if role == "writer":
            writer_bridge = bridge_open(prefix)
            writer_native = ("RC_14_14 PROJECTOR_UNAVAILABLE" if writer_stage == "PROJECTOR_UNAVAILABLE"
                             else native_open(prefix))
            if writer_stage == "CLOCK_READ":
                match = re.search(rb"(?m)^client[.]c:([0-9]{1,3}): ", prefix)
                if match:
                    writer_stage = {121: "ARGUMENTS", 124: "DLL_LOAD", 126: "DLL_PATH",
                                    128: "PATH_ENCODING", 129: "PATH_ENCODING",
                                    34: "QPC", 35: "QPC"}.get(int(match[1]), writer_stage)
        if role == "reader" and total == len(prefix):
            snapshot_result = snapshot_trace(bytes(prefix))
        codes = re.findall(rb"(?m)^native (\d{1,5}/\d{1,5}) ", prefix)[:16]
        tokens = [t for t in ("PROJECTOR_UNAVAILABLE", "REPLAY_IN_PROGRESS",
                               "REPLAY_CONNECTION_RETIRED", "EVENT_LOG_UNAVAILABLE")
                  if t.encode() in prefix]
        print(role, "stderr bytes", total, "truncated", total > len(prefix),
              "codes", [c.decode() for c in codes], "tokens", tokens)


@asynccontextmanager
async def supervise(proc, role):
    global writer_exit, snapshot_exit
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
        if role == "writer" and proc.returncode in (0, 1, 2):
            writer_exit = f"EXIT_{proc.returncode}"
        if role == "reader":
            # Final child observation can include teardown after a timeout.
            snapshot_exit = {0: "EXIT_0", 1: "EXIT_1", 2: "EXIT_2", None: "UNCONFIRMED"}.get(
                proc.returncode, "EXIT_OTHER")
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
    global writer_stage, writer_clock
    earliest = await lease.before_client(mode)
    # The lease verifies the fresh synthetic target, package, and isolated client
    # directory before either process starts. No fallback to a system SQLite.
    proc = await asyncio.create_subprocess_exec(
        str(lease.client), str(lease.root.with_suffix(".DLDB")), mode,
        str(lease.package / "sqlite3.dll"), cwd=lease.package,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE)
    async with supervise(proc, mode):
        if mode == "writer":
            writer_stage = "CLOCK_READ"
        # Native QPC timestamp sampled at the first OPEN, never reset on reconstruction.
        # The marker is sent AFTER sqlite3_open_v2 returns. Until then the
        # real start is unknown. Bound collection by the controller deadline,
        # never subtract process launch time from the native OPEN allowance.
        try:
            async with asyncio.timeout_at(lease.deadline):
                marker = await message(proc, timeout=None)
        except TimeoutError as error:
            raise StartupIncomplete("controller deadline before native OPEN clock") from error
        if mode == "writer":
            writer_stage = "CLOCK_CHECK"
        deadline = lease.first_open(mode, earliest, marker)
        if mode == "writer":
            writer_clock = "CLOCK_1"
        yield proc, deadline
        proc.stdin.close()
        check(await asyncio.wait_for(proc.wait(), 30) == 0, "native shutdown")


async def require_append(lease, signal):
    if signal == "committed":
        return
    match = re.fullmatch(r"uncertain ([1-9][0-9]*) ([0-9a-f]{32})", signal)
    check(match is not None, "append failed")
    original = UUID(hex=match[2])
    check(original.int != 0, "missing original request")
    rc, reply = await cli_reply(lease, "request-lookup", "service", "request-lookup",
                                "--database", str(lease.root.with_suffix(".DLDB")),
                                "--request", str(original))
    check(rc == 0 and reply.get("ok") is True and reply.get("operation") == "service.request-lookup"
          and reply.get("request") == str(original) and reply.get("service_retrieved") is True,
          "original request unresolved; do not resend")
    check(reply.get("known_publication_complete") is True and
          reply.get("code") == "RETAINED_PUBLICATION_NATIVE_UNKNOWN" and
          reply.get("native_result_known") is False, "publication unresolved; do not resend")
    # Retrieval proves publication only. Never credit a failed native COMMIT.
    raise RuntimeError(f"native COMMIT {match[1]}; publication complete; do not resend")


async def cli_reply(lease, role, *args, timeout=45):
    proc = await asyncio.create_subprocess_exec(
        str(lease.package / "ledgerctl.exe"), *args,
        cwd=lease.package, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    async with supervise(proc, role):
        async with asyncio.timeout(timeout):
            raw = bytearray()
            while chunk := await proc.stdout.read(8192):
                check(len(raw) + len(chunk) <= 1048576, "management response too large")
                raw.extend(chunk)
            await proc.wait()
    return proc.returncode, json.loads(raw)


async def manage(lease, *args, timeout=45):
    global writer_stage
    rc, reply = await cli_reply(lease, args[0], "--instance-root", str(lease.root), *args, timeout=timeout)
    if rc or not reply.get("ok"):
        if writer_stage in ("INITIAL_STATUS", "RECONSTRUCT_STATUS"):
            writer_stage = "STATUS_REPLY"
        code = reply.get("code")
        print(args[0], code if code in ("REPLAY_IN_PROGRESS", "PROJECTOR_UNAVAILABLE",
              "SERVICE_OPERATION_REQUIRED", "PROJECTION_RECOVERY_REQUIRED") else "REDACTED")
        raise RuntimeError("management failure, do not retry mutations")
    check(reply["ok"] and reply["data"]["target"] == lease.target, "management binding")
    return reply["data"]


def projection_label(data):
    p = data["projection"]
    state, gate = p["state"], p["read_gate"]["state"]
    if state == "ready" and gate == "open":
        return "READY"
    if gate != "blocked":
        return "UNKNOWN"
    if state in ("unavailable", "not_installed"):
        projector = p.get("projector")
        availability = projector.get("availability") if isinstance(projector, dict) else None
        if state == "not_installed":
            return "NOT_INSTALLED"
        if availability == "application_offline":
            return "APPLICATION_OFFLINE"
        return "UNAVAILABLE"
    if state != "failed":
        return "UNKNOWN"
    replay = p.get("replay")
    if not replay or replay.get("reason") != "missing_database":
        return "FAILED"
    failure = p["failure"]
    if replay["state"] != "failed" or replay["failure"] != failure or failure["phase"] != "failed":
        return "UNKNOWN"
    code = failure["code"]
    primary, extended = failure["native_primary_code"], failure["native_extended_code"]
    if code == "PROJECTION_SQLITE_FAILED":
        if (type(primary) is int and type(extended) is int and 0 < extended <= 2147483647
                and extended & 255 == primary):
            return {11: "FAILED_CORRUPT", 26: "FAILED_NOTADB"}.get(primary, "UNKNOWN")
        return "UNKNOWN"
    if primary is not None or extended is not None:
        return "UNKNOWN"
    return {"PROJECTION_SCHEMA_UNSUPPORTED": "FAILED_SCHEMA", "PROJECTION_GUID_CONFLICT": "FAILED_GUID",
            "PROJECTION_EVENT_UNSUPPORTED": "FAILED_EVENT", "PROJECTION_VALUE_UNSUPPORTED": "FAILED_VALUE",
            "REPLAY_FAILED": "FAILED_REPLAY"}.get(code, "UNKNOWN")


async def failed_open_status(lease):
    # Called only after client supervision has unwound. No new client or readiness poll.
    global writer_status
    if writer_clock != "CLOCK_1" or not (
            (writer_stage == "FIRST_RESPONSE" and writer_exit == "EXIT_1"
             and re.fullmatch(r"RC_[1-9][0-9]?_(?:[0-9]{1,5}|NONE) [A-Z0-9_]+", writer_native))
            or (writer_stage == "PROJECTOR_UNAVAILABLE" and writer_exit == "EXIT_2")):
        return
    writer_status = "UNKNOWN"
    end = lease.clients["writer"] + 300
    budget = min(end - time.perf_counter(), lease.deadline - asyncio.get_running_loop().time())
    # Leave the existing 10+10+5 second supervision and drain allowance intact.
    if budget <= 30:
        return
    data = await manage(lease, "status", timeout=min(10, budget - 30))
    if time.perf_counter() < end and asyncio.get_running_loop().time() < lease.deadline:
        writer_status = projection_label(data)


def startup_remaining(deadline):
    remaining = deadline - time.perf_counter()
    if remaining <= 0:
        raise StartupIncomplete("controller has no remaining OPEN observation time")
    return remaining


async def ready(lease, count, rid=None, *, startup_deadline=None):
    global writer_stage
    args = ("--replay-id", rid) if rid else ()
    budget = 240 if startup_deadline is None else startup_remaining(startup_deadline)
    async with asyncio.timeout(budget):
        while True:
            poll = 45 if startup_deadline is None else startup_remaining(startup_deadline)
            state = await manage(lease, "status", *args, timeout=poll)
            p = state["projection"]
            cp = p["applied_checkpoint"]
            if startup_deadline is not None and p["state"] == "failed":
                writer_stage = "PROJECTION_FAILED"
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


# One exercise per process. Preserve the first failed boundary across client teardown.
append_stage = "READER_WINDOW"


async def exercise(lease, batches):
    global writer_stage, append_stage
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
            writer_stage = "FIRST_RESPONSE"
            start = await message(writer, timeout=startup_remaining(deadline))
            if start == "startup 14/14 PROJECTOR_UNAVAILABLE":
                writer_stage = "PROJECTOR_UNAVAILABLE"
                print("INCOMPLETE", start)
                raise StartupIncomplete(start)
            if start == "reconstruct":
                writer_stage = "RECONSTRUCT_STATUS"
                await ready(lease, 0, startup_deadline=deadline)
                writer_stage = "REOPEN_RESPONSE"
                start = await message(writer, "ready", timeout=startup_remaining(deadline))
            writer_stage = "OPEN_CHECK"
            check(start == "opened", "authenticated open")
            writer_stage = "INITIAL_STATUS"
            initial = await ready(lease, 0, startup_deadline=deadline)
            writer_stage = "CLIENT_EXIT"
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
            append_stage = "INITIAL_LAYOUT"
            original = await lease.read(inventory, lease.root, True)
            append_stage = "APPEND_COMMIT"

            attempted = False

            async def append_once():
                global append_stage
                nonlocal attempted
                check(not attempted and len(batches) == 1, "duplicate append")
                attempted = True  # Even an incomplete writer reply consumes this attempt.
                await require_append(lease, await message(writer, "append"))
                append_stage = "APPEND_HISTORY"
                history = await lease.verified_history()
                append_stage = "APPEND_EFFECTS"
                batches.append(await lease.read(row_effects, before, history))
                append_stage = "APPEND_STATUS"
                updated = await ready(lease, len(history) - 1)
                append_stage = "APPEND_CHECKPOINT"
                check(updated["generation"] == old["generation"] and
                      updated["history_revision"] != old["history_revision"], "append replaced snapshot")
                check(UUID(updated["id"]).int and UUID(old["id"]).int and
                      UUID(updated["id"]) != UUID(old["id"]),
                      "append checkpoint did not advance")
                check(await lease.read(inventory, lease.root, True) == original,
                      "ordinary COMMIT replaced image")
                return history, updated

            history, updated = await across_append(lease, append_once)
            append_stage = "SNAPSHOTS"
            check(await message(reader, "appended") == "snapshots", "old and fresh snapshot mismatch")
            check(await message(reader, "refresh") == "refreshed", "retained evaluator mismatch")
            append_stage = "COMMIT_LAYOUT"
            check(await ready(lease, len(history) - 1) == updated and
                  await lease.verified_history() == history, "companion changed signed state")
            check(await lease.read(inventory, lease.root, True) == original, "ordinary COMMIT replaced image")
            append_stage = "REPLAY_REQUEST"
            rid = str(uuid4())
            ack = await manage(lease, "instance", "replay", "--replay-id", rid)
            append_stage = "REPLAY_ACK"
            check(ack["request_durable"] and ack["replay_id"] == rid, "replay ACK")
            append_stage = "RETIRE"
            check(await message(reader, "retire") == "retired", "old reader not retired")
            append_stage = "REPLAY_STATUS"
            replayed = await ready(lease, len(history) - 1, rid)
            append_stage = "REPLAY_CHECKPOINT"
            check(replayed["generation"] != updated["generation"] and
                  replayed["history_revision"] == updated["history_revision"], "replay continuity")
            append_stage = "FRESH_READ"
            check(await message(reader, "reopen") == "reopened", "fresh typed read failed")
            append_stage = "REPLAY_LAYOUT"
            check(await lease.read(inventory, lease.root, True) != original, "replay did not replace image")
            append_stage = "REPLAY_HISTORY"
            check(await lease.verified_history() == history, "changed signed history")
            await lease.verify_reopened(replayed, history, rid)
            check(await message(reader, "close") == "closed", "reader close")
        check(await message(writer, "finish") == "finished", "application owner lost")
