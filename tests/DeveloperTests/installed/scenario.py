"""Installed Linux scenario. Run only inside the disposable run-linux.sh container."""
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import json
import lzma
import os
from pathlib import Path
import pwd
import re
import runpy
import select
import signal
import socket
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time
from uuid import UUID, uuid4

PKG = Path("/data/package")
INSTALL = PKG / "installation"
DOTNET = Path("/usr/share/dotnet/dotnet")
CLI = PKG / "ledgerctl.dll"
ROOT = Path("/data/db/Sample")
DB = ROOT.with_suffix(".DLDB")
ACCOUNT = pwd.getpwnam("app")
UID = ACCOUNT.pw_uid
READER = pwd.getpwnam("ubuntu")
APP = dict(user=UID, group=ACCOUNT.pw_gid, extra_groups=[], cwd="/",
           env=dict(HOME=ACCOUNT.pw_dir, DOTNET_ROOT=str(DOTNET.parent),
                    DOTNET_CLI_TELEMETRY_OPTOUT="1", PATH="/usr/bin:/bin"))

CLIENT = dict(APP, user=READER.pw_uid, group=READER.pw_gid,
              env=dict(APP["env"], HOME=READER.pw_dir))


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def remaining(end):
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("observation window expired")
    return seconds


def run_json(argv, timeout=60, **kwargs):
    raw = sp.check_output(argv, stdin=sp.DEVNULL, timeout=timeout, **kwargs)
    result = json.loads(raw)
    check(result.get("ok", True), f"{argv[1]} failed")
    return result


def manage(*args, timeout=60):
    return run_json([DOTNET, CLI, "--instance-root", ROOT, *args], timeout, **APP)["data"]


def check_layout(*roots, live=True):
    # This directory belongs only to the disposable targets. Observe names
    # and inodes at protocol barriers without opening SQLite files or locks.
    parent = roots[0].parent
    expected = set()
    seen = set()
    for root in roots:
        main = Path(str(root) + ".DLDB")
        expected.update((root, main))
        check(root.parent == parent and stat.S_ISDIR(root.lstat().st_mode), "support directory")
        stage = (root / ".uddl-wal-stages").lstat()
        check(stat.S_ISDIR(stage.st_mode) and stage.st_uid == UID and
              stat.S_IMODE(stage.st_mode) == 0o700 and stage.st_dev == parent.stat().st_dev,
              "private staging location")
        for name in ("BLK", "STAT", "eventlog", "eventlog/health"):
            directory = (root / name).lstat()
            check(stat.S_ISDIR(directory.st_mode) and directory.st_dev == stage.st_dev and
                  directory.st_ino not in seen, "distinct support directories")
            seen.add(directory.st_ino)
        for name in ("instance.identity.json", "signing-key.v1.json"):
            item = (root / name).lstat()
            check(stat.S_ISREG(item.st_mode) and item.st_nlink == 1 and
                  item.st_dev == stage.st_dev and item.st_ino not in seen, "distinct identity records")
            seen.add(item.st_ino)
        files = [main]
        if live:
            check(not os.path.lexists(root / (main.name + "-journal")), "rollback journal during live WAL")
            files.extend(root / (main.name + suffix) for suffix in ("-wal", "-shm"))
        for path in files:
            info = path.lstat()
            check(stat.S_ISREG(info.st_mode) and info.st_uid == UID and info.st_nlink == 1 and
                  info.st_dev == stage.st_dev and info.st_ino not in seen, "distinct image files")
            seen.add(info.st_ino)
        check(stage.st_ino not in seen, "shared stage directory")
        seen.add(stage.st_ino)
    check(set(parent.iterdir()) == expected, "unexpected database sibling")


def history_events():
    # 1.03 events. The two offline updates change (-1, old) to (0, red).
    # Inserting the missing update in canonical order yields (1, red).
    # Arrival order yields (1, bad), ignoring it leaves (0, red).
    table, row = uuid4().bytes, uuid4().bytes
    i, t, v = sorted(uuid4().bytes for _ in range(3))
    yield (b"\x10" + table + b"\x07samples\x03" + i + b"\x01i\x07INTEGER\x01\x00" +
           t + b"\x01t\x04TEXT\x01\x00" + v + b"\x01v\x04BLOB\x01\x00")
    for key, number, label, blob in ((row, -1, b"old", b"\x00\x01\xff"),
                                     (uuid4().bytes, 2, b"green", b"\x02\x00\x03"),
                                     (uuid4().bytes, 3, b"blue", b"\x04\x05\x00")):
        zigzag = (number << 1) ^ (number >> 63)
        yield (b"\x01" + table + key + b"\x03" + i + bytes([1, zigzag]) +
               t + bytes([3, len(label)]) + label + v + b"\x04\x03" + blob)
    update = b"\x02" + table + row
    yield update + b"\x01" + i + b"\x01\x00"
    yield update + b"\x02" + i + b"\x01\x02" + t + b"\x03\x03bad"
    yield update + b"\x01" + t + b"\x03\x03red"


def prepare_history(history, identity, initial_only):
    # Generate only synthetic originals with the packaged standalone master
    # before installation. No second server, copied private key or clock override.
    source = Path("/data/src/origin")

    def issue(*args):
        return run_json([DOTNET, CLI, "--instance-root", source, *args], **APP)["data"]

    master = issue("instance", "init")
    genesis = issue("ledger", "init")
    ledger = genesis["ledger_id_hex"]
    check(master["durable"] and genesis["binding_durable"] and genesis["durable"] and
          master["public_key_hex"] == ledger != identity["public_key_hex"], "source master")
    original, = (source / "BLK").rglob("*.BLK")
    history.append((original, original.read_bytes()))
    event = source.parent / "input.event"
    for body in history_events():
        if initial_only and len(history) == 5:
            break
        sp.run(["tee", event], input=body, stdout=sp.DEVNULL, check=True, timeout=10, **APP)
        result = issue("block", "publish", "--event-file", event)
        path = Path(result["path"])
        block = path.read_bytes()
        check(result["durable"] and result["authorization"] == "authorized" and
              result["sha512"] == hashlib.sha512(block).hexdigest() and
              block[162:-64] == b"\x00" + body and
              history[-1][1][50:58] < block[50:58], "expected strictly ordered signed fixture")
        history.append((path, block))
    joined = manage("ledger", "join", "--ledger-id", ledger, "--genesis-sha512",
                    genesis["genesis_sha512"], "--genesis-file", original)
    check(identity["durable"] and joined["binding_durable"] and joined["ledger_id_hex"] == ledger and
          joined["genesis_sha512"] == genesis["genesis_sha512"], "replica binding")
    return joined


def provision(replay, history=None, initial_only=False):
    # This scenario is never an installer for the developer's own system.
    check(Path("/.dockerenv").exists() and os.getuid() == 0 and UID != 0, "container only")
    check(READER.pw_uid not in (0, UID) and READER.pw_gid > 0, "distinct non-root reader required")
    os.umask(0o077)
    sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0755", "/run/uddl"], check=True)
    for directory in ("/data/db", "/data/service", "/data/checkpoints", "/data/state",
                      "/home/app/.local", "/home/app/.local/share", "/run/uddl/private"):
        sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0700", directory], check=True)
    sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", "/dev/null",
            "/run/uddl/private/normal-host.lock"], check=True)
    Path("/data/deployment").mkdir()
    identity = manage("instance", "init")
    if history is not None:
        genesis = prepare_history(history, identity, initial_only)
    else:
        genesis = manage("ledger", "init")
        check(identity["durable"] and genesis["binding_durable"] and genesis["durable"] and
              identity["public_key_hex"] == genesis["ledger_id_hex"], "local master binding")
    # Only this disposable installation. Use the packaged verifier's exact
    # named-reader ACL encoding, never a group grant or a copied signing key.
    acl = runpy.run_path(str(INSTALL / "install-linux.py"))["wal_acl"]
    for path in (ROOT.parent, ROOT):
        os.setxattr(path, "system.posix_acl_access", acl(READER.pw_uid, 5, 7), follow_symlinks=False)
        os.setxattr(path, "system.posix_acl_default", acl(READER.pw_uid, 4, 7), follow_symlinks=False)
    for name in ("instance.identity.json", "signing-key.v1.json"):
        os.setxattr(ROOT / name, "system.posix_acl_access", acl(READER.pw_uid, 4, 6), follow_symlinks=False)
    target = dict(instance_root=str(ROOT), database_path=str(DB), instance_guid=identity["instance_guid"],
                  public_key_hex=identity["public_key_hex"], ledger_id_hex=genesis["ledger_id_hex"],
                  genesis_sha512=genesis["genesis_sha512"])
    entry = dict(instance_root=str(ROOT), database_path=str(DB), instance_id=target["instance_guid"],
                 signer=target["public_key_hex"], ledger_id=target["ledger_id_hex"],
                 genesis_hash=target["genesis_sha512"])
    database = dict(target=entry, service_root="/data/service/ledger",
                    checkpoint_root="/data/checkpoints/local")
    registry = dict(format="UDDL-SERVICE-REGISTRY", version=1, registry_id=str(uuid4()),
                    service_principal=f"uid:{UID}", databases=[database])
    source = Path("/data/state/input.json")
    source.write_text(json.dumps(registry))
    os.chown(source, UID, ACCOUNT.pw_gid)
    os.umask(0o022)
    Path("/etc/uddl").mkdir()
    Path("/etc/uddl/service.json").write_text(json.dumps(
        dict(version=1, service_uid=UID, socket_path="/run/uddl/ledger.sock")))
    os.umask(0o077)

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    installer = [sys.executable, "-IB", INSTALL / "install-linux.py"]
    flags = ["--deployment", "/data/deployment", "--state", "/data/state",
             "--uid", str(UID), "--reader-uid", str(READER.pw_uid),
             "--collector-gid", "0", "--registry", "/data/state/registry.json",
             "--dotnet", DOTNET, "--cli", CLI, "--package", PKG,
             "--inventory-sha256", digest(PKG / "SHA256SUMS"), "--cli-sha256", digest(CLI),
             "--sqlite-sha256", digest(PKG / "libsqlite3-uddl.so"), "--dotnet-sha256", digest(DOTNET)]
    receipt = run_json([*installer, "isolated-create", *flags, "--input", source])
    for name in ("libsqlite3.projector.so", "projection-engine.v1.json"):
        sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", PKG / "projector" / name,
                Path("/data/service/ledger") / name], check=True)
    launch = receipt["launch"]
    if os.environ.get("UDDL_TEST_VISIBILITY") == "1":
        check(Path(launch["service_eventlog"]) == VISIBILITY_LOG, "unexpected visibility log binding")
    flags += ["--expect", receipt["configuration_id"], "--expect-launch-sha256", launch["launch_sha256"]]
    check(run_json([*installer, "isolated-verify", *flags]) == receipt, "installation binding")
    hook = INSTALL / "launch-replay-test.py"
    check(hook.is_file() == replay, "wrong package variant")
    command = [sys.executable, "-IB", hook] if replay else [*installer, "isolated-launch"]
    return command + flags, launch, target, receipt, [*installer, "isolated-verify", *flags]


def readiness(directory, scope, end, process, target=None, generation=None, prior=None, location=None):
    component = "SQLITE_FORK" if target else "LEDGER_SERVICE"
    sink = "DATABASE" if target else "SERVICE"
    while remaining(end):
        check(process.poll() is None, f"{component} exited during startup")
        started = {}
        ready = []
        paths = set(directory.glob("*.jsonl"))
        if prior:
            previous, writers = prior
            require(previous.keys() <= paths, "INCOMPLETE rotated log")
        for path in paths:
            # A concurrently appended tail is not a record until the LF arrives.
            if prior:
                require(stat.S_ISREG(path.lstat().st_mode), "HOLD unexpected restart log")
            data = path.read_bytes()
            if prior:
                prefix = previous.get(path, b"")
                require(data.startswith(prefix), "INCOMPLETE changed log prefix")
                data = data[len(prefix):]
            for line in data.split(b"\n")[:-1]:
                row = json.loads(line)
                if prior and row["writer_id"] in writers:
                    continue
                if (row["component"] != component or row["sink"] != sink or
                        row["evidence_origin"] != "OBSERVED" or not row["writer_id"]):
                    continue
                if row["event"] == "COMPONENT_STARTED":
                    started[row["writer_id"]] = row
                if row["event"] == "COMPONENT_READY" and row["details"]["ready_scope"] == scope:
                    if target and (row["database_id"] != target["instance_guid"] or
                                   not row["location_id"] or row["generation_id"] != generation or
                                   (location is not None and row["location_id"] != location)):
                        continue
                    ready.append(row)
        for row in ready:
            start = started.get(row["writer_id"])
            if start and int(start["sequence"]) < int(row["sequence"]):
                remaining(end)
                print(json.dumps(start))
                print(json.dumps(row))
                return row.get("location_id")
        time.sleep(min(0.1, remaining(end)))


def status(target, end, rid=None):
    args = ["--replay-id", rid] if rid else []
    state = manage("status", *args, timeout=min(40, remaining(end)))
    check(state["target"] == target, "status for different target")
    if rid:
        item = state["replay_lookup"]["replay"]
        check(item and item["replay_id"] == rid and item["state"] != "failed", "replay status")
        return state["projection"], item
    return state["projection"], None


def projected(target, count, end, rid=None):
    while remaining(end):
        p, item = status(target, end, rid)
        check(p["state"] != "failed", "projection failed")
        cp = p["applied_checkpoint"]
        if (p["state"] == "ready" and p["read_gate"]["state"] == "open" and
                cp and p["generation"] and p["generation"] == cp["generation"] and
                p["applied_count"] == count and (not item or item["state"] == "completed")):
            check(not item or item["result_generation"] == p["generation"], "wrong replay result")
            remaining(end)
            return cp
        time.sleep(min(0.25, remaining(end)))


def signed_history(target, replica=False):
    # The isolated master signed all blocks. Check the original 1.03 envelopes
    # with OpenSSL independently of the SQLite projection.
    key = bytes.fromhex(target["ledger_id_hex" if replica else "public_key_hex"])
    blocks = sorted(p.read_bytes() for p in (ROOT / "BLK").rglob("*.BLK"))
    history = {}
    check(any(hashlib.sha512(b).hexdigest() == target["genesis_sha512"] for b in blocks), "genesis")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "public").write_bytes(bytes.fromhex("302a300506032b6570032100") + key)
        for block in blocks:
            check(len(block) >= 227 and block[:2] == b"\x01\x03" and
                  block[2:34] == block[58:90] == key, "unexpected signer or ledger")
            (root / "message").write_bytes(block[:-64])
            (root / "signature").write_bytes(block[-64:])
            sp.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "public",
                    "-keyform", "DER", "-rawin", "-in", "message", "-sigfile", "signature"],
                   check=True, timeout=10, cwd=root, stdout=sp.DEVNULL)
            # Protocol 1.03 block UUID follows the version and 32-byte ledger ID.
            guid = str(UUID(bytes=block[34:50]))
            check(guid not in history, "duplicate signed block identity")
            history[guid] = block
    return history


def row_effects(before, after):
    check(before.items() <= after.items(), "schema history changed")
    added = after.keys() - before.keys()
    check(len(added) == 3, "expected three new signed row effects")
    for guid in added:
        block = after[guid]
        payload = block[163:-64]
        check(len(payload) == int.from_bytes(block[154:162], "big") and
              hashlib.sha512(payload).digest() == block[90:154], "invalid signed payload")
        # Technical Design sections 5 and 6. Inspect only the event kind. The fresh
        # SQLite read checks the materialized values independently.
        if block[162] == 1:
            check(payload[:1] == b"\x14", "invalid LZMA2 property")
            filters = [dict(id=lzma.FILTER_LZMA2, dict_size=4 << 20)]
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
            payload = decoder.decompress(payload[1:], max_length=1)
            while not decoder.eof and not decoder.needs_input:
                decoder.decompress(b"", max_length=65536)
            check(decoder.eof and not decoder.unused_data, "incomplete or trailing LZMA2 data")
        else:
            check(block[162] == 0, "unknown payload encoding")
        check(payload[:1] == b"\x01", "expected INSERT_ROW")
    return added


def line(stream, end):
    check(select.select([stream], [], [], remaining(end))[0], "client response timeout")
    raw = stream.readline()
    check(raw.endswith(b"\n"), "client disconnected")
    remaining(end)
    return raw.decode().rstrip("\n")


def exchange(client, command, expected, end):
    client.stdin.write((command + "\n").encode())
    check(line(client.stdout, end) == expected, f"native {command}")


VISIBILITY_LOG = Path("/data/state/eventlog")


def pending_scan(service, target, revision, seconds, end):
    # Status evaluates age independently. Wait for the projector's own scan
    # before changing the delay, or it may never observe the pending cohort.
    while remaining(end):
        for path in service.glob("*.jsonl"):
            with path.open("rb") as stream:
                for line in stream:
                    if not line.endswith(b"\n"):
                        break
                    row = json.loads(line)
                    if (row["event"] == "PROJECTION_ELIGIBILITY_EVALUATED" and
                            row["database_id"] == target["instance_guid"] and
                            row["details"]["history_revision"] == revision and
                            row["details"]["delay_seconds"] == seconds and row["details"]["pending_age"] == "3"):
                        return
        time.sleep(min(0.25, remaining(end)))


def visibility(client, target, history, checkpoint, effects, end, service):
    batches = [effects]
    scans = []

    def delay(seconds):
        cfg = manage("config", "set", "--name", "projection_delay_seconds", "--value",
                     str(seconds), timeout=min(40, remaining(end)))
        check(cfg["target"] == target and cfg["durable"] and
              cfg["projection"]["projection_delay_seconds"] == seconds, "delay update")

    def observe(seconds, pending, stamps=()):
        p, _ = status(target, end)
        age = p["age_evaluation"]
        # Report only fixed field labels, never the response body.
        check(p["state"] == "ready", "visibility state application_offline"
              if (p.get("projector") or {}).get("availability") == "application_offline" else "visibility state")
        check(p["read_gate"]["state"] == "open", "visibility read_gate")
        check(p["generation"] == checkpoint["generation"], "visibility generation")
        check(p["applied_checkpoint"] == checkpoint, "visibility applied_checkpoint")
        check(p["applied_count"] == checkpoint["applied_event_count"], "visibility applied_count")
        check(p["projection_delay_seconds"] == seconds, "visibility projection_delay_seconds")
        check(age is not None and age["delay_seconds"] == seconds, "visibility age_evaluation")
        check(p["pending"]["by_age"] == pending, "visibility pending_by_age")
        cutoff = int(age["cutoff_utc_ms"])
        check(cutoff == int(age["evaluated_at_utc_ms"]) - seconds * 1000 and
              all((stamp > cutoff) == bool(pending) for stamp in stamps), "signed age boundary")
        print("AGE", seconds, cutoff, pending, checkpoint["id"])
        return age["history_revision"]

    exchange(client, "rollback", "verified", end)
    check(signed_history(target) == history, "rollback changed history")
    observe(0, 0)
    for seconds in (2592000, 30):
        delay(seconds)
        observe(seconds, 0)
        exchange(client, "stage", "staged", end)
        check(signed_history(target) == history, "inner RELEASE published")
        observe(seconds, 0)
        exchange(client, "commit", "committed", end)
        after = signed_history(target)
        added = row_effects(history, after)
        batches.append(added)
        stamps = [int.from_bytes(after[k][50:58], "big", signed=True) for k in added]
        revision = observe(seconds, 3, stamps)
        pending_scan(service, target, revision, seconds, end)
        exchange(client, "pending", "verified", end)
        check(observe(seconds, 3, stamps) == revision, "history changed during pending read")
        if seconds == 2592000:
            delay(0)
        # In the second round there is no configuration change or further write.
        prior = checkpoint
        checkpoint = projected(target, prior["applied_event_count"] + len(added), end)
        check(checkpoint["id"] != prior["id"] and checkpoint["generation"] == prior["generation"],
              "unexpected append checkpoint")
        final_delay = 0 if seconds == 2592000 else seconds
        check(observe(final_delay, 0, stamps) == revision, "changed signed cutoff history")
        scans.append((revision, seconds, final_delay))
        exchange(client, "visible", "verified", end)
        check(signed_history(target) == after, "visibility changed history")
        history = after
    delay(2592000)
    observe(2592000, 0)
    exchange(client, "increased", "verified", end)
    observe(2592000, 0)
    exchange(client, "close", "closed", end)
    return batches, history, scans


def closed_writer(directory, component, sink, scope, event, target):
    # Both routes began empty. Qualify the actual writer after its clean drain.
    rows = []
    for path in directory.glob("*.jsonl"):
        check(stat.S_ISREG(path.lstat().st_mode), "unexpected log file")
        with path.open("rb") as stream:
            for line in stream:
                check(line.endswith(b"\n"), "incomplete event")
                row = json.loads(line)
                check(row["component"] == component and row["sink"] == sink, "wrong log route")
                rows.append(row)
    writers = {r["writer_id"] for r in rows if r["event"] == "COMPONENT_READY" and
               r["details"]["ready_scope"] == scope and r["evidence_origin"] == "OBSERVED"}
    writer, = writers
    check(str(UUID(writer)) == writer, "invalid writer")
    ordered = sorted((r for r in rows if r["writer_id"] == writer), key=lambda r: int(r["sequence"]))
    check(all(r["schema_version"] == 4 and r["sequence"] == str(i)
              for i, r in enumerate(ordered, 1)) and
          ordered[0]["event"] == "COMPONENT_STARTED" and ordered[-1]["event"] == "COMPONENT_STOPPED"
          and ordered[-1]["details"]["reason"] == "CLEAN_SHUTDOWN", "writer stream incomplete")
    receipt = directory / "health" / (writer + ".json")
    check(stat.S_ISREG(receipt.lstat().st_mode), "invalid health receipt")
    h = json.loads(receipt.read_bytes())
    check(h["schema_version"] == 2 and h["writer_id"] == writer and h["state"] == "CLOSED" and
          int(h["revision"]) > 0 and h["pending_count"] == h["retention_revision"] == "0" and
          h["oldest_retained_sequence"] == "1" and h["error_code"] is None and
          h["captured_through"] == h["readable_through"] == str(len(ordered)), "unqualified log health")
    facts = [r for r in rows if r["event"] == event]
    check(facts and all(r["writer_id"] == writer and r["database_id"] == target["instance_guid"] and
                        r["evidence_origin"] == "OBSERVED" for r in facts), "unexpected publication source")
    print("CLOSED", component, writer, h["revision"], len(ordered))
    return facts, ordered


def visibility_receipts(target, service, result):
    batches, history, scans = result
    frozen, _ = closed_writer(ROOT / "eventlog", "SQLITE_FORK", "DATABASE", "DATABASE", "MUTATION_FROZEN", target)
    durable, stream = closed_writer(service, "LEDGER_SERVICE", "SERVICE", "HOST", "PUBLICATION_DURABLE", target)
    for revision, initial, final in scans:
        events = [r["details"] for r in stream if r["event"] == "PROJECTION_ELIGIBILITY_EVALUATED"
                  and r["database_id"] == target["instance_guid"] and r["evidence_origin"] == "OBSERVED"
                  and r["details"]["history_revision"] == revision]
        trigger = "CONFIG_CHANGED" if initial != final else "PERIODIC"
        check(any(d["delay_seconds"] == initial and d["pending_age"] == "3" and
                  any(e["delay_seconds"] == final and e["pending_age"] == "0" and e["trigger"] == trigger
                      for e in events[i+1:]) for i, d in enumerate(events)), "missing eligibility transition")
        print("ELIGIBLE", revision, trigger)
    requests = {r["request_id"] for r in frozen}
    check(len(requests) == len(frozen) == 1 + len(batches) and None not in requests and
          requests == {r["request_id"] for r in durable}, "unexpected frozen or durable request")
    signed = {k for k, v in history.items() if hashlib.sha512(v).hexdigest() != target["genesis_sha512"]}
    check(signed_history(target) == history and signed == {r["details"]["event_guid"] for r in durable},
          "unexpected durable event or signed original")
    for batch in batches:
        publication_test(target, service, batch)
    print("PASS rollback, savepoints, delayed visibility, rescan and periodic eligibility")


def seed(client, target, publication):
    print("SETUP signed history")
    cfg = manage("config", "set", "--name", "projection_delay_seconds", "--value", "0")
    check(cfg["target"] == target and cfg["durable"] and
          cfg["projection"]["projection_delay_seconds"] == 0, "projection configuration")
    end = time.monotonic() + 300
    exchange(client, "seed", "schema", end)
    # This fresh ledger contains only genesis and the schema COMMIT so far.
    # Each non-genesis signed block is one event. Do not assume a DDL count.
    before = signed_history(target)
    schema_count = len(before) - 1
    projected(target, schema_count, end)
    print("Signed schema baseline", schema_count, "events")
    if publication:
        print("PUBLICATION three inserts in one explicit COMMIT")
    exchange(client, "insert", "inserted", end)
    after = signed_history(target)
    effects = row_effects(before, after)
    original = projected(target, schema_count + len(effects), end)
    check_layout(ROOT)
    if publication:
        if os.environ.get("UDDL_TEST_MCP") == "1":
            check(client.poll() is None, "native client exited before MCP")
            history = signed_history(target)
            count = len(history) - 1
            checkpoint = projected(target, count, end)
            library = PKG / "libsqlite3-uddl.so"
            pin = hashlib.sha256(library.read_bytes()).hexdigest()
            env = dict(CLIENT["env"], UDDL_LIBRARY=str(library), UDDL_DATABASE=str(DB),
                       UDDL_LIBRARY_SHA256=pin)
            print("MCP installed reader SHA256", pin)
            result = sp.run(["/usr/bin/python3", "-IBu", "/data/mcp/stdio.py", "fixture",
                             "/data/mcp/Uddl.Mcp.dll"], **dict(CLIENT, env=env),
                            capture_output=True, text=True, timeout=min(180, remaining(end)))
            print(result.stdout, end="")
            check(result.returncode == 0 and not result.stderr and
                  "direct native parity: 3 rows" in result.stdout.splitlines() and
                  result.stdout.splitlines()[-1].startswith("PASS fixture "), "MCP fixture")
            check(signed_history(target) == history and projected(target, count, end) == checkpoint,
                  "MCP changed history or checkpoint")
            check(hashlib.sha256(library.read_bytes()).hexdigest() == pin, "reader changed")
            print("PASS MCP checkpoint and signed history unchanged")
            check(client.poll() is None, "native client exited during MCP")
        exchange(client, "read", "verified", end)
        if os.environ.get("UDDL_TEST_VISIBILITY") == "1":
            return visibility(client, target, after, original, effects, end, VISIBILITY_LOG)
        return effects
    exchange(client, "read", "prepared", end)
    return original, after


# Linux inotify events. One queue preserves ordering across both directories.
CREATE, DELETE = 0x100, 0x200
MOVED_FROM, MOVED_TO = 0x40, 0x80
EVENT = struct.Struct("=iIII")


def replay_events(fd, support=()):
    while True:
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            return
        check(data, "unexpected end of replay watch")
        offset = 0
        while offset < len(data):
            watch, mask, cookie, size = EVENT.unpack_from(data, offset)
            offset += EVENT.size
            # Support roots also see ordinary subdirectory lifecycle (STAT rotation).
            if watch in support:
                mask &= ~0x40000000  # IN_ISDIR
            # Overflow, lost watches, directory changes and self events fail closed.
            check(mask in (CREATE, DELETE, MOVED_FROM, MOVED_TO) and
                  0 < size <= len(data) - offset, f"invalid replay event {mask:#x}")
            name = os.fsdecode(data[offset:offset + size].split(b"\0", 1)[0])
            offset += size
            yield watch, mask, cookie, name


def check_replay_events(events, private, parent, image):
    stage = None
    active, observed = set(), set()
    move = None
    published = False
    for watch, mask, cookie, name in events:
        if watch == parent:
            check(not published and move and mask == MOVED_TO and cookie == move and
                  name == image.name, "unexpected database sibling event")
            published = True
        elif watch == private and not move:
            if stage is None:
                check(mask == CREATE and re.fullmatch(r"\.uddl-projection-[0-9a-f]{32}\.stage", name),
                      "missing private replay stage creation")
                stage = name
            elif name == stage:
                check(mask == MOVED_FROM and cookie and not active, "stage not drained before move")
                move = cookie
            else:
                check(name in (stage + "-wal", stage + "-shm", stage + "-journal"),
                      "unexpected private stage companion")
                if mask == CREATE and name not in active:
                    active.add(name)
                    observed.add(name)
                else:
                    check(mask == DELETE and name in active, "unmatched stage companion event")
                    active.remove(name)
        else:
            raise RuntimeError("unexpected replay watch or post-move stage event")
    check(published and {stage + "-wal", stage + "-shm"} <= observed,
          "incomplete stage, WAL, SHM or publication evidence")


@contextmanager
def watch_directories(*directories):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        # IN_ONLYDIR | IN_DONT_FOLLOW | IN_DELETE_SELF | IN_MOVE_SELF
        mask = 0x03000c00 | CREATE | DELETE | MOVED_FROM | MOVED_TO
        watches = []
        for directory in directories:
            wd = libc.inotify_add_watch(fd, os.fsencode(directory), mask)
            if wd < 0:
                raise OSError(ctypes.get_errno(), "inotify_add_watch", directory)
            watches.append(wd)
        check(len(set(watches)) == len(watches), "aliased watch directories")
        yield fd, watches
    finally:
        os.close(fd)


@contextmanager
def watch_replay_stage(rid, image, *idle):
    # Any event in another target's staging area is an unexpected watch.
    stages = [p / ".uddl-wal-stages" for p in (image.with_suffix(""), *idle)]
    with watch_directories(stages[0], image.parent, *stages[1:]) as (fd, watches):
        check(all(not any(p.iterdir()) for p in stages), "pre-existing replay stage")
        yield
        check_replay_events(replay_events(fd), *watches[:2], image)
        check(all(not any(p.iterdir()) for p in stages), "residual replay stage")
        print("STAGED", rid, image.name, "private WAL and SHM removed, matched rename, no extra siblings")


def inspect_publication(cut):
    point, generation, checkpoint, record, writer, leaf, old, new = cut
    stages = ROOT / ".uddl-wal-stages"
    before = point == "BEFORE"
    check_layout(ROOT, live=False)
    check(set(stages.iterdir()) == ({stages / leaf} if before else set()), "publication stage set")
    for suffix in ("-wal", "-shm", "-journal"):
        check(not os.path.lexists(ROOT / (DB.name + suffix)), "closed image companion")
    for path, digest in [(DB, old if before else new)] + ([(stages / leaf, new)] if before else []):
        info = path.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == UID and
              info.st_dev == DB.stat().st_dev, "publication image identity")
        with path.open("rb") as image:
            check(os.path.samestat(info, os.fstat(image.fileno())) and
                  hashlib.file_digest(image, "sha512").hexdigest() == digest, "publication bytes")
    print(point, "reserved generation", generation, "checkpoint", checkpoint, "record", record, writer)


def settled(service, target, rid, cut, current):
    _, generation, checkpoint, record, writer, *_ = cut
    check((current["generation"], current["id"]) == (generation, checkpoint), "replacement changed")
    matches = []
    for path in service.glob("*.jsonl"):
        check(stat.S_ISREG(path.lstat().st_mode), "unexpected checkpoint log")
        data = path.read_bytes()
        check(not data or data.endswith(b"\n"), "incomplete checkpoint log")
        for line in data.splitlines():
            row = json.loads(line)
            if row["record_id"] == record or (row["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and
                    (row["replay_id"] == rid or row["details"]["checkpoint_id"] == checkpoint)):
                matches.append(row)
    check(len(matches) == 1, "expected one original checkpoint settlement")
    row = matches[0]
    check(row["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and row["evidence_origin"] == "RECOVERED" and
          row["component"] == "LEDGER_SERVICE" and row["sink"] == "SERVICE" and
          row["database_id"] == target["instance_guid"] and row["replay_id"] == rid and
          row["writer_id"] == writer and row["record_id"] == record and row["generation_id"] == generation and
          row["details"]["checkpoint_id"] == checkpoint and
          current.get("history_revision") and row["details"].get("history_revision") == current["history_revision"] and
          int(row["details"]["applied_event_count"]) == current["applied_event_count"],
          "wrong recovered checkpoint attribution")


def replay_test(client, channel, target, interruption, point):
    original, history = seed(client, target, publication=False)

    run, rid = str(uuid4()), str(uuid4())
    print("REPLAY", rid, "original generation", original["generation"])
    hold = time.monotonic() + 120

    def frame(expected, command=None):
        if command:
            channel.settimeout(remaining(hold))
            channel.sendall((command + "\n").encode("ascii"))
        data = bytearray()
        while len(data) < (640 if expected in ("BEFORE", "AFTER") else 128):
            channel.settimeout(remaining(hold))
            b = channel.recv(1)
            check(b, "replay channel closed")
            data += b
            if b == b"\n":
                break
        if expected in ("BEFORE", "AFTER"):
            check(data.endswith(b"\n"), "short publication frame")
            phase, replay, generation, checkpoint, record, writer, leaf, old, new, token = (
                data[:-1].decode("ascii").split(" "))
            check((phase, replay, token) == (expected, rid, run) and
                  all(UUID(v).int and str(UUID(v)) == v for v in (generation, checkpoint, record, writer)) and
                  generation != original["generation"] and checkpoint != original["id"] and
                  re.fullmatch(r"[.]uddl-projection-[0-9a-f]{32}[.]stage", leaf) and
                  old != new and all(re.fullmatch("[0-9a-f]{128}", v) for v in (old, new)),
                  "invalid publication frame")
            remaining(hold)
            return phase, generation, checkpoint, record, writer, leaf, old, new
        check(data == f"{expected} {run}\n".encode("ascii"), f"expected {expected}")
        remaining(hold)

    # Closing the channel on any error disarms the one-shot hook.
    frame("ARMED", f"ARM {run} {rid}")
    ack = manage("instance", "replay", "--replay-id", rid, timeout=remaining(hold))
    check(ack["target"] == target and ack["request_durable"] and ack["replay_id"] == rid,
          "manual replay not acknowledged")
    # The durable request closes admission. A dormant reader must observe
    # retirement before the service can finish draining and signal HELD.
    exchange(client, "retire", "retired", hold)
    frame("HELD")
    p, item = status(target, hold, rid)
    check(item["state"] == "running" and p["generation"] is None and
          p["read_gate"] == {"state": "blocked", "reason": "REPLAY_IN_PROGRESS"},
          "no matching held replay with unavailable generation")
    print("HELD", rid, p["read_gate"]["reason"], "no admitted generation")
    exchange(client, "probe", "busy", hold)
    # HELD follows reader drain and STAT rotation, before the new stage is built.
    # Inspect the live predecessor without opening an image or taking a lock.
    check_layout(ROOT)
    check(not any((ROOT / ".uddl-wal-stages").iterdir()), "unexpected stage before replay build")
    print("HELD layout", rid, "WAL and SHM under support root, empty staging, no extra siblings")
    if interruption:
        host, launch, endpoint, continuity, ledger, output, receipt = interruption
        identity = (ROOT / "instance.identity.json").read_bytes()
        print("Before interruption", rid, "identity", hashlib.sha256(identity).hexdigest(),
              "checkpoint", hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest(),
              "history", hashlib.sha256(b"".join(sorted(history.values()))).hexdigest())
        startup_receipt(output, receipt)
        cut = frame(point, f"{point} {run}") if point else None
        if cut:
            inspect_publication(cut)
        continuity()
        pid, descriptor = ledger
        require(ledger_pid(host, launch) == pid and socket_id(launch) == endpoint
                and not select.select([channel, descriptor], [], [], 0)[0],
                "HOLD child, endpoint or control channel changed")
        # Only the pinned direct Ledger child in this disposable run. Keep
        # the original installer alive to observe and retire its own binding.
        remaining(hold)
        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        try:
            require(select.select([descriptor], [], [], min(30, remaining(hold)))[0],
                    "INCOMPLETE child exit unconfirmed")
            code = host.wait(timeout=min(30, remaining(hold)))
        except (sp.TimeoutExpired, TimeoutError):
            require(False, "INCOMPLETE no confirmed supervisor exit by hold deadline")
        in_time = time.monotonic() < hold
        try:
            retained = socket_id(launch)
        except OSError:
            require(False, "HOLD endpoint inspection failed")
        print("Immediate endpoint", retained, "exit", code, "within hold", in_time, rid, flush=True)
        if retained is not None:
            print("HOLD retained socket; no restart", file=sys.stderr, flush=True)
        try:
            require(code == 128 + signal.SIGKILL and in_time, "INCOMPLETE unexpected or late supervisor exit")
            continuity()
            channel.close()
            exchange(client, "abandon", "abandoned", time.monotonic() + 30)
            check(client.wait(timeout=30) == 0, "interrupted client exit")
        except (Exception, SystemExit) as exc:
            print("INCOMPLETE exit or client abandonment", type(exc).__name__, file=sys.stderr)
            if retained is None:
                raise
        try:
            check_layout(ROOT, live=False)
            if cut:
                inspect_publication(cut)
            print("Post-exit staging entries", len(list((ROOT / ".uddl-wal-stages").iterdir())))
        except Exception as exc:
            print("INCOMPLETE post-exit inventory", type(exc).__name__, file=sys.stderr)
            if retained is None:
                raise
        require(retained is None, "HOLD no endpoint remediation")
        return original, history, rid, identity, cut
    with watch_replay_stage(rid, DB):
        frame("RELEASED", f"RELEASE {run}")
        print("RELEASED", rid)

        end = time.monotonic() + 300
        current = projected(target, original["applied_event_count"], end, rid)
    check(current["generation"] != original["generation"] and
          current["history_revision"] == original["history_revision"], "reconstructed checkpoint")
    check_layout(ROOT)
    exchange(client, "recovered", "verified", end)
    check(signed_history(target) == history, "replay changed signed originals")
    print("Reconstructed generation", current["generation"], "three typed rows, signed history unchanged")
    return rid, original["generation"], current["generation"]


def publication_records(directory, sink, component, events):
    for path in directory.glob("*.jsonl"):
        with path.open("rb") as stream:
            for line in stream:
                check(line.endswith(b"\n"), "incomplete terminal log record")
                row = json.loads(line)
                if row["event"] in events:
                    check(row["sink"] == sink and row["component"] == component, "wrong publication route")
                    yield row


def replay_admissions(target, rid, old, fresh, location):
    # One serial client, one held replay. Ignore any bootstrap OPEN refusal
    # before retirement. Fork decisions carry attempt IDs, not replay IDs.
    rows = list(publication_records(ROOT / "eventlog", "DATABASE", "SQLITE_FORK",
                                    {"SQL_ADMISSION_DECIDED", "COMPONENT_READY"}))
    ready = [r for r in rows if r["event"] == "COMPONENT_READY" and r["location_id"] == location
             and r["database_id"] == target["instance_guid"] and r["evidence_origin"] == "OBSERVED"]
    writers = {r["writer_id"] for r in ready}
    check(len(writers) == 1, "missing or ambiguous fork writer")
    writer, = writers
    check(writer and location, "missing fork binding")
    decisions = sorted((r for r in rows if r["event"] == "SQL_ADMISSION_DECIDED" and
                        r["writer_id"] == writer), key=lambda r: int(r["sequence"]))
    retired = [r for r in decisions if r["details"]["disposition"] == "REFUSE_RETIRED"]
    check(len(retired) == 2, "missing or ambiguous retired decisions")
    prepare, step = retired
    i, j = decisions.index(prepare), decisions.index(step)
    check(i > 0 and j == i + 2 and j + 1 < len(decisions), "unexpected replay admission order")
    prior, busy, reopened = decisions[i-1], decisions[i+1], decisions[j+1]
    window = decisions[i-1:j+2]
    check(len({int(r["sequence"]) for r in window}) == 5 and
          all(r["evidence_origin"] == "OBSERVED" and r["database_id"] == target["instance_guid"]
              and r["connection_id"] and r["attempt_id"] for r in window) and
          len({r["attempt_id"] for r in window}) == 5, "ambiguous fork decisions")
    check(prior["connection_id"] == prepare["connection_id"] == step["connection_id"] and
          len({r["connection_id"] for r in (prepare, busy, reopened)}) == 3 and step["statement_id"],
          "wrong retained reader, probe or fresh connection")
    for r, op, generation in ((prior, "PREPARE", old), (reopened, "OPEN", fresh)):
        d = r["details"]
        check(r["location_id"] == location and r["generation_id"] == generation and
              d["operation"] == op and d["disposition"] == "ADMIT" and d["gate_state"] == "OPEN" and
              d["generation_available"] is True, "wrong admission generation")
    for r, op, code, reason, diagnostic in (
            (prepare, "PREPARE", 4, "REFUSE_RETIRED", "REPLAY_CONNECTION_RETIRED"),
            (busy, "OPEN", 5, "REFUSE_REPLAY", "REPLAY_IN_PROGRESS"),
            (step, "FIRST_STEP", 4, "REFUSE_RETIRED", "REPLAY_CONNECTION_RETIRED")):
        check(r["details"]["generation_available"] is False and r["generation_id"] is None and
              (r["location_id"] == location or
              (r is busy and r["location_id"] is None)) and r["details"] == dict(
                  operation=op, disposition=reason, gate_state="BLOCKED", generation_available=False,
                  native_primary=code, native_extended=code, diagnostic=diagnostic), "native refusal mismatch")
        print("ADMISSION", rid, writer, r["sequence"], r["connection_id"], r["attempt_id"], op, code, diagnostic)


def envelopes(records, manifest):
    # Section 6 permits retransmission, cumulative ACKs and disjoint ranges.
    # Compare logical envelopes, not one ACK per insert or a presumed prefix.
    grouped = {}
    for row in records:
        d = row["details"]
        first, last = d["coverage_first"], d["coverage_last"]
        check(d["required_count"] == "3" and type(first) is int and type(last) is int
              and 1 <= first <= last <= 3 and UUID(d["ack_id"]).int, "invalid ACK scope")
        member = (first, manifest[first]) if first == last else (None, None)
        check((d["ordinal"], d["event_guid"]) == member, "wrong ACK member")
        grouped.setdefault(d["ack_id"], set()).add((first, last))
    for ranges in grouped.values():
        ordered = sorted(ranges)
        check(all(a[1] + 1 < b[0] for a, b in zip(ordered, ordered[1:])), "nonmaximal ACK ranges")
    return grouped


def publication_test(target, service, effects):
    fork = list(publication_records(ROOT / "eventlog", "DATABASE", "SQLITE_FORK",
                {"COMMIT_STARTED", "MUTATION_FROZEN", "PUBLICATION_ACK_RECEIVED",
                 "COMMIT_FINISHED", "COMMIT_RETURN_OVERRIDDEN"}))
    service_rows = list(publication_records(service, "SERVICE", "LEDGER_SERVICE",
                        {"PUBLICATION_DURABLE", "PUBLICATION_ACK_SENT"}))
    # A schema request may have the same count. Identify the row request from
    # its signed UUIDs, then require the entire durable manifest to match below.
    requests = {row["request_id"] for row in service_rows
                if row["event"] == "PUBLICATION_DURABLE" and row["details"]["event_guid"] in effects}
    check(len(requests) == 1, "missing or ambiguous row publication request")
    request, = requests
    frozen, = [x for x in fork if x["event"] == "MUTATION_FROZEN" and x["request_id"] == request]
    check(frozen["details"]["required_count"] == str(len(effects)), "wrong row manifest size")
    attempt = frozen["attempt_id"]
    check(request and attempt and frozen["connection_id"] and frozen["location_id"], "missing COMMIT identity")
    local = sorted((x for x in fork if x["attempt_id"] == attempt), key=lambda x: int(x["sequence"]))
    for row in local:
        check(all(row[k] == frozen[k] for k in ("writer_id", "connection_id", "location_id")) and
              row["database_id"] == target["instance_guid"], "different fork or destination")
        if row["event"] != "COMMIT_STARTED":
            check(row["request_id"] == request, "different mutation request")
    check([x["event"] for x in local[:2]] == ["COMMIT_STARTED", "MUTATION_FROZEN"] and
          local[0]["details"]["boundary"] == "EXPLICIT_COMMIT" and
          local[-1]["event"] == "COMMIT_FINISHED", "wrong COMMIT boundary")
    receipts = local[2:-1]
    check(receipts and all(x["event"] == "PUBLICATION_ACK_RECEIVED" for x in receipts),
          "missing ACK or conflicting completion")
    finish = local[-1]["details"]
    check(finish["boundary"] == "EXPLICIT_COMMIT" and finish["result"] == "SUCCESS" and
          finish["terminal_reason"] == "COMPLETED" and finish["publication_state"] == "COMPLETE" and
          finish["native_primary"] == finish["native_extended"] in (0, 101) and
          finish["required_count"] == finish["durable_count"] == finish["acknowledged_count"] == "3",
          "completion does not corroborate the native COMMIT")

    manifest, sends = {}, []
    for row in service_rows:
        if row["request_id"] != request:
            continue
        check(row["database_id"] == target["instance_guid"] and row["location_id"] == frozen["location_id"],
              "different service destination")
        if row["event"] == "PUBLICATION_DURABLE":
            d = row["details"]
            n = d["ordinal"]
            check(type(n) is int and 1 <= n <= 3 and d["required_count"] == "3" and
                  d["ack_id"] is d["coverage_first"] is d["coverage_last"] is None and
                  manifest.setdefault(n, d["event_guid"]) == d["event_guid"], "conflicting durable ordinal")
        elif row["attempt_id"] == attempt:
            sends.append(row)
    check(len(effects) == 3 and set(manifest.values()) == effects, "durable UUIDs differ from signed effects")
    sent = envelopes(sends, manifest)
    received = envelopes(receipts, manifest)

    def matched(groups):
        return all(sent.get(key) == ranges for key, ranges in groups.items())

    check(matched(received), "unmatched ACK identity or coverage")
    covered = {n for ranges in received.values() for a, b in ranges for n in range(a, b + 1)}
    check(covered == set(manifest), "incomplete validated ACK coverage")
    latest = receipts[-1]["details"]["ack_id"]
    ranges = received[latest]
    last = next(iter(ranges)) if len(ranges) == 1 else (None, None)
    check(finish["last_ack_id"] == latest and
          (finish["last_ack_coverage_first"], finish["last_ack_coverage_last"]) == last,
          "last ACK disagrees with COMMIT_FINISHED")
    print("Matched request", request, "attempt", attempt, "effects", manifest, "ACKs", received)

    # Negative control on a copy. Keep coverage identical but substitute an
    # unrelated envelope ID. Never edit the live records or repeat a write.
    altered = dict(received)
    altered[str(uuid4())] = altered.pop(latest)
    check(not matched(altered), "accepted a substituted ACK ID")
    print("Substituted ACK ID rejected")


def check_import(result, guid, block):
    expected = dict(index=0, ledger_id_hex=block[2:34].hex(), block_guid=guid,
                    sha512=hashlib.sha512(block).hexdigest(), status="retained",
                    reason="AUTHORIZED_RETAINED", authorization="authorized",
                    duplicate=False, durable=True, retryable=False)
    check(result["operation"] == "block.import" and result["durable_count"] == result["total_count"] == 1
          and result["duplicate_count"] == result["rejected_count"] == 0 and
          result["results"] == [expected], "single authenticated import")


def check_cut(projection, cp, originals, previous, reason):
    # Same fingerprint as ProjectionReplayPlan, independently derived from
    # original signed bytes, including genesis, in strict timestamp order.
    digest = hashlib.sha256(b"UDDL-PROJECTION-HISTORY-v1")
    for block in sorted(originals.values(), key=lambda b: b[50:58]):
        digest.update(hashlib.sha512(block).digest())
    check(projection["state"] == "ready" and projection["read_gate"]["state"] == "open" and
          projection["generation"] == cp["generation"] and projection["applied_checkpoint"] == cp and
          projection["age_evaluation"]["history_revision"] == cp["history_revision"] == digest.hexdigest()
          and cp["id"] and cp["generation"] and cp["applied_event_count"] == len(originals) - 1 and
          (not previous or previous["id"] != cp["id"]), "wrong authenticated cut")
    if reason:
        item = projection["replay"]
        check(item["reason"] == reason and item["state"] == "completed" and item["replay_id"] and
              item["result_generation"] == cp["generation"] and item["failure"] is None and
              (not previous or previous["generation"] != cp["generation"]), "automatic replay")


def check_stat(cp, originals, genesis):
    seen = set()
    for path in (ROOT / "STAT").rglob("*.STAT"):
        entry = json.loads(path.read_bytes())
        guid = entry["block_id"]
        check(guid in originals and guid not in seen and
              entry["block_sha512"] == hashlib.sha512(originals[guid]).hexdigest() and
              entry["generation"] == cp["generation"] and entry["checkpoint"] == cp["id"] and
              entry["state"] == ("not_relational" if guid == genesis else "evaluated"),
              "advisory STAT does not describe verified cut")
        seen.add(guid)
    check(seen == originals.keys(), "incomplete advisory STAT")


def history_test(target, history, initial_only=False, restore=None, custody=None):
    if restore:
        cfg = manage("config", "get")
    else:
        cfg = manage("config", "set", "--name", "projection_delay_seconds", "--value", "0")
    check(cfg["target"] == target and (restore is not None or cfg["durable"]) and
          cfg["projection"]["projection_delay_seconds"] == 0, "eligible history")
    identity = (ROOT / "instance.identity.json").read_bytes()
    genesis = str(UUID(bytes=history[0][1][34:50]))
    expected = {genesis: history[0][1]}
    check(hashlib.sha512(history[0][1]).hexdigest() == target["genesis_sha512"],
          "original genesis")
    previous = location = prior = None
    replays = set()
    phases = (("missing", (1, 2, 3, 4), "missing_database"),
              ("catchup", (5, 7), None), ("late", (6,), "history_change"))
    if restore:
        expected, previous, location, original_rid, original_identity = restore
        replays.add(original_rid)
        check(identity == original_identity, "changed instance after image loss")
        prior = previous_logs(ROOT / "eventlog")
        phases = (("missing", (), "missing_database"),)
    elif initial_only:
        phases = phases[:1]
    for phase, indices, reason in phases:
        end = time.monotonic() + 300
        for index in indices:
            path, block = history[index]
            guid = str(UUID(bytes=block[34:50]))
            check(guid not in expected and path.read_bytes() == block, "changed source or duplicate")
            check_import(manage("block", "import", "--input", path, timeout=remaining(end)), guid, block)
            expected[guid] = block
            print("RETAINED", phase, guid, hashlib.sha512(block).hexdigest())
        check(signed_history(target, replica=True) == expected, "signed backlog")
        # No application has started or the previous client exited cleanly.
        offline = manage("status", timeout=remaining(end))
        check(offline["target"] == target and offline["blocks"]["retained_count"] == len(expected) and
              offline["projection"]["projector"]["availability"] == "application_offline" and
              offline["projection"]["read_gate"]["state"] == "blocked", "offline maintenance")
        if restore:
            before, original = status(target, end, original_rid)
            check(before["read_gate"]["state"] == "blocked" and before["generation"] is None and
                  before["applied_checkpoint"] is None and original["state"] == "completed" and
                  original["result_generation"] == previous["generation"], "old state used as readiness")
            absent_set()
        elif phase == "missing":
            check(not os.path.lexists(DB), "image already exists before first application open")
        else:
            prior = previous_logs(ROOT / "eventlog")
        print("OFFLINE", phase, target["instance_guid"], len(expected), "signed originals")
        client = sp.Popen(["/data/client", DB, phase], stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0, **CLIENT)
        try:
            opened = line(client.stdout, end)
            check(opened in ("opened", "reconstruct"), "authenticated history OPEN")
            cp = projected(target, len(expected) - 1, end)
            if opened == "reconstruct":
                exchange(client, "ready", "opened", end)
            location = readiness(ROOT / "eventlog", "DATABASE", end, client, target,
                                 cp["generation"], prior, location)
            check_layout(ROOT)
            projection, _ = status(target, end)
            check_cut(projection, cp, expected, previous, reason)
            if reason:
                rid = projection["replay"]["replay_id"]
                check(rid not in replays and projected(target, len(expected) - 1, end, rid) == cp,
                      "completed automatic replay lookup")
                replays.add(rid)
                print("REPLAY", reason, rid)
            if custody:
                require(offline["blocks"]["pending_count"] == offline["blocks"]["quarantined_count"] == 0 and
                        projection["recovery_codes"] == [] and projection["failure"] is None and
                        projection["projector"]["reconstruction_required"] is False,
                        "HOLD recovery not settled")
                stack, pins = custody
                for path in (*image_paths(), ROOT, DB.parent):
                    pins[path] = pin(stack, path)
            exchange(client, "verify", "verified", end)
            check(client.wait(timeout=30) == 0, "history client exit")
        finally:
            client.stdin.close()
            if client.poll() is None:
                client.terminate()
                client.wait(timeout=30)
        check_stat(cp, expected, genesis)
        check((ROOT / "instance.identity.json").read_bytes() == identity and
              signed_history(target, replica=True) == expected, "history changed on application open")
        print("VERIFIED", phase, cp, "three typed rows")
        if initial_only:
            return expected, cp, location, rid, identity
        if restore:
            check(cp["history_revision"] == previous["history_revision"], "changed restored cut")
            return rid, cp
        previous = cp
    return expected


def exercise(target, channel, mode, interruption=None, point=None, history=None, custody=None):
    print("SETUP authenticated client")
    receipt = run_json([DOTNET, CLI, "service", "client-provision", "--database", DB], **CLIENT)
    check(receipt["operation"] == "service.client-provision" and
          receipt["outcome"] == "provisioned_and_read_back" and receipt["submission"] == "not_started",
          "reader provisioning")
    if mode in ("history", "whole-image"):
        return history_test(target, history, initial_only=mode == "whole-image", custody=custody)
    print("STARTUP DATABASE")
    end = time.monotonic() + 300
    client = sp.Popen(["/data/client", DB, mode],
                      stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0, **CLIENT)
    try:
        opened = line(client.stdout, end)
        if opened == "reconstruct":
            projected(target, 0, end)
            exchange(client, "ready", "opened", end)
        else:
            check(opened == "opened", "authenticated OPEN failed")
        first = projected(target, 0, end)
        location = readiness(ROOT / "eventlog", "DATABASE", end, client, target, first["generation"])
        check_layout(ROOT)
        print("DATABASE ready")
        effects = None
        if mode == "publication":
            effects = seed(client, target, publication=True)
        elif mode == "replay" or interruption:
            effects = replay_test(client, channel, target, interruption, point)
            effects = (*effects, location)
        else:
            client.stdin.write(b"close\n")
        check(client.wait(timeout=30) == 0, "native shutdown")
        return effects
    finally:
        client.stdin.close()
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=30)


def require(condition, reason):
    if not condition:
        print(reason, file=sys.stderr)
        raise SystemExit(2)


def ledger_pid(host, launch):
    require(Path("/.dockerenv").is_file() and host.poll() is None and launch["uid"] == UID,
            "HOLD missing fixture launcher")
    def verify_process(pid, parent, argv):
        proc = Path("/proc") / str(pid)
        fields = dict(row.split(":", 1) for row in (proc / "status").read_text().splitlines())
        require(int(fields["PPid"]) == parent and fields["Uid"].split() == [str(UID)] * 4 and
                (proc / "cmdline").read_bytes().split(b"\0") == [*map(os.fsencode, argv), b""],
                "HOLD process identity uncertain")
    verify_process(host.pid, os.getpid(), host.args)
    children = Path(f"/proc/{host.pid}/task/{host.pid}/children").read_text().split()
    require(len(children) == 1 and children[0].isdecimal(), "HOLD ambiguous launcher child")
    pid = int(children[0])
    verify_process(pid, host.pid, launch["argv"])
    require(host.poll() is None, "HOLD launcher exited")
    return pid


def pin(stack, path):
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    return fd


def fixture_binding(stack, launch):
    fixed = {Path("/run/uddl/private/normal-host.lock"): stat.S_ISREG,
             Path("/run/uddl"): stat.S_ISDIR,
             Path(launch["registry"]): stat.S_ISREG, Path(launch["receipt"]): stat.S_ISREG}
    pins = [(path, pin(stack, path), kind) for path, kind in fixed.items()]

    def confirm():
        for path, fd, kind in pins:
            held = os.fstat(fd)
            require(kind(held.st_mode) and os.path.samestat(held, path.lstat()),
                    "HOLD fixture binding changed")
        for key in ("receipt", "registry"):
            require(hashlib.sha256(Path(launch[key]).read_bytes()).hexdigest() == launch[key+"_sha256"],
                    "HOLD installation evidence changed")
    confirm()
    return confirm


def startup_receipt(output, receipt):
    rows = os.pread(output.fileno(), 65536, 0).splitlines()
    require(len(rows) >= 2 and rows[0] == receipt["configuration_id"].encode(), "HOLD launch mapping")
    row = json.loads(rows[1])
    require(row.get("ok") is True and row.get("operation") == "service.host_created" and
            row.get("registry_id") == receipt["launch"]["registry_id"] and row.get("degraded") is False,
            "HOLD missing healthy original registry")


def socket_id(launch):
    path = Path(launch["socket_path"])
    require(path == Path("/run/uddl/ledger.sock") and stat.S_ISDIR(path.parent.lstat().st_mode),
            "HOLD unexpected socket route")
    try:
        info = path.lstat()
    except FileNotFoundError:
        require(path not in set(path.parent.iterdir()), "HOLD ambiguous endpoint")
        return None
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == UID, "HOLD unexpected endpoint")
    return info.st_dev, info.st_ino


def previous_logs(directory):
    files, writers = {}, set()
    for path in directory.iterdir():
        if path.suffix != ".jsonl":
            continue
        require(stat.S_ISREG(path.lstat().st_mode), "HOLD unexpected log")
        data = files[path] = path.read_bytes()
        require(not data or data.endswith(b"\n"), "INCOMPLETE partial log")
        for row in data.splitlines():
            writers.add(json.loads(row)["writer_id"])
    require(files and writers, "INCOMPLETE missing prior logs")
    return files, writers


def read_recovered(target, effects, prior, end):
    original, history, rid, identity, cut, location = effects
    state = manage("status", "--replay-id", rid, timeout=min(40, remaining(end)))
    check(state["target"] == target, "different restart target")
    p, item = state["projection"], state["replay_lookup"]["replay"]
    require(item and item["replay_id"] == rid, "HOLD original replay unavailable")
    require(item["state"] in ("running", "completed", "pending"),
            f"HOLD original replay state {item['state']}")
    print("Pre-OPEN", rid, item["state"], p["state"], p["read_gate"])
    completed = item["state"] == "completed"
    if completed:
        check(item["result_generation"] and item["result_generation"] != original["generation"],
              "invalid completed replay generation")
        require(p["state"] == "ready" and p["read_gate"]["state"] == "open",
                "INCOMPLETE completed replay without observable admission")
        check(item["result_generation"] == p["generation"], "contradictory completed replay")
    else:
        check(p["read_gate"]["state"] == "blocked" and p["generation"] is None and
              p["state"] != "ready" and item["result_generation"] is None,
              "admission or result before replay completion")
    client = sp.Popen(["/data/client", DB, "recover"], stdin=sp.PIPE, stdout=sp.PIPE,
                      bufsize=0, **CLIENT)
    try:
        opened = line(client.stdout, end)
        check(opened in ("opened", "reconstruct"), "unexpected recovery OPEN")
        require(opened == "reconstruct" or completed, "INCOMPLETE admission ordering")
        current = projected(target, original["applied_event_count"], end, rid)
        check(current["generation"] != original["generation"] and current["id"] and
              current["applied_event_count"] == original["applied_event_count"] and
              current["history_revision"] == original["history_revision"], "restart checkpoint")
        if opened == "reconstruct":
            exchange(client, "ready", "opened", end)
        else:
            check(p["generation"] == current["generation"], "admitted generation changed")
        readiness(ROOT / "eventlog", "DATABASE", end, client, target, current["generation"], prior, location)
        check_layout(ROOT)
        check(not any((ROOT / ".uddl-wal-stages").iterdir()), "residual restart staging")
        exchange(client, "verify", "verified", end)
        check(client.wait(timeout=30) == 0, "recovery client exit")
        check((ROOT / "instance.identity.json").read_bytes() == identity and
              signed_history(target) == history, "restart changed identity or signed history")
        print("Recovered", rid, current["generation"], "three typed rows and unchanged signed originals")
        return current
    finally:
        client.stdin.close()
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=30)


def restart(command, launch, target, receipt, verify, effects, continuity, original_socket):
    try:
        endpoint = socket_id(launch)
        print("Post-exit endpoint", endpoint)
        require(endpoint is None, "HOLD endpoint retained; no remediation or restart")
        check_layout(ROOT, live=False)
        cut = effects[4]
        if cut:
            inspect_publication(cut)
        else:
            require(not any((ROOT / ".uddl-wal-stages").iterdir()), "HOLD unexpected stage")
        require(run_json(verify) == receipt, "HOLD installation changed")
        service = Path(launch["service_eventlog"])
        old_service = previous_logs(service)
        old_database = previous_logs(ROOT / "eventlog")
        prior_ids = old_service[1] | old_database[1]
        old_service = old_service[0], prior_ids
        old_database = old_database[0], prior_ids
        require(not {"UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL"}.intersection(launch["env"])
                and socket_id(launch) is None, "HOLD unsafe launch")
    except (OSError, ValueError, sp.SubprocessError, RuntimeError) as exc:
        require(False, f"HOLD restart prerequisites {type(exc).__name__}")
    continuity()
    require(os.fstat(original_socket).st_nlink == 0, "HOLD original endpoint still linked")
    print("Single unarmed restart", launch["launch_sha256"])
    with tempfile.TemporaryFile() as output:
        end = time.monotonic() + 300
        host = sp.Popen(command, env=launch["env"], stdout=output, stdin=sp.DEVNULL)
        try:
            readiness(service, "HOST", end, host, prior=old_service)
            continuity()
            ledger_pid(host, launch)
            endpoint = socket_id(launch)
            require(endpoint is not None and endpoint != (os.fstat(original_socket).st_dev,
                                                         os.fstat(original_socket).st_ino),
                    "HOLD missing fresh restart socket")
            current = read_recovered(target, effects, old_database, time.monotonic() + 300)
            startup_receipt(output, receipt)
            require(socket_id(launch) == endpoint and host.poll() is None, "HOLD restarted host changed")
        finally:
            if host.poll() is None:
                host.terminate()
            host.wait(timeout=45)
            output.seek(0)
            rows = output.readlines()
            receipt_row = json.loads(rows[-1]) if rows else {}
            stopped = (host.returncode == 0 and receipt_row.get("ok") is True and
                       receipt_row.get("operation") == "service.stopped" and
                       receipt_row.get("registry_id") == launch["registry_id"])
            print("Restart shutdown", host.returncode, bool(stopped))
            check(stopped and socket_id(launch) is None, "restart shutdown")
    if cut:
        settled(service, target, effects[2], cut, current)
    check_layout(ROOT, live=False)
    check(not any((ROOT / ".uddl-wal-stages").iterdir()), "residual stopped staging")
    continuity()
    require(run_json(verify) == receipt, "HOLD final launch mapping changed")
    print("Unattended recovery verified in fixture. External disposal confirmation pending")


def require_absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        require(path not in set(path.parent.iterdir()), "HOLD ambiguous absence")
        return
    require(False, f"HOLD retained {path.name}")


def image_paths():
    return (DB, ROOT / (DB.name + "-wal"), ROOT / (DB.name + "-shm"))


def absent_set():
    require_absent(DB)
    for suffix in ("-wal", "-shm", "-journal"):
        for directory in (ROOT, DB.parent):
            require_absent(directory / (DB.name + suffix))


def exclusive_fixture():
    # Only the scenario, timeout and init may remain in this disposable PID namespace.
    require(Path("/.dockerenv").is_file() and os.getpid() != 1, "HOLD wrong fixture")
    chain = {1}
    pid = os.getpid()
    while pid != 1:
        require(pid > 1 and pid not in chain and len(chain) < 8, "HOLD unexpected ancestry")
        chain.add(pid)
        pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
    require({int(name) for name in os.listdir("/proc") if name.isdecimal()} == chain,
            "HOLD other fixture processes")


def committed(records, kind, binding, instance, payload):
    # Structural corroboration of the service-authenticated cut, never a substitute for it.
    # Fresh target only: unsegmented stage/commit pairs, no temporary or pending tail.
    require(2 <= len(records) <= 32 and len(records) % 2 == 0 and
            sorted(records) == [f"{i:04d}.checkpoint" for i in range(len(records))],
            "HOLD incomplete independent chain")
    previous = bytes(32)
    for i, name in enumerate(sorted(records)):
        row = records[name]
        prefix = b"UDDLMCP1" + binding + bytes([kind]) + instance.bytes + struct.pack("<IBQ", i, i % 2, i // 2)
        require(len(row) == 166 and row[:70] == prefix and row[102:134] == previous,
                "HOLD wrong independent transition")
        if i % 2 == 0:
            reserved = row[70:102]
        else:
            require(row[70:102] == reserved, "HOLD changed reservation")
        previous = hashlib.sha256(row).digest()
    require(reserved == hashlib.sha256(payload).digest(), "HOLD witness disagrees with receipt")


def settlement(target, baseline, recovered=None):
    expected, old, _, rid, identity = baseline
    instance = UUID(target["instance_guid"])
    database, support = str(DB).encode(), str(ROOT).encode()
    # Both fixed fixture paths have single-byte BinaryWriter lengths.
    binding = hashlib.sha256(b"UDDL-DATABASE-BINDING-v1" + bytes([len(database)]) + database +
                             bytes([len(support)]) + support + instance.bytes +
                             bytes.fromhex(target["public_key_hex"] + target["ledger_id_hex"] +
                                           target["genesis_sha512"])).hexdigest()
    ledger = Path("/data/service/ledger")
    witness = Path("/data/checkpoints/local")
    require(not any((ROOT / ".uddl-wal-stages").iterdir()), "HOLD residual stage")
    require(len(expected) == 5 and old["applied_event_count"] == 4 and
            (ROOT / "instance.identity.json").read_bytes() == identity and
            signed_history(target, replica=True) == expected, "HOLD different signed baseline")
    evidence = {}

    def observe(path):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1 << 20 and
                path.resolve(strict=True) == path, "HOLD ambiguous progress file")
        raw = path.read_bytes()
        evidence[path] = info.st_dev, info.st_ino, hashlib.sha256(raw).digest()
        return raw

    require(not any(p.name.startswith(".uddl-") and p.name.endswith(".tmp")
                    for p in ledger.iterdir()), "HOLD outstanding temporary")
    owner = observe(witness / "identity")
    require(len(owner) == 72 and owner[:40] == b"UDDLMCI1" + hashlib.sha256(identity).digest(),
            "HOLD checkpoint owner")
    observe(ROOT / "signing-key.v1.json")
    observe(ROOT / "instance.identity.json")
    receipts = []
    for name, kind in (("projection-install", 11), ("projection-replay", 10)):
        path = ledger / (name + ".v1.json")
        require_absent(path.with_suffix(".next"))
        raw = observe(path)
        records = {p.name: observe(p) for p in (witness / name / instance.hex).iterdir()}
        committed(records, kind, owner[8:40], instance, raw)
        item = json.loads(raw)
        require(item["target"] == binding, "HOLD wrong receipt target")
        receipts.append(item)
    install, replay = receipts
    cuts = [(rid, old)]
    if recovered:
        cuts.append(recovered)
    require(replay["format"] == "UDDL-PROJECTION-REPLAY" and replay["previous"] is None and
            len(replay["entries"]) == len(cuts), "HOLD unexpected replay chain")
    for entry, (request, cp) in zip(replay["entries"], cuts):
        require(entry["id"] == request and entry["automatic"] is True and
                entry["reason"] == "missing_database" and entry["state"] == "complete" and
                entry["failure_code"] is None and entry["generation"] == cp["generation"] and
                entry["evaluated_events"] == cp["applied_event_count"] == 4,
                "HOLD unresolved replay")
    require(install["format"] == "UDDL-PROJECTION-INSTALL" and install["version"] == 6 and
            install["replay_id"] == request and install["generation"] == cp["generation"] and
            install["checkpoint"] == cp["id"] and
            all(re.fullmatch("[0-9a-f]{128}", install[key]) for key in
                ("map_sha512", "progress_sha512", "image_sha512")), "HOLD wrong installed cut")
    return install["image_sha512"], evidence


def closed_group(pins, image):
    main, wal, shm = image_paths()
    for path in (main, ROOT, main.parent):
        require(os.path.samestat(os.fstat(pins[path]), path.lstat()), "HOLD changed fixture path")
    require_absent(ROOT / (main.name + "-journal"))
    names = set(ROOT.iterdir())
    require(not any(p.name.startswith(main.name + "-") and p not in (wal, shm) for p in names),
            "HOLD unknown companion")
    require((wal in names) == (shm in names), "HOLD partial WAL set")
    members = (main, wal, shm) if wal in names else (main,)
    if wal in names:
        require(wal.lstat().st_size == 0 and 0 < shm.lstat().st_size <= 1 << 20,
                f"HOLD WAL size {wal.lstat().st_size} or SHM size {shm.lstat().st_size} uncertain")
    group = {}
    for path in members:
        info = path.lstat()
        require(os.path.samestat(os.fstat(pins[path]), info) and stat.S_ISREG(info.st_mode) and
                info.st_nlink == 1 and info.st_dev == ROOT.stat().st_dev and
                info.st_size <= 64 << 20, "HOLD changed recovery member")
        digest = hashlib.sha512(path.read_bytes()).hexdigest()
        group[path] = (info.st_dev, info.st_ino, info.st_size, digest)
    require(group[main][2] >= 100 and group[main][3] == image, "HOLD image differs from committed receipt")
    return group


def preserve_group(target, baseline, pins):
    # Only a fresh replay installation, never an incremental WAL transaction.
    exclusive_fixture()
    check_layout(ROOT, live=False)
    require(DB == Path("/data/db/Sample.DLDB") and DB.resolve(strict=True) == DB and
            ROOT.resolve(strict=True) == ROOT and target["database_path"] == str(DB) and
            target["instance_root"] == str(ROOT), "HOLD wrong fixture")
    prior = settlement(target, baseline)
    group = closed_group(pins, prior[0])
    vault = Path(tempfile.mkdtemp(prefix="prior-", dir="/data"))
    pending, sealed = vault / "pending", vault / "sealed"
    require(vault.stat().st_dev == DB.stat().st_dev, "HOLD different storage")
    require_absent(sealed)
    pending.mkdir()
    (pending / ROOT.name).mkdir()
    manifest = {str(p.relative_to(DB.parent)): facts for p, facts in group.items()}
    print("SETTLED", baseline[3], baseline[1], manifest, flush=True)

    def verify(source, path):
        info = path.lstat()
        require(os.path.samestat(os.fstat(pins[source]), info) and info.st_nlink == 1 and
                (info.st_dev, info.st_ino, info.st_size, hashlib.sha512(path.read_bytes()).hexdigest())
                == group[source], "HOLD changed recovery set")

    def verify_group(directory):
        require({str(p.relative_to(directory)) for p in directory.rglob("*")} ==
                set(manifest) | {ROOT.name}, "HOLD recovery inventory")
        for source in group:
            verify(source, directory / source.relative_to(DB.parent))

    # Two parents: individual moves are not atomic as a set. No restart after a
    # partial move. Only publish the complete reverified directory in one rename.
    for source in group:
        require_absent(pending / source.relative_to(DB.parent))
    require(settlement(target, baseline) == prior and closed_group(pins, prior[0]) == group,
            "HOLD changed settlement")
    exclusive_fixture()
    for source in group:
        dest = pending / source.relative_to(DB.parent)
        verify(source, source)
        require_absent(dest)
        source.rename(dest)
        require_absent(source)
        verify(source, dest)
    absent_set()
    verify_group(pending)
    require(settlement(target, baseline) == prior, "HOLD changed prior evidence")
    require_absent(sealed)
    pending.rename(sealed)
    verify_group(sealed)
    absent_set()
    print("PRESERVED closed set", sorted(manifest), flush=True)

    def continuity():
        verify_group(sealed)
        for path in prior[1]:
            # After recovery, the two current JSON heads advance legitimately.
            if path.parent == Path("/data/service/ledger"):
                continue
            info = path.lstat()
            require((info.st_dev, info.st_ino, hashlib.sha256(path.read_bytes()).digest()) ==
                    prior[1][path], "HOLD changed identity or key")
    return continuity


def closed_checkpoint(files, target, rid, cp):
    matches = []
    for data in files.values():
        for line in data.splitlines():
            row = json.loads(line)
            if row["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and (
                    row["replay_id"] == rid or row["details"]["checkpoint_id"] == cp["id"]):
                matches.append(row)
    require(len(matches) == 1, "HOLD missing or ambiguous checkpoint settlement")
    row = matches[0]
    require(row["component"] == "LEDGER_SERVICE" and row["sink"] == "SERVICE" and
            row["evidence_origin"] == "OBSERVED" and row["database_id"] == target["instance_guid"] and
            row["replay_id"] == rid and row["generation_id"] == cp["generation"] and
            row["details"]["checkpoint_id"] == cp["id"] and
            row["details"]["history_revision"] == cp["history_revision"] and
            row["details"]["applied_event_count"] == "4", "HOLD inconsistent checkpoint event")
    print("CHECKPOINT", rid, row["writer_id"], row["record_id"], row["details"])


def whole_image(command, launch, target, receipt, verify, history):
    service = Path(launch["service_eventlog"])
    with ExitStack() as stack:
        continuity = fixture_binding(stack, launch)
        baseline = prior = None
        original, rebuilt = {}, {}
        for again in (False, True):
            continuity()
            require(socket_id(launch) is None and run_json(verify) == receipt, "HOLD launch binding")
            if again:
                prior = previous_logs(service)
                verify_saved = preserve_group(target, baseline, original)
                continuity()
                require(socket_id(launch) is None and run_json(verify) == receipt, "HOLD changed launch")
            with tempfile.TemporaryFile() as output:
                host = sp.Popen(command, env=launch["env"], stdout=output, stdin=sp.DEVNULL)
                try:
                    readiness(service, "HOST", time.monotonic() + 300, host, prior=prior)
                    continuity()
                    require(socket_id(launch) is not None, "HOLD no ordinary listener")
                    if again:
                        verify_saved()
                        recovered = history_test(target, history, restore=baseline, custody=(stack, rebuilt))
                    else:
                        baseline = exercise(target, None, "whole-image", history=history, custody=(stack, original))
                    check(host.poll() is None, "premature host exit")
                finally:
                    if host.poll() is None:
                        host.terminate()
                    host.wait(timeout=45)
                    output.seek(0)
                    started, stopped = map(json.loads, output.readlines())
                    check(host.returncode == 0 and started["ok"] and not started["degraded"] and
                          started["operation"] == "service.host_created" and
                          started["configured_contexts"] == started["contexts"] == 1 and
                          stopped["ok"] and stopped["operation"] == "service.stopped" and
                          started["registry_id"] == stopped["registry_id"] == launch["registry_id"] and
                          socket_id(launch) is None, "ordinary host lifecycle")
                    print("CLEAN shutdown", "reconstructed" if again else "original")
            continuity()
            check_layout(ROOT, live=False)
            exclusive_fixture()
            for directory in (service, ROOT / "eventlog"):
                files, writers = previous_logs(directory)
                if directory == service:
                    rid, cp = recovered if again else (baseline[3], baseline[1])
                    closed_checkpoint(files, target, rid, cp)
                for writer in writers:
                    health = json.loads((directory / "health" / f"{writer}.json").read_bytes())
                    require(health["writer_id"] == writer and health["state"] in ("HEALTHY", "CLOSED") and
                            health["pending_count"] == "0" and health["error_code"] is None and
                            health["captured_through"] == health["readable_through"],
                            "HOLD unsettled logging")
        verify_saved()
        restored = settlement(target, baseline, recovered)
        closed_group(rebuilt, restored[0])
        check(not os.path.samestat(os.fstat(original[DB]), DB.lstat()), "old image reused")
        check(run_json(verify) == receipt and signed_history(target, replica=True) == baseline[0] and
              (ROOT / "instance.identity.json").read_bytes() == baseline[4] and
              not any((ROOT / ".uddl-wal-stages").iterdir()), "changed binding or residual stage")
    print("PASS whole-image")


def main(mode):
    point = {"replay-before": "BEFORE", "replay-after": "AFTER"}.get(mode)
    interrupted = point is not None or mode == "replay-interrupted"
    check(interrupted or mode in ("startup", "publication", "replay", "history", "whole-image"), "unknown scenario")
    if interrupted:
        require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                "HOLD no descriptor-based child control")
    replay = interrupted or mode == "replay"
    history = [] if mode in ("history", "whole-image") else None
    command, launch, target, receipt, verify = provision(replay, history, initial_only=mode == "whole-image")
    check(not any((ROOT / "eventlog").glob("*.jsonl")) and
          not any(Path(launch["service_eventlog"]).glob("*.jsonl")), "expected empty log routes")
    if mode == "whole-image":
        return whole_image(command, launch, target, receipt, verify, history)
    with ExitStack() as stack, tempfile.TemporaryFile() as output:
        if interrupted:
            continuity = fixture_binding(stack, launch)
        env = dict(launch["env"])
        parent, child = socket.socketpair()
        with parent, child:
            if replay:
                config = Path("/data/uddl.test.config.json")
                config.write_text(json.dumps(dict(version=1, enabled_hooks=["REPLAY_HOLD"])))
                config.chmod(0o644)
                env.update(UDDL_TEST_CONFIG=str(config), UDDL_TEST_CONTROL=str(child.fileno()))
            print("STARTUP HOST", mode)
            end = time.monotonic() + 300
            host = sp.Popen(command, env=env, stdout=output, stdin=sp.DEVNULL,
                            pass_fds=(child.fileno(),) if replay else ())
            child.close()
            try:
                readiness(Path(launch["service_eventlog"]), "HOST", end, host)
                check(Path(launch["socket_path"]).is_socket(), "missing HOST socket")
                print("HOST ready")
                if interrupted:
                    endpoint = socket_id(launch)
                    require(endpoint is not None, "HOLD missing original socket")
                    print("Original endpoint", endpoint)
                    original_socket = pin(stack, launch["socket_path"])
                    require(os.path.samestat(os.fstat(original_socket), Path(launch["socket_path"]).lstat()),
                            "HOLD endpoint changed while pinning")
                    pid = ledger_pid(host, launch)
                    descriptor = os.pidfd_open(pid)
                    stack.callback(os.close, descriptor)
                    require(ledger_pid(host, launch) == pid, "HOLD child changed while pinning")
                    print("Pinned Ledger child", pid, "launcher", host.pid)
                    effects = exercise(target, parent, "replay-interrupted",
                                       (host, launch, endpoint, continuity, (pid, descriptor), output, receipt), point)
                else:
                    effects = exercise(target, parent, mode, history=history)
                    check(host.poll() is None, "premature host exit")
            finally:
                parent.close()
                if host.poll() is None:
                    host.terminate()
                host.wait(timeout=45)
            if interrupted:
                restart(command, launch, target, receipt, verify, effects, continuity, original_socket)
                return
            output.seek(0)
            check(host.returncode == 0 and json.loads(output.readlines()[-1])["operation"] == "service.stopped"
                  and not Path(launch["socket_path"]).exists(), "service shutdown")
    check_layout(ROOT, live=False)
    if mode == "publication":
        # ACK_SENT can be appended after the fork returns. Inspect both drained
        # writers, never compare clocks or assume delivery from a send alone.
        verify_publication = visibility_receipts if os.environ.get("UDDL_TEST_VISIBILITY") == "1" else publication_test
        verify_publication(target, Path(launch["service_eventlog"]), effects)
    if mode == "history":
        check(signed_history(target, replica=True) == effects, "signed history after host shutdown")
    if mode == "replay":
        replay_admissions(target, *effects)
    print("PASS", mode)


if __name__ == "__main__":
    main(sys.argv[1])
