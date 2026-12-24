"""Negative registered OPEN probes on one preserved, disposable Linux fixture."""
import hashlib
import json
import os
import stat
import subprocess as sp
import sys
import time
from pathlib import Path
from uuid import UUID


def specimen(case, raw, target):
    if case == "identity":
        # Change only the instance field in a copy of the embedded private map.
        prefix = b"UDDLMAP1" + UUID(target["instance_guid"]).bytes + bytes.fromhex(
            target["public_key_hex"] + target["ledger_id_hex"] + target["genesis_sha512"])
        if raw.count(prefix) != 1:
            raise ValueError("ambiguous original identity map")
        pos = raw.index(prefix) + 8
        return raw[:pos] + bytes([raw[pos] ^ 1]) + raw[pos+1:], "PROJECTION_STAGE_INVALID"
    if case not in ("unpaired", "storage"):
        raise ValueError("unknown refusal case")
    return raw, "PROJECTION_RECOVERY_REQUIRED"


def added(s, directory, previous):
    files, writers = previous
    paths = set(directory.glob("*.jsonl"))
    s.require(files.keys() <= paths, "HOLD rotated evidence")
    for path in paths:
        prefix = files.get(path, b"")
        data = path.read_bytes()
        s.require(data.startswith(prefix), "HOLD changed prior log")
        for line in data[len(prefix):].split(b"\n")[:-1]:
            row = json.loads(line)
            s.require(row["writer_id"] not in writers, "HOLD new record under prior writer")
            yield row


def prepare(s, stack, target, baseline, case):
    s.exclusive_fixture()
    settled = s.settlement(target, baseline)
    raw = s.DB.read_bytes()
    s.require(hashlib.sha512(raw).hexdigest() == settled[0], "HOLD wrong source")
    image, code = specimen(case, raw, target)
    fork = s.ROOT / "eventlog"
    previous = s.previous_logs(fork)

    def place():
        s.absent_set()
        main, wal, shm = s.image_paths()
        # Exclusive creation by the ordinary fixture owner, inherited defaults.
        sp.run([sys.executable, "-I", os.path.abspath(__file__), case], input=image,
               check=True, timeout=30, **s.APP)
        expected = {main: image}
        if case != "identity":
            expected[wal] = b"unresolved"
        if case == "storage":
            expected[shm] = None
        pins = {p: s.pin(stack, p) for p in expected}
        fd, (parent, support, stage) = stack.enter_context(
            s.watch_directories(main.parent, s.ROOT, s.ROOT / ".uddl-wal-stages"))

        def verify():
            for path, data in expected.items():
                info = path.lstat()
                s.require(info.st_uid == s.UID and os.path.samestat(info, os.fstat(pins[path])) and
                          (stat.S_ISDIR(info.st_mode) and not any(path.iterdir()) if data is None else
                           stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.read_bytes() == data),
                          "HOLD changed unsafe specimen")
            for path in {wal, shm} - expected.keys():
                s.require_absent(path)
            s.require_absent(s.ROOT / (main.name + "-journal"))
            for wd, _, _, name in s.replay_events(fd, (support,)):
                s.require(wd == support and not name.startswith(main.name), "HOLD transient image change")
            s.require(s.settlement(target, baseline) == settled, "HOLD changed original evidence")
        verify()
        return verify

    def probe(host, service, prior):
        end = time.monotonic() + 180

        # The ordinary HOST readiness check already passed. Pin its exact
        # new observation before starting the client, independently of refusal.
        def host_ready(rows):
            ready = [r for r in rows if r["event"] == "COMPONENT_READY" and
                     r["details"]["ready_scope"] == "HOST"]
            s.require(len(ready) == 1 and ready[0]["component"] == "LEDGER_SERVICE" and
                      ready[0]["sink"] == "SERVICE" and ready[0]["evidence_origin"] == "OBSERVED" and
                      ready[0]["writer_id"] and ready[0]["record_id"], "HOLD ambiguous HOST writer")
            return ready[0]

        ready = host_ready(added(s, service, prior))
        writer = ready["writer_id"]
        seen = {}

        def scan(rows):
            records = {}
            matched = False
            for row in rows:
                if row["event"] != "ELIGIBILITY_SCAN_STATE" or row["details"]["state"] != "BLOCKED":
                    continue
                record = row["record_id"]
                s.require(record and record not in records, "HOLD duplicate refusal")
                if record not in seen:
                    print("BLOCKED", case, row["writer_id"], record, row["location_id"],
                          row["details"], flush=True)
                s.require(row["writer_id"] == writer and int(row["sequence"]) > int(ready["sequence"]) and
                          row["component"] == "LEDGER_SERVICE" and row["sink"] == "SERVICE" and
                          row["evidence_origin"] == "OBSERVED" and row["database_id"] == target["instance_guid"] and
                          row["location_id"] == baseline[2], "HOLD unrelated refusal")
                cause = row["details"]["error"]["code"]
                s.require(cause in ("REPLAY_IN_PROGRESS", code), "HOLD unexpected refusal cause")
                records[record] = row
                matched |= cause == code
            s.require(all(records.get(k) == v for k, v in seen.items()), "HOLD lost or changed refusal")
            seen.update(records)
            return matched

        def verify_refusals():
            # Called after both OPENs, clean service stop and writer health checks.
            rows = sorted(added(s, service, prior), key=lambda r: int(r["sequence"]))
            s.require(host_ready(rows) == ready and
                      all(r["writer_id"] == writer and r["sequence"] == str(i)
                          for i, r in enumerate(rows, 1)) and
                      rows[0]["event"] == "COMPONENT_STARTED" and rows[-1]["event"] == "COMPONENT_STOPPED" and
                      rows[-1]["details"]["reason"] == "CLEAN_SHUTDOWN", "HOLD incomplete HOST stream")
            health = json.loads((service / "health" / (writer + ".json")).read_bytes())
            s.require(health["writer_id"] == writer and health["state"] == "CLOSED" and
                      health["captured_through"] == health["readable_through"] == str(len(rows)),
                      "HOLD incomplete HOST drain")
            s.require(scan(rows), "HOLD missing terminal refusal evidence")
            print("DRAINED", case, writer, ready["record_id"], len(seen), code)

        def blocked():
            p, original = s.status(target, end, baseline[3])
            s.require(p["read_gate"]["state"] == "blocked" and p["generation"] is None and
                      p["applied_checkpoint"] is None and original["state"] == "completed" and
                      original["result_generation"] == baseline[1]["generation"], "HOLD false readiness")
        blocked()
        client = sp.Popen(["/data/client", s.DB, "unsafe"], stdin=sp.PIPE, stdout=sp.PIPE,
                          bufsize=0, **s.CLIENT)
        try:
            s.check(s.line(client.stdout, end) == "refused", "initial native refusal")
            # Discovery can meet the opening reader's fence before inspecting
            # the image. Retain each observation once across repeated log reads.
            try:
                while True:
                    s.remaining(end)
                    s.check(host.poll() is None and client.poll() is None, "lost live observer")
                    matched = scan(added(s, service, prior))
                    left = s.remaining(end)
                    if matched:
                        break
                    time.sleep(min(0.1, left))
            except TimeoutError:
                s.require(False, f"HOLD no timely {code} for {case}")
            blocked()
            s.exchange(client, "retry", "refused", end)
            blocked()
            s.exchange(client, "close", "closed", end)
            s.check(client.wait(timeout=min(30, s.remaining(end))) == 0, "unsafe client exit")
        finally:
            client.stdin.close()
            if client.poll() is None:
                client.terminate()
                client.wait(timeout=30)
        rows = list(added(s, fork, previous))
        opens = [r for r in rows if r["event"] == "SQL_ADMISSION_DECIDED"]
        s.require(len(opens) == 2 and len({r["attempt_id"] for r in opens}) == 2 and
                  not any(r["event"] == "COMPONENT_READY" for r in rows), "HOLD unexpected admission")
        for r in opens:
            d = r["details"]
            s.require(r["component"] == "SQLITE_FORK" and r["sink"] == "DATABASE" and
                      r["database_id"] == target["instance_guid"] and r["attempt_id"] and
                      r["evidence_origin"] == "OBSERVED" and r["generation_id"] is None and
                      d["operation"] == "OPEN" and d["disposition"] == "REFUSE_OTHER" and
                      d["native_primary"] == d["native_extended"] == 14, "HOLD native refusal evidence")
            print("REFUSED", case, r["writer_id"], r["record_id"], d)
        return verify_refusals
    return place, probe


if __name__ == "__main__":
    # Invoked only by place(), as the service-side fixture account.
    case, = sys.argv[1:]
    if not Path("/.dockerenv").is_file() or os.getuid() == 0 or case not in ("identity", "unpaired", "storage"):
        raise SystemExit(2)
    raw = sys.stdin.buffer.read((64 << 20) + 1)
    if not 100 <= len(raw) <= 64 << 20:
        raise SystemExit(2)
    with Path("/data/db/Sample.DLDB").open("xb") as stream:
        stream.write(raw)
    if case != "identity":
        with Path("/data/db/Sample/Sample.DLDB-wal").open("xb") as stream:
            stream.write(b"unresolved")
    if case == "storage":
        Path("/data/db/Sample/Sample.DLDB-shm").mkdir()
