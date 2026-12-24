"""Read-only publication and recovery evidence for one fresh Windows replay."""
from dataclasses import dataclass
import hashlib
import json
import os
import re
from uuid import UUID

from owner_preflight import inspect, need
from runner import target_digest


def canonical(value):
    return UUID(value).int != 0 and str(UUID(value)) == value


def digest512(value):
    return re.fullmatch("[0-9a-f]{128}", value) is not None


@dataclass(frozen=True)
class Cut:
    point: str
    replay: str
    generation: str
    checkpoint: str
    record: str
    writer: str
    leaf: str
    old: str
    new: str
    run: str


def parse_notice(line, point, run, replay, previous):
    need(line.isascii() and line.isprintable() and len(line) < 640, "notice framing")
    fields = line.split(" ")
    need(len(fields) == 10 and all(fields), "notice shape")
    cut = Cut(*fields)
    need(point in ("BEFORE", "AFTER") and (cut.point, cut.run, cut.replay) == (point, run, replay)
         and run != replay and all(canonical(v) for v in (run, replay, cut.generation,
                                                         cut.checkpoint, cut.record, cut.writer)),
         "notice binding")
    need(cut.generation != previous["generation"] and cut.checkpoint != previous["id"]
         and re.fullmatch(r"\.uddl-projection-[0-9a-f]{32}\.stage", cut.leaf)
         and UUID(hex=cut.leaf[17:49]).int and digest512(cut.old) and digest512(cut.new)
         and cut.old != cut.new, "notice content")
    return cut


def unique(fields):
    result = dict(fields)
    need(len(result) == len(fields), "duplicate evidence member")
    return result


def read(path, limit=4096):
    identity = inspect(path)
    with path.open("rb") as f:
        st = os.fstat(f.fileno())
        need(st.st_ino and (st.st_dev, st.st_ino) == identity and st.st_size <= limit, "file binding")
        data = f.read(limit + 1)
        need(len(data) == st.st_size and inspect(path) == identity, "file changed")
        return data


def document(path, limit=4096):
    return json.loads(read(path, limit), object_pairs_hook=unique)


def witness(fixture, instance, candidate, committed):
    # A fresh un-compacted fixture. Check reservation bytes and predecessor
    # links independently. Only Ledger can authenticate the private MAC.
    slots = fixture.checkpoint / "projection-install"
    inspect(slots, True)
    slot = slots / UUID(instance).hex
    need(set(slots.iterdir()) == {slot}, "ambiguous witness")
    inspect(slot, True)
    names = sorted(slot.iterdir())
    need(0 < len(names) <= 512, "unexpected witness chain")
    previous = bytes(32)
    binding = hashlib.sha256(read(fixture.root / "instance.identity.json")).digest()
    reservation = None
    for index, path in enumerate(names):
        need(path.name == f"{index:04}.checkpoint", "witness sequence")
        value = read(path, 166)
        need(len(value) == 166 and value[:8] == b"UDDLMCP1" and value[8:40] == binding
             and value[40] == 11 and value[41:57] == UUID(instance).bytes
             and int.from_bytes(value[57:61], "little") == index and value[61] == index % 2
             and int.from_bytes(value[62:70], "little") == index // 2
             and value[102:134] == previous, "witness binding")
        if index % 2:
            need(value[70:102] == reservation, "commit does not match reservation")
        else:
            reservation = value[70:102]
        previous = hashlib.sha256(value).digest()
    need((len(names) % 2 == 0) == committed and reservation == hashlib.sha256(candidate).digest(),
         "wrong installation witness")
    return len(names), previous


def pending_ticket(log, target, cut, receipt):
    state = document(log / "custody.v3" / cut.writer / "state.v3.json", 8 * 1024 * 1024)
    need(state["Writer"] == cut.writer, "checkpoint writer")
    ticket = state["Prepared"][cut.record]
    corr = ticket["Correlation"]
    need(ticket["Record"] == cut.record and ticket["Event"] == "PROJECTION_CHECKPOINT_COMMITTED"
         and corr["DatabaseId"] == target["instance_guid"] and corr["ReplayId"] == cut.replay
         and corr["GenerationId"] == cut.generation and ticket["Recovery"] == dict(
             Version=3, TargetDigest=target_digest(target), InstallReplay=cut.replay,
             Generation=cut.generation, Checkpoint=cut.checkpoint, ImageHash=cut.new,
             MapHash=receipt["map_sha512"], ProgressHash=receipt["progress_sha512"]),
         "checkpoint obligation")


def image(path, expected):
    identity = inspect(path)
    data = read(path, 64 * 1024 * 1024)
    need(len(data) >= 100 and hashlib.sha512(data).hexdigest() == expected and
         inspect(path) == identity, "image bytes")
    return identity


def predecessor_evidence(fixture, target, position):
    raw = read(fixture.service / "projection-install.v1.json")
    previous = json.loads(raw, object_pairs_hook=unique)
    need(previous["format"] == "UDDL-PROJECTION-INSTALL" and previous["version"] in (4, 5)
         and previous["target"] == target_digest(target) and previous["checkpoint"] == position["id"]
         and previous["generation"] == position["generation"] and digest512(previous["image_sha512"]),
         "predecessor binding")
    return raw, witness(fixture, target["instance_guid"], raw, True)


def paused(fixture, target, predecessor, cut):
    main_identity, (old_raw, (old_count, previous_link)) = predecessor
    need(read(fixture.service / "projection-install.v1.json") == old_raw and
         json.loads(old_raw)["image_sha512"] == cut.old, "predecessor receipt")
    root = fixture.root
    main = root.with_suffix(".DLDB")
    stages = root / ".uddl-wal-stages"
    inspect(root, True)
    inspect(stages, True)
    before = cut.point == "BEFORE"
    need(set(root.parent.iterdir()) == {main, root}, "unexpected sibling")
    names = {item.name.casefold() for item in root.iterdir()}
    need(not any((main.name + ext).casefold() in names for ext in ("-wal", "-shm", "-journal")),
         "live companions after retirement")
    staged = stages / cut.leaf
    need(set(stages.iterdir()) == ({staged} if before else set()), "stage set")
    current = image(main, cut.old if before else cut.new)
    need((current == main_identity) == before, "image identity")
    candidate = image(staged, cut.new) if before else current
    need(candidate[0] == main_identity[0] and candidate != main_identity, "candidate identity")
    raw = read(fixture.service / "projection-install.v1.next")
    receipt = json.loads(raw, object_pairs_hook=unique)
    need(receipt == dict(format="UDDL-PROJECTION-INSTALL", version=5, target=target_digest(target),
                         replay_id=cut.replay, generation=cut.generation, checkpoint=cut.checkpoint,
                         stage_leaf=cut.leaf, image_sha512=cut.new, map_sha512=receipt["map_sha512"],
                         progress_sha512=receipt["progress_sha512"])
         and digest512(receipt["map_sha512"]) and digest512(receipt["progress_sha512"]),
         "wrong reserved installation")
    pending_ticket(fixture.registry.parent / "eventlog", target, cut, receipt)
    chain = witness(fixture, target["instance_guid"], raw, False)
    slot = fixture.checkpoint / "projection-install" / UUID(target["instance_guid"]).hex
    need(chain[0] == old_count + 1 and read(slot / f"{old_count:04}.checkpoint", 166)[102:134] == previous_link,
         "predecessor witness changed")
    return candidate, raw, chain


def settled(fixture, target, cut, evidence, progress):
    candidate, raw, (count, prior_link) = evidence
    need(inspect(fixture.root.with_suffix(".DLDB")) == candidate and
         read(fixture.service / "projection-install.v1.json") == raw and
         "projection-install.v1.next" not in {p.name.casefold() for p in fixture.service.iterdir()},
         "original candidate not committed")
    identity = target["instance_guid"]
    total, _ = witness(fixture, identity, raw, True)
    slot = fixture.checkpoint / "projection-install" / UUID(identity).hex
    need(total == count + 1 and read(slot / f"{count:04}.checkpoint", 166)[102:134] == prior_link,
         "expected exactly one original confirmation")
    # Compare append order across process incarnations, never sequence numbers
    # belonging to different writers. This fresh trial admits no retention.
    log = fixture.registry.parent / "eventlog"
    inspect(log, True)
    rows = []
    for entry in sorted(log.glob("*.jsonl")):
        lines = read(entry, 64 * 1024 * 1024)
        need(not lines or lines.endswith(b"\n"), "partial log")
        rows.extend(json.loads(line, object_pairs_hook=unique) for line in lines.splitlines())
    matches = [r for r in rows if r["record_id"] == cut.record or
               (r["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and
                (r["replay_id"] == cut.replay or r["details"]["checkpoint_id"] == cut.checkpoint))]
    need(len(matches) == 1, "ambiguous settlement")
    row = matches[0]
    need(row["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and row["evidence_origin"] == "RECOVERED"
         and row["component"] == "LEDGER_SERVICE" and row["sink"] == "SERVICE"
         and row["database_id"] == identity and row["replay_id"] == cut.replay
         and row["writer_id"] == cut.writer and row["record_id"] == cut.record
         and row["generation_id"] == progress["generation"] == cut.generation
         and row["details"]["checkpoint_id"] == progress["id"] == cut.checkpoint
         and row["details"]["history_revision"] == progress["history_revision"]
         and int(row["details"]["applied_event_count"]) == progress["applied_event_count"],
         "original checkpoint not settled")
    completed = [r for r in rows if r["event"] == "REPLAY_COMPLETED" and r["replay_id"] == cut.replay]
    need(len(completed) == 1 and rows.index(row) < rows.index(completed[0]) and
         completed[0]["generation_id"] == cut.generation and completed[0]["database_id"] == identity
         and completed[0]["details"]["checkpoint_id"] == cut.checkpoint and
         completed[0]["evidence_origin"] == "OBSERVED", "checkpoint must precede completion")
