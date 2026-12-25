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
        need(st.st_ino and (st.st_dev, st.st_ino) == identity, "file binding")
        need(st.st_size <= limit, "file size")
        data = f.read(limit + 1)
        need(len(data) == st.st_size, "file length changed")
        need(inspect(path) == identity, "file changed")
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
    need(canonical(corr["LocationId"]) and
         [key for key, value in state["Prepared"].items() if value.get("Recovery") is not None] == [cut.record],
         "ambiguous recovery debt")
    need(ticket["Record"] == cut.record and ticket["Event"] == "PROJECTION_CHECKPOINT_COMMITTED"
         and corr["DatabaseId"] == target["instance_guid"] and corr["ReplayId"] == cut.replay
         and corr["GenerationId"] == cut.generation and ticket["Recovery"] == dict(
             Version=3, TargetDigest=target_digest(target), InstallReplay=cut.replay,
             Generation=cut.generation, Checkpoint=cut.checkpoint, ImageHash=cut.new,
             MapHash=receipt["map_sha512"], ProgressHash=receipt["progress_sha512"]),
         "checkpoint obligation")
    return corr["LocationId"]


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
    location = pending_ticket(fixture.registry.parent / "eventlog", target, cut, receipt)
    chain = witness(fixture, target["instance_guid"], raw, False)
    slot = fixture.checkpoint / "projection-install" / UUID(target["instance_guid"]).hex
    need(chain[0] == old_count + 1 and read(slot / f"{old_count:04}.checkpoint", 166)[102:134] == previous_link,
         "predecessor witness changed")
    return Reservation(candidate, raw, chain, location)


@dataclass(frozen=True)
class Reservation:
    candidate: tuple
    raw: bytes
    chain: tuple
    location: str


@dataclass(frozen=True)
class Restart:
    writer: str
    baseline: dict
    started: dict


def number(value):
    need(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,18}", value)
         and int(value) < 1 << 63, "counter")
    return int(value)


def observed(row, writer):
    need(row["writer_id"] == writer and row["component"] == "LEDGER_SERVICE"
         and row["sink"] == "SERVICE" and row["evidence_origin"] == "OBSERVED"
         and canonical(row["record_id"]), "restart attribution")
    sequence = number(row["sequence"])
    need(sequence > 0, "sequence")
    return sequence


def resumed_count(row):
    # The cumulative historical reconciliation report deliberately leaves
    # completeness unknown. A current-writer recovery report is not this proof.
    details = row["details"]
    need(details["completeness"] == "UNKNOWN" and details["unresolved_count"] is None,
         "ambiguous recovery report")
    return number(details["recovered_count"])


def restart_baseline(cut, writer, rows):
    # These are the rows already read during independent foreground host
    # verification. Initialize reconciles prior custody before COMPONENT_STARTED.
    need(canonical(writer) and writer != cut.writer, "restart writer")
    starts = [r for r in rows if r["event"] == "COMPONENT_STARTED"]
    need(len(starts) == 1, "restart start")
    start = observed(starts[0], writer)
    first = [r for r in rows if r["event"] == "EVENT_LOG_RESUMED" and observed(r, writer) < start]
    need(len(first) == 1, "initial recovery count")
    resumed_count(first[0])
    return Restart(writer, first[0], starts[0])


def committed_candidate(fixture, evidence):
    need(inspect(fixture.root.with_suffix(".DLDB")) == evidence.candidate and
         read(fixture.service / "projection-install.v1.json") == evidence.raw and
         "projection-install.v1.next" not in {p.name.casefold() for p in fixture.service.iterdir()},
         "original candidate not committed")


def confirmation(fixture, identity, evidence):
    count, prior_link = evidence.chain
    total, _ = witness(fixture, identity, evidence.raw, True)
    slot = fixture.checkpoint / "projection-install" / UUID(identity).hex
    need(total == count + 1 and read(slot / f"{count:04}.checkpoint", 166)[102:134] == prior_link,
         "expected exactly one original confirmation")


@dataclass(frozen=True)
class ServiceLog:
    directory: tuple
    segments: dict  # exact name -> (file identity, complete bytes)


def segment(entry, previous, second, closed):
    identity = inspect(entry)
    if previous is not None:
        need(identity == previous[0], "file changed")
    with entry.open("rb", buffering=0) as stream:
        st = os.fstat(stream.fileno())
        need(st.st_ino and (st.st_dev, st.st_ino) == identity, "file binding")
        limit = 64 * 1024 * 1024
        need(0 <= st.st_size <= limit, "file size")
        # The live writer may append while we read. Capture only the measured
        # bytes, without reading ahead into a subsequent record.
        data = stream.read(st.st_size)
        need(len(data) == st.st_size, "file length changed")
        if previous is not None:
            need(len(data) >= len(previous[1]), "shorter segment")
            need(data.startswith(previous[1]), "changed log prefix")
        if closed:
            need(os.fstat(stream.fileno()).st_size == len(data), "unstable segment")
        elif second:
            # Keep the first measured boundary complete even if a later LF
            # arrives. Include exactly one measured suffix on this same handle.
            # Further appends belong to the next collection after this cut.
            need(not data or data.endswith(b"\n"), "partial log")
            end = os.fstat(stream.fileno())
            need((end.st_dev, end.st_ino) == identity, "file binding")
            need(end.st_size >= len(data), "shorter segment")
            need(end.st_size <= limit, "file size")
            extra = end.st_size - len(data)
            if extra:
                suffix = stream.read(extra)
                need(len(suffix) == extra, "file length changed")
                data += suffix
        need(inspect(entry) == identity, "file changed")
    return identity, data


def invalid_constant(_):
    raise ValueError("non-JSON constant")


def service_rows(log, previous=None, *, second=False, closed=False):
    directory = inspect(log, True)
    if previous is not None:
        need(directory == previous.directory, "file changed")
    prior = previous.segments if previous is not None else {}
    segments = {}
    rows = []
    for entry in log.iterdir():
        if not entry.name.casefold().endswith(".jsonl"):
            continue
        need(entry.name not in segments, "ambiguous segment")
        item = segment(entry, prior.get(entry.name), second, closed)
        segments[entry.name] = item
        lines = item[1]
        need(not lines or lines.endswith(b"\n"), "partial log")
        for line in lines.split(b"\n")[:-1]:
            need(b"\r" not in line, "invalid log record")
            try:
                row = json.loads(line.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)
            except ValueError:
                need(False, "invalid log record")
            need(isinstance(row, dict), "invalid log record")
            rows.append(row)
    need(prior.keys() <= segments.keys(), "missing log segment")
    if second or closed:
        current = {p.name: inspect(p) for p in log.iterdir() if p.name.casefold().endswith(".jsonl")}
        need(current == {name: item[0] for name, item in segments.items()}, "segment inventory")
    need(inspect(log, True) == directory, "file changed")
    return rows, ServiceLog(directory, segments)


def original_checkpoint(rows, identity, cut, location, progress):
    matches = [r for r in rows if r["record_id"] == cut.record or
               (r["event"] == "PROJECTION_CHECKPOINT_COMMITTED" and
                (r["replay_id"] == cut.replay or r["details"]["checkpoint_id"] == cut.checkpoint))]
    need(len(matches) == 1, "multiple checkpoints" if matches else "missing checkpoint")
    row = matches[0]
    need(row["event"] == "PROJECTION_CHECKPOINT_COMMITTED", "checkpoint event")
    need(row["evidence_origin"] == "RECOVERED", "checkpoint origin")
    need(row["component"] == "LEDGER_SERVICE", "checkpoint component")
    need(row["sink"] == "SERVICE", "checkpoint sink")
    need(row["database_id"] == identity, "checkpoint database")
    need(row["replay_id"] == cut.replay, "checkpoint replay")
    need(row["writer_id"] == cut.writer, "checkpoint writer")
    need(row["record_id"] == cut.record, "checkpoint record")
    need(row["location_id"] == location, "checkpoint location")
    need(row["generation_id"] == progress["generation"] == cut.generation, "checkpoint generation")
    need(row["details"]["checkpoint_id"] == progress["id"] == cut.checkpoint, "checkpoint id")
    need(row["details"]["history_revision"] == progress["history_revision"], "checkpoint history")
    need(number(row["details"]["applied_event_count"]) == progress["applied_event_count"], "checkpoint count")
    # This single-use target has one recoverable obligation. Another recovered
    # fact would make the uncorrelated count increment ambiguous.
    need([r for r in rows if r["evidence_origin"] == "RECOVERED"] == [row], "competing recovery")


def completion(rows, identity, cut, location, writer):
    completed = [r for r in rows if r["event"] == "REPLAY_COMPLETED" and
                 (r["replay_id"] == cut.replay or r["details"]["checkpoint_id"] == cut.checkpoint)]
    need(len(completed) == 1, "multiple completions" if completed else "missing completion")
    need(completed[0]["replay_id"] == cut.replay, "completion replay")
    need(completed[0]["generation_id"] == cut.generation, "completion generation")
    need(completed[0]["database_id"] == identity, "completion database")
    need(completed[0]["location_id"] == location, "completion location")
    need(completed[0]["details"]["checkpoint_id"] == cut.checkpoint, "completion checkpoint")
    return observed(completed[0], writer)


def settlement_order(rows, identity, cut, location, restart, completed):
    # Allocation order of segments is not event order. Read only this host's
    # sequence. MarkReadable on the historical ticket precedes the increment.
    writer = restart.writer
    current = [r for r in rows if r["writer_id"] == writer]
    seq = [observed(r, writer) for r in current]
    need(sorted(seq) == list(range(1, len(current) + 1)) and
         len({r["record_id"] for r in current}) == len(current), "ambiguous restart sequence")
    need([r for r in current if r["event"] == "COMPONENT_STARTED"] == [restart.started], "changed restart")
    reports = sorted((r for r in current if r["event"] == "EVENT_LOG_RESUMED"),
                     key=lambda r: number(r["sequence"]))
    need(len(reports) == 2 and reports[0] == restart.baseline and
         resumed_count(reports[1]) == resumed_count(restart.baseline) + 1, "recovery count")

    def phase(name):
        matches = [r for r in rows if r["event"] == "REPLAY_PHASE_CHANGED" and
                   r["replay_id"] == cut.replay and r["details"]["phase"] == name]
        need(len(matches) == 1 and matches[0]["generation_id"] == cut.generation
             and matches[0]["database_id"] == identity and matches[0]["location_id"] == location,
             "recovery phase")
        return observed(matches[0], writer)

    need(observed(restart.started, writer) < phase("RECONCILING") < observed(reports[1], writer)
         < phase("COMPLETE") < completed, "checkpoint must precede completion")


def settled(fixture, target, cut, evidence, progress, restart, previous=None, closed=False):
    identity = target["instance_guid"]
    committed_candidate(fixture, evidence)
    confirmation(fixture, identity, evidence)
    log = fixture.registry.parent / "eventlog"
    if closed:
        need(previous is not None, "missing live capture")
    # The initial live cut must already prove settlement. Only after it passes
    # collect once more for concurrent append/rotation. Never wait for evidence.
    # After confirmed exit, take one final stable cut including all suffixes.
    for second in ((False,) if closed else (False, True)):
        rows, previous = service_rows(log, previous, second=second, closed=closed)
        original_checkpoint(rows, identity, cut, evidence.location, progress)
        completed = completion(rows, identity, cut, evidence.location, restart.writer)
        settlement_order(rows, identity, cut, evidence.location, restart, completed)
    return previous
