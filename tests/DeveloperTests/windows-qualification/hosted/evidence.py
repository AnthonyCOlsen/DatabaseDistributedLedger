"""Read-only assertions adapted from installed/scenario.py for drained Windows logs."""
import hashlib
import json
import lzma
from uuid import UUID, uuid4


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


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


def publication_records(directory, sink, component, events):
    for path in directory.glob("*.jsonl"):
        with path.open("rb") as stream:
            for line in stream:
                check(line.endswith(b"\n"), "incomplete terminal log record")
                row = json.loads(line)
                if row["event"] in events:
                    check(row["sink"] == sink and row["component"] == component, "wrong publication route")
                    yield row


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


def publication_test(root, target, service, effects, fork_writer, service_writer, location):
    check(fork_writer and service_writer and location and fork_writer != service_writer,
          "missing independent writer identities")
    fork = list(publication_records(root / "eventlog", "DATABASE", "SQLITE_FORK",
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
    check(frozen["writer_id"] == fork_writer and frozen["location_id"] == location,
          "COMMIT not attributable to observed writer and location")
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
        check(row["writer_id"] == service_writer and row["database_id"] == target["instance_guid"]
              and row["location_id"] == location,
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
    print("Matched all three signed row effects and ACK ranges")

    # Negative control on a copy. Keep coverage identical but substitute an
    # unrelated envelope ID. Never edit the live records or repeat a write.
    altered = dict(received)
    altered[str(uuid4())] = altered.pop(latest)
    check(not matched(altered), "accepted a substituted ACK ID")
    print("Substituted ACK ID rejected")
    return request, attempt, frozenset(received)
