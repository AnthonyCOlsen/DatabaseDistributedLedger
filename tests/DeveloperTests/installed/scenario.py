"""Installed Linux scenario. Run only inside the disposable run-linux.sh container."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import socket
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
APP = dict(user=UID, group=ACCOUNT.pw_gid, extra_groups=[], cwd="/",
           env=dict(HOME=ACCOUNT.pw_dir, DOTNET_ROOT=str(DOTNET.parent),
                    DOTNET_CLI_TELEMETRY_OPTOUT="1", PATH="/usr/bin:/bin"))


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


def provision(replay):
    # This scenario is never an installer for the developer's own system.
    check(Path("/.dockerenv").exists() and os.getuid() == 0 and UID != 0, "container only")
    os.umask(0o077)
    sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0755", "/run/uddl"], check=True)
    for directory in ("/data/db", "/data/service", "/data/checkpoints", "/data/state",
                      "/home/app/.local", "/home/app/.local/share", "/run/uddl/private"):
        sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0700", directory], check=True)
    sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", "/dev/null",
            "/run/uddl/private/normal-host.lock"], check=True)
    Path("/data/deployment").mkdir()
    identity = manage("instance", "init")
    genesis = manage("ledger", "init")
    check(identity["durable"] and genesis["binding_durable"] and genesis["durable"] and
          identity["public_key_hex"] == genesis["ledger_id_hex"], "local master binding")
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
             "--uid", str(UID), "--collector-gid", "0", "--registry", "/data/state/registry.json",
             "--dotnet", DOTNET, "--cli", CLI, "--package", PKG,
             "--inventory-sha256", digest(PKG / "SHA256SUMS"), "--cli-sha256", digest(CLI),
             "--sqlite-sha256", digest(PKG / "libsqlite3-uddl.so"), "--dotnet-sha256", digest(DOTNET)]
    receipt = run_json([*installer, "isolated-create", *flags, "--input", source])
    for name in ("libsqlite3.projector.so", "projection-engine.v1.json"):
        sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", PKG / "projector" / name,
                Path("/data/service/ledger") / name], check=True)
    launch = receipt["launch"]
    flags += ["--expect", receipt["configuration_id"], "--expect-launch-sha256", launch["launch_sha256"]]
    check(run_json([*installer, "isolated-verify", *flags]) == receipt, "installation binding")
    hook = INSTALL / "launch-replay-test.py"
    check(hook.is_file() == replay, "wrong package variant")
    command = [sys.executable, "-IB", hook] if replay else [*installer, "isolated-launch"]
    return command + flags, launch, target


def readiness(directory, scope, end, process, target=None, generation=None):
    component = "SQLITE_FORK" if target else "LEDGER_SERVICE"
    sink = "DATABASE" if target else "SERVICE"
    while remaining(end):
        check(process.poll() is None, f"{component} exited during startup")
        started = {}
        ready = []
        for path in directory.glob("*.jsonl"):
            # A concurrently appended tail is not a record until the LF arrives.
            for line in path.read_bytes().split(b"\n")[:-1]:
                row = json.loads(line)
                if (row["component"] != component or row["sink"] != sink or
                        row["evidence_origin"] != "OBSERVED" or not row["writer_id"]):
                    continue
                if row["event"] == "COMPONENT_STARTED":
                    started[row["writer_id"]] = row
                if row["event"] == "COMPONENT_READY" and row["details"]["ready_scope"] == scope:
                    if target and (row["database_id"] != target["instance_guid"] or
                                   not row["location_id"] or row["generation_id"] != generation):
                        continue
                    ready.append(row)
        for row in ready:
            start = started.get(row["writer_id"])
            if start and int(start["sequence"]) < int(row["sequence"]):
                remaining(end)
                print(json.dumps(start))
                print(json.dumps(row))
                return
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


def signed_history(target, rows=3):
    # The isolated master signed all blocks. Check the original 1.03 envelopes
    # with OpenSSL independently of the SQLite projection.
    key = bytes.fromhex(target["public_key_hex"])
    blocks = sorted(p.read_bytes() for p in (ROOT / "BLK").rglob("*.BLK"))
    check(len(set(blocks)) == len(blocks) == 2 + rows, "signed block inventory")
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
    return blocks


def line(stream, end):
    check(select.select([stream], [], [], remaining(end))[0], "client response timeout")
    raw = stream.readline()
    check(raw.endswith(b"\n"), "client disconnected")
    remaining(end)
    return raw.decode().rstrip("\n")


def exchange(client, command, expected, end):
    client.stdin.write((command + "\n").encode())
    check(line(client.stdout, end) == expected, f"native {command}")


def seed(client, target, publication):
    print("SETUP signed history")
    cfg = manage("config", "set", "--name", "projection_delay_seconds", "--value", "0")
    check(cfg["target"] == target and cfg["durable"] and
          cfg["projection"]["projection_delay_seconds"] == 0, "projection configuration")
    end = time.monotonic() + 300
    exchange(client, "seed", "schema", end)
    projected(target, 1, end)
    if publication:
        before = signed_history(target, rows=0)
        print("PUBLICATION three inserts in one explicit COMMIT")
    exchange(client, "insert", "inserted", end)
    original = projected(target, 4, end)
    if publication:
        exchange(client, "read", "verified", end)
        after = signed_history(target)
        check(set(before).issubset(after), "schema history changed")
        # Protocol 1.03 block UUID follows the version and 32-byte ledger ID.
        return {str(UUID(bytes=b[34:50])) for b in after if b not in before}
    exchange(client, "read", "prepared", end)
    return original


def replay_test(client, channel, target):
    original = seed(client, target, publication=False)
    history = signed_history(target)

    run, rid = str(uuid4()), str(uuid4())
    print("REPLAY", rid, "original generation", original["generation"])
    hold = time.monotonic() + 120

    def frame(expected, command=None):
        if command:
            channel.settimeout(remaining(hold))
            channel.sendall((command + "\n").encode("ascii"))
        data = bytearray()
        while len(data) < 128:
            channel.settimeout(remaining(hold))
            b = channel.recv(1)
            check(b, "replay channel closed")
            data += b
            if b == b"\n":
                break
        check(data == f"{expected} {run}\n".encode("ascii"), f"expected {expected}")
        remaining(hold)

    # Closing the channel on any error disarms the one-shot hook.
    frame("ARMED", f"ARM {run} {rid}")
    ack = manage("instance", "replay", "--replay-id", rid, timeout=remaining(hold))
    check(ack["target"] == target and ack["request_durable"] and ack["replay_id"] == rid,
          "manual replay not acknowledged")
    frame("HELD")
    p, item = status(target, hold, rid)
    check(item["state"] == "running" and p["generation"] is None and
          p["read_gate"] == {"state": "blocked", "reason": "REPLAY_IN_PROGRESS"},
          "no matching held replay with unavailable generation")
    print("HELD", rid, p["read_gate"]["reason"], "no admitted generation")
    exchange(client, "probe", "busy", hold)
    frame("RELEASED", f"RELEASE {run}")
    print("RELEASED", rid)

    end = time.monotonic() + 300
    current = projected(target, 4, end, rid)
    check(current["generation"] != original["generation"] and
          current["history_revision"] == original["history_revision"], "reconstructed checkpoint")
    exchange(client, "recovered", "verified", end)
    check(signed_history(target) == history, "replay changed signed originals")
    print("Reconstructed generation", current["generation"], "three typed rows, signed history unchanged")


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


def publication_test(target, service, effects):
    fork = list(publication_records(ROOT / "eventlog", "DATABASE", "SQLITE_FORK",
                {"COMMIT_STARTED", "MUTATION_FROZEN", "PUBLICATION_ACK_RECEIVED",
                 "COMMIT_FINISHED", "COMMIT_RETURN_OVERRIDDEN"}))
    # Only the row transaction freezes three events. The schema has its own request.
    frozen, = [x for x in fork if x["event"] == "MUTATION_FROZEN" and x["details"]["required_count"] == "3"]
    request, attempt = frozen["request_id"], frozen["attempt_id"]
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
    for row in publication_records(service, "SERVICE", "LEDGER_SERVICE",
                                   {"PUBLICATION_DURABLE", "PUBLICATION_ACK_SENT"}):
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


def exercise(target, channel, mode):
    print("SETUP authenticated client")
    run_json([DOTNET, CLI, "service", "client-provision", "--database", DB], **APP)
    print("STARTUP DATABASE")
    end = time.monotonic() + 300
    client = sp.Popen(["/data/src/client", DB, mode],
                      stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0, **APP)
    try:
        opened = line(client.stdout, end)
        if opened == "reconstruct":
            projected(target, 0, end)
            exchange(client, "ready", "opened", end)
        else:
            check(opened == "opened", "authenticated OPEN failed")
        first = projected(target, 0, end)
        readiness(ROOT / "eventlog", "DATABASE", end, client, target, first["generation"])
        print("DATABASE ready")
        effects = None
        if mode == "publication":
            effects = seed(client, target, publication=True)
        elif mode == "replay":
            replay_test(client, channel, target)
        else:
            client.stdin.write(b"close\n")
        check(client.wait(timeout=30) == 0, "native shutdown")
        return effects
    finally:
        client.stdin.close()
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=30)


def main(mode):
    check(mode in ("startup", "publication", "replay"), "unknown scenario")
    replay = mode == "replay"
    command, launch, target = provision(replay)
    check(not any((ROOT / "eventlog").glob("*.jsonl")) and
          not any(Path(launch["service_eventlog"]).glob("*.jsonl")), "expected empty log routes")
    with tempfile.TemporaryFile() as output:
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
                effects = exercise(target, parent, mode)
                check(host.poll() is None, "premature host exit")
            finally:
                parent.close()
                if host.poll() is None:
                    host.terminate()
                host.wait(timeout=45)
            output.seek(0)
            check(host.returncode == 0 and json.loads(output.readlines()[-1])["operation"] == "service.stopped"
                  and not Path(launch["socket_path"]).exists(), "service shutdown")
    if mode == "publication":
        # ACK_SENT can be appended after the fork returns. Inspect both drained
        # writers, never compare clocks or assume delivery from a send alone.
        publication_test(target, Path(launch["service_eventlog"]), effects)
    print("PASS", mode)


if __name__ == "__main__":
    main(sys.argv[1])
