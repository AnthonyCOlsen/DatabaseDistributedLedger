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
from uuid import uuid4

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


def signed_history(target):
    # The isolated master signed all blocks. Check the original 1.03 envelopes
    # with OpenSSL independently of the SQLite projection.
    key = bytes.fromhex(target["public_key_hex"])
    blocks = sorted(p.read_bytes() for p in (ROOT / "BLK").rglob("*.BLK"))
    check(len(set(blocks)) == len(blocks) == 5, "expected genesis, schema and three effects")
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


def replay_test(client, channel, target):
    print("SETUP signed replay history")
    cfg = manage("config", "set", "--name", "projection_delay_seconds", "--value", "0")
    check(cfg["target"] == target and cfg["durable"] and
          cfg["projection"]["projection_delay_seconds"] == 0, "projection configuration")
    end = time.monotonic() + 300
    exchange(client, "seed", "schema", end)
    projected(target, 1, end)
    exchange(client, "insert", "inserted", end)
    original = projected(target, 4, end)
    exchange(client, "read", "prepared", end)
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


def exercise(target, channel, replay):
    print("SETUP authenticated client")
    run_json([DOTNET, CLI, "service", "client-provision", "--database", DB], **APP)
    print("STARTUP DATABASE")
    end = time.monotonic() + 300
    client = sp.Popen(["/data/src/client", DB, "replay" if replay else "startup"],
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
        if replay:
            replay_test(client, channel, target)
        else:
            client.stdin.write(b"close\n")
        check(client.wait(timeout=30) == 0, "native shutdown")
    finally:
        client.stdin.close()
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=30)


def main(mode):
    check(mode in ("startup", "replay"), "choose startup or replay")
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
                exercise(target, parent, replay)
                check(host.poll() is None, "premature host exit")
            finally:
                parent.close()
                if host.poll() is None:
                    host.terminate()
                host.wait(timeout=45)
            output.seek(0)
            check(host.returncode == 0 and json.loads(output.readlines()[-1])["operation"] == "service.stopped"
                  and not Path(launch["socket_path"]).exists(), "service shutdown")
    print("PASS", mode)


if __name__ == "__main__":
    main(sys.argv[1])
