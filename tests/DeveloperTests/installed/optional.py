"""Fresh installed Linux optional catalog test, invoked only by the offline runner."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess as sp
import sys
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scenario as s
from scenario import (ACCOUNT, APP, UID, DOTNET, check, exchange, line, run_json)

# Opt in only through the disposable runner. Keep separate application processes.
shared = sys.argv[1:] == ["shared"]
READER, CLIENT = (ACCOUNT, APP) if shared else (s.READER, s.CLIENT)
pkg = Path("/data/package")
cli = s.CLI = pkg / "managed/ledgerctl.dll"
installer = [sys.executable, "-IB", pkg / "installation/install-linux.py"]
state = Path("/data/state")
host_lock = Path("/run/uddl/private/normal-host.lock")
listener_dir = Path("/run/uddl/listener")
endpoint = listener_dir / "ledger.sock"
root = Path("/data/db")
catalog = Path("/data/auto-checkpoints/locations")
out = state / "registry.json"
flags = ["--deployment", "/data/deployment", "--state", state, "--uid", str(UID),
         "--reader-uid", str(READER.pw_uid), "--collector-gid", "0",
         "--registry", out, "--dotnet", DOTNET, "--cli", cli]
paths = [root / name for name in (("North",) if shared else ("North", "South"))]


def invoke(action, *more):
    return sp.check_output([*installer, action, *flags, *more], timeout=60, stdin=sp.DEVNULL).decode().strip()


def write(name, value):
    path = state / name
    with path.open("x") as f:
        json.dump(value, f)
    os.chown(path, UID, ACCOUNT.pw_gid)
    return path


def expect_database(t):
    s.ROOT = Path(t["instance_root"])
    return dict(instance_root=str(s.ROOT), database_path=t["database_path"], instance_guid=t["instance_id"],
                public_key_hex=t["signer"], ledger_id_hex=t["ledger_id"], genesis_sha512=t["genesis_hash"])


def new(name):
    path = root / name
    base = [DOTNET, cli, "--instance-root", path]
    identity = run_json([*base, "instance", "init"], **APP)["data"]
    genesis = run_json([*base, "ledger", "init"], **APP)["data"]
    check(identity["durable"] and genesis["binding_durable"] and genesis["durable"] and
          identity["public_key_hex"] == genesis["ledger_id_hex"], "independent signed binding")
    if not shared:
        acl = runpy.run_path(str(installer[-1]))["wal_acl"]
        for directory in (root, path):
            os.setxattr(directory, "system.posix_acl_access", acl(READER.pw_uid, 5, 7), follow_symlinks=False)
            os.setxattr(directory, "system.posix_acl_default", acl(READER.pw_uid, 4, 7), follow_symlinks=False)
        for leaf in ("instance.identity.json", "signing-key.v1.json"):
            os.setxattr(path / leaf, "system.posix_acl_access", acl(READER.pw_uid, 4, 6), follow_symlinks=False)
    return dict(instance_root=str(path), database_path=str(path)+".DLDB",
                instance_id=identity["instance_guid"], signer=identity["public_key_hex"],
                ledger_id=genesis["ledger_id_hex"], genesis_hash=genesis["genesis_sha512"])


def install(count):
    check(Path("/.dockerenv").exists() and os.getuid() == 0 and UID and
          READER.pw_gid > 0 and (READER.pw_uid == UID if shared else READER.pw_uid not in (0, UID)), "disposable container roles")
    os.umask(0o077)
    sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0755", "/run/uddl", listener_dir], check=True)
    for directory in (root, "/data/service", "/data/checkpoints", state, "/data/auto", catalog.parent,
                      "/home/app/.local", "/home/app/.local/share", "/run/uddl/private"):
        sp.run(["install", "-d", "-o", "app", "-g", "app", "-m", "0700", directory], check=True)
    sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", "/dev/null",
            host_lock], check=True)
    Path("/data/deployment").mkdir()
    os.umask(0o022)
    Path("/etc/uddl").mkdir()
    Path("/etc/uddl/service.json").write_text(json.dumps(
        dict(version=1, service_uid=UID, socket_path=str(endpoint))))
    os.umask(0o077)
    reg = dict(format="UDDL-SERVICE-REGISTRY", version=3, registry_id=str(uuid4()),
               service_principal=f"uid:{UID}", databases=[],
               automatic_locations=dict(service_parent="/data/auto/locations", checkpoint_parent=str(catalog)))
    base = [DOTNET, cli, "service"]
    receipt = run_json([*base, "provision", "--registry", write("empty.json", reg)], **APP)
    check(receipt["registry_id"] == reg["registry_id"] and receipt["scope"] == "automatic_catalog_roots" and
          receipt["outcome"] == "provisioned_and_read_back" and receipt["contexts"] == 0, "empty catalog")
    for path in paths[:count]:
        row = dict(target=new(path.name), service_root="/data/service/"+path.name,
                   checkpoint_root="/data/checkpoints/"+path.name, automatic_first_setup=False)
        source = dict(reg, version=2, databases=[row])
        del source["automatic_locations"]
        receipt = run_json([*base, "provision", "--registry", write(path.name+".json",source)], **APP)
        check(receipt["registry_id"] == reg["registry_id"] and receipt["outcome"] == "provisioned" and
              receipt["activation"] == "not_started", "explicit provisioning")
        reg["databases"].append(row)
    receipt = run_json([*base, "registry-publish", "--input", write("input.json",reg), "--output", out], **APP)
    check(receipt["contexts"] == count and receipt["registry_id"] == reg["registry_id"] and
          json.loads(out.read_bytes()) == reg, "published registry")
    digest = invoke("create")
    for row in reg["databases"]:
        for name in ("libsqlite3.projector.so", "projection-engine.v1.json"):
            sp.run(["install", "-o", "app", "-g", "app", "-m", "0600", pkg / "projector" / name,
                    Path(row["service_root"]) / name], check=True)
    flags.extend(["--expect", digest])
    check(invoke("verify") == digest, "installed verification")
    print("PASS catalog initial", count)
    return reg, digest


def database_ready(path, t, cp, client, end):
    # COMPONENT_STARTED belongs to the module. Its one unbound ticket is
    # delivered to the first proved sink. READY must belong to this database.
    while s.remaining(end):
        check(client.poll() is None, "reader stopped during admission")
        def rows(root, event):
            for file in (root / "eventlog").glob("*.jsonl"):
                for raw in file.read_bytes().split(b"\n")[:-1]:
                    row = json.loads(raw)
                    if row["event"] == event:
                        check(row["component"] == "SQLITE_FORK" and row["sink"] == "DATABASE" and
                              row["evidence_origin"] == "OBSERVED" and row["writer_id"], "fork provenance")
                        yield row
        started = list(rows(paths[0], "COMPONENT_STARTED"))
        ready = list(rows(path, "COMPONENT_READY"))
        if started and ready:
            check(len(started) == 1 and all(
                r["writer_id"] == started[0]["writer_id"] and int(r["sequence"]) > int(started[0]["sequence"])
                and r["details"]["ready_scope"] == "DATABASE" and r["database_id"] == t["instance_guid"]
                and r["location_id"] and r["generation_id"] == cp["generation"] for r in ready), "fork readiness")
            print("PASS READY", path.name, started[0]["writer_id"], ready[0]["location_id"], cp["generation"])
            return
        time.sleep(min(0.1,s.remaining(end)))


def exercise(host, client, reg, digest, targets, count, again, snapshots, rid):
    end = time.monotonic()+300
    def locations():
        return list(catalog.glob("location-*.json"))
    for i,path in enumerate(paths):
        if not again:
            if i >= count:
                target = new(path.name)
                entry = Path("/data/deployment") / (path.name+".json")
                entry.write_text(json.dumps(target))
                check(invoke("prepare-reader", "--input",entry) == digest, "operator sink")
                check(len(locations()) == i-count and not path.with_suffix(".DLDB").exists(),
                      "operator setup must not admit")
                duplicate = sp.run([*installer,"prepare-reader",*flags,"--input",entry],
                                   capture_output=True,timeout=60,stdin=sp.DEVNULL)
                check(duplicate.returncode == 1 and not duplicate.stdout and
                      duplicate.stderr.splitlines()[-1:] == [b"ValueError: location already provisioned"],
                      "duplicate preparation was not refused")
                print("PASS prepared only, repeated preparation refused", path.name)
                targets.append(target)
            if i < count:
                receipt = run_json([DOTNET, cli, "service", "client-provision", "--database",
                                    path.with_suffix(".DLDB")], **CLIENT)
                check(receipt["outcome"] == "provisioned_and_read_back" and receipt["submission"] == "not_started",
                      "reader provisioning")
            else:
                check(len(locations()) == i-count, "unexpected pre-open catalog registration")
                print("DIRECT FIRST OPEN no client-provision",path.name)
        target = expect_database(targets[i])
        expected_event_count = snapshots[i][0]["applied_event_count"] if again else 0
        client.stdin.write(b"open\n")
        opened = line(client.stdout,end)
        if opened == "reconstruct":
            s.projected(target,expected_event_count,end)
            exchange(client,"ready","opened",end)
        else:
            check(opened == "opened","authenticated open")
        # Reconcile the original completed North request without resubmission.
        cp = s.projected(target, expected_event_count, end, rid if again and i == 0 else None)
        print('PASS projected', path.name, expected_event_count)
        if again:
            check(cp == snapshots[i][0] and s.signed_history(target) == snapshots[i][1], "restart continuity")
        else:
            database_ready(path,target,cp,client,end)
        check(len(locations()) == (len(paths)-count if again else max(0,i+1-count)) and host.poll() is None,
              "registration count")
        print("PASS authenticated", path.name,"retained" if again else "new")
    s.check_layout(*paths)
    catalog_targets = [t for t in targets[count:]]
    records = [json.loads(entry.read_bytes()) for entry in locations()]
    check(all(record["registry_id"] == reg["registry_id"] for record in records) and
          all(sum(record["target"] == t for record in records) == 1 for t in catalog_targets) and
          len({record["service_root"] for record in records}) == len(catalog_targets) and
          len({record["checkpoint_root"] for record in records}) == len(catalog_targets), "independent catalog records")
    if shared:
        check(json.loads(out.read_bytes()) == reg, "registry changed")
        for process in (host, client):
            fields = Path(f"/proc/{process.pid}/status").read_text().splitlines()
            effective, = [int(row.split()[2]) for row in fields if row.startswith("Uid:")]
            check(process.poll() is None and effective == UID, "unexpected effective UID")
        check(host.pid != client.pid, "expected separate processes")
        if not again:
            effects = s.seed(client, target, publication=True)
            history = s.signed_history(target)
            snapshots.append((s.projected(target, len(history)-1, end), history, effects))
        else:
            exchange(client, "read", "verified", end)
            check(s.signed_history(target) == snapshots[0][1] and
                  s.projected(target, expected_event_count, end) == snapshots[0][0], "read changed durable state")
        print("PASS shared effective UID, distinct processes and read-only typed rows", again)
        return
    if again:
        exchange(client,"read","verified",end)
        return
    for field in ("instance_id","signer","ledger_id","genesis_hash"):
        check(targets[0][field] != targets[1][field], "distinct authority")
    check(json.loads(out.read_bytes()) == reg, "no registry rewrite")
    for t in targets:
        target = expect_database(t)
        cfg = s.manage("config","set","--name","projection_delay_seconds","--value","0")
        check(cfg["target"] == target and cfg["durable"] and
              cfg["projection"]["projection_delay_seconds"] == 0, "delay")
    exchange(client,"schema","schema",end)
    schemas = []
    for t in targets:
        target = expect_database(t)
        history = s.signed_history(target)
        print("PASS signed schema", s.ROOT.name, len(history)-1)
        schemas.append(history)
        s.projected(target,len(history)-1,end)
    exchange(client,"insert","inserted",end)
    for t, before in zip(targets,schemas):
        target = expect_database(t)
        history = s.signed_history(target)
        cp = s.projected(target,len(history)-1,end)
        print("PASS signed inserts",s.ROOT.name, len(history)-len(before))
        snapshots.append([cp,history,s.row_effects(before,history)])
    check(snapshots[0][0]["generation"] != snapshots[1][0]["generation"],"independent cuts")
    exchange(client,"pin","pinned",end)
    s.check_layout(*paths)
    print("PASS concurrent COMMIT independent signed effects and distinct typed reads")
    north = expect_database(targets[0])
    watch = s.watch_replay_stage(rid, paths[0].with_suffix(".DLDB"), paths[1]) if count == 2 else nullcontext()
    with watch:
        ack = s.manage("instance","replay","--replay-id",rid)
        check(ack["target"] == north and ack["request_durable"] and ack["replay_id"] == rid,"replay ACK")
        exchange(client,"blocked","isolated",end)
        p,item = s.status(north,end,rid)
        check(item["state"] != "completed" and p["read_gate"] ==
              {"state":"blocked","reason":"REPLAY_IN_PROGRESS"}, "replay guard")
        south = expect_database(targets[1])
        check(s.status(south,end)[0]["applied_checkpoint"] == snapshots[1][0],"south disrupted")
        print("PASS North blocked and retired, South fresh and existing read with unchanged checkpoint")
        exchange(client,"release","released",end)
        expect_database(targets[0])
        cp = snapshots[0][0]
        fresh = s.projected(north,cp["applied_event_count"],end,rid)
    check(fresh["generation"] != cp["generation"] and fresh["history_revision"] == cp["history_revision"],
          "replay continuity")
    snapshots[0][0] = fresh
    exchange(client,"reopened","verified",end)
    s.check_layout(*paths)
    for t,(cp,history,_) in zip(targets,snapshots):
        target = expect_database(t)
        check(s.signed_history(target) == history and s.status(target,end)[0]["applied_checkpoint"] == cp,
              "changed history/checkpoint")
    print("PASS replay replaced only North, typed reopen, signed histories unchanged")


def observe_runtime(lock_fd, listening):
    # The pinned descriptor prevents inode reuse and takes no service lock.
    original = os.fstat(lock_fd)
    current = host_lock.lstat()
    check(stat.S_ISREG(original.st_mode) and os.path.samestat(original, current)
          and current.st_nlink == 1, "host lock changed")
    check(set(listener_dir.iterdir()) == ({endpoint} if listening else set()),
          "unexpected listener directory contents")
    if listening:
        check(stat.S_ISSOCK(endpoint.lstat().st_mode), "configured socket missing")


def attribution(digest):
    path = Path("/data/deployment/uddl-eventlog-installation.v1.json")
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "receipt type")
    raw = path.read_bytes()
    row = json.loads(raw)
    check(row["service_account"] == {"kind": "POSIX_UID", "value": str(UID)} and
          row["configuration_id"] == digest and row["eventlog_directory"] == str(state/"eventlog"),
          "receipt attribution")
    return info.st_dev, info.st_ino, info.st_ctime_ns, raw


def new_writer(directory, component, sink, scope, previous, target=None):
    starts, ready = {}, []
    for path in directory.glob("*.jsonl"):
        raw = path.read_bytes()
        check(not raw or raw.endswith(b"\n"), "incomplete terminal event")
        for line in raw.split(b"\n")[:-1]:
            row = json.loads(line)
            if row["component"] != component or row["writer_id"] in previous:
                continue
            check(row["sink"] == sink and row["writer_id"], "writer route")
            if row["evidence_origin"] != "OBSERVED":
                continue
            if row["event"] == "COMPONENT_STARTED":
                starts[row["writer_id"]] = int(row["sequence"])
            if row["event"] == "COMPONENT_READY" and row["details"]["ready_scope"] == scope:
                if target:
                    check(row["database_id"] == target["instance_id"] and row["location_id"], "reader attribution")
                ready.append(row)
    matched = {r["writer_id"] for r in ready if r["writer_id"] in starts and
               int(r["sequence"]) > starts[r["writer_id"]]}
    check(len(matched) == 1, "missing or ambiguous fresh startup sequence")
    writer, = matched
    return writer


def check_inventory(events, watches):
    images = {wd: p.name + ".DLDB" for wd, p in zip(watches[1:], paths)}
    published = False
    for wd, mask, _, name in events:
        if wd == watches[0]:
            check(name in images.values() and mask in (s.CREATE, s.MOVED_TO), "transient sibling")
            if name == images[watches[1]] and mask == s.MOVED_TO:
                published = True
        else:
            check(not any(name.startswith(other) for key, other in images.items() if key != wd),
                  "cross-target companion")
    check(published, "missing North publication in continuous inventory")


def main(count):
    reg,digest = install(count)
    lock_fd = os.open(host_lock, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if count == 2:
            # Both support roots exist before first launch. Watch through
            # first open, concurrent writes, checkpoint, replay and restart.
            with s.watch_directories(root, *paths) as (fd, watches):
                clean_restart(count, reg, digest, lock_fd)
                check_inventory(s.replay_events(fd, watches[1:]), watches)
                print("PASS continuous two-target parent and support directory inventory")
        else:
            clean_restart(count, reg, digest, lock_fd)
    finally:
        os.close(lock_fd)


def clean_restart(count, reg, digest, lock_fd):
    rid = None if shared else str(uuid4())
    targets = [r["target"] for r in reg["databases"]]
    snapshots = []
    if shared:
        binding = attribution(digest)
        writers = set()
    for again in (False, True):
        check(invoke("verify") == digest, "protected installation changed")
        observe_runtime(lock_fd, False)
        host = sp.Popen([*installer,"launch",*flags], stdin=sp.DEVNULL,stdout=sp.PIPE,bufsize=0)
        try:
            receipt = json.loads(line(host.stdout,time.monotonic()+90))
            check(receipt["ok"] and receipt["operation"] == "service.host_created" and
                  receipt["registry_id"] == reg["registry_id"] and not receipt["degraded"] and
                  receipt["configured_contexts"] == count and receipt["contexts"] == (len(paths) if again else count),
                  "healthy host")
            observe_runtime(lock_fd, True)
            print("PASS HOST contexts",receipt["contexts"])
            if not again:
                s.readiness(state/"eventlog", "HOST",time.monotonic()+60,host)
            client = sp.Popen(["/data/client",*(p.with_suffix(".DLDB") for p in paths),
                               "reopen" if again else "seed"],stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0,**CLIENT)
            try:
                exercise(host,client,reg,digest,targets,count,again,snapshots,rid)
                client.stdin.write(b"close\n")
                check(client.wait(timeout=45)==0 and host.poll() is None, "client shutdown")
            finally:
                client.stdin.close()
                if client.poll() is None:
                    client.terminate()
                    client.wait(timeout=30)
        finally:
            if host.poll() is None:
                host.terminate()
            exit_code = host.wait(timeout=45)
            terminal = json.loads(host.stdout.read())
            check(exit_code == 0 and terminal["ok"] and terminal["operation"] == "service.stopped" and
                  terminal["registry_id"] == reg["registry_id"], "clean service stop")
            observe_runtime(lock_fd, False)
            s.check_layout(*paths, live=False)
            print("PASS stopped", "retained" if again else "initial")
        if shared:
            check(invoke("verify") == digest and attribution(digest) == binding, "receipt changed")
            service = new_writer(state/"eventlog", "LEDGER_SERVICE", "SERVICE", "HOST", writers)
            reader = new_writer(paths[0]/"eventlog", "SQLITE_FORK", "DATABASE", "DATABASE", writers, targets[0])
            check(service != reader, "shared writer identity")
            if not again:
                for directory, sink, component, event, writer in (
                        (state, "SERVICE", "LEDGER_SERVICE", "PUBLICATION_ACK_SENT", service),
                        (paths[0], "DATABASE", "SQLITE_FORK", "PUBLICATION_ACK_RECEIVED", reader)):
                    rows = list(s.publication_records(directory/"eventlog", sink, component, {event}))
                    check(rows and all(r["writer_id"] == writer for r in rows), "ACK writer attribution")
            writers.update((service, reader))
            print("PASS distinct service and database writers", service, reader)
    for t,(_,_,effects) in zip(targets,snapshots):
        target = expect_database(t)
        s.publication_test(target,state/"eventlog",effects)
        for record in s.publication_records(s.ROOT/"eventlog","DATABASE","SQLITE_FORK",
                                            {"COMPONENT_READY","MUTATION_FROZEN","PUBLICATION_ACK_RECEIVED"}):
            check(record["database_id"] == t["instance_id"],"log cross-routing")
    print("PASS shared restart" if shared else "PASS restart retained both", "independent publication ACK and log custody", count)


if __name__ == "__main__":
    main(1 if shared else int(sys.argv[1]))
