"""Offline controls. No installer action, accounts, native loading, service or database."""
import ast
import contextlib
import hashlib
import io
import json
import posixpath
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

source = Path(__file__).resolve().parents[3]
install = source / "build" / "installation"


def check(value):
    if not value:
        raise AssertionError("Linux WAL package invariant")


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("Expected refusal")


def directory_controls(scope):
    # Synthetic descriptors only. No real directory, credentials or ownership changes.
    def attempt(uid, access=True, contents=(), replaced_at=None, mode=0o40700):
        def node(inode):
            return SimpleNamespace(st_dev=1, st_ino=inode, st_uid=uid, st_mode=mode)

        observations = iter(node(11 if i == replaced_at else 10) for i in range(3))
        calls = []

        def allowed(path, flags, *, dir_fd, effective_ids):
            check(path == "." and flags == 7 and dir_fd == 2 and effective_ids)
            return access

        fake = SimpleNamespace(path=posixpath, R_OK=4, W_OK=2, X_OK=1,
                               mkdir=lambda *a, **kw: None, open=lambda *a, **kw: 2,
                               fstat=lambda fd: node(10), listdir=lambda fd: contents,
                               stat=lambda name, *, dir_fd, follow_symlinks: next(observations)
                               if dir_fd == 1 and not follow_symlinks else None,
                               access=allowed, fchown=lambda *args: calls.append(args),
                               fsync=lambda fd: None, close=lambda fd: calls.append(fd))
        scope.update(os=fake, stat=stat, DIRECTORY=0)
        try:
            scope["wal_new_directory"](1, "eventlog", uid, lambda fd: calls.append("init"))
            check(calls == ["init", (2, uid, -1), 2])
        finally:
            check(calls[-1] == 2)

    for uid in (0, 31):
        attempt(uid)
        reject(lambda: attempt(uid, access=False))
    reject(lambda: attempt(31, contents=["prior"]))
    reject(lambda: attempt(31, mode=0o40750))
    for phase in range(3):
        reject(lambda: attempt(31, replaced_at=phase))
    print("PASS fresh WAL directory access, private mode and identity continuity")


def receipt_controls(scope):
    # Simulate Linux descriptors only. No accounts, files or modes are changed.
    def attempt(mode=0o100666, links=1, inode=10, change=1, data=b"abc", denied=False):
        def node(ino, ctime):
            return SimpleNamespace(st_dev=1, st_ino=ino, st_mode=mode, st_nlink=links,
                                   st_size=3, st_ctime_ns=ctime)

        entries = iter([node(10, 1), node(inode, 1)])
        opened = iter([node(10, 1), node(10, change)])

        def entry(name, *, dir_fd, follow_symlinks):
            check(name == "receipt" and dir_fd == 1 and not follow_symlinks)
            return next(entries)

        def open_file(name, flags, *, dir_fd):
            check(name == "receipt" and dir_fd == 1 and flags == 8)
            if denied:
                raise PermissionError()
            return 2

        scope.update(os=SimpleNamespace(stat=entry, open=open_file, fstat=lambda fd: next(opened),
                                        fdopen=lambda fd, mode: io.BytesIO(data)), READ=8)
        check(scope["deployment_evidence"](1, "receipt") == (b"abc", (1, 10, 1, 3)))

    attempt()
    attempt(mode=0o100400)
    reject(lambda: attempt(mode=0o120777))
    reject(lambda: attempt(links=2))
    reject(lambda: attempt(inode=11))
    reject(lambda: attempt(change=2))
    reject(lambda: attempt(data=b"ab"))
    try:
        attempt(denied=True)
    except PermissionError:
        pass
    else:
        raise AssertionError("missing read access was ignored")

    def confirm(inode):
        def open_dir(name, flags, **kwargs):
            check(flags in (7, 14))
            return 2

        scope.update(os=SimpleNamespace(name="posix", path=posixpath, O_PATH=1, O_DIRECTORY=2,
                                        O_NOFOLLOW=4, open=open_dir, close=lambda fd: None,
                                        fstat=lambda fd: SimpleNamespace(st_dev=1, st_ino=10 if fd == 1 else inode)),
                     DIRECTORY=14)
        scope["confirm_deployment"]("/operator/deploy", 1)

    confirm(10)
    reject(lambda: confirm(11))
    print("PASS operator-managed receipt access, regular file and deployment continuity")


def components():
    # Run only pure policy functions on Windows as well as Linux. The installer
    # itself imports POSIX account/file APIs and requires protected state.
    namespace = {"contextlib": contextlib}
    exec(compile((install / "receipt.py").read_bytes(), "receipt.py", "exec"), namespace)
    namespace.update(os=SimpleNamespace(name="posix", path=posixpath))
    module = ast.parse((install / "install-linux.py").read_bytes())
    module.body = [node for node in module.body if isinstance(node, ast.FunctionDef)
                   and node.name in {"deployment_dir", "confirm_deployment", "deployment_evidence",
                                     "wal_binding", "wal_bindings", "wal_stage_path",
                                     "wal_role_hashes", "valid_id", "require_wal_integrity", "wal_new_directory"}]
    exec(compile(module, "wal-controls", "exec"), namespace)
    controls = namespace.copy()
    exec(compile(module, "directory-controls", "exec"), controls)
    directory_controls(controls)
    receipt_controls(controls)
    valid_id = namespace["valid_id"]
    check(all(valid_id(group) for group in (0, 32, 4294967294)))
    check(not any(valid_id(group) for group in (-1, 4294967295, False, None)))
    bind = namespace["wal_binding"]
    target = dict(database_path="/local/a.DLDB", instance_root="/local/a", signer="a"*64,
                  ledger_id="b"*64, instance_id="09843277-8a77-48a7-a6f1-19e1f097776c", genesis_hash="c"*128)
    reg = dict(service_principal="uid:31", databases=[dict(target=target)])
    check(bind(reg, 31, 32)["instance"] == target["instance_id"])
    for service, reader in ((31, 31), (0, 0), (0, 32), (31, 0)):
        row = bind(dict(reg, service_principal=f"uid:{service}"), service, reader)
        check((row["service_uid"], row["reader_uid"]) == (service, reader))
        raw = namespace["make"]("/deployment", "/state", dict(kind="POSIX_UID", value=str(service)),
                                target["instance_id"], "1")
        check(namespace["validate"](raw, "/deployment")["service_account"]["value"] == str(service))
    for value in ("00", "-1", "4294967295"):
        reject(lambda: namespace["make"]("/deployment", "/state", dict(kind="POSIX_UID", value=value),
                                         target["instance_id"], "1"))
    for uid in (-1, True, 4294967295, None):
        reject(lambda: bind(reg, 31, uid))
    for bad in (dict(service_principal="uid:32"), dict(databases=[]), dict(databases=reg["databases"]*2),
                dict(automatic_locations={}), dict(databases=[dict(target=target, automatic_first_setup=True)]),
                dict(databases=[dict(target=dict(target, instance_root="/other"))]),
                dict(databases=[dict(target=dict(target, genesis_hash="c"*127))])):
        reject(lambda: bind(dict(reg, **bad), 31, 32))
    print("PASS explicit target stamp refuses retargeting, unbound use and implicit setup")
    bindings = namespace["wal_bindings"]
    roots = dict(service_parent="/auto/service", checkpoint_parent="/recovery/slots")
    empty = dict(reg, version=3, automatic_locations=roots, databases=[])
    check(bindings(empty, 31, 32) == [])
    check(bindings(empty, 31, 31) == [])
    reject(lambda: bindings(dict(empty, version=2), 31, 32))
    reject(lambda: bindings(dict(empty, service_principal="uid:32"), 31, 32))
    a = dict(target=target, service_root="/services/a", checkpoint_root="/checkpoints/a")
    b = dict(target=dict(target, database_path="/local/b.DLDB", instance_root="/local/b"),
             service_root="/services/b", checkpoint_root="/checkpoints/b")
    check(bindings(dict(empty, databases=[a]), 31, 32) == [bind(reg, 31, 32)])
    for entries in (dict(reg, version=1, databases=[a,b]), dict(empty, databases=[a,b])):
        stamps = bindings(entries, 31, 32)
        check([row["support"] for row in stamps] == ["/local/a", "/local/b"])
        check([namespace["wal_stage_path"](row) for row in stamps] ==
              ["/local/a/.uddl-wal-stages", "/local/b/.uddl-wal-stages"])
    for rows in ([a,a], [a]*65, [a,dict(b, service_root=a["service_root"])],
                 [dict(a, checkpoint_root="/recovery/slots/sub")],
                 [dict(a, service_root="/local/a/.uddl-service/slot")],
                 [dict(a, checkpoint_root="/local/a/.uddl-checkpoints/slot")]):
        reject(lambda: bindings(dict(empty, databases=rows), 31, 32))
    print("PASS optional catalog, explicit pairs, independent roots, limits and role guards")
    integrity = namespace["require_wal_integrity"]
    for mode in (0o600, 0o640, 0o644):
        integrity(mode)
    for mode in (0o620, 0o602, 0o666):
        reject(lambda: integrity(mode))
    print("PASS operator-selected accounts, canonical receipts and non-owner write refusal")
    roles = namespace["wal_role_hashes"]
    writer = b"writer"
    descriptor = dict(format="UDDL-PROJECTION-ENGINE", version=1, sqlite_sha256=hashlib.sha256(writer).hexdigest())
    raw = json.dumps(descriptor).encode()
    check(roles(b"reader", writer, raw)["projector"] == descriptor["sqlite_sha256"])
    reject(lambda: roles(writer, writer, raw))
    reject(lambda: roles(b"reader", b"altered", raw))
    reject(lambda: roles(b"", writer, raw))
    reject(lambda: roles(b"reader", writer, json.dumps(dict(descriptor, version=True)).encode()))
    print("PASS distinct projector hash binding rejects copied reader, mismatch and bad version")
    return roles


def check_defaults():
    for name in ("src/ledgerctl/ledgerctl.csproj", "src/UserDimensions.Ledger/UserDimensions.Ledger.csproj",
                 "tests/UserDimensions.Ledger.Tests/UserDimensions.Ledger.Tests.csproj"):
        command = ["dotnet", "msbuild", name, "-nologo", "-nr:false", "-t:RequireRegisteredLinuxWal",
                   "-getProperty:DefineConstants,UddlWalTargetReader"]
        for rid in ("linux-x64", "win-x64"):
            result = subprocess.run(command + ["-p:RuntimeIdentifier=" + rid], cwd=source,
                                    capture_output=True, check=True, text=True)
            symbols = json.loads(result.stdout)["Properties"]["DefineConstants"].split(";")
            check(("UDDL_WAL_TARGET_READER" in symbols) == (rid == "linux-x64") and "UDDL_WAL_PILOT" not in symbols)
        for flags, reason in ((["-p:UddlWalTargetReader=false"], "Linux requires the registered"),
                              (["-p:UddlWalTargetReader=true", "-p:UddlWalPilot=true"], "companion pilot")):
            result = subprocess.run(command + ["-p:RuntimeIdentifier=linux-x64"] + flags, cwd=source,
                                    capture_output=True, text=True)
            check(result.returncode != 0 and reason in result.stdout + result.stderr)
        print("PASS managed selection and refusal", name)


def check_package(package, roles):
    # Pass a fresh unpacked, independently sealed package directory.
    managed = package / "managed" if (package / "managed").is_dir() else package
    project = package / "projector"
    inventory = set()
    for line in (package / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ./", 1)
        path = (package / name).resolve(strict=True)
        check(path.is_relative_to(package) and path not in inventory and
              hashlib.sha256(path.read_bytes()).hexdigest() == digest)
        inventory.add(path)
    check({p for p in package.rglob("*") if p.is_file() and p != package / "SHA256SUMS"} == inventory)
    reader = (managed / "libsqlite3-uddl.so").read_bytes()
    writer = (project / "libsqlite3.projector.so").read_bytes()
    check(b"WAL_SNAPSHOT_ACQUIRED" in reader and b"uddlLedgerWalOpen" not in reader)
    check(all(name in writer for name in (b"uddlLedgerWalOpen", b"uddlLedgerWalPages", b"uddlLedgerWalClose")))
    hashes = roles(reader, writer, (project / "projection-engine.v1.json").read_bytes())
    print("PASS packaged Linux role bytes", hashes)


if __name__ == "__main__":
    check(len(sys.argv) in (1, 2))
    policy = components()
    check_defaults()
    if len(sys.argv) == 2:
        check_package(Path(sys.argv[1]).resolve(strict=True), policy)
