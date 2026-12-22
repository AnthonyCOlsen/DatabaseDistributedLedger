"""Offline controls. No installer action, accounts, native loading, service or database."""
import ast
import hashlib
import json
import posixpath
import struct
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


def components():
    # Run only pure policy functions on Windows as well as Linux. The installer
    # itself imports POSIX account/file APIs and requires protected state.
    namespace = {}
    exec(compile((install / "receipt.py").read_bytes(), "receipt.py", "exec"), namespace)
    namespace.update(os=SimpleNamespace(name="posix", path=posixpath), struct=struct)
    module = ast.parse((install / "install-linux.py").read_bytes())
    module.body = [node for node in module.body if isinstance(node, ast.FunctionDef)
                   and node.name in {"wal_binding", "wal_bindings", "wal_stage_path",
                                     "wal_role_hashes", "wal_acl", "require_wal_acl"}]
    exec(compile(module, "wal-controls", "exec"), namespace)
    bind = namespace["wal_binding"]
    target = dict(database_path="/local/a.DLDB", instance_root="/local/a", signer="a"*64,
                  ledger_id="b"*64, instance_id="09843277-8a77-48a7-a6f1-19e1f097776c", genesis_hash="c"*128)
    reg = dict(service_principal="uid:31", databases=[dict(target=target)])
    check(bind(reg, 31, 32)["instance"] == target["instance_id"])
    for uid in (0, 31, 4294967295, None):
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
    reject(lambda: bindings(empty, 31, 31))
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
    acl = namespace["wal_acl"]
    require_acl = namespace["require_wal_acl"]
    entries = dict(access=acl(32, 5, 7), default=acl(32, 4, 7))
    namespace["os"].getxattr = lambda fd, name: entries[name.split("_")[-1]]
    require_acl(1, 32, True)
    reject(lambda: require_acl(1, 33, True))
    entries["default"] = acl(32, 6, 7)
    reject(lambda: require_acl(1, 32, True))
    entries["access"] = acl(32, 4, 6)
    require_acl(2, 32, False)
    entries["access"] = acl(32, 6, 6)
    reject(lambda: require_acl(2, 32, False))
    print("PASS reader ACL policy rejects wrong UID and writable file or inherited rights")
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
