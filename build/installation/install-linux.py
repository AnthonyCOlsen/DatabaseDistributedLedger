#!/usr/bin/python3 -I
"""Trusted, offline Linux provisioning and launch for the Step 3 installation receipt."""
import argparse
import contextlib
import ctypes
import fcntl
import hashlib
import os
import pwd
import stat
import struct
import subprocess
import sys
import uuid

# Package directory is installed read-only by the trusted provisioner.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from receipt import NAME, canonical, decode, encode, identifier, make, require, validate

DIRECTORY = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
PROFILE = "/etc/uddl/service.json"


@contextlib.contextmanager
def protected_dir(path, owners, leaf_owner=None, leaf_mode=None):
    canonical(path)
    fd = os.open("/", DIRECTORY)
    try:
        for component in path.split("/")[1:]:
            if not component:
                continue
            check_dir(fd, owners)
            child = os.open(component, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        info = check_dir(fd, owners)
        require(leaf_owner is None or info.st_uid == leaf_owner, "unexpected directory owner")
        require(leaf_mode is None or stat.S_IMODE(info.st_mode) in leaf_mode, "unsafe directory access")
        yield fd
    finally:
        os.close(fd)


def check_dir(fd, owners):
    info = os.fstat(fd)
    require(info.st_uid in owners and info.st_mode & 0o022 == 0, "untrusted directory traversal")
    return info


def local_ext4(fd):
    # Require the same positively identified local ext4 mount as the Linux backend.
    with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as source:
        mount = next(line.split()[1] for line in source if line.startswith("mnt_id:"))
    with open("/proc/self/mountinfo", encoding="utf-8") as source:
        row, = [line for line in source if line.split(" ", 1)[0] == mount]
    mount_fields, fs_fields = (part.split() for part in row.split(" - ", 1))
    options = set(mount_fields[5].split(",") + fs_fields[2].split(","))
    require(fs_fields[0] == "ext4" and not options.intersection(
            {"ro", "nobarrier", "barrier=0", "noload", "norecovery"}), "receipt requires qualified ext4 storage")
    return mount


def read_at(directory, name, owner, modes, limit=65536):
    fd = os.open(name, READ, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == owner
                and stat.S_IMODE(info.st_mode) in modes, "unsafe file type, owner or permissions")
        require(info.st_size <= limit, "oversized input")
        raw = source.read(limit + 1)
        require(len(raw) == info.st_size, "unstable input")
        return raw


@contextlib.contextmanager
def deployment_dir(path):
    # Traverse operator-managed ancestors without following links or requiring
    # directory listing access. The leaf supports flock, enumeration and fsync.
    canonical(path)
    traverse = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", traverse)
    try:
        for component in path.split("/")[1:] + ["."]:
            if component:
                flags = DIRECTORY if component == "." else traverse
                child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        yield fd
    finally:
        os.close(fd)


def confirm_deployment(path, directory):
    with deployment_dir(path) as current:
        require(os.path.samestat(os.fstat(directory), os.fstat(current)), "deployment directory changed")


def deployment_evidence(directory, name):
    # Read only the named single-link regular file. Recheck both the open
    # descriptor and its directory entry, including same-size modifications.
    def identity(info):
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 65536,
                "invalid deployment evidence")
        return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size

    before = identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
    fd = os.open(name, READ, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        require(identity(os.fstat(fd)) == before, "deployment evidence replaced")
        raw = source.read(65537)
        require(len(raw) == before[-1] and identity(os.fstat(fd)) == before
                and identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == before,
                "deployment evidence changed")
        return raw, before


def write_at(directory, name, raw, gid, replace=False):
    # Directory must already be held under exclusive provisioning ownership.
    tmp = ".install-" + uuid.uuid4().hex
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
                 dir_fd=directory)
    with os.fdopen(fd, "wb") as out:
        os.fchown(out.fileno(), -1, gid)
        os.fchmod(out.fileno(), 0o640)
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    if replace:
        os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
    else:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.renameat2(directory, os.fsencode(tmp), directory, os.fsencode(name), 1) != 0:
            raise OSError(ctypes.get_errno(), "exclusive receipt publication failed")
    os.fsync(directory)


def protected_binary(path):
    with protected_dir(os.path.dirname(canonical(path)), {0}) as parent:
        fd = os.open(os.path.basename(path), READ, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o6022 == 0,
                    "untrusted package binary")
        finally:
            os.close(fd)


def launch_environment(dotnet, account):
    return {"DOTNET_ROOT": os.path.dirname(dotnet), "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
           "HOME": account.pw_dir, "PATH": "/usr/bin:/bin"}


WAL_PROFILE = "wal-reader-log.v1.json"


def valid_id(value):
    # Linux reserves the all-ones UID/GID sentinel. Zero is a real identifier.
    return type(value) is int and 0 <= value < 4294967295


def check_database_entry(path):
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        # Probe only suffix variants of the exact requested stem.
        for mask in range(1, 16):
            suffix = "".join(c.lower() if mask & (1 << i) else c for i, c in enumerate("DLDB"))
            try:
                os.lstat(path[:-4] + suffix)
            except FileNotFoundError:
                continue
            raise ValueError("conflicting stored database filename")
    else:
        try:
            name = os.path.basename(os.readlink("/proc/self/fd/" + str(fd)))
            require(len(name) > 5 and name.endswith(".DLDB"), "invalid stored database filename")
        finally:
            os.close(fd)


def wal_binding(reg, service, reader):
    # Construct one strictly bound reader entry at a time.
    require(valid_id(service) and valid_id(reader), "invalid WAL UID")
    require(reg["service_principal"] == "uid:" + str(service) and len(reg["databases"]) == 1
            and "automatic_locations" not in reg, "WAL requires one explicit registration")
    entry = reg["databases"][0]
    require(entry.get("automatic_first_setup", False) is False, "explicit WAL setup required")
    target = entry["target"]
    db, support = canonical(target["database_path"]), canonical(target["instance_root"])
    stem, extension = os.path.splitext(db)
    require(stem == support and extension == ".DLDB" and os.path.basename(support) != ".uddl-wal-stages",
            "registered WAL path mismatch")
    check_database_entry(db)
    for field, size in (("signer", 64), ("ledger_id", 64), ("genesis_hash", 128)):
        value = target[field]
        require(isinstance(value, str) and len(value) == size and all(c in "0123456789abcdef" for c in value),
                "invalid target identity")
    return dict(version=1, service_uid=service, reader_uid=reader, database=db, support=support,
                instance=identifier(target["instance_id"]), signer=target["signer"],
                ledger=target["ledger_id"], genesis=target["genesis_hash"])


def wal_bindings(reg, service, reader):
    require(valid_id(service) and valid_id(reader) and
            reg["service_principal"] == "uid:" + str(service), "WAL role mismatch")
    rows = reg["databases"]
    automatic = reg.get("version") == 3 and "automatic_locations" in reg
    require(isinstance(rows, list) and len(rows) <= 64 and (rows or automatic), "missing WAL locations")
    if automatic:
        roots = reg["automatic_locations"]
        require(set(roots) == {"service_parent", "checkpoint_parent"}, "unexpected catalog roots")
        paths = [canonical(roots[key]) for key in ("service_parent", "checkpoint_parent")]
        require(os.path.commonpath(paths) not in paths, "overlapping catalog locations")
    else:
        require("automatic_locations" not in reg, "unqualified catalog")
        paths = []
    explicit = dict(reg)
    explicit.pop("automatic_locations", None)
    stamps = [wal_binding(dict(explicit, databases=[row]), service, reader) for row in rows]
    # No row may share or contain another target's state. The data parent
    # may be shared. Each stage directory belongs to its own support root.
    for stamp, row in zip(stamps, rows):
        for path in (stamp["database"], stamp["support"], canonical(row["service_root"]),
                     canonical(row["checkpoint_root"])):
            require(all(os.path.commonpath([path, old]) not in (path, old) for old in paths),
                    "overlapping WAL target paths")
            paths.append(path)
    return stamps


def wal_acl(uid, access, owner):
    # Example ACL used by the split-account fixtures only.
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, rights, who) for tag, rights, who in (
        (1, owner, 0xffffffff), (2, access, uid), (4, 0, 0xffffffff),
        (16, access, 0xffffffff), (32, 0, 0xffffffff)))


def require_wal_integrity(mode):
    # The group mode bits include the effective POSIX ACL mask. Actual access
    # is checked by the caller's opens, including on inherited projection files.
    require(mode & 0o022 == 0, "WAL resource permits non-owner writes")


def wal_new_file(parent, name, data, owner, mode):
    # Fresh entries only. Never repair, truncate or take over an existing sink.
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fchown(fd, owner, -1)
        os.fchmod(fd, mode)
        os.fsync(fd)


def wal_new_directory(parent, name, owner, initialize=None):
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        st = os.fstat(fd)
        def check_name():
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(named.st_mode) and stat.S_IMODE(named.st_mode) == 0o700
                    and os.path.samestat(st, named), "unexpected WAL directory or replacement")

        check_name()
        require(not os.listdir(fd) and
                os.access(".", os.R_OK | os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True),
                "fresh WAL directory unavailable")
        if initialize:
            initialize(fd)
            check_name()
        os.fchown(fd, owner, -1)
        os.fsync(fd)
        check_name()
    finally:
        os.close(fd)
    os.fsync(parent)


def wal_role_hashes(reader, writer, manifest):
    digest = hashlib.sha256(writer).hexdigest()
    descriptor = decode(manifest)
    require(reader and writer and reader != writer and isinstance(descriptor, dict) and
            type(descriptor.get("version")) is int and descriptor ==
            {"format": "UDDL-PROJECTION-ENGINE", "version": 1, "sqlite_sha256": digest},
            "separate pinned WAL reader and projector required")
    return dict(reader=hashlib.sha256(reader).hexdigest(), projector=digest)


def wal_modules(args, reg):
    # The provisioner installs the projector pair in the registered service
    # directory between create and verify. Never replace it on launch.
    package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    isolated = args.action.startswith("isolated-")
    managed = package if isolated else os.path.join(package, "managed")
    require(os.path.dirname(args.cli) == managed and (not isolated or args.package == package),
            "matched installed Linux package required")
    lib, desc = "libsqlite3.projector.so", "projection-engine.v1.json"
    with protected_dir(managed, {0}) as binaries, protected_dir(os.path.join(package, "projector"), {0}) as engine:
        reader = read_at(binaries, "libsqlite3-uddl.so", 0, {0o644}, 64 * 1024 * 1024)
        writer = read_at(engine, lib, 0, {0o644}, 64 * 1024 * 1024)
        manifest = read_at(engine, desc, 0, {0o644}, 4096)
    hashes = wal_role_hashes(reader, writer, manifest)
    if args.action not in ("create", "isolated-create"):
        for row in reg["databases"]:
            service_root = canonical(row["service_root"])
            with protected_dir(service_root, {0, args.uid}, args.uid, {0o700}) as installed:
                require(read_at(installed, desc, args.uid, {0o600}, 4096) == manifest and
                        read_at(installed, lib, args.uid, {0o600}, len(writer)) == writer,
                        "registered WAL projector differs from package")
    return hashes


def wal_stage_path(stamp):
    return os.path.join(stamp["support"], ".uddl-wal-stages")


def wal_target(args, stamp, *, new_location=False):
    service, reader = args.uid, args.reader_uid
    support = stamp["support"]
    parent = os.path.dirname(support)
    fresh = new_location or args.action in ("create", "isolated-create")
    with protected_dir(parent, {0, service}, service) as data, \
            protected_dir(support, {0, service}, service) as root:
        mount = local_ext4(data)
        require(local_ext4(root) == mount, "adjacent WAL support must share the data mount")
        for name in ("instance.identity.json", "signing-key.v1.json"):
            # Inspect metadata only, never read or grant access to key bytes.
            fd = os.open(name, READ, dir_fd=root)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == service and info.st_nlink == 1,
                        "invalid identity file")
                require_wal_integrity(info.st_mode)
            finally:
                os.close(fd)
        stage_path = wal_stage_path(stamp)
        stages = os.path.basename(stage_path)
        if fresh:
            require("eventlog" not in os.listdir(root),
                    "prior reader evidence exists")
            if stages not in os.listdir(root):
                wal_new_directory(root, stages, service)
        with protected_dir(stage_path, {0, service}, service, {0o700}) as stage:
            require(local_ext4(stage) == mount and os.fstat(stage).st_dev == os.fstat(data).st_dev,
                    "private local WAL stage required")
            stage_id = os.fstat(stage).st_ino

        def initialize(leaf):
            wal_new_directory(leaf, "health", reader)
            wal_new_file(leaf, "allocation.lock", b"", reader, 0o600)
            rotation = dict(Version=1, Floor="0001-01-01", Highest="0001-01-01", Dates={}, Reserved={}, Owners={})
            wal_new_file(leaf, "rotation.v1.json", encode(rotation), reader, 0o600)
        if fresh:
            wal_new_directory(root, "eventlog", reader, initialize)
        leaf = os.open("eventlog", DIRECTORY, dir_fd=root)
        try:
            require(local_ext4(leaf) == mount, "reader log must share the protected support mount")
            health = os.stat("health", dir_fd=leaf, follow_symlinks=False)
            lock = os.stat("allocation.lock", dir_fd=leaf, follow_symlinks=False)
            rotation = os.stat("rotation.v1.json", dir_fd=leaf, follow_symlinks=False)
            for st, mode in ((os.fstat(leaf), 0o40700), (health, 0o40700), (lock, 0o100600), (rotation, 0o100600)):
                require(st.st_uid == reader and st.st_mode == mode and st.st_dev == os.fstat(root).st_dev and
                        (stat.S_ISDIR(mode) or st.st_nlink == 1), "untrusted reader sink")
            require(rotation.st_size > 0, "missing reader initialization")
            stamp.update(support_inode=str(os.fstat(root).st_ino), leaf_inode=str(os.fstat(leaf).st_ino),
                         lock_inode=str(lock.st_ino), health_inode=str(health.st_ino))
        finally:
            os.close(leaf)
        require(len(encode(stamp)) <= 8192, "oversized WAL binding")
        return stage_id


def publish_profile(config, name, raw):
    tmp = ".wal-reader-" + uuid.uuid4().hex
    wal_new_file(config, tmp, raw, 0, 0o444)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(config, os.fsencode(tmp), config, os.fsencode(name), 1) != 0:
        raise OSError(ctypes.get_errno(), "exclusive WAL binding publication failed")
    os.fsync(config)


def prepare_reader(args, settings):
    # Operator part of provisioning a new physical location. No catalog write,
    # database access grant, registry edit or service restart. An authenticated
    # Identity call is independently required to register the prepared location.
    require(args.input and "catalog_id" in settings["wal"], "automatic catalog not configured")
    path = canonical(args.input)
    with protected_dir(os.path.dirname(path), {0}) as fd:
        target = decode(read_at(fd, os.path.basename(path), 0, {0o600}, 8192))
    require(set(target) == {"database_path", "instance_root", "instance_id", "signer", "ledger_id", "genesis_hash"},
            "unexpected location fields")
    stamp = wal_binding(dict(service_principal="uid:" + str(args.uid), databases=[dict(target=target)]),
                        args.uid, args.reader_uid)
    with protected_dir(args.state, {0, args.uid}, args.uid, {0o700}) as state:
        registry = decode(read_at(state, os.path.basename(args.registry), args.uid, {0o600}, 2 * 1024 * 1024))
        require(hashlib.sha256(encode(registry)).hexdigest() == settings["wal"]["registry_sha256"],
                "protected registry changed")
    excluded = [args.state, args.deployment, *registry["automatic_locations"].values()]
    for row in registry["databases"]:
        excluded.extend([row["target"]["database_path"], row["target"]["instance_root"],
                         row["service_root"], row["checkpoint_root"]])
    require(len(registry["databases"]) < 64 and all(os.path.commonpath([path, old]) not in (path, old)
            for path in (stamp["database"], stamp["support"]) for old in excluded), "reserved location")
    key = hashlib.sha256(stamp["support"].encode("utf-8")).hexdigest()
    leaf = "wal-location-" + key + ".json"
    with protected_dir(os.path.dirname(PROFILE), {0}, 0) as config:
        require(leaf not in os.listdir(config), "location already provisioned")
        profile = decode(read_at(config, WAL_PROFILE, 0, {0o444}, 540672))
        require(all(row["support"] != stamp["support"] for row in profile["targets"]), "existing binding")
        stage = wal_target(args, stamp, new_location=True)
        raw = encode(dict(version=1, registry_id=settings["registry_id"], location_id=str(uuid.uuid4()),
                          stage_inode=str(stage), target=stamp))
        require(len(raw) <= 16384, "oversized location")
        publish_profile(config, leaf, raw)
        require(read_at(config, leaf, 0, {0o444}, 16384) == raw, "location readback failed")


def wal_resources(args, reg):
    stamps = wal_bindings(reg, args.uid, args.reader_uid)
    modules = wal_modules(args, reg)
    fresh = args.action in ("create", "isolated-create")
    catalog = "automatic_locations" in reg
    with protected_dir(os.path.dirname(PROFILE), {0}, 0) as config:
        if fresh:
            require(WAL_PROFILE not in os.listdir(config), "prior reader evidence exists")
        stages = [wal_target(args, stamp) for stamp in stamps]
        # Keep singleton bytes and launch evidence identical. Publish the entire
        # ordered set in one exclusive operation, never a partial reader grant.
        single = len(stamps) == 1 and not catalog
        payload = stamps[0] if single else dict(version=2, registry_id=identifier(reg["registry_id"]),
                service_uid=args.uid, reader_uid=args.reader_uid, automatic=catalog,
                projector=modules["projector"], targets=stamps)
        raw = encode(payload)
        limit = 8192 if single else 540672
        require(len(raw) <= limit, "oversized WAL profile")
        if fresh:
            publish_profile(config, WAL_PROFILE, raw)
        require(read_at(config, WAL_PROFILE, 0, {0o444}, limit) == raw, "WAL reader binding mismatch")
        evidence = {"modules": modules, "reader_profile_sha256": hashlib.sha256(raw).hexdigest()}
        if single:
            evidence["stage_inode"] = stages[0]
        else:
            evidence["stage_inodes"] = stages
        if catalog:
            evidence.update(catalog_id=reg["registry_id"], registry_sha256=hashlib.sha256(encode(reg)).hexdigest())
        return evidence


def effective(args, isolated=False):
    directory, state, registry = map(canonical, (args.deployment, args.state, args.registry))
    require(os.path.dirname(registry) == state and
            os.path.commonpath([directory, state]) not in (directory, state), "state/registry/deployment mismatch")
    uid = args.uid
    require(valid_id(uid), "invalid service UID")
    with protected_dir(os.path.dirname(PROFILE), {0}) as p:
        profile = decode(read_at(p, os.path.basename(PROFILE), 0, {0o600, 0o640, 0o644}, 4096))
        require(set(profile) == {"version", "service_uid", "socket_path"} and
                type(profile["version"]) is int and profile["version"] == 1 and
                type(profile["service_uid"]) is int and profile["service_uid"] == uid, "installed service UID mismatch")
    args.listener_path = profile["socket_path"]
    account = pwd.getpwuid(uid)
    require(valid_id(account.pw_gid), "invalid service GID")
    with protected_dir(state, {0, uid}, uid, {0o700}) as root:
        local_ext4(root)
        registry_bytes = read_at(root, os.path.basename(registry), uid, {0o600}, 2 * 1024 * 1024)
        args.registry_digest = hashlib.sha256(registry_bytes).hexdigest()
        reg = decode(registry_bytes)
        if isolated:
            require(os.path.basename(registry) == "registry.json" and
                    reg.get("format") == "UDDL-SERVICE-REGISTRY" and
                    type(reg.get("version")) is int and reg["version"] in (1, 2, 3) and
                    reg.get("service_principal") == "uid:" + str(uid) and
                    isinstance(reg.get("databases"), list), "invalid published registry")
            identifier(reg["registry_id"])
        else:
            marker = decode(read_at(root, "eventlog-host.v1.json", uid, {0o600}))
            require(reg.get("format") == "UDDL-SERVICE-REGISTRY" and marker.get("format") == "UDDL-EVENTLOG-HOST"
                    and marker.get("version") == 1 and marker["registry_id"] == reg["registry_id"]
                    and marker["service_principal"] == reg["service_principal"] == "uid:" + str(uid),
                    "registry and explicit eventlog provisioning are not bound")
            identifier(reg["registry_id"])
            require(type(reg.get("version")) is int and reg["version"] in (1, 2, 3) and
                    isinstance(reg.get("databases"), list) and set(marker) ==
                    {"format", "version", "registry_id", "service_principal", "locations"} and
                    isinstance(marker["locations"], list) and len(marker["locations"]) <= 64,
                    "unsupported registry or host marker")
            digests, locations = set(), set()
            for row in marker["locations"]:
                require(set(row) == {"target_digest", "location_id"}, "invalid host location")
                digest = row["target_digest"]
                require(isinstance(digest, str) and len(digest) == 64 and
                        all(c in "0123456789abcdef" for c in digest) and digest not in digests and
                        identifier(row["location_id"]) not in locations, "invalid or duplicate host location")
                digests.add(digest)
                locations.add(row["location_id"])
        with protected_dir(os.path.join(state, "eventlog"), {0, uid}, uid, {0o700}) as log:
            local_ext4(log)
            if not isolated:
                read_at(log, "rotation.v1.json", uid, {0o600}, 2 * 1024 * 1024)
                read_at(log, "allocation.lock", uid, {0o600})
            data_identity = [os.fstat(root).st_dev, os.fstat(root).st_ino,
                             os.fstat(log).st_dev, os.fstat(log).st_ino]
    for path in (args.dotnet, args.cli):
        protected_binary(path)
    require((isolated or os.path.basename(args.cli) == "ledgerctl.dll") and os.path.basename(args.dotnet) == "dotnet",
            "expected installed runtime and Ledger CLI")
    # Management and WAL provisioning continue to use the installed CLI.
    command = [args.dotnet, args.cli]
    if not isolated and getattr(args, "optional_host", False):
        package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        host = os.path.join(package, "host", "UDDL.DashboardHost")
        protected_binary(host)
        command = [host]
    argv = [*command, "service", "run", "--registry", registry]
    env = launch_environment(args.dotnet, account)
    # Check access with the exact launch UID/GID and no supplementary privileges.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
            os.setresuid(uid, uid, uid)
            usable = (os.access(state, os.R_OK | os.W_OK | os.X_OK) and
                      os.access(os.path.join(state, "eventlog"), os.R_OK | os.W_OK | os.X_OK) and
                      os.access(registry, os.R_OK) and os.access(args.dotnet, os.X_OK) and os.access(args.cli, os.R_OK) and
                      (len(command) == 2 or os.access(command[0], os.X_OK)))
        except OSError:
            usable = False
        os._exit(0 if usable else 1)
    require(os.waitpid(pid, 0)[1] == 0, "effective service account cannot use the launch configuration")
    settings = {"argv": argv, "env": env, "uid": uid, "gid": account.pw_gid,
                "registry_id": reg["registry_id"], "effective_directories": data_identity}
    if isolated:
        settings.update(registry_sha256=hashlib.sha256(registry_bytes).hexdigest(),
                        socket_path=profile["socket_path"], registry=registry, state=state,
                        service_eventlog=os.path.join(state, "eventlog"))
    settings["wal"] = wal_resources(args, reg)
    return settings


def verify_isolated_package(args):
    # The supervisor supplies the protected package and independently retained seal.
    from isolated_profile import load, relative, verify

    root = canonical(args.package)
    with protected_dir(root, {0}) as package_dir:
        inventory = read_at(package_dir, "SHA256SUMS", 0, {0o400, 0o440, 0o444, 0o600, 0o640, 0o644},
                            2 * 1024 * 1024)
        require(hashlib.sha256(inventory).hexdigest() == args.inventory_sha256, "package seal mismatch")
        profile = load(root, installed=True)
    sealed = {}
    for line in inventory.decode("utf-8").splitlines():
        expected, separator, name = line.partition("  ./")
        require(separator and len(expected) == 64 and name not in sealed, "invalid package seal entry")
        path = os.path.join(root, relative(name))
        protected_binary(path)
        verify(root, name, expected)
        sealed[name] = expected
    for key, digest in (("ledgerctl", args.cli_sha256), ("sqlite", args.sqlite_sha256)):
        require(sealed.get(profile[key]) == digest, "selected artifact differs from retained seal")
    require(args.cli == os.path.join(root, profile["ledgerctl"]), "selected CLI mismatch")
    require(os.path.basename(args.dotnet) == "dotnet", "expected installed dotnet runtime")
    protected_binary(args.dotnet)
    verify(os.path.dirname(args.dotnet), os.path.basename(args.dotnet), args.dotnet_sha256)
    return {"inventory_sha256": args.inventory_sha256,
            "dotnet": {"path": args.dotnet, "sha256": args.dotnet_sha256},
            "ledgerctl": {"path": args.cli, "sha256": args.cli_sha256},
            "sqlite": {"path": os.path.join(root, profile["sqlite"]), "sha256": args.sqlite_sha256}}


def provision_isolated(args):
    account = pwd.getpwuid(args.uid)
    require(valid_id(account.pw_gid), "invalid service GID")
    state = canonical(args.state)
    registry = canonical(args.registry)
    source = canonical(args.input)
    require(registry == os.path.join(state, "registry.json") and source != registry,
            "isolated publication requires a new registry in the state root")
    with protected_dir(state, {0, args.uid}, args.uid, {0o700}) as root:
        local_ext4(root)
        require("registry.json" not in os.listdir(root), "registry destination already exists")
    with protected_dir(os.path.dirname(source), {0, args.uid}) as parent:
        source_fd = os.open(os.path.basename(source), READ, dir_fd=parent)
        try:
            info = os.fstat(source_fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    info.st_uid in (0, args.uid) and not info.st_mode & 0o022, "unprotected registry input")
        finally:
            os.close(source_fd)
    env = launch_environment(args.dotnet, account)
    def command(operation, *arguments):
        result = subprocess.run([args.dotnet, args.cli, "service", operation, *arguments],
                                user=args.uid, group=account.pw_gid, extra_groups=[], env=env,
                                cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True)
        row = decode(result.stdout)
        require(row.get("ok") is True and row.get("operation") == "service." + operation,
                "unexpected administration result")
        return row

    provisioned = command("provision", "--registry", source)
    published = command("registry-publish", "--input", source, "--output", registry)
    with protected_dir(state, {0, args.uid}, args.uid, {0o700}) as root:
        raw = read_at(root, "registry.json", args.uid, {0o600}, 2 * 1024 * 1024)
    require(identifier(decode(raw)["registry_id"]) == published["registry_id"] == provisioned["registry_id"]
            and hashlib.sha256(raw).hexdigest() == published["sha256"],
            "administration results differ from the published registry")


def isolated_receipt(args, deploy, gid):
    artifacts = verify_isolated_package(args)
    account = {"kind": "POSIX_UID", "value": str(args.uid)}
    if args.action == "isolated-create":
        state = canonical(args.state)
        require(os.path.dirname(canonical(args.registry)) == state
                and os.path.basename(args.registry) == "registry.json"
                and os.path.commonpath([args.deployment, state]) not in (args.deployment, state),
                "state/registry/deployment mismatch")
        require(args.expect is None, "fresh deployment required")
        require(not any(n == NAME or n.startswith(".install-")
                        for n in os.listdir(deploy)), "prior installation evidence exists")
        provision_isolated(args)
    settings = effective(args, isolated=True)
    if args.action == "isolated-create":
        installation = str(uuid.uuid4())
        require(installation != settings["registry_id"], "installation identity collision")
        raw = make(args.deployment, args.state, account, installation, "1")
        confirm_deployment(args.deployment, deploy)
        write_at(deploy, NAME, raw, gid)
    received_raw, identity = deployment_evidence(deploy, NAME)
    if args.action == "isolated-create":
        require(received_raw == raw, "published receipt readback mismatch")
    raw = received_raw
    received = validate(raw, args.deployment)
    expected = make(args.deployment, args.state, account, received["installation_id"], "1")
    require(raw == expected, "effective isolated binding differs from receipt")
    settings.update(artifacts=artifacts, receipt_sha256=hashlib.sha256(raw).hexdigest(),
                    receipt=os.path.join(args.deployment, NAME))
    launch_digest = hashlib.sha256(encode(settings)).hexdigest()
    if args.action != "isolated-create":
        require(args.expect_launch_sha256 == launch_digest, "effective launch differs from retained inputs")
        require(args.expect == received["configuration_id"], "installation receipt differs from retained identity")
    require(deployment_evidence(deploy, NAME) == (raw, identity), "isolated receipt changed")
    confirm_deployment(args.deployment, deploy)
    settings["launch_sha256"] = launch_digest
    return received["configuration_id"], settings


def configure(args):
    require(valid_id(args.uid) and valid_id(args.reader_uid), "invalid service or reader UID")
    directory = canonical(args.deployment)
    gid = args.collector_gid
    require(0 <= gid < 4294967295, "invalid authorized collector group")
    with deployment_dir(directory) as deploy:
        local_ext4(deploy)
        fcntl.flock(deploy, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action.startswith("isolated-"):
            return isolated_receipt(args, deploy, gid)
        confirm_deployment(directory, deploy)
        if args.action == "create":
            require(args.expect is None, "first installation has no prior receipt")
            try:
                os.stat(NAME, dir_fd=deploy, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("installation receipt already exists")
            # A missing receipt in a used deployment is uncertain. Never regenerate an identity.
            require(not any(n.startswith((".uddl-association-", ".install-")) for n in os.listdir(deploy)),
                    "prior provisioning evidence exists")
            settings = effective(args)
            installation, rev = str(uuid.uuid4()), 1
            require(installation != settings["registry_id"], "installation identity must be independently allocated")
        else:
            oldraw, receipt_id = deployment_evidence(deploy, NAME)
            old = validate(oldraw, directory)
            require(args.expect == old["configuration_id"], "stale or mismatched trusted launch association")
            installation, rev = old["installation_id"], int(old["revision"])
            require(oldraw == make(directory, old["service_state_root"], old["service_account"],
                                   installation, str(rev)), "noncanonical prior receipt")
            old_name = ".uddl-association-" + old["configuration_id"]
            oldassoc, association_id = deployment_evidence(deploy, old_name)

            def confirm_prior():
                require(deployment_evidence(deploy, old_name) == (oldassoc, association_id)
                        and deployment_evidence(deploy, NAME) == (oldraw, receipt_id), "prior evidence changed")
                confirm_deployment(directory, deploy)


            prior = decode(oldassoc)
            require(prior["receipt_utf8"].encode("utf-8") == oldraw and prior["receipt_sha256"] == hashlib.sha256(oldraw).hexdigest(),
                    "incomplete prior mapping")
            settings = effective(args)
            confirm_prior()
            if args.action != "update":
                require(prior["launch"] == settings and
                        oldraw == make(directory, args.state, {"kind": "POSIX_UID", "value": str(args.uid)},
                                       installation, str(rev)), "effective launch differs from receipt")
                if args.action == "prepare-reader":
                    prepare_reader(args, settings)
                # Runtime observation only, outside the persisted launch association.
                settings.update(socket_path=args.listener_path, registry=args.registry,
                                registry_sha256=args.registry_digest)
                return old["configuration_id"], settings
            old_uid = int(old["service_account"]["value"])
            with protected_dir(old["service_state_root"], {0, old_uid}, old_uid, {0o700}) as old_state:
                with protected_dir(old["eventlog_directory"], {0, old_uid}, old_uid, {0o700}) as old_logs:
                    local_ext4(old_state)
                    local_ext4(old_logs)
                    previous_dirs = [os.fstat(old_state).st_dev, os.fstat(old_state).st_ino,
                                     os.fstat(old_logs).st_dev, os.fstat(old_logs).st_ino]
                    require(previous_dirs == prior["launch"]["effective_directories"],
                            "prior retained log directory is no longer available")
            require(rev < 2**63 - 1 and (args.state != old["service_state_root"] or
                    str(args.uid) != old["service_account"]["value"]), "update needs a changed logging configuration")
            rev += 1
        raw = make(directory, args.state, {"kind": "POSIX_UID", "value": str(args.uid)}, installation, str(rev))
        value = validate(raw, directory)
        digest = value["configuration_id"]
        assoc = encode({"receipt_utf8": raw.decode("utf-8"), "receipt_sha256": hashlib.sha256(raw).hexdigest(), "launch": settings})
        require(len(assoc) <= 65536, "launch association exceeds protected reader limit")
        confirm_deployment(directory, deploy)
        write_at(deploy, ".uddl-association-" + digest, assoc, gid)
        if args.action == "update":
            confirm_prior()
        write_at(deploy, NAME, raw, gid, replace=args.action == "update")
        require(deployment_evidence(deploy, NAME)[0] == raw and
                deployment_evidence(deploy, ".uddl-association-" + digest)[0] == assoc, "receipt readback mismatch")
        confirm_deployment(directory, deploy)
        return digest, settings


def launch(settings, control=None):
    from linux_supervisor import supervise
    os.chdir("/")
    os.setgroups([])
    os.setresgid(settings["gid"], settings["gid"], settings["gid"])
    os.setresuid(settings["uid"], settings["uid"], settings["uid"])
    require(os.getresuid() == (settings["uid"],) * 3 and os.getresgid() == (settings["gid"],) * 3,
            "effective service identity mismatch")
    if "socket_path" in settings:
        raise SystemExit(supervise(settings, control))
    # The offline launch-boundary probe uses an inert command without a registry.
    require("registry_id" not in settings, "missing installed listener path")
    os.execve(settings["argv"][0], settings["argv"], settings["env"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["create", "update", "verify", "launch", "prepare-reader",
                                         "isolated-create", "isolated-verify", "isolated-launch"])
    for name in ("deployment", "state", "registry", "dotnet", "cli"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--optional-host", action="store_true",
                        help="select the installed host/UDDL.DashboardHost for normal service hosting")
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--reader-uid", type=int, required=True, help="operator-selected Linux SQL reader UID")
    parser.add_argument("--collector-gid", type=int, required=True)
    parser.add_argument("--expect", help="configuration ID from the retained trusted provisioning association")
    for name in ("package", "inventory-sha256", "cli-sha256", "sqlite-sha256", "dotnet-sha256"):
        parser.add_argument("--" + name)
    parser.add_argument("--input", help="protected registry input for isolated-create or root-owned target for prepare-reader")
    parser.add_argument("--expect-launch-sha256", help="retained isolated launch digest")
    args = parser.parse_args()
    if args.optional_host and args.action.startswith("isolated-"):
        parser.error("--optional-host applies only to the normal installed service")
    if args.action == "isolated-create" and not args.input:
        parser.error("isolated-create requires the protected input registry")
    if args.action.startswith("isolated-") and not all(
            (args.package, args.inventory_sha256, args.cli_sha256, args.sqlite_sha256, args.dotnet_sha256)):
        parser.error("isolated provisioning requires the protected package and sealed artifact hashes")
    digest, settings = configure(args)
    # Release the provisioning directory lock before waiting for the service.
    if args.action in ("launch", "isolated-launch"):
        launch(settings)
    if args.action.startswith("isolated-"):
        print(encode({"configuration_id": digest, "launch": settings}).decode("utf-8"), end="")
    else:
        print(digest)
