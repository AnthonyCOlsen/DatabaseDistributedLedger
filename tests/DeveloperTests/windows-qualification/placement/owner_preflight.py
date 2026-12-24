"""Private source-only preflight. No executable entry point or service authority."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID

SOURCE = "6b2e987661bfc9d31af88ac131e69c0342668665"


class Hold(RuntimeError):
    """Missing authority, prerequisite or attributable observation."""


def need(condition, reason):
    if not condition:
        raise Hold(reason)


def inspect(path, directory=False):
    need(path.is_absolute() and ".." not in path.parts and path.drive.endswith(":"), "local path")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        need(not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "redirected path")
        if part != path or directory:
            need(stat.S_ISDIR(info.st_mode), "directory required")
        else:
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "ordinary distinct file required")
    return info.st_dev, info.st_ino


def digest(path):
    inspect(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def package_snapshot(checkout, revision, retained_digest, installed=None):
    # Inputs must come from the same job's pinned checkout and verified build step.
    need(revision == SOURCE, "unreviewed product")
    build = checkout / "artifacts" / "wal-pilot"
    receipt = build / "package-manifest.json"
    package = installed or build / "package"
    need(digest(receipt) == retained_digest.lower(), "build receipt mismatch")
    m = json.loads(receipt.read_bytes())
    need(m["format"] == "uddl-step2-build-package-v1" and m["platform"] == "win-x64"
         and m["nativeSelection"] == "UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1"
         and m["qualification"] == "compile_and_link_only" and m["tests"] == "NOT_RUN"
         and m["installed"] is False and m["serviceStarted"] is False
         and m["wal"]["installed"] is False, "wrong package profile")
    files = {}
    pending = [package]
    while pending:
        directory = pending.pop()
        inspect(directory, True)
        for path in directory.iterdir():
            if stat.S_ISDIR(path.lstat().st_mode):
                pending.append(path)
                continue
            key = str(path.relative_to(package)).casefold()
            need(key not in files, "ambiguous package path")
            files[key] = (inspect(path), path.stat().st_size, digest(path))
    expected = {}
    for entry in m["files"]:
        name = str(Path(entry["path"])).casefold()
        need(name not in expected, "duplicate manifest entry")
        expected[name] = (entry["bytes"], entry["sha256"].lower())
    need({k: v[1:] for k, v in files.items()} == expected, "package inventory")
    reader = files["sqlite3.dll"][2]
    writer = files[r"projector\sqlite3.projector.dll"][2]
    need(reader != writer and reader == m["wal"]["reader_sha256"]
         and writer == m["wal"]["projector_sha256"], "WAL roles")
    pack = Path(m["hostPack"])
    need(pack.name == "10.0.16" and files["nethost.dll"][2] ==
         digest(pack / "runtimes/win-x64/native/nethost.dll"), "host pack")
    return files


def selected_hostfxr(base, minimum):
    # nethost 10.0.16 get_hostfxr_path with an explicit dotnet_root uses
    # fxr_resolver::get_latest_fxr. A fresh native client can load a newer
    # resolver than the requested framework. Pin one exact stable host only.
    versions = {}
    for child in base.iterdir():
        info = child.lstat()
        if stat.S_ISREG(info.st_mode) and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            continue
        inspect(child, True)
        need(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", child.name),
             "undetermined hostfxr version")
        version = tuple(map(int, child.name.split(".")))
        need(version not in versions and max(version) <= 2147483647, "ambiguous hostfxr")
        versions[version] = child
    need(versions, "missing hostfxr")
    latest = max(versions)
    need(latest >= minimum and latest[:2] in ((10, 0), (11, 0)), "unsupported hostfxr")
    return versions[latest] / "hostfxr.dll"


def registered_runtime(package):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\dotnet\Setup\InstalledVersions\x64",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as key:
        value, kind = winreg.QueryValueEx(key, "InstallLocation")
    need(kind == winreg.REG_SZ, "registered x64 root")
    root = Path(value)
    inspect(root, True)
    config = package / "UserDimensions.Ledger.runtimeconfig.json"
    inspect(config)
    framework = json.loads(config.read_bytes())["runtimeOptions"]["framework"]
    need(framework["name"] == "Microsoft.NETCore.App", "runtime family")
    minimum = tuple(map(int, framework["version"].split(".")))
    need(len(minimum) == 3 and minimum[:2] == (10, 0), "runtime version")
    candidates = {}
    for directory, module in (("host/fxr", "hostfxr.dll"),
                              ("shared/Microsoft.NETCore.App", "coreclr.dll")):
        base = root / directory
        inspect(base, True)
        if module == "hostfxr.dll":
            paths = [selected_hostfxr(base, minimum)]
        else:
            paths = [p / module for p in base.iterdir() if re.fullmatch(r"10\.0\.\d+", p.name)
                     and tuple(map(int, p.name.split("."))) >= minimum]
        need(paths, "missing registered runtime component")
        candidates[module] = {path: digest(path) for path in paths}
    # A candidate is never proof of actual runtime selection.
    return candidates


# One exercise per process, with serialized observations. Only the outer
# LOG_WRITER failure reports this fixed stage. Never copy any observed values.
writer_check = "UNKNOWN"


def reader_modules(observed, package, snapshot, candidates):
    """Consume actual module paths from one independently owned, live native client."""
    global writer_check
    for name in ("sqlite3.dll", "nethost.dll", "hostfxr.dll", "coreclr.dll"):
        module = name.split(".")[0].upper()
        writer_check = module + "_COUNT"
        hits = [p for p in observed if p.name.casefold() == name]
        need(len(hits) == 1, "missing or ambiguous loaded module")
        path = hits[0]
        writer_check = module + "_MATCH"
        if name in candidates:
            need(path in candidates[name] and digest(path) == candidates[name][path], "runtime mismatch")
        else:
            need(path == package / name and inspect(path) == snapshot[name][0]
                 and digest(path) == snapshot[name][2], "reader package mismatch")


def registry_input(root, service, checkpoint, target, principal, registry_id):
    """Reconstruct the expected registry independently from verified initialization."""
    need(root.name in ("ABC", "DEF") and target["instance_root"] == str(root)
         and target["database_path"] == str(root.with_suffix(".DLDB")), "wrong synthetic target")
    need(UUID(registry_id).int != 0, "empty registry identity")
    row = dict(instance_root=str(root), database_path=target["database_path"],
               instance_id=target["instance_guid"], signer=target["public_key_hex"],
               ledger_id=target["ledger_id_hex"], genesis_hash=target["genesis_sha512"])
    db = dict(target=row, service_root=str(service), checkpoint_root=str(checkpoint))
    return dict(format="UDDL-SERVICE-REGISTRY", version=1, registry_id=str(UUID(registry_id)),
                service_principal=principal, databases=[db])


def verified_history(root, target, verifier):
    signer = bytes.fromhex(target["public_key_hex"])
    history = {}
    pending = [root / "BLK"]
    while pending:
        current = pending.pop()
        inspect(current, True)
        for path in current.iterdir():
            if stat.S_ISDIR(path.lstat().st_mode):
                pending.append(path)
            elif path.suffix.casefold() == ".blk":
                inspect(path)
                block = path.read_bytes()
                need(len(block) >= 227 and block[:2] == b"\x01\x03" and
                     block[2:34] == block[58:90] == signer, "unexpected ledger or signer")
                need(verifier.accepts(signer, block[:-64], block[-64:]), "invalid signed block")
                guid = str(UUID(bytes=block[34:50]))
                need(guid not in history, "duplicate block identity")
                history[guid] = block
    need(any(hashlib.sha512(b).hexdigest() == target["genesis_sha512"]
             for b in history.values()), "missing original genesis")
    return history


def readiness_pair(rows, launched, writer, target=None, location=None, generation=None):
    """Only fresh complete records attributable to the independently bound launched process."""
    global writer_check
    writer_check = "READY_CLOCK"
    scope, component, sink = (("HOST", "LEDGER_SERVICE", "SERVICE") if target is None
                              else ("DATABASE", "SQLITE_FORK", "DATABASE"))
    need(writer and 0 <= time.perf_counter() - launched <= 300, "startup deadline or identity")
    writer_check = "READY_RECORDS"
    start = None
    missing = "READY_MISSING"
    for row in rows:
        if (row["writer_id"], row["component"], row["sink"], row["evidence_origin"]) != (
                writer, component, sink, "OBSERVED"):
            continue
        if row["event"] == "COMPONENT_STARTED":
            writer_check = "READY_START"
            need(start is None, "ambiguous start")
            writer_check = "READY_SEQUENCE"
            start = int(row["sequence"])
        writer_check = "READY_RECORDS"
        if row["event"] == "COMPONENT_READY" and row["details"]["ready_scope"] == scope:
            if target is not None and not (location and generation and row["location_id"] == location
                    and row["generation_id"] == generation and row["database_id"] == target["instance_guid"]):
                # Keep searching exactly as before. Only report the last
                # unmatched DATABASE readiness if no row passes.
                if not location or not generation:
                    missing = "READY_INPUT"
                elif row["location_id"] != location:
                    missing = "READY_LOCATION"
                elif row["generation_id"] != generation:
                    missing = "READY_GENERATION"
                else:
                    missing = "READY_DATABASE"
                continue
            writer_check = "READY_ORDER"
            need(start is not None and start < int(row["sequence"]) and time.perf_counter() - launched <= 300,
                 "unattributed or late readiness")
            return start, int(row["sequence"])
    writer_check = missing
    raise Hold("missing startup observations")
