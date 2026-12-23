"""Run only in an explicitly allocated offline, synthetic fixture namespace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def test(fixture, module):
    fixture = Path(fixture)
    module = module.absolute()
    cli = module.parent / "managed" / "ledgerctl.dll"
    check(cli.is_file(), "pass the standard Linux package installation directory")
    check(os.geteuid() == 0 and fixture == Path("/fixture") and fixture.is_dir() and
          list(fixture.iterdir()) == [], "fresh /fixture volume required")
    profile = Path("/etc/uddl/service.json")
    check(not profile.exists() and profile.parent.is_dir() and not list(profile.parent.iterdir()), "unused fixture profile required")
    # The image already supplies nobody; no account creation and no service process.
    uid = 65534
    profile.write_text(json.dumps({"version": 1, "service_uid": uid, "socket_path": "/run/unused-test.sock"}))
    profile.chmod(0o644)
    deploy = fixture / "deployment"
    deploy.mkdir(mode=0o700)
    registry_id = str(uuid.uuid4())

    # Both state revisions describe the same empty automatic catalog.
    catalog = {"service_parent": str(fixture / "locations"),
               "checkpoint_parent": str(fixture / "checkpoints")}

    def state(name):
        root = fixture / name
        root.mkdir(mode=0o700)
        (root / "eventlog").mkdir(mode=0o700)
        data = {"registry.json": {"format": "UDDL-SERVICE-REGISTRY", "version": 3, "databases": [], "registry_id": registry_id,
                                  "service_principal": "uid:65534", "automatic_locations": catalog},
                "eventlog-host.v1.json": {"format": "UDDL-EVENTLOG-HOST", "version": 1,
                                          "registry_id": registry_id, "service_principal": "uid:65534", "locations": []},
                "eventlog/rotation.v1.json": {"Version": 1}, "eventlog/allocation.lock": {}}
        for leaf, value in data.items():
            file = root / leaf
            file.write_text(json.dumps(value))
            file.chmod(0o600)
            os.chown(file, uid, uid)
        for path in (root / "eventlog", root):
            os.chown(path, uid, uid)
        return root

    first = state("host-one")
    second = state("host-two")
    runtime = os.path.realpath("/usr/bin/dotnet")
    target = deploy / "uddl-eventlog-installation.v1.json"

    def run(action, root, expected=None, uid_value=uid, ok=True):
        cmd = [sys.executable, "-I", "-B", str(module / "install-linux.py"), action,
               "--deployment", str(deploy), "--state", str(root), "--registry", str(root / "registry.json"),
               "--dotnet", runtime, "--cli", str(cli), "--uid", str(uid_value), "--reader-uid", str(uid),
               "--collector-gid", "0"]
        if expected is not None:
            cmd += ["--expect", expected]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        check((proc.returncode == 0) == ok, proc.stderr[-320:] or "unexpected installer success")
        return proc.stdout.strip()

    run("verify", first, "0" * 64, ok=False)
    print("PASS missing receipt refuses verify")
    digest = run("create", first)
    initial = target.read_bytes()
    obj = json.loads(initial)
    fields = [obj["installation_id"], "1", str(deploy), "POSIX_UID", str(uid), str(first), str(first / "eventlog")]
    parts = [s.encode() for s in fields]
    independent = hashlib.sha256(b"UDDL-EVENTLOG-INSTALLATION-V1\n" +
        b"".join(str(len(s)).encode() + b":" + s for s in parts)).hexdigest()
    check(digest == independent and obj["configuration_id"] == digest and initial.endswith(b"\n") and
          obj["service_account"]["value"] == str(uid) and uuid.UUID(obj["installation_id"]).int and
          obj["installation_id"] != registry_id, "receipt encoding or identity")
    check(target.stat().st_mode & 0o777 == 0o640, "unexpected provisioner default mode")
    check(run("verify", first, digest) == digest and target.read_bytes() == initial, "restart changed receipt")
    run("create", first, ok=False)
    print("PASS first durable receipt, independent digest, reuse and no overwrite")
    run("verify", second, digest, ok=False)
    run("verify", first, digest, uid_value=1000, ok=False)
    run("verify", first, "a" * 64, ok=False)
    print("PASS wrong launch route, UID and revision association refused")
    # Only synthetic evidence owned by this isolated control is changed.
    target.chmod(0o666)
    check(run("verify", first, digest) == digest and target.read_bytes() == initial,
          "operator-selected write access changed receipt verification")
    target.chmod(0o640)
    for replacement in (initial.rstrip(), b"\xef\xbb\xbf" + initial,
                        initial.replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1'),
                        initial.replace(b'"revision":"1"', b'"revision":"01"'),
                        initial.replace(b'"schema_version":1', b'"schema_version":2'),
                        initial.replace(b'"schema_version":1', b'"unexpected":null,"schema_version":1'),
                        initial.replace(digest.encode(), b"f" * 64), b" " * 65536 + b"\n"):
        target.write_bytes(replacement)
        run("verify", first, digest, ok=False)
    target.write_bytes(initial)
    print("PASS writable receipt accepted unchanged. Invalid LF/BOM, duplicate/unknown keys, revision, version, digest and size refused")
    moved = deploy / "held-original"
    target.rename(moved)
    target.symlink_to(moved)
    run("verify", first, digest, ok=False)
    target.unlink()
    moved.rename(target)
    print("PASS redirected receipt refused")
    held = first / "original-eventlog"
    (first / "eventlog").rename(held)
    run("update", second, digest, ok=False)
    check(target.read_bytes() == initial, "unavailable previous mapping was replaced")
    held.rename(first / "eventlog")
    print("PASS update preserves receipt when prior retained logs are unavailable")
    new_digest = run("update", second, digest)
    revised = json.loads(target.read_bytes())
    check(new_digest != digest and revised["revision"] == "2" and revised["installation_id"] ==
          obj["installation_id"] and (deploy / (".uddl-association-" + digest)).is_file(), "revision history")
    run("verify", second, digest, ok=False)
    run("verify", second, new_digest)
    print("PASS changed configuration retains installation ID and prior mapping; stale revision refused")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("fixture")
    parser.add_argument("module", type=Path, help="standard Linux package installation directory")
    args = parser.parse_args()
    test(args.fixture, args.module)
