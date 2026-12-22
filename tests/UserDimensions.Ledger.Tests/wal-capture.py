"""Run with Python -IB and the target test DLL from a fresh, private writable directory.
Linux requires a non-root account, trusted ancestors and qualified local ext4.
Only the fixture creator uses SQLite. The inspected directory is retained.
"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile


def require(ok, name):
    if not ok:
        raise RuntimeError(name)


def inventory(root):
    files = {}
    supports = (root / "closed", root / "absent")
    entries = [root, *sorted(root.iterdir())]
    for support in supports:
        require(stat.S_ISDIR(support.lstat().st_mode), "expected support directory")
        entries.extend(sorted(support.iterdir()))
    for p in entries:
        s = p.lstat()
        directory = p == root or p in supports
        require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode), "unexpected entry")
        files[p.relative_to(root).as_posix()] = [
            s.st_mode, s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns,
            None if directory else hashlib.sha256(p.read_bytes()).hexdigest()]
    return files


def run():
    dll = Path(sys.argv[1]).resolve(strict=True)
    require(dll.name == "UserDimensions.Ledger.Tests.dll", "test executable")
    linux = sys.platform == "linux"
    require(os.name == "nt" or (linux and os.geteuid() != 0), "fixture platform or identity")
    root = Path(tempfile.mkdtemp(prefix="wal-capture-", dir=Path.cwd()))
    # Both registered targets have support directories, even when the
    # projection itself is missing. Neither may gain files during capture.
    for name in ("closed", "absent"):
        (root / name).mkdir(mode=0o700)
    db = root / "closed.DLDB"
    os.close(os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    connection = sqlite3.connect(db)
    try:
        require(connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "WAL selection")
        connection.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY, payload BLOB)")
        connection.execute("INSERT INTO sample VALUES(7,zeroblob(131072))")
        connection.commit()
        require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
        require(connection.execute("SELECT id,length(payload) FROM sample").fetchall() == [(7, 131072)], "row")
        require(all((root / (db.name + s)).is_file() for s in ("-wal", "-shm")), "live fixture sidecars")
    finally:
        connection.close()

    # No sidecar removal. Natural cleanup on close must have succeeded.
    (root / "writable-parent.control").write_bytes(b"offline fixture\n")
    before = inventory(root)
    require(set(before) == {".", "closed", "absent", db.name, "writable-parent.control"} and
            os.access(root, os.W_OK), "writable parent and empty support directories")
    original = db.read_bytes()
    require(original[:16] == b"SQLite format 3\0" and original[18:20] == b"\x02\x02", "WAL mode on disk")
    digest = hashlib.sha512(original).hexdigest()
    print("fixture", root.name, "SQLite", sqlite3.sqlite_version, "bytes", len(original), "sha512", digest)
    print("before", json.dumps(before, sort_keys=True), flush=True)
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="1")
    fds = []
    try:
        if linux:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME
            fds.append(os.open(root, flags | os.O_DIRECTORY))
            fds.append(os.open(db.name, flags, dir_fd=fds[0]))
            env.update(UDDL_CAPTURE_TEST_PARENT=str(fds[0]), UDDL_CAPTURE_TEST_IMAGE=str(fds[1]))
        child = subprocess.run(["dotnet", str(dll), "--wal-capture", digest], cwd=root, env=env,
                               capture_output=True, text=True, timeout=30, pass_fds=tuple(fds))
    finally:
        for fd in reversed(fds):
            os.close(fd)
        after = inventory(root)
        print("after", json.dumps(after, sort_keys=True))
        require(before == after and db.read_bytes() == original, "directory or database changed")
    print(child.stdout, end="")
    print(child.stderr, file=sys.stderr, end="")
    lines = child.stdout.splitlines()
    require(child.returncode == 0 and not child.stderr and len(lines) == len(set(lines)) == (16 if linux else 5)
            and all(line.startswith("PASS ") for line in lines), "capture checks")
    print("PASS unchanged writable directory inventory and database bytes")
    print("Linux descriptor capture" if linux else "Windows shared positional read only, Linux metadata NOT RUN")


if __name__ == "__main__":
    run()
