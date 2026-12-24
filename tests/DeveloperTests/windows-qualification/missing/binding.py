"""Offline checks for dedicated reconstruction role. No compiler, launch or changes."""
from hashlib import sha1
from pathlib import PureWindowsPath
from uuid import UUID
import re

HARNESS = "c77e39e949549d529bc6f7440bef700207f31efa"
SNAPSHOT = "tests/DeveloperTests/windows-qualification/snapshot.c"
CLIENT = "tests/DeveloperTests/installed/client.c"
BLOBS = {SNAPSHOT:"f758c2752402dd5b0424a51019a301164dda1e18",
         CLIENT:"46b0bc127ba803f69111ae6f01feb6ad019ec1b0"}
ROLE = "reconstruct-six"
SYMBOLS = tuple("sqlite3_" + s for s in (
    "open_v2 db_readonly prepare_v2 step finalize close shutdown extended_errcode errmsg "
    "column_count column_name column_decltype column_type column_int64 column_text column_blob column_bytes"
).split())


class Hold(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Hold(message)


def nonzero(x):
    require(type(x) is str and str(UUID(x)) == x and UUID(x).int, "bad UUID")
    return x


def exact_chain(revision, sources):
    require(revision == HARNESS and set(sources) == set(BLOBS), "test inputs")
    for path, expected in BLOBS.items():
        b = sources[path]
        require(type(b) is bytes and sha1(b"blob %d\0" % len(b) + b).hexdigest() == expected,
                "wrong Git source bytes")
    require(b'#include "../installed/client.c"' in sources[SNAPSHOT] and
            b"#include <sqlite3.h>" in sources[CLIENT], "include chain")


def compiled(revision, sources, harness, pkg, includes, header_digest, native_header_digest,
             codes, archive, headers, imports, reader):
    """Trusted compiler dep paths plus successful dumpbin stdout for THIS EXE only."""
    exact_chain(revision, sources)
    require(len(codes) == 6 and all(type(n) is int and n == 0 for n in codes), "tool failed")
    require(re.fullmatch("[0-9a-f]{64}", header_digest) and native_header_digest == header_digest,
            "wrong SQLite header")
    roots = [PureWindowsPath(harness), PureWindowsPath(pkg)]
    require(all(x.is_absolute() and ".." not in x.parts for x in roots), "unresolved root")
    # Normalize dependency paths in the owner after inspecting no-follow identities.
    paths = [PureWindowsPath(p) for p in includes]
    for path in [roots[0] / SNAPSHOT, roots[0] / CLIENT, roots[1] / "sqlite3.h"]:
        require([p for p in paths if p.name.casefold() == path.name] == [path], "wrong compiler input")
    libs = re.findall(r"(?im)^\s*DLL name\s*:\s*(\S+)\s*$", archive)
    require({s.lower() for s in libs} == {"sqlite3.dll"}, "reader library")
    require(re.search(r"(?im)^\s*8664 machine \(x64\)",headers) and
            re.search(r"(?im)^\s*20B magic # \(PE32\+\)",headers), "not x64 PE32+")
    def names(raw):
        return [s.strip().lower() for s in raw.splitlines() if
                re.fullmatch(r"(?i)\S*sqlite\S*\.dll",s.strip())]
    require(names(imports) == names(reader) == ["sqlite3.dll"], "unexpected SQLite imports")
    for symbol in SYMBOLS:
        require(re.search(r"(?m)[ \t]" + symbol + r"[ \t]*\r?$",reader), "missing named symbol")


def role_exe(lease):
    return lease.base / "reconstruction" / "reconstruct.exe"


def pin(lease, checks, digest):
    path = role_exe(lease)
    require(re.fullmatch("[0-9a-f]{64}", digest) and set(path.parent.iterdir()) == {path}
            and checks.digest(path) == digest, "reconstruction executable changed")
    return checks.inspect(path)


def live(lease, runner, actor, data, writer_rows, prior, generation, begin, digest, fileid):
    """actor must come from the owner process handle, data from pinned Observe.ps1.
    Run inside Lease.read before allowing the still-live client to close.
    """
    checks = runner.checks
    path = role_exe(lease)
    require(pin(lease, checks, digest) == fileid, "executable replaced")
    pid, birth, exe, argv = actor
    require(type(pid) is int and pid > 0 and type(birth) is int and birth > 0 and
            exe == path and argv == (str(path), str(lease.root.with_suffix(".DLDB")),
                                     ROLE, str(lease.package / "sqlite3.dll")),
            "wrong reconstruction role")
    require(data["pid"] == pid and data["started"] == birth, "live child changed")
    modules = tuple(type(path)(p) for p in data["modules"])
    require([p for p in modules if p.suffix.lower() == ".exe"] == [path], "wrong main image")
    require([p for p in modules if "sqlite" in p.name.lower()] == [lease.package / "sqlite3.dll"],
            "unexpected SQLite module")
    checks.reader_modules(modules, lease.package, lease.files, lease.runtime)
    assembly = runner.observed_ledger(data, lease.package)
    require(checks.inspect(assembly) == lease.files["userdimensions.ledger.dll"][0] and
            checks.digest(assembly) == lease.files["userdimensions.ledger.dll"][2], "assembly changed")
    current = runner.starts(writer_rows)
    require(prior < current and len(current-prior) == 1, "ambiguous database writer")
    writer, = current - prior
    checks.readiness_pair(writer_rows, begin, writer, lease.target, lease.bound_location, generation)
    return nonzero(writer)
