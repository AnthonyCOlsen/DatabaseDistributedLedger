"""Data-only package selection for the isolated Linux Step 3 runner."""
import contextlib
import hashlib
import json
import os
import re
import stat

DEFAULT = {"version": 1, "ledgerctl": "ledgerctl.dll", "sqlite": "libsqlite3.so",
           "service_state_binding": "REGISTRY_PARENT"}
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


@contextlib.contextmanager
def directory(path):
    """Traverse an absolute directory without following any links."""
    path = os.fspath(path)
    if not os.path.isabs(path) or ".." in path.split("/"):
        raise ValueError("expected absolute directory without traversal")
    fd = os.open("/", DIRECTORY)
    try:
        for component in path.split("/"):
            if component:
                child = os.open(component, DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = child
        yield fd
    finally:
        os.close(fd)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate installation key")
        result[key] = value
    return result


def relative(value):
    if type(value) is not str or any(
        p in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", p)
        for p in value.split("/")
    ):
        raise ValueError("invalid package path")
    return value


def load(repository, *, installed=False):
    with directory(repository) as root:
        try:
            fd = os.open("uddl-installation.json", READ, dir_fd=root)
        except FileNotFoundError:
            return DEFAULT.copy()
        with os.fdopen(fd, "rb", buffering=0) as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096:
                raise ValueError("invalid installation manifest file")
            if installed and (info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError("unprotected installed manifest")
            raw = stream.read(4097)
            if len(raw) != info.st_size:
                raise ValueError("unstable installation manifest")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if (type(value) is not dict or value.keys() != DEFAULT.keys()
            or type(value["version"]) is not int or value["version"] != 1
            or value["service_state_binding"] != "REGISTRY_PARENT"):
        raise ValueError("invalid installation manifest")
    for key in ("ledgerctl", "sqlite"):
        relative(value[key])
    return value


def verify(package, selected, expected):
    """Verify one selected installed artifact against its trusted sealed digest."""
    selected = relative(selected)
    path = os.path.join(package, selected)
    with directory(os.path.dirname(path)) as parent:
        fd = os.open(os.path.basename(path), READ, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("expected regular package artifact")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
            if digest.hexdigest() != expected:
                raise ValueError("sealed package digest mismatch")
    return path

if __name__ == "__main__":
    import sys
    profile = load(sys.argv[1])
    selection = "\n".join(profile[k] for k in ("ledgerctl", "sqlite"))
    if len(sys.argv) == 2:
        print(selection)
    else:
        if selection != sys.argv[3]:
            raise ValueError("installation manifest changed during build")
        for key, built in (("ledgerctl", "ledgerctl.dll"), ("sqlite", "libsqlite3-uddl.so")):
            with open(os.path.join(sys.argv[2], built), "rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            verify(sys.argv[2], profile[key], digest)
        # Seal the parsed data, never reopen the manifest via a following copy.
        with open(os.path.join(sys.argv[4], "uddl-installation.json"), "x", encoding="utf-8") as output:
            json.dump(profile, output)
            output.write("\n")
