"""Resolve the installed Linux framework-dependent package inputs."""

import ctypes as c
from pathlib import Path
import re
import sys


def require(path):
    if not path.is_file() or path.resolve() != path:
        raise ValueError(f"missing or noncanonical .NET prerequisite: {path}")
    return path


def hostfxr(root, nethost):
    # Same root and get_hostfxr_path ABI as uddlLinuxLoad. A newer hostfxr
    # can serve net10.0 even when its version differs from the shared runtime.
    class Parameters(c.Structure):
        _fields_ = [("size", c.c_size_t), ("assembly", c.c_char_p), ("root", c.c_char_p)]

    find = c.CDLL(str(nethost)).get_hostfxr_path
    find.argtypes = [c.c_char_p, c.POINTER(c.c_size_t), c.POINTER(Parameters)]
    find.restype = c.c_int
    params = Parameters(c.sizeof(Parameters), None, bytes(root))
    path = c.create_string_buffer(4096)
    size = c.c_size_t(len(path))
    status = find(path, c.byref(size), c.byref(params))
    if status:
        raise ValueError(f"cannot resolve installed hostfxr under {root} (status {status})")
    return Path(path.value.decode())


def select(root):
    require(root / "dotnet")
    shared = root / "shared/Microsoft.NETCore.App"
    versions = [p for p in shared.iterdir()
                if re.fullmatch(r"10\.0\.(0|[1-9][0-9]*)", p.name) and p.is_dir()]
    if not versions:
        raise ValueError(f"no stable .NET 10.0.x runtime under {shared}")
    runtime = max(versions, key=lambda p: int(p.name.rsplit(".", 1)[1]))
    require(runtime / "libcoreclr.so")
    require(runtime / "libhostpolicy.so")
    pack = root / "packs/Microsoft.NETCore.App.Host.linux-x64" / runtime.name
    nethost = require(pack / "runtimes/linux-x64/native/libnethost.so")
    fxr = require(hostfxr(root, nethost))
    if fxr.parent.parent != root / "host/fxr" or fxr.name != "libhostfxr.so":
        raise ValueError(f"unexpected hostfxr location: {fxr}")
    return nethost, fxr.parent, runtime


if __name__ == "__main__":
    base = Path(sys.argv[1])
    try:
        for item in select(base):
            print(item.relative_to(base))
    except (AttributeError, OSError, ValueError) as error:
        sys.exit(f"Linux .NET packaging: {error}")
