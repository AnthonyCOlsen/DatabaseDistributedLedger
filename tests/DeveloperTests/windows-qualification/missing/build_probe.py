"""One same-job probe build. No client launch or installation."""
import hashlib
import os
from pathlib import Path, PureWindowsPath
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import binding
from binding import require
from probe_evidence import PRODUCT, TREE, PROBE, build_pin


def checked(p, directory=False):
    require(p.is_absolute() and ".." not in p.parts and p.resolve(strict=True) == p, "path")
    for parent in reversed(p.parents):
        require(not parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "parent")
    info = p.lstat()
    require(not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "redirected")
    require(stat.S_ISDIR(info.st_mode) if directory else
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "kind")
    require(info.st_dev and info.st_ino, "identity")
    return info.st_dev, info.st_ino


def original(p):
    fid = checked(p)
    with p.open("rb") as f:
        st = os.fstat(f.fileno())
        require(fid == (st.st_dev, st.st_ino), "file changed")
        body = f.read()
    require(fid == checked(p) and len(body) == st.st_size, "input changed")
    return fid, body


def build():
    e = os.environ
    require(os.name == "nt" and sys.version_info[:2] == (3,12) and sys.maxsize > 2**32
            and e["RUNNER_ENVIRONMENT"] == "github-hosted" and e["GITHUB_RUN_ATTEMPT"] == "1"
            and e["SOURCE_SHA"] == PRODUCT and e["SOURCE_TREE"] == TREE
            and e["HARNESS_SHA"] == binding.HARNESS, "scope")
    job = "/".join(e[k] for k in ("GITHUB_RUN_ID","GITHUB_JOB","GITHUB_RUN_ATTEMPT"))
    base = Path(e["GITHUB_WORKSPACE"])
    require(HERE == base/"testsuite/tests/DeveloperTests/windows-qualification/hosted"
            and Path.cwd() == base/"product", "checkout")
    harness = base/"harness"
    wal = Path.cwd()/"artifacts/wal-pilot"
    pkg, native = wal/"package", wal/"native"
    source = HERE/"reconstruct.c"
    out = Path(e["RUNNER_TEMP"])/"snapshot-compile"
    roots = {p:checked(p,True) for p in (harness, pkg, native, HERE, out)}
    obj, exe, deps = (out/n for n in ("reconstruct.obj","reconstruct.exe","reconstruct.json"))
    require(all(not os.path.lexists(p) for p in (obj,exe,deps)), "existing output")
    lib = native/"sqlite3.lib"
    headers = (pkg/"sqlite3.h", native/"sqlite3.h")
    originals = {p:original(p) for p in (source,lib,*headers,*(harness/n for n in binding.BLOBS))}
    sources = {n:originals[harness/n][1] for n in binding.BLOBS}
    binding.exact_chain(binding.HARNESS, sources)
    require(hashlib.sha256(originals[source][1]).hexdigest()==PROBE and
            originals[headers[0]][1] == originals[headers[1]][1], "build inputs")
    codes = []

    def tool(*argv):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=60, check=False)
        codes.append(result.returncode)
        require(result.returncode == 0, "tool")
        return result.stdout.decode("mbcs")

    tool("cl.exe","/nologo","/TC","/std:c11","/W4","/c","/I"+str(pkg),"/I"+str(harness),
         "/sourceDependencies",deps,"/Fo"+str(obj),source)
    dep = original(deps)
    obj_id = original(obj)
    tool("link.exe","/nologo","/MACHINE:X64","/SUBSYSTEM:CONSOLE","/OUT:"+str(exe),obj,lib)
    first = original(exe)
    dumps = [tool("dumpbin.exe","/nologo",flag,p) for flag,p in
             (("/all",lib),("/headers",exe),("/imports",exe),("/imports:sqlite3.dll",exe))]
    require(all(checked(p,True)==fid for p,fid in roots.items()) and
            all(original(p)==v for p,v in originals.items()) and
            original(obj)==obj_id and original(deps)==dep, "changed build")
    receipt = dict(job=job, product=e["SOURCE_SHA"], tree=e["SOURCE_TREE"],
                   harness=e["HARNESS_SHA"], codes=codes, exe=str(exe))
    owner = (job, *map(PureWindowsPath,(harness,pkg,source,out)))
    return build_pin(owner,receipt,sources,originals[source][1],dep[1],
                     [originals[p][1] for p in headers],dumps,[first,original(exe)])


if __name__ == "__main__":
    try:
        print(build())
    except Exception:
        raise SystemExit("HOLD PROBE_BUILD")
