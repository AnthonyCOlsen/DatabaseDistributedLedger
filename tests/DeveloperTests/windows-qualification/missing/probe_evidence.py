"""Passive consumer of actual same-job probe compiler originals. No commands.
The stock owner, not this function, verifies job, package and resolved paths.
"""
from pathlib import PureWindowsPath as W
from hashlib import sha256
import binding
from owner_windows import strict
from binding import require

DISPATCH = "c35d43651b3f92b613e7200b8dbe65670721c2b6"
PRODUCT = "5398f220efcfc7c835929eee133386d16b56e1cc"
TREE = "6b2e987661bfc9d31af88ac131e69c0342668665"
PROBE = "6c1c6e24ac2b6a7f94dc2fc54607dcc8ce5e44d0b9cedaf75b508671ca2a7b95"


def build_pin(owner, receipt, sources, probe, deps, headers, dumps, outputs):
    """Return only a build digest. Never release a client or supply an acceptance result.

    owner holds the independent fresh job ID and roots. The immutable dispatch
    is the baseline being reviewed, not a future dispatch or reuse of job #19.
    dumps contains unedited archive, PE headers, import directory, reader imports.
    outputs has independent (file identity, original bytes) before/after inspection.
    """
    job,harness,pkg,source,out=owner
    require(type(job) is str and job and receipt["job"]==job and
            receipt["product"]==PRODUCT and receipt["tree"]==TREE and
            receipt["harness"]==binding.HARNESS,"foreign job or source")
    for path in (harness,pkg,source,out):
        require(type(path) is W and path.is_absolute() and len(path.drive)==2 and
                ".." not in path.parts,"unresolved owner path")
    require(source.name=="reconstruct.c" and sha256(probe).hexdigest()==PROBE and
            W(receipt["exe"])==out/"reconstruct.exe","wrong probe")
    info=strict(deps.removeprefix(b"\xef\xbb\xbf"))["Data"]
    require(W(info["Source"])==source and type(info["Includes"]) is list and
            all(type(n) is str and W(n).is_absolute() and ".." not in W(n).parts
                for n in info["Includes"]),"wrong compiler unit")
    require(len(headers)==2 and all(type(v) is bytes and v for v in headers) and
            len(dumps)==4 and all(type(v) is str and v for v in dumps),"missing originals")
    binding.compiled(receipt["harness"],sources,harness,pkg,info["Includes"],
                     *(sha256(v).hexdigest() for v in headers),receipt["codes"],*dumps)
    require(len(outputs)==2 and outputs[0]==outputs[1],"changed PE")
    (volume,index),body=outputs[0]
    require(all(type(n) is int and n>0 for n in (volume,index)) and
            type(body) is bytes and body.startswith(b"MZ"),"missing PE")
    return sha256(body).hexdigest()
