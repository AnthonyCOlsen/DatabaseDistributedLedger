"""QAC07: separate stopped-set path. QAC05 main-only logic is never redirected here."""
from dataclasses import dataclass
from hashlib import sha512
import os
import stat

from binding import require, nonzero
from owned_image import (Sealed, stable, originals, checkpoint, identity, sample_work,
                         PresentBeforeOpen, absent, no_companions)
from trusted_case import RetainedPair
import settlement
import stat_evidence


@dataclass(frozen=True)
class Part:
    name: str
    fid: tuple
    length: int
    digest: str


@dataclass(frozen=True)
class Whole(Sealed):
    parts: tuple
    installed: tuple
    replay: str
    stat_root: tuple


def paths(l):
    require(l.root==l.base/"work/data/ABC","not the fixed synthetic target")
    return (l.root.with_suffix(".DLDB"),l.root/"ABC.DLDB-wal",l.root/"ABC.DLDB-shm")


def negative(p):
    try:
        p.lstat()
    except FileNotFoundError as e:
        require(getattr(e,"winerror",None)==2,"not a missing leaf")
    else:
        require(False,"unexpected member")


def layout(l, remaining):
    main,wal,shm = paths(l)
    c = l.checks
    stages = l.root/".uddl-wal-stages"
    for d in (l.base,main.parent,l.root,stages):
        c.inspect(d,True)
    require(not list(stages.iterdir()),"unresolved stage")
    require({p.name for p in main.parent.iterdir()}==
            {"ABC"}|{p.name for p in remaining if p==main},"foreign sibling")
    require({p.name for p in l.root.iterdir() if p.name.casefold().startswith("abc.dldb-")}==
            {p.name for p in remaining if p!=main},"unknown mapped companion")
    for p in (*paths(l),l.root/"ABC.DLDB-journal",main.parent/"ABC.DLDB-journal",
              main.parent/wal.name,main.parent/shm.name):
        if p not in remaining:
            negative(p)


def live_ids(l):
    group = paths(l)
    layout(l,group)
    ids = tuple(l.checks.inspect(p) for p in group)
    require(ids[0]==l.image and len(set(ids))==3 and all(d==ids[0][0] and i for d,i in ids),
            "unbound live group")
    return ids


def measure(c,p):
    fid = c.inspect(p)
    with p.open("rb") as f:
        def facts():
            s = os.fstat(f.fileno())
            require((s.st_dev,s.st_ino)==fid and s.st_nlink==1 and stat.S_ISREG(s.st_mode)
                    and 0<=s.st_size<=64*1024**2, "unbound extent")
            return s.st_size,s.st_mtime_ns
        start = facts()
        size = start[0]
        dig = sha512()
        left = size
        while left:
            block = f.read(min(left,1024**2))
            require(block,"short extent")
            dig.update(block)
            left -= len(block)
        require(not f.read(1) and start==facts() and c.inspect(p)==fid,"changed extent")
    return Part(p.name,fid,size,dig.hexdigest())


def eligible(group, live, reserve, image):
    require(tuple(x.name for x in group)==("ABC.DLDB","ABC.DLDB-wal","ABC.DLDB-shm")
            and tuple(x.fid for x in group)==live and len(set(live))==3 and
            all(d==reserve[0] and i and (d,i)!=reserve for d,i in live)
            and live[0]==image and group[0].length>=100,"unbound closed set")
    # Only the Windows transient index may have a single retained page.
    # Its bytes are preserved by the same full Part comparisons as the main.
    _,wal,shm = group
    empty = sha512(b"").hexdigest()
    if type(wal.length) is not int or wal.length!=0 or wal.digest!=empty:
        raise RetainedPair("nonempty or unresolved WAL")
    if (type(shm.length) is not int or shm.length not in (0,32768) or
            type(shm.digest) is not str or len(shm.digest)!=128 or
            any(d not in "0123456789abcdef" for d in shm.digest) or
            (shm.length==0)!=(shm.digest==empty)):
        raise RetainedPair("unresolved SHM")


def remainder(l):
    # Do not open key material. Pin every remaining path and stat tuple, plus
    # original content for both logs, registry, checkpoint chains and progress.
    work = l.base/"work"
    rows = sample_work(work,l.checks)
    for p in paths(l):
        rows.pop(str(p.relative_to(work)),None)
    hashes = {}
    for name,(fid,directory,metadata) in rows.items():
        p = work/name
        if not directory and (p.is_relative_to(l.root/"eventlog") or
                p.is_relative_to(l.service_eventlog) or p.is_relative_to(l.root/"STAT") or
                p.is_relative_to(l.fixture.checkpoint) or
                p in (l.fixture.registry,l.root/"instance.identity.json",
                      l.fixture.service/"projection-install.v1.json",
                      l.fixture.service/"projection-replay.v1.json")):
            entry = measure(l.checks,p)
            require(entry.fid==fid and entry.length==metadata[0],"changed support")
            hashes[name]=entry.digest
    return stable((rows,hashes))


def seal(l,c,status,verified,image,live,reserve,rid,rows):
    group = paths(l)
    layout(l,group)
    saved = l.base/"reserve"
    require(c is l.checks and c.inspect(saved,True)==reserve and not list(saved.iterdir())
            and l.phase=="baseline-drained","changed evidence directory")
    parts = tuple(measure(c,p) for p in group)
    eligible(parts,live,reserve,image)
    cut = checkpoint(l.target,status)
    blocks = originals(l.target,c.verified_history(l.root,l.target,l.verifier))
    require(blocks==originals(l.target,verified) and cut[3]==len(blocks)-1,"unsettled history")
    settlement.confirm_events(rows,l,rid,cut)
    receipts = settlement.observe(l,rid,cut,parts[0].digest)
    return Whole(identity(l,c),(l.pid,l.incarnation,nonzero(l.host_id)),cut,blocks,
                 (image,parts[0].digest),reserve,remainder(l),parts,receipts,rid,c.inspect(l.root/"STAT",True))


def continuity(l,c,before):
    saved = l.base/"reserve"
    require(identity(l,c)==before.owner and c.inspect(saved,True)==before.custody_dir
            and {p.name for p in saved.iterdir()}=={x.name for x in before.parts}
            and tuple(measure(c,saved/x.name) for x in before.parts)==before.parts,
            "retained set changed")
    require(originals(l.target,c.verified_history(l.root,l.target,l.verifier))==before.blocks,
            "different signed history")


def barrier(l,before,n):
    # Check the exact split even on the two intermediate cuts. Refuse a
    # different source or destination. No attempt to finish an uncertain move.
    group = paths(l)
    saved = l.base/"reserve"
    c = l.checks
    require(0<=n<=3 and c.inspect(saved,True)==before.custody_dir and
            identity(l,c)==before.owner and
            {p.name for p in saved.iterdir()}=={x.name for x in before.parts[:n]},
            "unexpected split")
    layout(l,group[n:])
    for i,p in enumerate(group):
        dst = saved/p.name
        if i>=n:
            negative(dst)
        require(measure(c,dst if i<n else p)==before.parts[i],"changed member")
    require(remainder(l)==before.inventory and originals(l.target,c.verified_history(
            l.root,l.target,l.verifier))==before.blocks,"changed remainder")


def detached(l,c,before):
    barrier(l,before,3)
    continuity(l,c,before)
    no_companions(l.root,c)
    absent(paths(l)[0],c)


def final_cut(l,before,rid,cut,rows):
    require(rid!=before.replay and cut[0]!=before.cut[0] and cut[1]!=before.cut[1]
            and cut[2:]==before.cut[2:],"stale reconstruction")
    continuity(l,l.checks,before)
    settlement.confirm_events(rows,l,rid,cut)
    main = measure(l.checks,paths(l)[0])
    require(main.fid not in {x.fid for x in before.parts},"reused original")
    settlement.observe(l,rid,cut,main.digest,before.installed)
    stat_evidence.confirm(l,before,cut)


def before_open(lease, checks, before):
    """After re-bound HOST, again while the authenticated controller owns the waiting child."""
    require(lease.pid > 0 and lease.incarnation and lease.incarnation != before.host[1] and
            nonzero(lease.host_id) != before.host[2], "stale service incarnation")
    continuity(lease,checks,before)
    absent(lease.root.with_suffix(".DLDB"),checks)
    no_companions(lease.root,checks)
    absent(lease.root.with_suffix(".DLDB"),checks)


def recovered(lease, checks, before, data, inventory, live):
    continuity(lease,checks,before)
    now = checkpoint(lease.target,data)
    require(now[0] != before.cut[0] and now[1] != before.cut[1] and now[2:] == before.cut[2:],
            "checkpoint, generation or cut")
    image = inventory(lease.root,live)
    require(image[0] == before.original[0][0] and image[1] and image != before.original[0],
            "no independent replacement")
    return now,image
