"""Private, read-only advisory cross-check for this six-row fixture.
Called only after the final clean stop, independently verified BLK history,
replay lookup, checkpoint and installation chains. Never a readiness source.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha512
import stat
from uuid import UUID

from binding import require, nonzero
from owned_image import stable
from owner_windows import extent, strict


def stem(guid, raw, digest):
    # SignedBlock.Decode and LedgerInstance.RetainedBlockPath at the package pin.
    require(len(raw)>=227 and str(UUID(bytes=raw[34:50]))==nonzero(guid),"foreign block")
    ms = int.from_bytes(raw[50:58],"big",signed=True)
    try:
        utc = datetime(1970,1,1,tzinfo=timezone.utc)+timedelta(milliseconds=ms)
    except OverflowError:
        dirs = ("OUTOFRANGE",)
        stamp = f"T{ms+(1<<63):016x}"
    else:
        day = f"{utc.year:04}{utc.month:02}{utc.day:02}"
        dirs = day[:4],day[:6],day
        stamp = f"{day}-{utc.hour:02}{utc.minute:02}{utc.second:02}{utc.microsecond//1000:03}0"
    return (*dirs,f"{stamp}-{guid}-{digest}")


def expected(blocks, genesis_hash, cut):
    cp,gen,rev,count = cut
    require(nonzero(cp) and nonzero(gen) and rev and type(count) is int and
            count==len(blocks)-1 and count>0,"unmatched history cut")
    result,seen = {},set()
    roots = 0
    for guid,raw in blocks:
        require(guid not in seen,"duplicate original")
        seen.add(guid)
        digest = sha512(raw).hexdigest()
        genesis = digest==genesis_hash
        roots += int(genesis)
        path = stem(guid,raw,digest)
        # The approved fixture contains genesis, schema and successful inserts.
        row = dict(format="UDDL-PROJECTION-STAT",version=1,block_id=guid,
                   block_sha512=digest,generation=gen,checkpoint=cp,
                   state="not_relational" if genesis else "evaluated",
                   omission_count=None if genesis else 0)
        result[(*path[:-1],path[-1]+".STAT")] = raw,row
    require(roots==1,"missing pinned genesis")
    return result


def snapshot(l,old_root,wanted):
    c = l.checks
    active = l.root/"STAT"
    source = l.root/"BLK"
    ids = set()
    def unique(fid):
        require(fid[1] and fid not in ids,"aliased evidence")
        ids.add(fid)
        return fid
    current = unique(c.inspect(active,True))
    require(current!=old_root,"previous STAT still active")
    blk = unique(c.inspect(source,True))
    saved = {}
    todo = [(active,(),current)]
    budget = 1+4*len(wanted)
    while todo:
        directory,keys,fid = todo.pop()
        require(c.inspect(directory,True)==fid,"different STAT directory")
        for child in directory.iterdir():
            budget -= 1
            require(budget>=0,"unexpected STAT tree")
            name = (*keys,child.name)
            if stat.S_ISDIR(child.lstat().st_mode):
                require(any(len(path)>len(name) and path[:len(name)]==name for path in wanted),
                        "unexpected STAT branch")
                todo.append((child,name,unique(c.inspect(child,True))))
                continue
            require(name in wanted and name not in saved,"foreign or duplicate STAT")
            original,row = wanted[name]
            file_id,body = extent(c,child,4096,True)
            block_id,block = extent(c,source.joinpath(*name).with_suffix(".BLK"),len(original),True)
            require(block==original and stable(strict(body))==stable(row),
                    "STAT does not describe the authenticated recovery cut")
            saved[name] = unique(file_id),unique(block_id),body
        require(c.inspect(directory,True)==fid,"STAT traversal changed")
    require(set(saved)==set(wanted) and c.inspect(source,True)==blk and
            c.inspect(active,True)==current,"incomplete or unstable STAT")
    return current,blk,frozenset(ids),saved


def confirm(l,before,cut):
    # No DELn race assertion. A retired tree may already have been cleaned up.
    require(cut[0]!=before.cut[0] and cut[1]!=before.cut[1] and
            cut[2:]==before.cut[2:],"not the recovered checkpoint")
    rows = expected(before.blocks,l.target["genesis_sha512"],cut)
    first = snapshot(l,before.stat_root,rows)
    require(first==snapshot(l,before.stat_root,rows),"changed STAT capture")
