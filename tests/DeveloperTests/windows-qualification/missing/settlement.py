"""Read-only fixed Windows fixture evidence. No key access or independent MAC claim."""
import hashlib
import re
from uuid import UUID

from binding import require, nonzero
from owner_windows import extent, strict
from owned_image import stable


def committed(entries, kind, owner, instance, receipt):
    # Fresh un-compacted chain. Ledger authenticates the private MAC.
    require(0 < len(entries) <= 512 and len(entries)%2 == 0, "unsatisfied reservation")
    previous = bytes(32)
    for i, raw in enumerate(entries):
        require(len(raw)==166 and raw[:8]==b"UDDLMCP1" and raw[8:40]==owner and
                raw[40]==kind and raw[41:57]==UUID(instance).bytes and
                int.from_bytes(raw[57:61],"little")==i and raw[61]==i%2 and
                int.from_bytes(raw[62:70],"little")==i//2 and raw[102:134]==previous,
                "broken witness chain")
        if i%2:
            require(raw[70:102]==reserved, "different commit")
        else:
            reserved = raw[70:102]
        previous = hashlib.sha256(raw).digest()
    require(reserved==hashlib.sha256(receipt).digest(), "different receipt")


def installed(install, replay, binding, rid, cut, image_hash, prior=None):
    cp, gen, revision, count = cut
    require(nonzero(rid) and nonzero(gen) and nonzero(cp) and revision and
            type(count) is int and count>0, "invalid cut")
    require(install["format"]=="UDDL-PROJECTION-INSTALL" and
            install["version"]==(5 if prior is None else 6) and
            install["target"]==binding==replay["target"] and
            install["replay_id"]==rid and install["generation"]==gen and
            install["checkpoint"]==cp and install["image_sha512"]==image_hash and
            all(re.fullmatch("[a-f0-9]{128}",install[k]) for k in
                ("image_sha512","progress_sha512","map_sha512")) and
            re.fullmatch(r"\.uddl-projection-[a-f0-9]{32}\.stage",install["stage_leaf"])
            and UUID(hex=install["stage_leaf"][17:49]).int, "wrong installed image")
    rows = replay["entries"]
    require(replay["format"]=="UDDL-PROJECTION-REPLAY" and replay["version"]==7 and
            replay["previous"] is None and type(rows) is list and rows and
            len({nonzero(r["id"]) for r in rows})==len(rows) and
            all(r["state"]=="complete" and r["failure_code"] is None and
                r["native_extended_code"] is None and nonzero(r["generation"]) and
                type(r["evaluated_events"]) is int for r in rows), "unsettled journal")
    if prior is None:
        # Initial missing-database bootstrap, if present, predates manual replay.
        require(len(rows)==1 or len(rows)==2 and rows[0]["automatic"] is True and
                rows[0]["reason"]=="missing_database" and rows[0]["evaluated_events"]==0,
                "unexpected baseline episode")
    else:
        require(stable(rows[:-1])==prior, "changed preceding journal")
    last = rows[-1]
    require(last["id"]==rid and last["generation"]==gen and
            last["evaluated_events"]==count and last["automatic"] is (prior is not None) and
            last["reason"]==("missing_database" if prior is not None else None),
            "wrong settled replay")
    return stable(rows)


def observe(lease, rid, cut, image_hash, prior=None):
    checks, fixture = lease.checks, lease.fixture
    db = nonzero(lease.target["instance_guid"])
    binding = lease.binding
    root, service = fixture.checkpoint, fixture.service
    def read(path,cap=65536):
        return extent(checks,path,cap,True)[1]
    checks.inspect(service,True)
    require(not any(p.name.casefold().startswith(".uddl-") and p.suffix.casefold()==".tmp"
                    or p.name.casefold().startswith(("projection-install-abandoned","projection-replay-retired"))
                    for p in service.iterdir()), "unresolved service state")
    key = hashlib.sha256(read(lease.root/"instance.identity.json")).digest()
    owner = read(root/"identity",72)
    require(len(owner)==72 and owner[:40]==b"UDDLMCI1"+key, "foreign checkpoint store")
    chains, docs = [], []
    for leaf,kind in (("projection-install",11),("projection-replay",10)):
        path = service/(leaf+".v1.json")
        require(not any(p.name.casefold()==leaf+".v1.next" for p in service.iterdir()),
                "pending replacement")
        payload = read(path)
        branch = root/leaf
        slot = branch/UUID(db).hex
        checks.inspect(branch,True)
        checks.inspect(slot,True)
        require(set(branch.iterdir())=={slot},"foreign witness")
        files = sorted(slot.iterdir())
        require(0<len(files)<=512 and all(p.name==f"{i:04}.checkpoint"
                for i,p in enumerate(files)),"missing witness")
        values = tuple(extent(checks,p,166,True) for p in files)
        committed([v for _,v in values],kind,key,db,payload)
        chains.append(values)
        docs.append(strict(payload))
    if prior is not None:
        old_rows,old_owner,old_chains = prior
        require(old_owner==owner and len(chains[0])==len(old_chains[0])+2 and
                all(len(c)>len(o) and c[:len(o)]==o for c,o in zip(chains,old_chains,strict=True)),
                "changed predecessor or additional installation")
    rows = installed(*docs,binding,rid,cut,image_hash,None if prior is None else old_rows)
    return rows,owner,tuple(chains)


def confirm_events(rows, lease, rid, cut):
    cp,gen,rev,n = cut
    mine = [r for r in rows if r["sink"]=="SERVICE" and r["writer_id"]==lease.host_id and
            r["database_id"]==lease.target["instance_guid"] and
            r["location_id"]==lease.bound_location and r["evidence_origin"]=="OBSERVED"]
    for name in ("PROJECTION_CHECKPOINT_COMMITTED","REPLAY_COMPLETED"):
        hits = [r for r in mine if r["event"]==name and
                (r["replay_id"]==rid or r["details"].get("checkpoint_id")==cp)]
        require(len(hits)==1,"missing or ambiguous settlement")
        row, = hits
        detail = row["details"]
        require(row["replay_id"]==rid and row["generation_id"]==gen and
                detail["checkpoint_id"]==cp,"foreign checkpoint")
        if name=="PROJECTION_CHECKPOINT_COMMITTED":
            require(detail["history_revision"]==rev and detail["applied_event_count"]==str(n),
                    "different signed cut")
