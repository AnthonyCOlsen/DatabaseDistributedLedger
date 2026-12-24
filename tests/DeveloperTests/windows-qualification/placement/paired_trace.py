"""Review-only overlay on QAC01. No path opener, SCM action, dispatch or PASS.
Inputs come from a future trusted owner. This can disprove consistency but
cannot manufacture coverage, phase boundaries or physical path observations.
"""
from hashlib import sha256
from observations import Roots, decode, need, placement, _STAGE

NAMES = ("ABC","DEF")
CUTS = ("startup","ordinary","replay","close")
SIDES = ("-wal","-shm","-journal")


def distinct(items):
    return all(type(i) is int and 0<i<2**64 for i in items) and len(set(items))==len(items)


def check(feed, cuts, volume, parent, roots, samples):
    """Compare notifications with separately verified NTFS FileIndex observations.

    roots[name] = (support_id, stage_root_id) for the one monitored volume.
    Each cuts entry is (phase, start_index, exclusive_end, sha256_stream).
    These cuts MUST be supplied from independently fenced raw completions.
    samples[phase][name] is (volume, main, wal, shm) at each fence.
    All accepted stages are accounted for. An unsupported event encoding
    or an ambiguous fence is incomplete. Never infer absence from silence.
    """
    need(feed.state=="drained" and type(feed.buffers) is list and
         0<len(feed.buffers)<=32768 and 0<feed.total<=32*1024**2 and
         sum(map(len,feed.buffers))==feed.total, "incomplete drain")
    need(tuple(x[0] for x in cuts)==CUTS and set(samples)==set(CUTS)
         and set(roots)==set(NAMES) and distinct([volume]),"scope")
    ids=[parent]
    for support, stage in roots.values():
        ids.extend((support,stage))
    need(distinct(ids),"aliased directories")
    used=set(ids)
    live={t:{} for t in NAMES}
    stage={t:{} for t in NAMES}
    pending=None
    raw=[]
    i=events=0
    for phase,start,end,digest in cuts:
        need(type(start) is int and type(end) is int and i==start<=end<=len(feed.buffers),
             "unresolved cut")
        h=sha256()
        for buf in feed.buffers[start:end]:
            h.update(len(buf).to_bytes(4,"little"))
            h.update(buf)
            raw.append(({"startup":"open","ordinary":"open","replay":"cut","close":"close"}[phase],buf))
            for action,fid,base,isdir,parts in decode(buf):
                events+=1
                need(events<=200000,"event cap")
                if pending is not None:
                    t,expected=pending
                    need(action==5 and fid==expected and base==parent and not isdir
                         and parts==(t+".DLDB",) and not (set(live[t]) & set(SIDES)),
                         "unmatched replacement")
                    live[t][""]=fid
                    pending=None
                    continue
                if len(parts)==1:
                    # No fallback to an unrelated NEW event, even with a matching name.
                    need(False,"unjoined parent change")
                t=parts[0]
                need(t in roots,"foreign support")
                if len(parts)==2:
                    need(base==roots[t][0] and parts[1]!=".uddl-wal-stages","support drift")
                if parts[1]==".uddl-wal-stages":
                    need(len(parts)==3 and not isdir and base==roots[t][1] and
                         (phase=="startup" or phase=="replay" and t=="ABC"),"wrong stage")
                    leaf=parts[2]
                    st=stage[t]
                    if not st:
                        need(action==1 and _STAGE.fullmatch(leaf) and fid not in used,"stage origin")
                        st[""]=(leaf,fid)
                        used.add(fid)
                    elif (leaf,fid)==st[""]:
                        need(action==4 and len(st)==1 and
                             (("" not in live[t]) if phase=="startup" else ("" in live[t])),
                             "stage not settled")
                        st.clear()
                        pending=(t,fid)
                    else:
                        name=st[""][0]
                        suffix=leaf[len(name):]
                        need(leaf.startswith(name) and suffix in SIDES,"foreign stage member")
                        if action==1:
                            need(suffix not in st and fid not in used,"aliased stage member")
                            st[suffix]=(leaf,fid)
                            used.add(fid)
                        else:
                            need(action==2 and st.pop(suffix,None)==(leaf,fid),"lost stage member")
                elif ".dldb" in parts[-1].casefold():
                    name=t+".DLDB"
                    suffix=parts[-1][len(name):]
                    need(len(parts)==2 and not isdir and parts[-1].startswith(name) and
                         suffix in SIDES and "" in live[t], "misplaced companion")
                    if action==1:
                        need(suffix not in live[t] and fid not in used,"aliased companion")
                        live[t][suffix]=fid
                        used.add(fid)
                    else:
                        need(action==2 and live[t].pop(suffix,None)==fid,"lost companion")
        need(h.hexdigest()==digest and not pending and not any(stage.values()),"ambiguous fence")
        snap=samples[phase]
        need(set(snap)==set(NAMES),"missing independent target")
        for t in NAMES:
            v,image,wal,shm=snap[t]
            need(v==volume and distinct([image,wal,shm]) and
                 live[t]=={"":image,"-wal":wal,"-shm":shm},"unpaired physical snapshot")
            if phase=="ordinary":
                need(snap[t]==samples["startup"][t],"ordinary commit changed identity")
            if phase in ("replay","close"):
                need(snap["DEF"]==samples["ordinary"]["DEF"],"control changed")
                if phase=="close":
                    need(snap==samples["replay"],"unsettled closure")
        i=end
    need(i==len(feed.buffers),"unclassified tail")
    first={t:Roots(*roots[t],samples["startup"][t][1]) for t in NAMES}
    last={t:samples["close"][t][1] for t in NAMES}
    # Preserve QAC01's subtree, stage disposition, rename and event checks.
    need(placement(parent,first,raw,last)==(events,last["ABC"]),"different trace")
    return events, last["ABC"]
