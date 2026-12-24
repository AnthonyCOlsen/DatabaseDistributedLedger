"""Review-only overlay on QAC01. No path opener, SCM action, dispatch or PASS.
Inputs come from a future trusted owner. This can disprove consistency but
cannot manufacture coverage, phase boundaries or physical path observations.
"""
from hashlib import sha256
from observations import Incomplete, Roots, decode, need, placement, _STAGE

NAMES = ("ABC","DEF")
CUTS = ("startup","ordinary","replay","close")
SIDES = ("-wal","-shm","-journal")


def distinct(items):
    return all(type(i) is int and 0<i<2**64 for i in items) and len(set(items))==len(items)


def departure_allowed(phase, action):
    # MS-FSA cross-directory move to an absent startup destination.
    # Replacing an existing replay image still requires RENAME_OLD/RENAME_NEW.
    return action == 4 or (phase == "startup" and action == 2)


def report_departure(phase, target, action, stage, live):
    """Only the rejected matching stage main. Never print an observed name or ID."""
    try:
        if phase not in ("startup", "replay") or target not in NAMES:
            return
        count = len(stage) - 1
        if not 0 <= count <= len(SIDES):
            return
        event = {1: "ADDED", 2: "REMOVED", 4: "RENAME_OLD", 5: "RENAME_NEW"}.get(action, "UNKNOWN")
        reason = "ACTION" if not departure_allowed(phase, action) else "COMPANIONS" if count else "PRIOR_IMAGE"
        print("WATCH_STAGE", reason, "PHASE", phase.upper(), "TARGET", target,
              "ROLE MAIN ACTION", event, "COMPANIONS", count,
              "PRIOR", "PRESENT" if "" in live else "ABSENT", flush=True)
    except BaseException:
        pass  # Reporting must not replace the original rejection.


def check(records, cuts, volume, parent, roots, samples):
    """Compare notifications with separately verified NTFS FileIndex observations.

    roots[name] = (support_id, stage_root_id) for the one monitored volume.
    records streams derived frames with None at each validated fence.
    Each cuts entry is (phase, start_index, exclusive_end, sha256_stream).
    These cuts MUST be supplied from independently fenced raw completions.
    samples[phase][name] is (volume, main, wal, shm) at each fence.
    All accepted stages are accounted for. An unsupported event encoding
    or an ambiguous fence is incomplete. Never infer absence from silence.
    """
    need(set(samples)==set(CUTS)
         and set(roots)==set(NAMES) and distinct([volume]),"scope")
    ids=[parent]
    for support, stage in roots.values():
        ids.extend((support,stage))
    need(distinct(ids),"aliased directories")
    used=set(ids)
    live={t:{} for t in NAMES}
    stage={t:{} for t in NAMES}
    events=0

    def verified():
        nonlocal events
        pending=None
        retiring=False
        i=0
        for phase in CUTS:
            start=i
            h=sha256()
            for buf in records:
                if buf is None:
                    break
                i+=1
                h.update(len(buf).to_bytes(4,"little"))
                h.update(buf)
                yield ({"startup":"open","ordinary":"open","replay":"cut","close":"close"}[phase],buf)
                for action,fid,base,isdir,parts in decode(buf):
                    events+=1
                    need(events<=200000,"event cap")
                    if retiring:
                        need(phase=="replay" and action==2 and not isdir and
                             base==roots["ABC"][1] and parts==("ABC",".uddl-wal-stages",
                             stage["ABC"][""][0]) and fid==stage["ABC"][""][1],
                             "stage removal order")
                    if pending is not None:
                        t,expected,arrival=pending
                        need(action==arrival and fid==expected and base==parent and not isdir
                             and parts==(t+".DLDB",) and not (set(live[t]) & set(SIDES)),
                             "unmatched replacement")
                        live[t][""]=fid
                        pending=None
                        continue
                    if len(parts)==1:
                        if phase=="replay" and action==2 and parts==("ABC.DLDB",):
                            # Keep the old physical binding until the entire triple is joined.
                            # A notification alone establishes neither absence nor atomicity.
                            need(not isdir and base==parent and live["ABC"]=={"":fid} and
                                 set(stage["ABC"])=={""} and
                                 tuple(samples["ordinary"]["ABC"][:2])==(volume,fid) and
                                 tuple(samples["replay"]["ABC"][:2])==(volume,stage["ABC"][""][1]),
                                 "replay physical binding")
                            retiring=True
                            continue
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
                            try:
                                need((retiring or departure_allowed(phase, action)) and len(st)==1 and
                                     (("" not in live[t]) if phase=="startup" else ("" in live[t])),
                                     "stage not settled")
                            except Incomplete:
                                report_departure(phase, t, action, st, live[t])
                                raise
                            st.clear()
                            # Bind the immediately following data change to this exact
                            # stage ID and matching action. No mixed pairs or phase crossing.
                            # The armed sample established absence. Independent startup
                            # handles must corroborate the same volume and image ID.
                            if action == 2 and not retiring:
                                v, image, _, _ = samples["startup"][t]
                                need(v == volume and image == fid, "unpaired physical snapshot")
                            pending=(t,fid,1 if action == 2 else 5)
                            retiring=False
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
            else:
                need(False, "unresolved cut")
            name,left,right,digest=cuts[-1]
            need((name,left,right)==(phase,start,i), "unresolved cut")
            need(h.hexdigest()==digest and not retiring and not pending and not any(stage.values()),"ambiguous fence")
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
        # Exhaust the original iterator to check the tail and compressed trailer.
        need(next(records, False) is False and tuple(x[0] for x in cuts)==CUTS and i>0,
             "unclassified tail")

    first={t:Roots(*roots[t],samples["startup"][t][1]) for t in NAMES}
    last={t:samples["close"][t][1] for t in NAMES}
    # Preserve QAC01's subtree, stage disposition, rename and event checks.
    need(all(set(samples[k])==set(NAMES) for k in ("ordinary","replay")),
         "missing independent target")
    replay_ids=(samples["ordinary"]["ABC"][1],samples["replay"]["ABC"][1])
    need(placement(parent,first,verified(),last,replay_ids=replay_ids)==(events,last["ABC"]),"different trace")
    return events, last["ABC"]
