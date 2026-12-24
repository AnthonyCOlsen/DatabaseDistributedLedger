"""Private QAC05 observer. Reads originals in memory. No entry point, effects or verdict."""
from collections import defaultdict
import hashlib
import json
import os
import re

from binding import require, nonzero
from owner_bridge import Window


def strict(raw):
    def pairs(values):
        out = dict(values)
        require(len(out) == len(values), "duplicate fields")
        return out
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False, "non-finite"))


def number(x):
    require(type(x) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}", x)
            and int(x) < 2**63, "invalid sequence or counter")
    return int(x)


def extent(checks, path, cap, immutable=False):
    fid = checks.inspect(path)
    with path.open("rb") as f:
        st = os.fstat(f.fileno())
        require((st.st_dev, st.st_ino) == fid and 0 < st.st_size <= cap, "bad extent")
        data = f.read(st.st_size)
        require(len(data) == st.st_size and checks.inspect(path) == fid, "changed capture")
        if immutable:
            require(not f.read(1), "changing metadata")
    return fid, data


def receipt(lease, config):
    checks = lease.checks
    path = lease.base / "receipt" / "uddl-eventlog-installation.v1.json"
    fid, raw = extent(checks,path,65536,True)
    row = strict(raw)
    account = row["service_account"]
    require(raw.endswith(b"\n") and type(row["schema_version"]) is int and row["schema_version"]==1 and
            nonzero(row["installation_id"]) and number(row["revision"])>0 and
            row["service_state_root"] == str(lease.state) and
            row["eventlog_directory"] == str(lease.service_eventlog) and
            row["deployment_directory"] == str(path.parent) and
            account == {"kind":"WINDOWS_SID","value":lease.fixture.service_sid}
            and row["configuration_id"] == config, "changed deployment")
    # Caller supplies independently obtained Installer Verify result. Cross-check derivation.
    terms = [row["installation_id"], str(row["revision"]), str(path.parent),
             account["kind"],account["value"],str(lease.state),str(lease.service_eventlog)]
    raw_terms = [v.encode() for v in terms]
    material = b"UDDL-EVENTLOG-INSTALLATION-V1\n" + b"".join(
        str(len(v)).encode()+b":"+v for v in raw_terms)
    require(hashlib.sha256(material).hexdigest() == config, "wrong receipt configuration")
    return fid,hashlib.sha256(raw).hexdigest()


class Capture:
    """Only a short fresh job. Gaps, loss, invalid state or unknown writer => incomplete.
    Live cuts retain a complete prefix. No live global flush wait. Require the
    entire retained sequence and matching closed receipt at each stopped cut.
    """
    names = ("baseline","restart-host","pre-client","before-open","after-read","final")

    def __init__(self):
        self.views = {}
        self.dirs = {}
        self.health = {}
        self.segments = {}
        self.routes = {}
        self.snapshots = []

    def process(self, name, sink, root_id, files, health):
        terminal = name in ("baseline","final")
        require(self.dirs.setdefault(sink,root_id)==root_id and
                len({k for pair in self.dirs.values() for k in pair})==2*len(self.dirs),
                "changed or aliased route")
        items, originals = defaultdict(dict), {}
        total = 0
        for leaf,(fid,data) in files.items():
            total += len(data)
            require(total <= 256*1024**2 and data.endswith(b"\n") and b"\r" not in data,
                    "unresolved tail")
            old = self.segments.get((sink,leaf))
            require(old is None or old[0] == fid and data.startswith(old[1]),"segment changed")
            self.segments[sink,leaf] = fid,data
            actor = None
            last_sequence = 0
            for body in data[:-1].split(b"\n"):
                rec = strict(body)
                rid, w = nonzero(rec["record_id"]), nonzero(rec["writer_id"])
                seq = number(rec["sequence"])
                require(seq > last_sequence and rec["sink"]==sink and
                        rec["component"]==("LEDGER_SERVICE" if sink=="SERVICE" else "SQLITE_FORK")
                        and rec["schema_version"] in (2,3,4) and rec["evidence_origin"] in ("OBSERVED","RECOVERED")
                        and actor in (None,w) and self.routes.setdefault(w,sink)==sink, "wrong writer route")
                actor = w
                last_sequence = seq
                require(originals.setdefault(rid,body+b"\n")==body+b"\n" and
                        items[w].setdefault(seq,rid)==rid, "conflict")
        require(all(route!=sink or leaf in files for route,leaf in self.segments) and
                len({x[0] for x in self.segments.values()}) == len(self.segments), "lost segment or alias")
        require(items and set(items)==set(health),"unobserved writer")
        for w, seqs in items.items():
            require(min(seqs)==1 and max(seqs)==len(seqs), "gap")
            h = strict(health[w])
            require(set(h)==set("schema_version writer_id state revision captured_through readable_through pending_count oldest_retained_sequence retention_revision error_code".split()) and
                    h["writer_id"]==w and h["schema_version"] in (1,2) and not isinstance(h["schema_version"],bool)
                    and h["error_code"] is None and h["state"] in ("HEALTHY","CLOSED"),
                    "unknown health")
            rev,cap,read,ret,pending = (number(h[k]) for k in
                ("revision","captured_through","readable_through","retention_revision","pending_count"))
            require(rev>0 and ret==0 and h["oldest_retained_sequence"]=="1" and read<=cap,
                    "retention or receipt")
            old = self.health.get(w)
            if old:
                require(rev>=old[0] and cap>=old[1] and read>=old[2] and
                        (rev>old[0] or health[w]==old[3]) and
                        (old[4]!="CLOSED" or health[w]==old[3]), "regressed writer")
            if terminal or h["state"]=="CLOSED":
                require(h["state"]=="CLOSED" and cap==read==len(seqs) and pending==0,
                        "unresolved stopped writer")
            self.health[w] = rev,cap,read,health[w],h["state"]
        return tuple(originals.values())

    def take(self, lease, name):
        require(name == self.names[len(self.views)],"unordered capture")
        checks = lease.checks
        routes = []
        for sink,root in (("SERVICE",lease.service_eventlog),("DATABASE",lease.root/"eventlog")):
            directory = checks.inspect(root,True)
            health_id = checks.inspect(root/"health",True)
            def names():
                return {p.name for p in root.iterdir() if p.suffix.casefold()==".jsonl"}
            initial = names()
            files = {}
            remaining = 256*1024**2
            for leaf in initial:
                require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{3}\.jsonl",leaf),
                        "unrecognized segment")
                files[leaf] = extent(checks,root/leaf,min(16*1024**2,remaining))
                remaining -= len(files[leaf][1])
            health = {nonzero(p.stem):extent(checks,p,8192,True)[1]
                      for p in (root/"health").iterdir() if p.suffix.casefold()==".json"}
            require(initial==names() and checks.inspect(root,True)==directory and
                    checks.inspect(root/"health",True)==health_id,"changed directory")
            routes.append(self.process(name,sink,(directory,health_id),files,health))
        self.snapshots.append((dict(self.segments),dict(self.health)))
        self.views[name] = Window(*routes)
        return routes

    def join(self, lease, rid, saved):
        state,writer,outcome,status = saved
        gen = state[0][1]
        before = self.views["before-open"]
        after = self.views["after-read"]
        fresh = [r for r in after.rows if r["record_id"] not in before.records and
                 r["database_id"]==lease.target["instance_guid"] and
                 r["location_id"]==lease.bound_location and r["evidence_origin"]=="OBSERVED"]
        require(not any(r["writer_id"]==writer or r["replay_id"]==rid for r in before.rows),
                "reused writer or replay")
        episodes = [r for r in fresh if r["event"]=="REPLAY_REQUESTED"]
        require(len(episodes)==1 and episodes[0]["writer_id"]==lease.host_id and
                episodes[0]["replay_id"]==rid and episodes[0]["details"]["reason"]=="MISSING_DATABASE",
                "unknown episode")
        events = [r for r in fresh if r["writer_id"]==writer and r["sink"]=="DATABASE"
                  and r["event"]=="SQL_ADMISSION_DECIDED" and r["details"]["operation"]=="OPEN"]
        attempts = {}
        for r in sorted(events,key=lambda x:number(x["sequence"])):
            key = nonzero(r["connection_id"]),nonzero(r["attempt_id"])
            require(r["replay_id"] in (None,rid), "foreign admission")
            attempts.setdefault(key,[]).append(r)
        # First known-path read/write OPEN, then distinct fresh read-only OPEN.
        require(len(attempts)==2 and len({k[0] for k in attempts})==2 and
                len({k[1] for k in attempts})==2, "ambiguous first OPEN")
        for i, group in enumerate(attempts.values()):
            last = group[-1]
            d = last["details"]
            if len(group)==2:
                early = group[0]["details"]
                require(not i and early["disposition"]=="DEFER_RECONSTRUCTION"
                        and early["gate_state"]=="BLOCKED" and early["generation_available"] is False
                        and group[0]["generation_id"] is None,"invalid handoff")
            else:
                require(len(group)==1,"ambiguous decisions")
            if not i and outcome=="reconstruct 5/5 REPLAY_IN_PROGRESS":
                require(d["disposition"]=="REFUSE_REPLAY" and d["native_primary"]==d["native_extended"]==5
                        and d["diagnostic"]=="REPLAY_IN_PROGRESS" and d["gate_state"]=="BLOCKED" and
                        d["generation_available"] is False and last["generation_id"] is None,"wrong refusal")
            else:
                require(d["disposition"]=="ADMIT" and d["generation_available"] is True
                        and d["gate_state"]=="OPEN" and last["generation_id"]==gen,"wrong generation")
        # This establishes an observation at the native call, not causal trigger timing.
        return rid,gen,"ABSENT_AT_OPEN"
