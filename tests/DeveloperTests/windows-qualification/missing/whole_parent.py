"""Single owned Windows missing-image qualification."""
import asyncio
from hashlib import sha256
from owner_windows import extent
import os
from pathlib import Path
import runpy
import sys

from binding import require, pin, Hold
from trusted_case import HostedParent, RetainedPair, ProjectorUnavailable, EarlierEpisode, PresentBeforeOpen, new_lease
from owner_bridge import RecoveryOwner
from whole_lifecycle import case
import whole_image as group


def released(root):
    return (os.name == "nt" and root is not None and
            os.environ.get("MISSING_FIXTURE_OWNER") == str(root) and
            os.environ.get("UDDL_TEST_RELEASE") == "REVIEWED_LOCAL_SERVICE_ONCE" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("GITHUB_RUN_ATTEMPT") == "1")


def record(before):
    # Keep only file IDs, hashes, lengths and digest bindings. Never copy
    # keys, SQL, rows, account names, credentials, or absolute paths.
    return (group.stable(dict(
        fixture=sha256(before.owner.encode()).hexdigest(),
        predecessor=before.replay,cut=before.cut,reserve=before.custody_dir,
        remaining=sha256(before.inventory.encode()).hexdigest(),
        group=[(x.name,x.fid,x.length,x.digest) for x in before.parts],
        history=[(uid,sha256(blob).hexdigest()) for uid,blob in before.blocks],
        chains=[sha256(values[-1][1]).hexdigest() for values in before.installed[2]]
    ))+"\n").encode()


def original_record(l):
    return extent(l.checks,l.base/"closed-set.json",65536,True)


async def sequence(inspect_cut, publish):
    # Pure protocol. No retries, fallback, rollback, deletes or recovery on exception.
    for n in range(3):
        await inspect_cut(n)
        publish(n)
    await inspect_cut(3)


class WholeParent(HostedParent):
    async def exchange(self,verb):
        if verb=="STOP1":
            require(self.index==0 and hasattr(self,"previous") and not hasattr(self,"live"),
                    "wrong live interval")
            self.runner.phase("LIVE_GROUP")
            self.live = await self.old.read(group.live_ids,self.old)
            self.runner.phase("STOP1")
        if verb=="RESTART":
            require(self.index==4 and self.moved and self.completed==3 and
                    self.current is self.old and not self.old.pending_read,"incomplete set")
            await self.registration()
            require(await self.old.read(original_record,self.old)==self.recorded,"lost set evidence")
            await self.old.read(group.detached,self.old,self.old.checks,self.frozen)
            require(not self.old.pending_read,"unresolved read")
        return await super().exchange(verb)

    async def freeze(self,status,verified,image):
        l = self.old
        require(self.index==2 and not hasattr(self,"frozen") and self.has_pair and
                self.current is l and not l.pending_read and self.cut==(status,verified,image)
                and self.previous[:2]==(status["projection"]["applied_checkpoint"],verified)
                and self.capture.names[0]=="baseline","no eligible baseline")
        self.frozen = await l.read(group.seal,l,l.checks,*self.cut,self.live,self.reserve,
                                   self.previous[2],self.capture.views["baseline"].rows)
        return self.frozen

    async def preserve_closed_once(self,original):
        l = self.old
        require(self.index==3 and not self.moved and self.current is l and
                self.frozen.original==original and self.reserve==self.frozen.custody_dir and
                os.name=="nt" and l.phase=="baseline-drained","preservation order")
        self.moved = True
        self.completed = 0
        await l.read(group.barrier,l,self.frozen,0)
        require(not l.pending_read and asyncio.get_running_loop().time()<self.work_deadline,
                "late record")
        if not released(l.base):
            raise Hold("INACTIVE")
        payload = record(self.frozen)
        with (l.base/"closed-set.json").open("xb") as f:
            require(f.write(payload)==len(payload),"incomplete record")
            f.flush()
            os.fsync(f.fileno())
        self.recorded = await l.read(original_record,l)
        require(self.recorded[1]==payload,"changed predecessor evidence")
        async def inspect(n):
            require(n==self.completed,"split order")
            await self.registration()
            require(await l.read(original_record,l)==self.recorded,"lost set evidence")
            await l.read(group.barrier,l,self.frozen,n)

        def publish(n):
            # Never hand an effect to a background reader. The PS job owner
            # retains the SCM handle and its stopped binding across all cuts.
            require(n==self.completed and not l.pending_read and self.index==3 and
                    asyncio.get_running_loop().time()<self.work_deadline,"late preservation")
            p = group.paths(l)[n]
            saved = l.base/"reserve"
            require(l.checks.inspect(saved,True)==self.reserve and
                    l.checks.inspect(p)==self.frozen.parts[n].fid,"changed move identity")
            group.negative(saved/p.name)
            if not released(l.base):
                raise Hold("INACTIVE")
            # Windows rename is no-replace and no copy fallback. No multi-name atomicity.
            os.rename(p,saved/p.name)
            self.completed += 1
        await sequence(inspect,publish)

    async def qualified_originals(self,name):
        views = await super().qualified_originals(name)
        if name=="final":
            l = self.current
            require(await l.read(original_record,l)==self.recorded,"changed set evidence")
            rid,cp = self.recovered_replay
            cut = (cp["id"],cp["generation"],cp["history_revision"],cp["applied_event_count"])
            await l.read(group.final_cut,l,self.frozen,rid,cut,self.capture.views[name].rows)
        return views


async def observe(runner,root,channel):
    runner.phase("ADMISSION")
    if not released(root):
        raise Hold("INACTIVE")
    require(os.name=="nt" and sys.version_info[:2]==(3,12) and sys.maxsize>2**32 and
            os.environ.get("UDDL_TEST_RELEASE")=="REVIEWED_LOCAL_SERVICE_ONCE" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            os.environ["SOURCE_TREE"]==runner.checks.SOURCE and
            root.parent==Path(os.environ["RUNNER_TEMP"]),"out of scope")
    deadline = asyncio.get_running_loop().time()+900
    runner.checks.inspect(root,True)
    runner.phase("VERIFIER")
    verifier = runpy.run_path(str(Path.cwd()/"tests/DeveloperTests/windows-qualification/openssl_verifier.py"))["bound_tool"]()
    verifier.check_vector()
    runner.phase("LEASE")
    lease = new_lease(runner,root,verifier,deadline)
    runner.phase("JOB")
    require(root.name=="UDDL-"+lease.fixture.registry_id.replace("-",""),"wrong job")
    runner.phase("PROBE_PIN")
    digest = os.environ["RECONSTRUCTION_PIN"]
    exeid = pin(lease,runner.checks,digest)
    runner.phase("OWNER")
    parent = WholeParent(runner,runner.controller,lease,digest,exeid,channel)
    try:
        await case(RecoveryOwner(parent,runner),runner,runner.controller)
    except Hold as e:
        if str(e)=="unresolved live sidecar" and getattr(parent,"has_pair",False):
            raise RetainedPair("closed companion set retained") from e
        raise
    require(parent.removed,"missing removal confirmation")
