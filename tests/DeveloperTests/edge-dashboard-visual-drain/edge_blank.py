"""Prepare one fresh owned document for direct Dashboard navigation."""
from edge_proof import BlankProof, need


class ObservedBlank(BlankProof):
    # Only annotate the existing synchronous operation. Never replay a command.
    def call(self, method, session=None, **params):
        if self.preparing:
            self.mark(method.replace(".", "_").upper())
        result = super().call(method, session, **params)
        if method == "Browser.close":
            self.mark("EOF")
        return result


def blank(owner, limit, mark):
    io = owner.channel
    pipe = ObservedBlank(io, limit)
    def local(label, check):
        def invoke():
            mark(label)
            check()
            mark("PREPARE")
        return invoke
    pipe.pre_discovery = local("PRE_DISCOVERY", owner.pre_discovery)
    pipe.mark = mark
    pipe.preparing = True
    tid, sid, loader, stamp = pipe.prepare(owner.plan.version)
    pipe.preparing = False
    mark("RENDERED")
    owner.rendered()
    mark("FENCE")
    pipe.check(limit)
    need(io.produced == pipe.consumed and not io.eof, "BOUNDARY")
    return pipe, tid, sid, loader, stamp
