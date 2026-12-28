"""Prepare one fresh owned document for direct Dashboard navigation."""
from edge_proof import BlankProof, need


class ObservedBlank(BlankProof):
    # Only annotate the existing synchronous operation. Never replay a command.
    def call(self, method, session=None, **params):
        if self.preparing:
            self.mark(method.replace(".", "_").upper())
        if method == "Target.createTarget" and self.creating == 1:
            need(params == {"url":"about:blank","newWindow":False},"KEEPER")
            params["background"] = True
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
    # Keep Edge alive for explicit normal shutdown after closing the actual viewer.
    other = pipe.create_blank({tid})
    token = pipe.attach(other)
    keeper_loader = pipe.blank(token)
    pipe.inventory({tid,other})
    need(pipe.page_context[tid] == pipe.page_context[other] and
         pipe.blank(sid)==loader and pipe.blank(token)==keeper_loader, "BLANK_DRIFT")
    pipe.keeper = (other,token,keeper_loader)
    stamp = pipe.ticks(sid)
    pipe.preparing = False
    mark("RENDERED")
    owner.rendered()
    mark("FENCE")
    pipe.check(limit)
    need(io.produced == pipe.consumed and not io.eof, "BOUNDARY")
    return pipe, tid, sid, loader, stamp
