"""Private test integration only. No public entry point, process or selected native port."""
from base64 import b64decode
from bisect import bisect_left
from dataclasses import dataclass, field
from hashlib import sha1
from time import monotonic_ns as now

import os
import trial_port as port
import visual_checks as checks
from contracts import need, receipt, URL

SECOND = 1_000_000_000
BLANK = 'about:blank'


@dataclass(frozen=True)
class Outcome:
    first_failure: str
    cleanup_missing: tuple
    # Never log bytes. A distinct reviewed release decision is required.
    private_views: tuple = field(default=(), repr=False)
    fault: str = ""


def opaque(value):
    return value is not None and not isinstance(value,(bool,int,float,str,bytes))


def same_handles(a,b):
    return (type(a) is type(b) is port.Resources and
            len({id(x) for x in a})==len(a) and all(x is y and opaque(x) for x,y in zip(a,b)))


class _Windows:
    """Two closed monotonic acquisition intervals. Retain through the last read."""
    def __init__(self):
        self.closed=[]
        self.active=None

    def begin(self,t):
        need(self.active is None and len(self.closed)<len(checks.SIZES)
             and type(t) is int and t>0 and (not self.closed or t>=self.closed[-1][1]),'WINDOW_START')
        self.active=t

    def finish(self,t):
        need(self.active is not None and type(t) is int and t>=self.active,'WINDOW_END')
        self.closed.append((self.active,t))
        self.active=None

    def overlaps(self,f):
        # First and last byte may belong to different reads. A shared clock tick
        # cannot prove separation, even after the other viewport has completed.
        a,b=f.first_ns,f.complete_ns
        need(type(a) is type(b) is int and 0<a<=b,'INTERVAL')
        return (self.active is not None and b>=self.active or
                any(a<=end and b>=start for start,end in self.closed))


def snapshot_cut(x,blank,offset,start,end):
    need(type(x) is port.Snapshot and x.lifetime is blank.lifetime and
         x.dispatcher is blank.handles.dispatcher and
         all(type(t) is int for t in (x.begin_ns,x.end_ns,x.begin_offset,x.end_offset)) and
         start<=x.begin_ns<=x.end_ns<=end and
         offset<=x.begin_offset<=x.end_offset<=64<<20 and
         type(x.body) is bytes and len(x.body)<=524280,'SNAPSHOT_CUT')
    return x.end_offset


class _Session:
    """Borrowed native dispatcher. Only the outer loop issues commands."""
    def __init__(self,channel: port.NativePort, blank: port.Blank, dom: bytes):
        need(port.QUALIFIED is not None,'UNQUALIFIED')
        need(type(blank) is port.Blank and opaque(blank.lifetime)
             and same_handles(blank.handles,blank.handles) and blank.handles.channel is channel,'OWNER')
        self.ch,self.b=channel,blank
        self.start=now()
        need(type(blank.operation_end) is type(blank.cleanup_end) is int and
             self.start<blank.operation_end<blank.cleanup_end,'LIMIT')
        need(type(blank.last_id) is int and blank.last_id>0 and blank.lifetime is not None,'KEY')
        need(type(dom) is bytes and len(dom)<=16384 and
             sha1(b'blob %d\0'%len(dom)+dom).hexdigest()=='b498715c4bdf4fc7fad82e144e026e4fa9adeb76','DOM_PIN')
        self.expression='(function(){\n'+dom.decode('utf-8')+'\n})()'
        self.o=checks.Observation(blank.host,blank,self.start)
        self.s,self.tid=blank.sid,blank.target
        self.a=checks
        self.phase='NAVIGATE'
        self.last_id,self.offset=blank.last_id,blank.ingress
        self.arrived=self.start
        self.count=0
        self.pending=None
        self.stream_cut=None
        self.streaming_lengths=[]
        self.packet_end=0
        self.packet_times={}
        self.buffered=0
        self.captures=[]
        self.windows=_Windows()
        self.ret={}
        self.acked=False
        self.close_started=self.eof=False

    def limit(self):
        return min(self.b.operation_end,self.start+60*SECOND,self.o.stage_end)

    def guard(self,until):
        need(now()<until,'DEADLINE')
        c=self.ch.custody(until,self.close_started)
        h,ep,b=c.binding
        need(c.lifetime is self.b.lifetime and c.lost is False and same_handles(c.handles,self.b.handles)
             and checks.same_host(h,self.o.binding[0]) and checks.positive_ids(b,4)
             and type(ep) is tuple and checks.positive_ids(ep[1:],2)
             and c.binding==self.o.binding and now()<until,'CUSTODY')
        return c.binding

    def record(self,kind,data):
        binding=self.guard(self.limit())
        self.o.check((kind,now(),binding,data))

    def receive(self,until,wait):
        self.guard(until)
        f=self.ch.receive(until,wait=wait)
        n=now()
        need(n<until,'DEADLINE')
        if f is None:
            need(not wait,'LOSS')
            return None
        need(f.lifetime is self.b.lifetime,'LIFETIME')
        if type(f) is port.End:
            need(self.close_started and self.pending is None and self.acked
                 and type(f.offset) is int and f.offset==self.offset and type(f.ns) is int
                 and self.arrived<=f.ns<=n,'EOF')
            self.eof=True
            return None
        self.count+=1
        need(type(f) is port.Received and type(f.message) is dict and
             all(type(k) is int for k in (f.first,f.end,f.first_ns,f.complete_ns))
             and self.offset==f.first<f.end<=64<<20 and f.end-f.first<=(8<<20)+1
             and self.arrived<=f.first_ns<=f.complete_ns<=n and self.count<=4096,'SPAN')
        need(f.first_ns>=self.nav_cut.sent_ns,'BEFORE_NAV')
        self.offset,self.arrived=f.end,f.complete_ns
        return f

    def call(self,op,params,*,root=False,cancel=None):
        need(self.pending is None and not self.eof and not self.close_started,'SERIAL')
        end=min(self.limit(),now()+5*SECOND)
        self.guard(end)
        start=now()
        if op=='Browser.close':
            self.close_started=True  # includes an ambiguous submission, never retry
            self.acked=False
        sid=None if root else self.s
        exact=self.offset if self.phase=='NAVIGATE' or self.close_started else None
        cut=self.ch.send(op,sid,params,end,exact_ingress=exact)
        need(type(cut) is port.Cut and cut.lifetime is self.b.lifetime and
             all(type(x) is int for x in (cut.identifier,cut.watermark,cut.sent_ns))
             and cut.identifier==self.last_id+1 and self.offset<=cut.watermark<=64<<20
             and start<=cut.sent_ns<=now()<end,'WRITE')
        if self.phase=='NAVIGATE' or self.close_started:
            need(self.offset==cut.watermark,'NOT_EMPTY')
        self.last_id=cut.identifier
        self.pending=cut
        if self.phase=='NAVIGATE':
            self.nav_cut=cut
        if self.close_started:
            self.close_cut=cut
        if op=='Network.streamResourceContent':
            need(self.stream_cut is None,'STREAM_REPEAT')
            self.stream_cut=cut
        if cancel is not None:
            self.return_cut=cut
            self.o.check(('cancel',cut.sent_ns,self.guard(end),[cancel,cut.watermark]))
            end=min(end,self.limit())
        while True:
            f=self.receive(end,True)
            need(f is not None,'EARLY_EOF')
            m=f.message
            if 'id' not in m:
                self.event(f,end)
                continue
            need(f.first>=cut.watermark and f.first_ns>=cut.sent_ns and type(m['id']) is int
                 and m['id']==cut.identifier and set(m)==({'id','result'} if root else
                 {'id','result','sessionId'}) and m.get('sessionId')==sid
                 and type(m['result']) is dict,'REPLY')
            self.pending=None
            if self.close_started:
                self.acked=True
            return m['result']

    def pump(self,wait=False):
        until=self.limit()
        while not self.eof:
            f=self.receive(until,wait)
            if f is None:
                return
            need('id' not in f.message,'STRAY_REPLY')
            self.event(f,until)
            if wait:
                return

    def event(self,f,until):
        m=f.message
        method=m['method']
        z=m['params']
        need(type(method) is str and type(z) is dict,'EVENT')
        overlap=self.windows.overlaps(f)
        # Check before return routing as well. Keep the existing in-phase veto, even
        # for an earlier queued frame delivered during acquisition.
        if self.phase=='CAPTURE' or overlap:
            need(method!='Page.frameResized','RESIZE')
            need(method!='Network.dataReceived','REVISION')
        if method.startswith(('Target.','Inspector.')):
            self.ch.verify_lifecycle(f,self.phase,self.cut_for_lifecycle(),until,
                                     during_capture=overlap)
            return
        need(not self.close_started and set(m)=={'method','params','sessionId'} and
             m['sessionId']==self.s,'SESSION')
        if self.phase in ('RETURN','VERIFY') and method.startswith('Page.'):
            self.return_event(f,method,z,until)
            return
        if method.startswith('Page.') and method not in ('Page.frameNavigated','Page.loadEventFired'):
            self.ch.verify_lifecycle(f,self.phase,self.cut_for_lifecycle(),until,
                                     during_capture=overlap)
            return
        if method=='Network.dataReceived':
            if z.get('requestId')==self.o.sse_id and 'data' in z:
                c=self.stream_cut
                need(c is not None and f.first>=c.watermark and f.first_ns>=c.sent_ns,'PRE_STREAM')
        if method=='Network.loadingFailed':
            need(self.phase in ('RETURN','VERIFY') and f.first_ns>=self.return_cut.sent_ns,'EARLY_ABORT')
        self.record('event',[f.first,m])
        if method=='Network.dataReceived' and z['requestId']==self.o.sse_id and z['dataLength']:
            self.streaming_lengths.append((self.o.total,f.first_ns,f.complete_ns))
            if self.o.stream_start is None and 'data' not in z:
                self.buffered=self.o.total
            self.assign_age()

    def cut_for_lifecycle(self):
        if self.close_started:
            return self.close_cut
        if self.phase in ('RETURN','VERIFY'):
            return self.return_cut
        return self.nav_cut

    def assign_age(self):
        for end in self.o.arrivals:
            if end<=self.packet_end:
                continue
            spans=self.streaming_lengths
            first=spans[bisect_left(spans,(self.packet_end+1,))][1]
            last=spans[bisect_left(spans,(end,))][2]
            need(first<=last<=self.o.now,'AGE')
            self.o.arrivals[end]=first
            self.packet_times[end]=(first,last)
            self.packet_end=end

    def complete(self):
        o=self.o
        return (o.stream_start is not None and o.total==len(o.wire)
                and o.wire.endswith(b'\n\n') and o.loaded and o.commit and o.bodies==o.assets
                and o.finished|{o.sse_id}==o.sent.keys()==o.replies.keys())

    def open_page(self):
        r=self.call('Page.navigate',{'url':URL})
        self.record('navigate',r)
        self.phase='INITIAL'
        while True:
            o=self.o
            if o.sse_id is not None and o.stream_start is None:
                r=self.call('Network.streamResourceContent',{'requestId':o.sse_id})
                need(set(r)=={'bufferedData'} and type(r['bufferedData']) is str,'PREFIX')
                self.record('stream',[o.sse_id,r['bufferedData']])
                need(o.stream_start==self.buffered,'BUFFERED')
                self.assign_age()
            elif o.pending:
                rid=next(k for k in o.sent if k in o.pending)
                r=self.call('Network.getResponseBody',{'requestId':rid})
                need(set(r)=={'body','base64Encoded'},'BODY')
                self.record('body',[rid,r])
            elif self.complete():
                o.ready()
                break
            else:
                self.pump(True)
        self.phase='SNAPSHOT'
        self.guard(self.limit())
        self.snapshot_start=now()
        snapshot=self.ch.snapshot(self.limit())
        high=snapshot_cut(snapshot,self.b,self.offset,self.snapshot_start,now())
        self.pump()
        need(self.offset>=high,'SNAPSHOT_LOSS')
        while not self.complete():
            self.pump(True)
        self.record('snapshot',(snapshot.headers,snapshot.body))

    def evaluate(self,expression):
        r=self.call('Runtime.evaluate',{'expression':expression,'returnByValue':True})
        need(set(r)=={'result'} and r['result']['type']=='object','EVAL')
        remote=r['result']
        value=remote['value']
        # The document probe returns an array. The view probe returns a plain object.
        need('subtype' not in remote or
             (remote['subtype']=='array' and type(value) is list),'EVAL_SUBTYPE')
        return value

    def document(self,loader,url):
        tree=self.call('Page.getFrameTree',{})['frameTree']
        f=tree['frame']
        children=tree.get('childFrames',[])
        need(f['id']==self.tid and f['url']==url and f['loaderId']==loader
             and 'parentId' not in f and type(children) is list and not children,'FRAME')
        value=self.evaluate('[location.href,document.readyState,window.opener===null]')
        need(value==[url,'complete',True] and value[-1] is True,'DOCUMENT')
        return self.tid,loader,*value

    def viewport(self,w,h):
        self.phase='RESIZE'
        metrics=dict(width=w,height=h,deviceScaleFactor=1,mobile=False)
        need(self.call('Emulation.setDeviceMetricsOverride',metrics)=={},'METRICS')
        o=self.o
        floor=o.pages[-1][0] if o.pages else o.snapshot[0]
        while True:
            self.pump()
            if not self.complete() or max(o.decode_prefix())<=floor:
                self.pump(True)
                continue
            # Only bounded read-only readiness checks. Capture once, never retry a rejected image.
            initial=self.evaluate(self.expression)
            if self.complete() and (initial['width'],initial['height'])==(w,h) and (
                    initial['sequence']==str(max(o.decode_prefix()))):
                break
        self.windows.begin(now())
        self.phase='CAPTURE'
        self.pump()
        o.ready()
        start=now()
        frame=self.document(o.target_loader,URL)
        before=self.evaluate(self.expression)
        r=self.call('Page.captureScreenshot',dict(format='png',fromSurface=True,captureBeyondViewport=False))
        need(set(r)=={'data'} and type(r['data']) is str and len(r['data'])<=8_000_000,'IMAGE')
        at=now()
        png=b64decode(r['data'],validate=True)
        after=self.evaluate(self.expression)
        need(frame==self.document(o.target_loader,URL),'DRIFT')
        self.pump()
        end=now()
        self.record('view',[metrics,frame,initial,before,png,after,start,at,end])
        if os.environ.get('W_PIXELS')=='true':
            need(all(x.get('synthetic') is True for x in (initial,before,after)), 'PRIVATE')
        self.captures.append(png)
        self.windows.finish(end)  # Acquisition ended before local raster validation.
        self.phase='BETWEEN'

    def return_event(self,f,method,z,until):
        m=f.message
        need(f.first>=self.return_cut.watermark and
             f.first_ns>=self.return_cut.sent_ns,'EARLY_RETURN')
        if method=='Page.frameNavigated':
            x=z['frame']
            need(self.phase=='RETURN' and 'commit' not in self.ret and x['id']==self.tid
                 and 'parentId' not in x and x['url']==BLANK,'RETURN_FRAME')
            self.ret['commit']=x['loaderId']
        elif method in ('Page.loadEventFired','Page.domContentEventFired','Page.frameStoppedLoading'):
            z=m['params']
            need('commit' in self.ret and f.first>=self.return_cut.watermark,'EARLY_LOAD')
            if m['method']=='Page.frameStoppedLoading':
                need(z=={'frameId':self.tid},'STOP_FRAME')
            else:
                clock=self.o.cancel_clock
                need(set(z)=={'timestamp'} and self.a.stamp(z['timestamp'])
                     and clock<=z['timestamp']<clock+5,'LOAD_CLOCK')
                # Optional events may straddle the return reply. When both occur,
                # DOMContentLoaded must precede load in delivery and cannot be newer.
                if m['method']=='Page.domContentEventFired':
                    need('Page.loadEventFired' not in self.ret,'LOAD_ORDER')
                    self.dom_tick=z['timestamp']
                else:
                    need(z['timestamp']>=getattr(self,'dom_tick',clock),'LOAD_ORDER')
            need(m['method'] not in self.ret,'DUPLICATE_LOAD')
            self.ret[m['method']]=f.first
        else:
            self.ch.verify_lifecycle(f,self.phase,self.return_cut,until,
                                     during_capture=self.windows.overlaps(f))

    def back(self):
        self.phase='FINAL'
        self.pump()
        while not self.complete():
            self.pump(True)
        self.document(self.o.target_loader,URL)
        r=self.call('Performance.getMetrics',{})
        stamps=[m['value'] for m in r['metrics'] if m['name']=='Timestamp']
        need(len(stamps)==1 and checks.stamp(stamps[0]),'CLOCK')
        self.o.ready()
        need(now()-self.snapshot_start<30*SECOND,'WINDOW')
        o=self.o
        seq=o.snapshot[0]
        seen=o.decode_prefix()
        need(min(seen)<seq<max(seen) and seq in seen and
             max(o.load_tick,o.priority_high,*o.clock.values(),*o.finished_times.values())
             <=stamps[0] and stamps[0]>o.fence,'FINAL_FENCE')
        self.phase='RETURN'
        r=self.call('Page.navigate',{'url':BLANK},cancel=stamps[0])
        need(set(r) in ({'frameId','loaderId'},{'frameId','loaderId','isDownload'})
             and r.get('isDownload',False) is False and r['frameId']==self.tid,'RETURN_ACK')
        loader=r['loaderId']
        need(checks.identity(loader) and loader not in
             (self.b.loader,self.o.target_loader),'RETURN_LOADER')
        # Positive stream abort is corroboration only. Server drain remains mandatory.
        while 'commit' not in self.ret:
            self.pump(True)
        need(self.ret['commit']==loader,'COMMIT')
        self.phase='VERIFY'
        self.document(loader,BLANK)
        inv=self.call('Target.getTargets',self.ch.inventory_params(),root=True)
        need(set(inv)=={'targetInfos'} and type(inv['targetInfos']) is list and
             len(inv['targetInfos'])==1,'SOLE')
        item=inv['targetInfos'][0]
        need(item['targetId']==self.tid and item['type']=='page' and item['attached'] is True
             and item['url']==BLANK and not {'parentId','parentFrameId','openerId',
             'openerFrameId','subtype'}.intersection(item) and
             item.get('canAccessOpener',False) is False,'SOLE_TARGET')
        self.ch.verify_sole(inv,self.b,BLANK,self.limit())
        self.document(loader,BLANK)
        self.pump()
        self.o.finish()
        need(len(self.captures)==len(self.windows.closed)==2 and self.windows.active is None,'CAPTURES')
        self.guard(self.limit())

    def run(self):
        self.open_page()
        for w,h in checks.SIZES:
            self.viewport(w,h)
        self.back()
        self.phase='CLOSE'
        need(self.call('Browser.close',{},root=True)=={},'CLOSE_ACK')
        while not self.eof:
            self.pump(True)
        self.guard(self.limit())


# The fixture owns host process, command outputs, endpoints and filesystem history.
# handles_closed spans every retained native handle, accounted by the whole resource set.
_EVIDENCE={
    'close_ack':'dispatcher', 'eof':'channel', 'exit_zero':'process', 'job_empty':'job',
    'io_joined':'channel', 'handles_closed':None, 'profile_retired':'profile',
    'dashboard_stop':'fixture', 'inactive':'fixture', 'console_drained':'fixture',
    'console_exit_zero':'fixture', 'endpoints_free':'fixture', 'inventory':'fixture',
    'registry':'fixture', 'archive':'fixture', 'manifest':'fixture', 'logs_drained':'fixture',
    'journal_closed':'fixture', 'fixture_retired':'fixture',
}


def _settlement(owner,blank,s):
    if (type(s) is not port.Settlement or s.lifetime is not blank.lifetime
            or not same_handles(blank.handles,blank.handles) or set(_EVIDENCE)!=set(checks.CLEAN)):
        return ('UNCONFIRMED',)
    proof={}
    used=set()
    if type(s.witnesses) is tuple and len(s.witnesses)<=len(_EVIDENCE):
        for w in s.witnesses:
            if (type(w) is not port.Witness or type(w.name) is not str or
                    w.name not in _EVIDENCE or w.name in proof or
                    not opaque(w.record) or id(w.record) in used or w.record is s.watchdog_record):
                return ('UNCONFIRMED',)
            used.add(id(w.record))
            proof[w.name]=w
    absent=[]
    for name in checks.CLEAN:
        try:
            w=proof[name]
            resource=_EVIDENCE[name]
            expected=blank.handles if resource is None else getattr(blank.handles,resource)
            need(w.resource is expected and type(w.observed_ns) is int and
                 0<w.observed_ns<=now()<blank.cleanup_end and
                 owner.verify_witness(blank,s,w) is w.record,'EVIDENCE')
        except Exception:
            absent.append(name)
    try:
        need(opaque(s.watchdog_record) and now()<blank.cleanup_end and
             owner.verify_watchdog(blank,s) is s.watchdog_record,'WATCHDOG')
    except Exception:
        absent.append('watchdog')
    missing=tuple(absent)
    try:
        for expected,(verb,owner,code,raw) in zip(('stop','status'),s.shutdown,strict=True):
            need(verb==expected and checks.same_host(owner,blank.host['host']),'STOP')
            receipt(code,raw,verb,('disabled','stopped'))
    except Exception:
        missing+=('shutdown_receipts',)
    if s.forced is not False:
        missing+=('forced_or_unknown',)
    return missing


# Normalize the first exception before settlement. Only fixed labels and
# reviewed Python statement locations cross the controller boundary.
_OPERATIONS = {
    "Network.streamResourceContent":"STREAM", "Network.getResponseBody":"BODY",
    "Page.navigate":"NAV", "Runtime.evaluate":"EVAL", "Page.captureScreenshot":"PNG",
    "Page.getFrameTree":"FRAME", "Performance.getMetrics":"CLOCK",
    "Emulation.setDeviceMetricsOverride":"SIZE", "Target.getTargets":"LIST",
    "Network.requestWillBeSent":"REQ", "Network.requestWillBeSentExtraInfo":"REQX",
    "Network.responseReceived":"RESP", "Network.responseReceivedExtraInfo":"RESPX",
    "Network.dataReceived":"DATA", "Network.loadingFailed":"FAIL",
    "Network.loadingFinished":"END", "Network.resourceChangedPriority":"PRIORITY",
    "Network.policyUpdated":"POLICY", "Page.frameNavigated":"COMMIT",
    "Page.loadEventFired":"LOAD", "Target.targetInfoChanged":"TARGET",
    "Page.frameStartedNavigating":"START", "Page.frameStoppedLoading":"STOP",
    "Page.frameStartedLoading":"BEGIN", "Page.domContentEventFired":"DOM",
    "Page.frameResized":"RESIZE", "Network.requestServedFromCache":"CACHE",
    "Network.responseReceivedEarlyHints":"HINTS",
}
_MODULES = dict(dashboard_observe="D",visual_checks="V",browser="B",contracts="C",
                edge_view="E",edge_proof="P",empty_console="H",native="N",
                win_owner="W",pipe_channel="I",read_clock="R",controller="G")


def detail(error, session=None):
    try:
        from contracts import Hold
        from edge_proof import Hold as PipeHold
        kind = {Hold:"CHECK", PipeHold:"PIPE", KeyError:"KEY", TypeError:"TYPE",
                ValueError:"VALUE", IndexError:"INDEX", AttributeError:"ATTR",
                TimeoutError:"TIME", OSError:"IO"}.get(type(error),"OTHER")
        if type(error) in (Hold,PipeHold) and len(error.args)==1 and type(error.args[0]) is str:
            # Map only literal diagnostic tokens. Never interpolate an exception.
            known="BODY BODY_ID BODY_LIMIT ASSET_BYTES STREAM_ID STREAM_BYTES STREAM_BUDGET BUFFERED PREFIX PRE_STREAM READY PARTIAL DEADLINE TIMEOUT PHASE_LIMIT REQUEST ROUTE CONTEXT INITIATOR ORPHAN REPLY REPLY_ID NO_RESPONSE EARLY_ABORT COMMIT LOAD ORDER CLOCK EARLY_EOF SPAN TERMINAL FINISH RENDER_TIME TRAFFIC CHUNK GAP AGE AUX PAGE_SCOPE OWNER CUSTODY SESSION HEADER LOADER".split()
            kind=next((k for k in known if k==error.args[0]),kind)
        site,op="NONE","LOCAL"
        tb=error.__traceback__
        while tb is not None:
            frame=tb.tb_frame
            module=frame.f_globals.get("__name__")
            fn=frame.f_code.co_name
            if module==__name__ and fn in ("call","event"):
                value=frame.f_locals.get("op" if fn=="call" else "method")
                op=_OPERATIONS.get(value,"EVENT" if fn=="event" else "CMD") if type(value) is str else "OTHER"
            if module==__name__ and fn=="record" and op=="LOCAL":
                op={"body":"BODY","stream":"STREAM","event":"EVENT"}.get(frame.f_locals.get("kind"),op)
            if module=="visual_checks" and fn=="ready" and op=="LOCAL":
                op="READY"
            if module in _MODULES and fn!="need" and 1<=tb.tb_lineno<=999:
                site=_MODULES[module]+format(tb.tb_lineno,"03d")
            tb=tb.tb_next
        # Inspect only the failed queue wait, before settlement. No deadline or
        # transport changes. A frame commit still requires loader reconciliation.
        from queue import Empty
        if (type(error) is Empty and site=="I132" and session is not None
                and session.phase=="RETURN" and op in ("LOCAL","NAV")):
            pending=session.pending is not None
            missing=[]
            if pending:
                missing.append("ACK")
            if "commit" not in session.ret:
                missing.append("COMMIT")
            if missing and pending==(op=="NAV"):
                pipe=session.ch.pipe
                state="LOSS" if pipe.io.loss else "FRAGMENT" if pipe.buf else "EMPTY"
                return "NEED_"+"_".join(missing)+" "+state+" "+site
        return op+" "+kind+" "+site
    except Exception:
        return "OTHER OTHER NONE"


def after_blank(owner: port.NativeSupervisor, channel: port.NativePort, dom: bytes) -> Outcome:
    """Call only under the original owner. It retains outer cleanup if claim never transfers."""
    if port.QUALIFIED is None:
        raise RuntimeError('HOLD_NO_ELIGIBLE_NATIVE_STARTUP')
    blank=owner.claim(port.QUALIFIED,channel)
    session=None
    primary=fault=''
    missing=('UNCONFIRMED',)
    try:
        session=_Session(channel,blank,dom)
        session.run()
    except Exception as error:
        fault=detail(error,session)
        primary=session.phase if session is not None else 'BIND'
    finally:
        try:
            s=owner.settle(blank,session is not None and session.close_started,
                           session is not None and session.eof)
            missing=_settlement(owner,blank,s)
            if now()>=blank.cleanup_end:
                missing+=('late_cleanup',)
        except Exception:
            missing=('UNCONFIRMED',)
    if session is None or not session.eof:
        missing+=('normal_close_chain',)
    if primary or missing:
        return Outcome(primary,missing,fault=fault)
    return Outcome('',(),tuple(session.captures))
