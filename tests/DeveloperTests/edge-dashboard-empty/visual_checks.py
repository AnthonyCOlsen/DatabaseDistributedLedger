"""Bounded test predicates shared with B03. Requires verified native inputs from the controller."""
from base64 import b64decode
from math import isfinite
import re
from contracts import need, receipt, sse, PageFence, URL, membership
from browser import Page, sha, pixels

SIZES = ((1440, 820), (390, 820))
CLEAN = ('close_ack eof exit_zero job_empty io_joined handles_closed profile_retired '
         'dashboard_stop inactive console_drained console_exit_zero endpoints_free '
         'inventory registry archive manifest logs_drained journal_closed fixture_retired').split()


ASSETS = {
    "bootstrap.mjs": "8bba241e6f8b8b0de09ec06f253d2093aa1b79292a7d84b69a7bdd4ec2bb6dd7",
    "client.mjs": "76b962011da66a1c9deba9571a388fb3607d4ea29aa9f585f6ed5a7092021d26",
    "dashboard.css": "80143a43ce40fa364c36e698791483b9979999a79cfb76d9ee550fc77a75b64e",
    "": "034523b6fd277dac5cb158f1ca4749a9b10fb3dff37d3e642330a7093040a6d9",
    "receiver.mjs": "8bf1469132beed63734aabf3e3f68f6b69c31ee1306f5917e9777df72af2ecec",
    "wire.mjs": "99eb8ca98b2a54de935a8c29a1fac777da316fa2a1c41cf713e1feec1cf42479"
}


def stamp(n):
    return type(n) in (int, float) and isfinite(n) and n > 0


def identity(x):
    # Same target/session/loader grammar as the blank proof.
    return type(x) is str and 0 < len(x) <= 128 and x.isascii() and x.isalnum()


def positive_ids(value, size):
    # Equality alone conflates True, 1 and 1.0.
    return type(value) is tuple and len(value) == size and all(
        type(item) is int and item > 0 for item in value)


def same_host(value, expected):
    return positive_ids(value, 2) and positive_ids(expected, 2) and value == expected


def get_fields(pairs, *, raw=False):
    """One representation of an outgoing GET. Never inspect response framing here."""
    length = False
    for name, value in pairs:
        need(type(name) is str and type(value) is str and
             re.fullmatch(r":?[!#$%&'*+.^_\x60|~0-9A-Za-z-]+",name) is not None,
             'GET_FIELD')
        name = name.lower()
        if raw:
            need(not name.startswith(':'), 'RAW_FIELD')
        need(name not in (':content-length',':transfer-encoding','transfer-encoding'), 'GET_TE')
        if name == 'content-length':
            # HTTP OWS may surround a decimal zero. No comma list or folded copies.
            need(not length and re.fullmatch(r'0+', value.strip(' \t')) is not None, 'GET_LENGTH')
            length = True
        elif name.startswith(':') or name == 'host':
            need('\r' not in value and '\n' not in value, 'GET_AUTHORITY')
        else:
            # CDP can use LF between repeated values of a single header, but
            # never accept an embedded field line as a second header map.
            need('\r' not in value and not re.search(
                r'\n[ \t]*(?:content-length|transfer-encoding)[ \t]*:',value,re.I), 'GET_FOLDED')


def get_headers(fields):
    need(type(fields) is dict, 'GET_HEADERS')
    get_fields(fields.items())


def get_mirror(response):
    if 'requestHeaders' in response:
        get_headers(response['requestHeaders'])
    if 'requestHeadersText' not in response:
        return
    raw = response['requestHeadersText']
    need(type(raw) is str and len(raw) <= 65536, 'GET_RAW')
    if not raw:
        return
    lines = raw.replace('\r\n','\n').rstrip('\n').split('\n')
    if lines[0].startswith('GET '):
        lines.pop(0)  # exact request line, Host and route checked by Page.mirrored_headers
    pairs = []
    for line in lines:
        key,colon,value = line.partition(':')
        need(bool(colon) and '\r' not in line, 'GET_LINE')
        pairs.append((key,value))
    get_fields(pairs,raw=True)


def host(t):
    c = t['created']
    need(t['product'] == 'daeaa6dac58175932ed3a1f39d3cd191cbc3e253' and
         all(t['fixture_checks'][k] is True for k in (
             'same_build','pinned_modules','disposable','cli_settled','both_pipe_owners',
             'no_prior_listener','exclusive_loopback','pristine_registry')), 'FIXTURE')
    need(t['fixture']=='synthetic-zero','SCOPE')
    need(positive_ids(t['host'], 2), 'HOST')
    need(c['ok'] is True and c['operation'] == 'service.host_created' and
         c['registry_id'] == t['registry'] and t['registry'] and c['degraded'] is False and
         c['publication'] == 'not_implied' and c['projection'] == 'not_installed' and
         type(c['contexts']) is type(c['configured_contexts']) is int and
         c['contexts'] == c['configured_contexts'] == 0, 'EMPTY')
    order = [('status', ('stopped','disabled')), ('start', ('running',)), ('status', ('running',))]
    need(len(t['cli']) == len(order), 'COMMAND_COUNT')
    for (verb, allowed), (operation, binding, code, raw) in zip(order, t['cli']):
        need(verb == operation and same_host(binding,t['host']), 'COMMAND')
        receipt(code, raw, verb, allowed)


class Observation:
    """Used only after independent startup qualification and active owner validation."""
    def __init__(self,t,blank,start_ns):
        host(t)
        need(positive_ids(blank.owner,4) and blank.owner[0]!=t['host'][0],'BROWSER')
        self.binding=(t['host'],('127.0.0.1',8787,t['host'][0]),blank.owner)
        self.target,self.sid,self.blank_loader,self.fence=blank.target,blank.sid,blank.loader,blank.tick
        need(stamp(self.fence) and self.target!=blank.retired and all(identity(k) for k in
             (blank.retired,self.target,self.sid,self.blank_loader)),'BLANK')
        self.nav=blank.ingress
        need(type(self.nav) is int and self.nav>0,'INGRESS')
        assets=ASSETS
        self.last = self.nav - 1
        self.step = 0
        self.pages = []
        self.url = None
        self.commit = self.loaded = self.aborted = False
        self.cancel_clock = self.cancel_byte = None
        self.request_times = {}
        self.pending = set()
        self.stream_start = None
        self.wire = bytearray()
        self.total = 0
        self.arrivals = {}
        self.snapshot = None
        self.target_loader = None
        self.t0 = self.now = start_ns
        # Only the local observer samples (monotonic_ns) drive deadlines.
        # Neither browser timestamps nor receipt-supplied duration/expiry can extend them.
        need(type(self.t0) is int and self.t0 >= 0, 'CLOCK_BASE')
        self.stage_end = self.t0 + 15_000_000_000
        self.load_tick = None
        self.priority_high = 0
        self.previous = self.now
        need(set(assets) == {'','dashboard.css','client.mjs','bootstrap.mjs','receiver.mjs','wire.mjs'}, 'PINS')
        self.assets = dict(assets)
        self.p = Page(None, None, assets)  # pure header and ExtraInfo predicates only
        self.sent = {}
        self.replies = {}
        self.finished = set()
        self.bodies = {}
        self.sse_id = None
        self.root_time = None
        self.clock = {}

    def check(self, record):
        kind, when, owner, data = record
        need(type(when) is int and self.now <= when < self.t0 + 60_000_000_000, 'TIME')
        need(type(owner) is tuple and len(owner)==3 and same_host(owner[0],self.binding[0])
             and type(owner[1]) is tuple and len(owner[1])==3 and type(owner[1][0]) is str
             and positive_ids(owner[1][1:],2) and positive_ids(owner[2],4)
             and owner == self.binding, 'OWNER')
        self.previous,self.now = self.now,when
        self.step += 1
        need(self.step <= 4096, 'COUNT')
        need(when < self.stage_end, 'PHASE_LIMIT')
        if self.cancel_clock is not None:
            need(kind == 'event','AFTER_CANCEL')
        if kind == 'event':
            self.event(*data)
        elif kind == 'navigate':
            # Reconcile both orderings: a committed event/request may predate the reply.
            need(not self.url and data['frameId'] == self.target and 'errorText' not in data
                 and data.get('isDownload', False) is False, 'NAV')
            self.loader(data['loaderId'])
            self.url = URL
        elif kind == 'body':
            rid, payload = data
            need(rid in self.pending, 'BODY_ID')
            name = self.sent[rid]
            need(type(payload['base64Encoded']) is bool and len(payload['body']) <= 65536, 'BODY_LIMIT')
            raw = b64decode(payload['body'], validate=True) if payload['base64Encoded'] else payload['body'].encode()
            need(sha(raw) == self.assets[name], 'ASSET_BYTES')
            self.bodies[name] = sha(raw)
            self.pending.remove(rid)
        elif kind == 'stream':
            rid, encoded = data
            need(self.sse_id is not None and rid == self.sse_id and self.stream_start is None
                 and len(encoded) <= 6_000_000, 'STREAM_ID')
            block = b64decode(encoded, validate=True)
            self.stream_start = len(block)
            self.feed(block)
            self.feed(bytes(self.before_ack))
        elif kind == 'snapshot':
            self.ready()
            need(self.snapshot is None, 'SNAPSHOT_REUSE')
            self.snapshot = self.parse_snapshot(*data)
            self.first_snapshot = self.now
            self.stage_end = when + 10_000_000_000
        elif kind == 'view':
            self.view(data)
            self.stage_end = when + (10 if len(self.pages) == 1 else 4)*1_000_000_000
        elif kind == 'cancel':
            self.ready()
            need(len(self.pages) == 2 and self.cancel_clock is None, 'CANCEL_ORDER')
            seq, _, _, _ = self.snapshot
            seen = self.decode_prefix()
            need(min(seen) < seq < max(seen) and seq in seen, 'MATCH')
            need(when-self.first_snapshot < 30_000_000_000, 'WINDOW')
            tick, watermark = data
            need(stamp(tick) and tick > self.fence and self.load_tick <= tick
                 and self.priority_high <= tick and all(x <= tick for x in self.clock.values())
                 and all(x <= tick for x in self.finished_times.values()), 'CANCEL_CLOCK')
            need(type(watermark) is int and watermark > self.last, 'CANCEL_BYTES')
            self.cancel_clock, self.cancel_byte = tick, watermark
            self.stage_end = when + 5_000_000_000
        else:
            need(False, 'RECORD')

    def loader(self, value):
        need(identity(value) and value != self.blank_loader and
             self.target_loader in (None, value), 'LOADER')
        self.target_loader = value

    def event(self, offset, event):
        need(type(offset) is int and offset > self.last, 'ORDER')
        self.last = offset
        need(set(event) == {'method','sessionId','params'} and event['sessionId'] == self.sid, 'SESSION')
        method, z = event['method'], event['params']
        need(type(z) is dict, 'SHAPE')
        if method == 'Page.frameNavigated':
            frame = z['frame']
            need(self.root_time is not None and frame['id'] == self.target
                 and 'parentId' not in frame and not self.commit
                 and frame['url'] == URL and self.cancel_clock is None, 'COMMIT')
            self.loader(frame['loaderId'])
            self.commit = True
            return
        if method == 'Page.loadEventFired':
            need(self.commit and not self.loaded and stamp(z['timestamp']) and
                 z['timestamp'] >= self.root_time and self.cancel_clock is None, 'LOAD')
            self.load_tick = z['timestamp']
            self.loaded = True
            return
        # Input is the Network events plus commit/load witnesses. The future
        # transport must classify all other domains itself before reduction.
        need(method.startswith('Network.'), 'DOMAIN')
        p = self.p
        if p.policy(method, z, 'cancel' if self.cancel_clock is not None else 'page'):
            return
        rid = z['requestId']
        need(type(rid) is str and 0 < len(rid) <= 256, 'RID')
        if method == 'Network.requestWillBeSentExtraInfo':
            get_headers(z.get('headers'))
        if p.extra(method, z, p.extra_info, len(self.assets)+2):
            return
        tick = z['timestamp']
        need(stamp(tick) and tick > self.fence, 'CLOCK')
        need(not self.aborted and rid not in self.finished, 'TERMINAL')
        if self.cancel_clock is not None:
            need(rid == self.sse_id and method in ('Network.dataReceived','Network.loadingFailed',
                 'Network.resourceChangedPriority'), 'CANCEL_TRAFFIC')
        if method == 'Network.requestWillBeSent':
            q = z['request']
            need(q['method'] == 'GET' and 'redirectResponse' not in z and rid not in self.sent
                 and q['url'].startswith(URL) and 'urlFragment' not in q and q.get('hasPostData',False) is False
                 and 'postData' not in q and q.get('postDataEntries',[]) == [], 'REQUEST')
            name = q['url'][len(URL):]
            need(name in set(self.assets)|{'events','favicon.ico'} and name not in self.sent.values()
                 and bool(name) == bool(self.sent), 'ROUTE')
            need(z['documentURL'] == URL and z['frameId'] == self.target and
                 (z['type'] == 'Document') == (not name), 'CONTEXT')
            self.loader(z['loaderId'])
            if not name:
                need(z['initiator']['type'] == 'other', 'INITIATOR')
                self.root_time = tick
                self.finished_times = {}
            need(tick >= self.root_time, 'ROOT_TIME')
            if 'headers' in q:
                get_headers(q['headers'])
            p.request_headers(q['url'],q)
            self.request_times[rid] = tick
            self.sent[rid] = name
            self.clock[rid] = tick
            return
        need(rid in self.sent, 'ORPHAN')
        name = self.sent[rid]
        if method == 'Network.resourceChangedPriority':
            need(tick >= self.request_times[rid], 'PRIORITY_TIME')
            if self.cancel_clock is not None:
                # A queued priority change can predate the cancel, but never the stream response.
                need(self.response_tick <= tick < self.cancel_clock + 5, 'CANCEL_PRIORITY_TIME')
            self.priority_high = max(self.priority_high, tick)
            return
        if method == 'Network.responseReceived':
            obj = z['response']
            need(rid not in self.replies and z['frameId'] == self.target and
                 z['loaderId'] == self.target_loader and tick >= self.clock[rid], 'REPLY_ID')
            need(obj['url'] == URL+name and obj['status'] == (404 if name=='favicon.ico' else 200)
                 and obj['remoteIPAddress'] == '127.0.0.1' and obj['remotePort'] == 8787 and
                 obj['protocol'] == 'http/1.1' and all(obj.get(k,False) is False for k in
                 ('fromDiskCache','fromServiceWorker','fromPrefetchCache')), 'REPLY')
            get_mirror(obj)
            p.mirrored_headers(obj['url'],obj)
            p.expected_extra[rid] = z['hasExtraInfo']
            self.replies[rid] = obj
            self.clock[rid] = tick
            if name == 'events':
                self.response_tick = tick
                self.sse_id = rid
                self.before_ack = bytearray()
            return
        need(rid in self.replies, 'NO_RESPONSE')
        if method == 'Network.loadingFinished':
            # Network end may precede renderer data/response, never the request.
            need(rid != self.sse_id and tick >= self.request_times[rid], 'FINISH')
            self.finished.add(rid)
            self.finished_times[rid] = tick
            if name in self.assets:
                self.pending.add(rid)
            return
        need(tick >= self.clock[rid], 'RENDER_TIME')
        self.clock[rid] = tick
        if method == 'Network.loadingFailed':
            need(self.cancel_clock is not None and
                 max(self.cancel_clock, self.priority_high) < tick < self.cancel_clock + 5 and
                 offset >= self.cancel_byte and z['canceled'] is True and
                 z['errorText'] == 'net::ERR_ABORTED', 'ABORT')
            self.aborted = True
            return
        need(method == 'Network.dataReceived', 'TRAFFIC')
        n = z['dataLength']
        need(type(n) is int and 0 <= n <= 4194304, 'LENGTH')
        if rid != self.sse_id:
            return
        self.total += n
        need(self.total <= 4194304, 'STREAM_BUDGET')
        if 'data' in z:
            need(len(z['data']) <= 6000000,'B64')
            raw = b64decode(z['data'],validate=True)
            need(len(raw)==n,'CHUNK')
            if self.stream_start is None:
                self.before_ack.extend(raw)
            else:
                self.feed(raw)
        else:
            need(self.stream_start is None and not self.before_ack, 'GAP')

    def feed(self, block):
        need(len(self.wire)+len(block) <= 4194304, 'STREAM_BYTES')
        start = max(0,len(self.wire)-1)
        self.wire.extend(block)
        while (n := self.wire.find(b'\n\n',start)) != -1:
            need(len(self.arrivals) < 512, 'FRAMES')
            self.arrivals[n+2] = self.now
            start = n+2

    def ready(self):
        need(self.url == URL and self.commit and self.loaded and self.target_loader and
             self.sse_id is not None and self.stream_start is not None and self.cancel_clock is None
             and self.assets == self.bodies and not self.pending and
             self.finished|{self.sse_id} == self.sent.keys() == self.replies.keys(), 'READY')
        need(self.total == len(self.wire) and self.wire.endswith(b'\n\n'), 'PARTIAL')

    @staticmethod
    def headers(items, mime):
        h = {k.lower():v for k,v in items}
        need(len(h)==len(items) and h['content-type']==mime and h['cache-control']=='no-store', 'HEADERS')
        return tuple(h['dashboard-'+k] for k in ('activation','host-run','feed','subscription'))

    def parse_snapshot(self, headers, raw):
        need(0 < len(raw) <= 524280,'SNAP_SIZE')
        *origin, sub = self.headers(headers,'application/json')
        self.origin = tuple(origin)
        (doc,rows), = sse([b'data: '+raw+b'\n\n'], headers,None,self.origin,PageFence(),lambda _:True)
        need(not rows and not doc['historyGap'],'SNAP_ROWS')
        return int(doc['sequence']), sub, raw.split(b',"snapshot":',1)[1][:-1], doc['snapshot']['membershipRevision']

    def decode_prefix(self):
        seq, sub, nested, _ = self.snapshot
        headers = list(self.replies[self.sse_id]['headers'].items())
        *origin, active = self.headers(headers,'text/event-stream')
        need(tuple(origin)==self.origin and active!=sub,'SUBSCRIPTION')
        packets = [x+b'\n\n' for x in bytes(self.wire[:-2]).split(b'\n\n')]
        docs = list(sse(packets,headers,None,self.origin,PageFence(),lambda _:True))
        need(len(docs)==len(packets),'DUPLICATE')
        seen = {}
        for (doc,rows),raw in zip(docs,packets):
            need(not rows and not doc['historyGap'],'ROWS')
            n = int(doc['sequence'])
            if n==seq:
                need(raw.split(b',"snapshot":',1)[1][:-3]==nested,'SNAPSHOT_BYTES')
            seen[n] = doc['snapshot']
        return seen

    def view(self, data):
        self.ready()
        need(self.snapshot is not None and len(self.pages) < 2, 'VIEWS')
        w,h = SIZES[len(self.pages)]
        metrics, frame, dom, before, png, after, start, at, end = data
        need(metrics == dict(width=w,height=h,deviceScaleFactor=1,mobile=False) and
             metrics['mobile'] is False and type(metrics['deviceScaleFactor']) is int,'METRICS')
        need(frame == (self.target,self.target_loader,URL,'complete',True) and frame[-1] is True,'DOCUMENT')
        docs = self.decode_prefix()
        seq = max(docs)
        need(seq > (self.pages[-1][0] if self.pages else self.snapshot[0]),'PROGRESS')
        need(dom == before == after and all(type(x['disabled']) is bool and
             type(x['index']) is int and all(type(x[n]) is bool for n in ('visible','fits','unclipped'))
             for x in (dom,before,after)) and dom['sequence']==str(seq) and
             (dom['width'],dom['height'],dom['scrollX'],dom['scroll'])==(w,h,0,0),'VIEW')
        need(dom['count']=='0' and dom['disabled'] is True and dom.get('pause')=='false' and
             type(dom['index']) is int and dom['index']==0 and
             all(dom[k] is True for k in ('visible','fits','unclipped')) and
             dom['label']=='Choose a registration' and dom['status']=='No registrations observed' and
             all(dom[k]=='Unknown' for k in ('applied','revision','freshness','observed')),'DOM')
        s = docs[seq]
        need(dom['membershipRevision']==s['membershipRevision']==self.snapshot[3] and
             dom['membership']=='Membership observed '+membership(s['membershipObservedAt']),'MEMBERSHIP')
        need(all(type(k) is int for k in (start,at,end)) and
             self.previous <= start and self.arrivals[len(self.wire)] <= start <= at <= end <= self.now and
             self.now-start < 1_000_000_000 and self.now-self.arrivals[len(self.wire)] < 2_000_000_000,'AGE')
        need(type(png) is bytes and len(png)<=6000000,'PNG')
        decoded = pixels(png,w)
        self.pages.append((seq,sha(png),decoded))

    def finish(self):
        need(self.aborted and self.cancel_clock is not None and len(self.pages)==2, 'CANCEL_MISSING')
        self.p.resolve(self.p.extra_info, {k:URL+v for k,v in self.sent.items()},
                       {k:v['status'] for k,v in self.replies.items()}, self.p.expected_extra)
        need(len(self.wire)==self.total, 'LOST_BYTES')
        return tuple(self.pages)
