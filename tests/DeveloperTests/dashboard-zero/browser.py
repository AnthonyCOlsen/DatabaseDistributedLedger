"""Single real page. No driver discovery, manager, download, JS overrides or fault injection."""
import socket, threading
import base64, http.client, time, json, hashlib, re, subprocess, struct, zlib, uuid
from pathlib import Path
from contracts import need, decode, URL, PageFence, sse, membership

def sha(b):
    return hashlib.sha256(b).hexdigest()

def request(port,method,path,data=None,cap=8388608):
    # Only ChromeDriver's cold new-session POST gets a longer response budget.
    cold=(port,method,path)==(9515,'POST','/session')
    deadline=time.monotonic()+60 if cold else None
    timer=None
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
    try:
        c.request(method,path,None if data is None else json.dumps(data).encode(),
                  {'Content-Type':'application/json','Connection':'close'})
        if cold:
            # Keep connect/send at five seconds. A socket timeout alone resets
            # on each read, so interrupt a trickling response at the deadline.
            sock=c.sock
            def expire():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError()
            sock.settimeout(remaining)
            alarm=threading.Timer(remaining,expire)
            alarm.start()
            timer=alarm
        try:
            r=c.getresponse()
            b=r.read(cap+1)
        except (OSError,http.client.HTTPException):
            if cold and time.monotonic()>=deadline:
                raise TimeoutError() from None
            raise
        if cold and time.monotonic()>=deadline:
            raise TimeoutError()
        need(r.status==200 and len(b)<=cap,'http-status-or-limit')
        return r.getheaders(),b
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        c.close()

def pixels(png,width):
    need(png.startswith(b'\x89PNG\r\n\x1a\n') and len(png)<=6000000,'png')
    i=8
    chunks=[]
    while i<len(png):
        n,t=struct.unpack_from('>I4s',png,i)
        i+=8
        b=png[i:i+n]
        need(zlib.crc32(t+b)==struct.unpack_from('>I',png,i+n)[0],'crc')
        i+=n+4
        chunks.append((t,b))
        need(len(chunks)<=1024,'chunks')
    need(chunks[0][0]==b'IHDR' and chunks[-1]==(b'IEND',b''),'layout')
    w,h,bits,color,compression,filters,interlace=struct.unpack('>IIBBBBB',chunks[0][1])
    need((w,h,bits,compression,filters,interlace)==(width,820,8,0,0,0) and color in (2,6),'dimensions')
    stride=3 if color==2 else 4
    row=w*stride
    decoder=zlib.decompressobj()
    raw=decoder.decompress(b''.join(b for t,b in chunks if t==b'IDAT'),(row+1)*h+1)
    need(len(raw)==(row+1)*h and decoder.eof and not decoder.unused_data,'decode')
    prev=bytes(row)
    digest=hashlib.sha256()
    for offset in range(0,len(raw),row+1):
        k=raw[offset]
        need(k<=4,'filter')
        line=bytearray(raw[offset+1:offset+1+row])
        if k:
            for j in range(row):
                a=line[j-stride] if j>=stride else 0
                b=prev[j]
                c=prev[j-stride] if j>=stride else 0
                if k==4:
                    p=a+b-c
                    predictor=min((a,b,c),key=lambda x:abs(p-x))
                else:
                    predictor=(0,a,b,(a+b)//2)[k]
                line[j]=(line[j]+predictor)&255
        digest.update(line)
        prev=line
    return digest.hexdigest()

class Page:
    def __init__(self,port,out,assets):
        self.port,self.out,self.assets=port,out,assets
        self.sid=''
        self.requests={}
        self.responses={}
        self.finished=set()
        self.verified={}
        self.arrivals={}
        self.provenance={}
        self.paints=[]
        self.event=None
        self.wire=bytearray()
        self.total=self.logbytes=0
        self.timeline=[]
        self.frames={}
        self.grades=[]
        self.renderer_time={}
        self.extra_info={}
        self.expected_extra={}
        self.policy_updates=dict(startup=0,page=0,cancel=0)

    def call(self,path,args=None,method='POST'):
        headers,b=request(self.port,method,self.sid+path,args)
        self.logbytes+=len(b)
        need(self.logbytes<64*1024*1024,'driver-budget')
        return decode(b)['value']

    def cdp(self,name,**kw):
        return self.call('/goog/cdp/execute',{'cmd':name,'params':kw})

    def session(self,p,profile):
        profile.mkdir()
        caps={'browserName':'chrome','goog:loggingPrefs':{'performance':'ALL'},
              'goog:chromeOptions':{'binary':p['chrome'],'args':['--headless=new','--disable-features=BackForwardCache',
                '--remote-debugging-pipe','--user-data-dir='+str(profile),'--no-first-run',
                '--disable-background-networking','--no-default-browser-check']}}
        info=self.call('/session',{'capabilities':{'alwaysMatch':caps}})
        self.sid='/session/'+info['sessionId']
        c=info['capabilities']
        need(c['browserVersion']==p['chrome_version'] and
             c['chrome']['chromedriverVersion'].split()[0]==p['driver_version'] and
             Path(c['chrome']['userDataDir'])==profile,'browser')
        self.browser_pid=c['goog:processID']
        self.cdp('Performance.enable',timeDomain='timeTicks')
        self.cdp('Network.enable',maxTotalBufferSize=8388608,maxResourceBufferSize=1048576)
        self.cdp('Network.setCacheDisabled',cacheDisabled=True)
        self.preface=self.call('/se/log',{'type':'performance'})
        need(all(x['level']=='INFO' for x in self.preface),'preface')

    def clock(self):
        value,=[m['value'] for m in self.cdp('Performance.getMetrics')['metrics'] if m['name']=='Timestamp']
        need(type(value) in (int,float) and 0<value<float('inf'),'NAV_CLOCK')
        return value

    def current_page(self,handle):
        need(type(handle) is str and bool(handle) and self.call('/window',method='GET')==handle
             and self.call('/window/handles',method='GET')==[handle],'NAV_WINDOW')
        info=self.cdp('Target.getTargetInfo')['targetInfo']
        frame=self.cdp('Page.getFrameTree')['frameTree']['frame']
        need(info['type']=='page' and info['targetId']==handle==frame['id']
             and 'parentId' not in frame and type(frame['loaderId']) is str and bool(frame['loaderId']),'NAV_TARGET')
        return info['url'],frame['url'],frame['loaderId']

    def transport_fields(self,headers):
        need(type(headers) is dict,'META_HEADERS')
        fields={}
        for key,value in headers.items():
            key=key.lower()
            if key in ('host',':authority',':scheme',':path',':method'):
                need(key not in fields and type(value) is str and 0<len(value)<=4096,'META_HEADER')
                fields[key]=value
        return fields

    def authority(self,url,fields):
        scheme,rest=url.split('://',1)
        host,_,path=rest.partition('/')
        need(all(fields.get(key,host)==host for key in ('host',':authority')),'META_HOST')
        need(fields.get(':scheme',scheme)==scheme and fields.get(':method','GET')=='GET'
             and fields.get(':path','/'+path)=='/'+path,'META_ROUTE')

    def request_headers(self,url,request):
        # The same request may be represented in three independent CDP events.
        if 'headers' in request:
            self.authority(url,self.transport_fields(request['headers']))

    def mirrored_headers(self,url,response):
        if 'requestHeaders' in response:
            self.authority(url,self.transport_fields(response['requestHeaders']))
        if response.get('requestHeadersText','')!='':
            raw=response['requestHeadersText']
            need(type(raw) is str and len(raw)<=65536,'META_RAW')
            lines=raw.replace('\r\n','\n').rstrip('\n').split('\n')
            if lines[0].startswith('GET '):
                need(lines.pop(0)=='GET /'+url.split('/',3)[3]+' HTTP/1.1','META_REQUEST_LINE')
            supplied={}
            for line in lines:
                key,colon,value=line.partition(':')
                need(bool(colon) and bool(re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",key)) and '\r' not in line,'META_SYNTAX')
                if key.lower()=='host':
                    need('host' not in supplied,'META_REPEATED_HOST')
                    supplied['host']=value.strip(' \t')
            self.authority(url,supplied)

    def extra(self,method,p,ledger,limit):
        # ExtraInfo can precede or follow its primary event. Store only
        # bounded correlation fields, never the full header dictionary.
        if method not in ('Network.requestWillBeSentExtraInfo','Network.responseReceivedExtraInfo'):
            return False
        rid=p.get('requestId')
        need(type(rid) is str and 0<len(rid)<=256 and (rid in ledger or len(ledger)<limit),'META_LIMIT')
        row=ledger.setdefault(rid,{})
        request=method=='Network.requestWillBeSentExtraInfo'
        kind='request' if request else 'response'
        need(kind not in row,'META_DUPLICATE')
        fields=self.transport_fields(p.get('headers'))
        if not request:
            need(type(p.get('statusCode')) is int,'META_STATUS')
            fields['status']=p['statusCode']
        row[kind]=fields
        return True

    def resolve(self,ledger,urls,statuses,expected):
        for rid,row in ledger.items():
            need(rid in urls,'META_ORPHAN')
            for fields in row.values():
                self.authority(urls[rid],fields)
            if 'response' in row:
                need(rid in statuses and row['response']['status']==statuses[rid],'META_RESPONSE')
        for rid,flag in expected.items():
            need(type(flag) is bool and set(ledger.get(rid,{}))==({'request','response'} if flag else set()),'META_PAIR')

    def boundary(self,check):
        # Already under the retained process and driver ownership checks.
        limit=time.monotonic()+10
        first=self.call('/window',method='GET')
        initial,doc,loader=self.current_page(first)
        ntp=('chrome://newtab/','chrome://new-tab-page/')
        need((initial in ntp and doc in ntp) or initial==doc in ('about:blank','data:,'),'NAV_START')
        before=self.verified_start(first,loader,initial,doc)
        tab=self.call('/window/new',{'type':'tab'})
        target=tab['handle']
        need(tab['type']=='tab' and type(target) is str and bool(target) and target!=first
             and self.call('/window',method='GET')==first,'NAV_NEW')
        need(self.call('/window',method='DELETE')==[target],'NAV_RETIRE')
        self.call('/window',{'handle':target})
        self.cdp('Performance.enable',timeDomain='timeTicks')
        self.cdp('Network.enable',maxTotalBufferSize=8388608,maxResourceBufferSize=1048576)
        self.cdp('Network.setCacheDisabled',cacheDisabled=True)
        url,blank,blank_loader=self.current_page(target)
        need(url==blank=='about:blank' and loader!=blank_loader and self.call('/execute/sync',{
            'script':'return [location.href,document.readyState,window.opener===null]','args':[]
            })==['about:blank','complete',True],'NAV_BLANK')
        after=self.clock()
        need(before<after,'NAV_ORDER')
        self.start_ids=set()
        state=({},{},{},{},{},set(),set())
        for batch in range(9):
            items=self.preface if batch==0 else self.call('/se/log',{'type':'performance'})
            need(time.monotonic()<limit and type(items) is list,'NAV_BUDGET')
            if batch and not items:
                break
            for item in items:
                need(item['level']=='INFO','NAV_WARNING')
                outer=decode(item['message'].encode())
                m=outer['message']
                if not m['method'].startswith('Network.'):
                    continue
                need(outer.get('webview')==first,'NAV_SOURCE')
                self.startup_event(state,m,doc,first,loader,before,after)
        else:
            need(False,'NAV_DRAIN')
        self.resolve(state[3],state[0],state[1],state[2])
        check()
        need(self.current_page(target)==(url,blank,blank_loader),'NAV_CHANGED')
        self.target=target
        self.fence=self.clock()
        need(after<self.fence and time.monotonic()<limit,'NAV_FENCE')
        self.custody=dict(initial=first,loader=loader,before=before,retired=after,startup=[],
                          target=target,blank=blank_loader,fence=self.fence,requests={})

    def document(self):
        address,doc,loader=self.current_page(self.target)
        need(address==doc==URL and loader not in (self.custody['blank'],self.custody['loader']),'DOC_COMMIT')
        self.loader=loader
        self.custody['document']=loader

    def network(self,item):
        outer=decode(item['message'].encode())
        msg=outer['message']
        if msg['method'].startswith('Network.'):
            need(outer.get('webview')==self.target,'DOC_WEBVIEW')
            p=msg['params']
            need(p.get('requestId') not in self.start_ids,'DOC_REUSE')
            need(not msg['method'].startswith(('Network.webSocket','Network.webTransport','Network.direct')),'DOC_CHANNEL')
            if 'timestamp' in p:
                need(type(p['timestamp']) in (float,int) and self.fence<p['timestamp']<float('inf'),'DOC_TIME')
        return msg

    def append(self,b):
        need(len(self.wire)+len(b)<=4194304,'stream-budget')
        last=max(0,len(self.wire)-1)
        self.wire.extend(b)
        now=time.monotonic_ns()
        while (end:=self.wire.find(b'\n\n',last))>=0:
            self.arrivals[end+2]=now
            last=end+2

    def poll(self):
        for item in self.call('/se/log',{'type':'performance'}):
            need(item['level']=='INFO','log-warning')
            m=self.network(item)
            k,p=m['method'],m['params']
            if not k.startswith('Network.') or self.policy(k,p,'page'):
                continue
            rid=p.get('requestId')
            if self.extra(k,p,self.extra_info,len(self.assets)+2):
                continue
            if k=='Network.requestWillBeSent':
                req=p['request']
                # Keep the entire route gate. Even browser-internal URLs fail closed.
                need(type(rid) is str and bool(rid),'REQ_ID')
                need(req['method']=='GET','REQ_METHOD')
                url=req['url']
                if not url.startswith(URL):
                    need(url!='data:,','REQ_EMPTY_DATA')
                    need(url!='about:blank','REQ_BLANK')
                    need(not url.startswith(('chrome:','chrome-extension:','devtools:')),'REQ_BROWSER')
                    need(not url.startswith(('http:','https:')),'REQ_WEB_ORIGIN')
                    need(False,'REQ_OTHER_SCHEME')
                need('redirectResponse' not in p,'REQ_REDIRECT')
                need(rid not in self.requests,'REQ_REUSED_ID')
                name=url[len(URL):]
                need(name in set(self.assets)|{'events','favicon.ico'},'REQ_PATH')
                need(name not in self.requests.values(),'REQ_REPEAT_PATH')
                need(bool(self.requests)==bool(name),'DOC_FIRST')
                need(p.get('frameId')==self.target and p.get('loaderId')==self.loader
                     and p.get('documentURL')==URL and 'timestamp' in p,'DOC_CONTEXT')
                need((p.get('type')=='Document')==(name=='') and
                     (bool(name) or p['initiator']['type']=='other'),'DOC_KIND')
                if not name:
                    self.root_time=p['timestamp']
                need(p['timestamp']>=self.root_time,'DOC_ORDER')
                self.custody['requests'][rid]=[p['timestamp'],p['frameId'],p['loaderId'],
                                               p['documentURL'],p['initiator']['type']]
                self.request_headers(url,req)
                self.requests[rid]=name
            elif k=='Network.responseReceived':
                need(rid in self.requests,'DOC_UNKNOWN')
                name=self.requests[rid]
                r=p['response']
                need(p['timestamp']>=self.custody['requests'][rid][0],'DOC_REPLY_TIME')
                if 'hasExtraInfo' in p:
                    self.expected_extra[rid]=p['hasExtraInfo']
                need(rid not in self.responses,'RESP_REPEAT')
                need(r['url']==URL+name,'RESP_URL')
                need(r['status']==(404 if name=='favicon.ico' else 200),'RESP_STATUS')
                need(not r.get('fromServiceWorker'),'RESP_WORKER')
                need(not r.get('fromDiskCache'),'RESP_DISK')
                need(r.get('remoteIPAddress')=='127.0.0.1','RESP_IP')
                need(r.get('remotePort')==8787,'RESP_PORT')
                need(not r.get('fromPrefetchCache'),'RESP_PREFETCH')
                need(r.get('protocol')=='http/1.1','RESP_PROTOCOL')
                need(p.get('frameId')==self.target and p.get('loaderId')==self.loader,'DOC_RESPONSE')
                self.provenance[rid]={k:r.get(k) for k in ('url','remoteIPAddress','remotePort',
                    'protocol','status','mimeType','connectionId','fromDiskCache','fromServiceWorker')}
                self.mirrored_headers(URL+name,r)
                self.provenance[rid]['cdpTime']=p['timestamp']
                self.renderer_time[rid]=p['timestamp']
                self.responses[rid]=r
                if name=='events':
                    need(self.event is None,'second-stream')
                    self.event=rid
                    self.append(base64.b64decode(self.cdp('Network.streamResourceContent',
                        requestId=rid)['bufferedData'],validate=True))
            elif k=='Network.dataReceived':
                need(rid in self.responses and rid not in self.finished,'DOC_DATA')
                need(p['timestamp']>=self.renderer_time[rid],'DOC_DATA_TIME')
                self.renderer_time[rid]=p['timestamp']
                if rid!=self.event:
                    self.timeline.append([rid,k,p['timestamp'],p['dataLength']])
                    continue
                self.total+=p['dataLength']
                if 'data' in p:
                    b=base64.b64decode(p['data'],validate=True)
                    need(len(b)==p['dataLength'],'chunk')
                    self.append(b)
            elif k=='Network.loadingFinished':
                # Delivery follows response/data. The supplied network finish
                # can precede the renderer's observation of either event.
                need(rid in self.responses and p['timestamp']>=self.custody['requests'][rid][0],'DOC_FINISH')
                self.provenance[rid]['networkFinish']=p['timestamp']
                name=self.requests[rid]
                need(rid!=self.event,'STREAM_FINISHED')
                need(rid not in self.finished,'REPEATED_FINISH')
                self.finished.add(rid)
                if name in self.assets:
                    body=self.cdp('Network.getResponseBody',requestId=rid)
                    b=base64.b64decode(body['body'],validate=True) if body['base64Encoded'] else body['body'].encode()
                    need(sha(b)==self.assets[name],'asset')
                    self.verified[name]=sha(b)
                    self.provenance[rid].update(bodySha256=sha(b),bodyBytes=len(b))
            elif k=='Network.loadingFailed':
                raise RuntimeError('LOAD_FAILED')
            elif k=='Network.requestServedFromCache':
                raise RuntimeError('LOAD_CACHE')
            else:
                need(k=='Network.resourceChangedPriority' and rid in self.requests and rid not in self.finished,'DOC_RELATED')
            if k in ('Network.requestWillBeSent','Network.responseReceived','Network.dataReceived','Network.loadingFinished'):
                self.timeline.append([rid,k,p.get('timestamp'),p.get('dataLength')])

    def grade(self):
        need(self.event is not None,'STREAM_MISSING')
        need(len(self.wire)==self.total,'STREAM_LENGTH')
        need(self.wire.endswith(b'\n\n'),'STREAM_PARTIAL')
        headers=list(self.responses[self.event]['headers'].items())
        hdr={k.lower():v for k,v in headers}
        need(hdr['content-type']=='text/event-stream','STREAM_TYPE')
        need(hdr['cache-control']=='no-store','STREAM_CACHE')
        need(hdr['dashboard-subscription']!=self.snap_sub,'shared-subscription')
        packets=[p+b'\n\n' for p in self.wire[:-2].split(b'\n\n')]
        fence=PageFence()
        # A finite evidence prefix, no claim of EOF or complete lifetime drain.
        frames=list(sse(packets,headers,None,self.origin,fence,lambda _:True))
        need(len(frames)==len(packets) and all(not rows and not x['historyGap'] for x,rows in frames),'zero')
        offset=0
        for (x,_),packet in zip(frames,packets):
            if int(x['sequence'])==self.snapshot_seq:
                need(packet.split(b',"snapshot":',1)[1][:-3]==self.nested_bytes,'snapshot-bytes')
            offset+=len(packet)
            self.frames[x['sequence']]=(x,sha(packet),self.arrivals[offset])
        if str(self.snapshot_seq) in self.frames:
            need(self.frames[str(self.snapshot_seq)][0]['snapshot']==self.nested,'snapshot-content')

    def dom(self):
        return self.call('/execute/sync',{'script':Path(__file__).with_name('dom.js').read_text(encoding='utf8'),'args':[]})

    def snapshot(self):
        before=time.monotonic_ns()
        headers,b=request(8787,'GET','/snapshot',cap=524280)
        after=time.monotonic_ns()
        h={k.lower():v for k,v in headers}
        need(h['content-type']=='application/json','SNAP_TYPE')
        need(h['cache-control']=='no-store','SNAP_CACHE')
        self.origin=tuple(h['dashboard-'+k] for k in ('activation','host-run','feed'))
        self.snap_sub=h['dashboard-subscription']
        f=list(sse([b'data: '+b+b'\n\n'],headers,None,self.origin,PageFence(),lambda _:True))
        need(len(f)==1 and not f[0][1] and not f[0][0]['historyGap'],'snapshot-zero')
        self.snapshot_seq=int(f[0][0]['sequence'])
        self.nested=f[0][0]['snapshot']
        self.nested_bytes=b.split(b',"snapshot":',1)[1][:-1]
        self.snapshot_membership=f[0][0]['snapshot']['membershipRevision']
        (self.out/'snapshot.json').write_bytes(b)
        self.snapshot_meta=[before,after,headers,sha(b),sha(self.nested_bytes)]

    def cancel(self,check):
        # End the actual page, then demand its own canceled request in CDP.
        check()
        metrics=self.cdp('Performance.getMetrics')['metrics']
        fence,=[m['value'] for m in metrics if m['name']=='Timestamp']
        need(fence>self.provenance[self.event]['cdpTime'],'clock-domain')
        # The existing renderer clock sample bounds all events already observed.
        need(all(t<=fence for t in self.renderer_time.values()),'DOC_RENDER_FENCE')
        need(all(self.provenance[r]['networkFinish']<=fence for r in self.finished),'DOC_FINISH_FENCE')
        t=time.monotonic_ns()
        self.call('/url',{'url':'about:blank'})
        while time.monotonic_ns()-t<5_000_000_000:
            terminal=None
            items=self.call('/se/log',{'type':'performance'})
            need(time.monotonic_ns()-t<5_000_000_000,'late-read')
            for item in items:
                need(item['level']=='INFO','terminal-warning')
                msg=self.network(item)
                method,p=msg['method'],msg['params']
                if not method.startswith('Network.') or self.policy(method,p,'cancel'):
                    continue
                need(method!='Network.requestWillBeSent','END_REQUEST')
                if self.extra(method,p,self.extra_info,len(self.assets)+2):
                    continue
                need(p.get('requestId')==self.event and self.event in self.responses,'END_FOREIGN')
                need(method in ('Network.dataReceived','Network.loadingFailed','Network.loadingFinished',
                                'Network.resourceChangedPriority'),'END_METHOD')
                need(p['timestamp']>=self.provenance[self.event]['cdpTime'],'END_TIME')
                if method in ('Network.dataReceived','Network.loadingFailed'):
                    need(p['timestamp']>=self.renderer_time[self.event],'END_RENDER_TIME')
                    self.renderer_time[self.event]=p['timestamp']
                if p.get('requestId')==self.event:
                    need(terminal is None,'CANCEL_DUPLICATE')
                    need(method!='Network.loadingFinished','CANCEL_FINISHED')
                    if method=='Network.loadingFailed':
                        need(p.get('canceled') is True,'CANCEL_FLAG')
                        need(p.get('errorText')=='net::ERR_ABORTED','CANCEL_REASON')
                        need(p['timestamp']>fence,'old-abort')
                        terminal=[self.event,fence,t,time.monotonic_ns(),p['timestamp'],method,'ERR_ABORTED']
            if terminal:
                self.resolve(self.extra_info,{rid:URL+name for rid,name in self.requests.items()},
                             {rid:r['status'] for rid,r in self.responses.items()},self.expected_extra)
                check()
                need(time.monotonic_ns()-t<5_000_000_000,'late-terminal')
                return terminal
        raise RuntimeError('cancel-unconfirmed')

    def observe(self,check):
        need(not self.requests and not self.grades and not hasattr(self,'origin'),'reuse')
        check()
        self.boundary(check)
        self.call('/url',{'url':URL})
        self.document()
        limit=time.monotonic()+15
        while not self.wire.endswith(b'\n\n') or self.verified!=self.assets:
            need(time.monotonic()<limit,'initial')
            self.poll()
        check()
        self.snapshot()
        check()
        for width in (1440,390):
            check()
            self.cdp('Emulation.setDeviceMetricsOverride',width=width,height=820,deviceScaleFactor=1,mobile=False)
            limit=time.monotonic()+10
            while True:
                need(time.monotonic()<limit,'stable-viewport')
                self.poll()
                if not self.wire.endswith(b'\n\n') or self.total!=len(self.wire):
                    continue
                self.grade()
                d=self.dom()
                if (d['width'],d['height'])==(width,820) and d['sequence'].isdigit() and (
                    int(d['sequence'])==max(map(int,self.frames))>self.snapshot_seq and
                    (not self.grades or int(d['sequence'])>int(self.grades[-1][4]['sequence']))):
                    break
            x,wire_sha,frame_at=self.frames[d['sequence']]
            prior=check()
            start=time.monotonic_ns()
            before=self.dom()
            at=time.monotonic_ns()
            png=base64.b64decode(self.call('/screenshot',method='GET'),validate=True)
            end=time.monotonic_ns()
            after=self.dom()
            done=time.monotonic_ns()
            owner_after=check()
            need(frame_at<=start,'FRAME_ORDER')
            need(done-frame_at<2_000_000_000,'FRAME_AGE')
            need(start<=at<=end<=done,'CAPTURE_ORDER')
            need(done-start<1000000000,'CAPTURE_TIME')
            need(d==before==after,'DOM_CHANGE')
            need(d['scroll']==0,'SCROLL_Y')
            need(d['scrollX']==0,'SCROLL_X')
            need(d['count']=='0','COUNT')
            need(d['disabled'] is True,'DISABLED')
            need(d['index']==0,'INDEX')
            need(d['visible'],'VISIBLE')
            need(d['fits'],'FIT')
            need(d['unclipped'],'CLIPPED')
            need(d['label']=='Choose a registration' and d['status']=='No registrations observed','LABEL')
            need(all(d[k]=='Unknown' for k in ('applied','revision','freshness','observed')),'UNKNOWN_FIELDS')
            self.paints.append([width,d['sequence'],frame_at,prior,owner_after])
            s=x['snapshot']
            need(d['membershipRevision']==s['membershipRevision']==self.snapshot_membership and
                 d['membership']=='Membership observed '+membership(s['membershipObservedAt']),'membership')
            decoded=pixels(png,width)
            (self.out/f'{width}.png').write_bytes(png)
            self.grades.append([start,at,end,done,d,self.event,x['subscription'],wire_sha,sha(png),decoded])
        limit=time.monotonic()+4
        while True:
            self.poll()
            if self.wire.endswith(b'\n\n') and self.total==len(self.wire):
                break
            need(time.monotonic()<limit,'final-prefix')
        self.grade()
        need(str(self.snapshot_seq) in self.frames,'no-match')
        need(time.monotonic_ns()-self.snapshot_meta[0]<30_000_000_000,'window-limit')
        need(min(map(int,self.frames))<self.snapshot_seq<max(map(int,self.frames)),'WINDOW_SEQUENCE')
        need(set(self.requests)==set(self.responses)==self.finished|{self.event},'WINDOW_REQUESTS')
        (self.out/'page.sse').write_bytes(self.wire)
        need(self.current_page(self.target)==(URL,URL,self.loader),'DOC_FINAL')
        cancelled=self.cancel(check)
        result=dict(custody=self.custody,policyUpdates=self.policy_updates,cancelled=cancelled,provenance=self.provenance,paints=self.paints,
                    matched=str(self.snapshot_seq),frames={n:[sha256,received] for n,(_,sha256,received) in self.frames.items()},
                    views=self.grades,requests=self.requests,headers=self.responses[self.event]['headers'],
                    snapshot=self.snapshot_meta,timeline=self.timeline,bytes=self.total,wire=sha(self.wire),
                    assets=self.verified,pixels='REVIEW_REQUIRED',scope='one page through last captured frame')
        (self.out/'views.json').write_text(json.dumps(result),encoding='utf8')
        return result

    def policy(self,method,params,phase):
        # CDP Network.policyUpdated has no parameters or request identity.
        # Called only after the phase's WebView check. No request or abort credit.
        if method!='Network.policyUpdated':
            return False
        need(type(params) is dict and not params,'NAV_POLICY_PARAMS')
        self.policy_updates[phase]+=1
        return True

    def verified_start(self,first,loader,initial,doc):
        ready=self.call('/execute/sync',{
            'script':'return [location.href,document.readyState,window.opener===null]','args':[]})
        need(ready==[doc,'complete',True],'NAV_START_READY')
        need(self.current_page(first)==(initial,doc,loader),'NAV_START_STABLE')
        return self.clock()

    @staticmethod
    def startup_url(url):
        from urllib.parse import urlsplit
        need(type(url) is str and 0<len(url)<=4096 and url.isascii()
             and not re.search(r'[\x00-\x20\x7f\\#]|%(?![0-9a-fA-F]{2})',url),'START_SYNTAX')
        parts=urlsplit(url)
        need(parts.scheme=='chrome' and parts.netloc in ('newtab','new-tab-page','resources','theme')
             and url.startswith('chrome://'+parts.netloc+'/'),'START_AUTHORITY')

    def startup_event(self,state,m,doc,first,loader,before,after):
        method=m['method']
        p=m.get('params')
        if self.policy(method,p,'startup'):
            return
        need(doc in ('chrome://newtab/','chrome://new-tab-page/'),'NAV_BLANK_TRAFFIC')
        need(type(p) is dict and 'redirectResponse' not in p and not p.get('redirectHasExtraInfo'),'START_REDIRECT')
        rid=p.get('requestId')
        need(type(rid) is str and 0<len(rid)<=256 and rid.isprintable() and rid.strip()==rid,'START_ID')
        urls,statuses,expected,extra,starts,done,cached=state
        stamp=p.get('timestamp')
        if method=='Network.requestServedFromCache':
            need(set(p)=={'requestId'} and rid in urls and rid not in done and rid not in cached,'START_CACHE')
            cached.add(rid)
            return
        if 'timestamp' in p or method not in ('Network.requestWillBeSentExtraInfo','Network.responseReceivedExtraInfo'):
            need(type(stamp) in (int,float) and max(0,before-90)<stamp<=after,'START_TIME')
        if 'frameId' in p or 'loaderId' in p:
            need(p.get('frameId',first)==first and p.get('loaderId',loader)==loader,'START_CONTEXT')
        if 'documentURL' in p:
            need(p['documentURL']==doc,'START_DOCUMENT')
        if self.startup_extra(method,p,extra):
            return
        need(rid not in done and (rid in urls or len(urls)<512),'START_LIMIT')
        if method in ('Network.requestWillBeSent','Network.responseReceived'):
            need(p.get('frameId')==first and p.get('loaderId')==loader,'START_OWNER')
            if method=='Network.requestWillBeSent':
                req=p['request']
                need(rid not in urls and p.get('documentURL')==doc and req['method']=='GET','START_REQUEST')
                self.startup_url(req['url'])
                self.request_headers(req['url'],req)
                urls[rid]=req['url']
                starts[rid]=stamp
            else:
                # Observation may start after an NTP request. Never synthesize a method or page evidence.
                response=p['response']
                url=response['url']
                self.startup_url(url)
                need(rid not in statuses and (rid not in urls or
                     (urls[rid]==url and starts[rid]<=stamp)),'START_PAIR')
                code=response['status']
                need(type(code) is int and 200<=code<300,'START_STATUS')
                need('request' not in p and 'redirectResponse' not in response and
                     response.get('fromServiceWorker',False) is False,'START_SUBSTITUTE')
                self.mirrored_headers(url,response)
                self.startup_headers(response,code)
                self.authority(url,self.transport_fields(response['headers']))
                urls[rid]=url
                statuses[rid]=code
                if 'hasExtraInfo' in p:
                    expected[rid]=p['hasExtraInfo']
            self.start_ids.add(rid)
            return
        need(rid in urls and stamp>=starts.get(rid,0),'START_RELATED')
        if method in ('Network.loadingFinished','Network.loadingFailed'):
            done.add(rid)
        else:
            need(method in ('Network.dataReceived','Network.resourceChangedPriority'),'START_METHOD')

    def startup_extra(self,method,p,extra):
        if method=='Network.responseReceivedExtraInfo':
            self.startup_headers(p,p.get('statusCode'))
        return self.extra(method,p,extra,512)

    @staticmethod
    def startup_headers(response,code):
        need(response.get('remoteIPAddress','')=='','START_REMOTE_IP')
        port=response.get('remotePort',0)
        need(type(port) is int and port==0,'START_REMOTE_PORT')
        need(type(code) is int and 200<=code<300,'START_HEADER_STATUS')
        headers=response['headers']
        need(type(headers) is dict and all(k.strip().lower()!='location' and
             (k.strip().lower()!=':status' or value==str(code)) for k,value in headers.items()),'START_REDIRECT_HEADERS')
        raw=response.get('headersText','')
        if raw=='':
            return
        need(type(raw) is str and len(raw)<=65536,'START_RAW')
        lines=raw.replace('\r\n','\n').rstrip('\n').split('\n')
        need(re.fullmatch(r'HTTP/[0-9]+(?:\.[0-9]+)? '+str(code)+r'(?: [^\r\n]*)?',lines[0]) is not None,'START_RAW_STATUS')
        for line in lines[1:]:
            key,colon,value=line.partition(':')
            need(colon and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",key) and
                 key.lower()!='location' and '\r' not in value,'START_RAW_FIELD')
