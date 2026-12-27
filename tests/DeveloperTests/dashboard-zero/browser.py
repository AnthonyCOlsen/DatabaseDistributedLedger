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
        need(all(x['level']=='INFO' for x in self.call('/se/log',{'type':'performance'})),'preface')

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
            m=json.loads(item['message'])['message']
            k,p=m['method'],m['params']
            if not k.startswith('Network.'):
                continue
            rid=p.get('requestId')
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
                self.requests[rid]=name
            elif k=='Network.responseReceived':
                name=self.requests[rid]
                r=p['response']
                need(rid not in self.responses,'RESP_REPEAT')
                need(r['url']==URL+name,'RESP_URL')
                need(r['status']==(404 if name=='favicon.ico' else 200),'RESP_STATUS')
                need(not r.get('fromServiceWorker'),'RESP_WORKER')
                need(not r.get('fromDiskCache'),'RESP_DISK')
                need(r.get('remoteIPAddress')=='127.0.0.1','RESP_IP')
                need(r.get('remotePort')==8787,'RESP_PORT')
                need(not r.get('fromPrefetchCache'),'RESP_PREFETCH')
                need(r.get('protocol')=='http/1.1','RESP_PROTOCOL')
                self.provenance[rid]={k:r.get(k) for k in ('url','remoteIPAddress','remotePort',
                    'protocol','status','mimeType','connectionId','fromDiskCache','fromServiceWorker')}
                self.provenance[rid]['cdpTime']=p['timestamp']
                self.responses[rid]=r
                if name=='events':
                    need(self.event is None,'second-stream')
                    self.event=rid
                    self.append(base64.b64decode(self.cdp('Network.streamResourceContent',
                        requestId=rid)['bufferedData'],validate=True))
            elif k=='Network.dataReceived' and rid==self.event and rid is not None:
                self.total+=p['dataLength']
                if 'data' in p:
                    b=base64.b64decode(p['data'],validate=True)
                    need(len(b)==p['dataLength'],'chunk')
                    self.append(b)
            elif k=='Network.loadingFinished':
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
        t=time.monotonic_ns()
        self.call('/url',{'url':'about:blank'})
        while time.monotonic_ns()-t<5_000_000_000:
            terminal=None
            items=self.call('/se/log',{'type':'performance'})
            need(time.monotonic_ns()-t<5_000_000_000,'late-read')
            for item in items:
                need(item['level']=='INFO','terminal-warning')
                msg=json.loads(item['message'])['message']
                method,p=msg['method'],msg['params']
                if not method.startswith('Network.'):
                    continue
                need(method!='Network.requestWillBeSent','extra-terminal-request')
                if p.get('requestId')==self.event:
                    need(terminal is None,'CANCEL_DUPLICATE')
                    need(method!='Network.loadingFinished','CANCEL_FINISHED')
                    if method=='Network.loadingFailed':
                        need(p.get('canceled') is True,'CANCEL_FLAG')
                        need(p.get('errorText')=='net::ERR_ABORTED','CANCEL_REASON')
                        need(p['timestamp']>fence,'old-abort')
                        terminal=[self.event,fence,t,time.monotonic_ns(),p['timestamp'],method,'ERR_ABORTED']
            if terminal:
                check()
                need(time.monotonic_ns()-t<5_000_000_000,'late-terminal')
                return terminal
        raise RuntimeError('cancel-unconfirmed')

    def observe(self,check):
        need(not self.requests and not self.grades and not hasattr(self,'origin'),'reuse')
        check()
        self.call('/url',{'url':URL})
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
            need(d['label']==d['status']=='No registrations observed','LABEL')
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
        cancelled=self.cancel(check)
        result=dict(cancelled=cancelled,provenance=self.provenance,paints=self.paints,
                    matched=str(self.snapshot_seq),frames={n:[sha256,received] for n,(_,sha256,received) in self.frames.items()},
                    views=self.grades,requests=self.requests,headers=self.responses[self.event]['headers'],
                    snapshot=self.snapshot_meta,timeline=self.timeline,bytes=self.total,wire=sha(self.wire),
                    assets=self.verified,pixels='REVIEW_REQUIRED',scope='one page through last captured frame')
        (self.out/'views.json').write_text(json.dumps(result),encoding='utf8')
        return result

