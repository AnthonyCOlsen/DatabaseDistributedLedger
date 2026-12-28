"""Single real page. No driver discovery, manager, download, JS overrides or fault injection."""
import socket, threading
import base64, http.client, time, json, hashlib, re, subprocess, struct, zlib, uuid
from pathlib import Path
from contracts import need, decode, URL, PageFence, sse, membership

def sha(b):
    return hashlib.sha256(b).hexdigest()

def pixels(png,width,rgb=None):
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
        if rgb is not None:
            if stride==4:
                need(line[3::4]==b'\xff'*w,'alpha')
                row3=bytearray(3*w)
                for i in range(3):
                    row3[i::3]=line[i::4]
            else:
                row3=line
            rgb.append(bytes(row3))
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

    def policy(self,method,params,phase):
        # CDP Network.policyUpdated has no parameters or request identity.
        # Called only after the phase's WebView check. No request or abort credit.
        if method!='Network.policyUpdated':
            return False
        need(type(params) is dict and not params,'NAV_POLICY_PARAMS')
        self.policy_updates[phase]+=1
        return True

