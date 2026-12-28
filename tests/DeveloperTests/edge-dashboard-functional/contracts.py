"""Private review draft. No executable entry, machine driver, transport or authority."""
import hashlib
import json
import re
import uuid
import zipfile

TREE = '24ecee2c55b21a2546daf5fd73c1bf0e9472501b'
ZIP = '92d329ea800395a4527806dacdd5ea8ab9a82441bb73ef6d9c77d86735c16959'
MANIFEST = '2000683f980b611a89796558308544e8bef79a041d462595b90331402570e888'
URL = 'http://127.0.0.1:8787/'
# Intentionally absent until independent review, exact image and companion inputs.
APPROVED = None

class Hold(Exception):
    pass

def need(value, reason):
    if value is not True:
        raise Hold(reason)

def unique(items):
    obj = dict(items)
    need(len(obj) == len(items), 'duplicate-field')
    return obj

def decode(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                      parse_constant=lambda _: need(False, 'nonfinite'))

def digest(f):
    return hashlib.file_digest(f, 'sha256').hexdigest()


from datetime import datetime, timezone, timedelta

def exact(obj, fields):
    need(type(obj) is dict and set(obj)==set(fields.split()), 'schema')

def require(evidence, *keys):
    for k in keys:
        need(evidence[k] is True, k)

STATES = ('disabled','stopped','starting','running','stopping','failed')
ERRORS = {'INVALID_ARGUMENT':(2,'Invalid dashboard command.'),
          'CONTROL_UNAVAILABLE':(6,'Dashboard state unknown.'),
          'TIMEOUT':(5,'Dashboard state unknown.'),
          'busy':(5,'Dashboard control busy.'),'failed':(4,'Dashboard command failed.'),
          'timeout':(5,'Dashboard command timed out.'),
          'cleanup_incomplete':(4,'Dashboard cleanup incomplete.')}

def receipt(code,raw,verb,states,errors=()):
    need(type(code) is int and 0<len(raw)<=2048 and raw.endswith(b'\n')
         and raw.count(b'\n')==1, 'cli-bounds')
    obj=decode(raw)
    exact(obj,'ok data error')
    if errors:
        err=obj['error']
        exact(err,'code message retryable details')
        exact(err['details'],'state')
        name=err['code']
        need(obj['ok'] is False and obj['data'] is None and err['retryable'] is False
             and name in errors and (code,err['message'])==ERRORS[name], 'refusal')
        state=err['details']['state']
        need(state in states and (state=='unknown' if name.isupper() else state in STATES),
             'refusal-state')
        return state
    data=obj['data']
    exact(data,'state failure effective_url')
    state=data['state']
    possible={'start':('running',),'restart':('running',),'stop':('disabled','stopped'),'status':STATES}
    need(code==0 and obj['ok'] is True and obj['error'] is None and
         state in states and state in possible[verb], 'result')
    need(data['effective_url']==(URL if state=='running' else None), 'effective-url')
    need(data['failure'] in ('bind_failed','start_failed','listener_lost','cleanup_incomplete',
                             'configuration_invalid') if state=='failed' else data['failure'] is None,'failure')
    return state

def decimal(value,signed=False):
    need(type(value) is str and bool(re.fullmatch(r'0|-?[1-9][0-9]{0,18}',value))
         and (-2**63 if signed else 0)<=int(value)<2**63,'number')

def membership(value):
    need(bool(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,6}[1-9])?[+-][0-9]{2}:[0-5][0-9]',value))
         and not value.endswith('-00:00'),'time')
    time=datetime.fromisoformat(value)
    need(abs(time.utcoffset())<=timedelta(hours=14),'offset')
    return time.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def validate(x):
    exact(x,'activation subscription key sequence baseline historyGap snapshot')
    s=x['snapshot']
    exact(s,'activation hostRun feed sequence historyGap membershipRevision membershipObservedAt rows')
    decimal(s['membershipRevision'])
    membership(s['membershipObservedAt'])
    need(type(s['rows']) is list and len(s['rows'])<=512,'rows')
    for row in s['rows']:
        exact(row,'key label freshness sampleRevision observedUtcMs historicalApplied')
        for field in ('key','label'):
            need(type(row[field]) is str and 0<len(row[field])<=128,'label')
        for field in ('sampleRevision','observedUtcMs','historicalApplied'):
            if row[field] is not None:
                decimal(row[field],field=='observedUtcMs')
        need(row['freshness'] in ('unknown','historical','invalidated'),'freshness')
        need(row['historicalApplied'] is None if row['freshness']=='unknown' else
             row['sampleRevision'] is not None and row['observedUtcMs'] is not None,'history')

class PageFence:
    def __init__(self):
        self.floor={}
        self.seen=set()
        self.active=None
        self.duplicates=0
        self.incomplete=False

def sse(records, headers, key, owner_identity, fence, intended_end):
    """One observed /events response. Input is complete LF-delimited bytes from a bounded reader."""
    ids = unique([(n.lower(),v) for n,v in headers if n.lower().startswith('dashboard-')])
    a,h,f,u = (ids['dashboard-'+k] for k in ('activation','host-run','feed','subscription'))
    need(len(ids)==4 and all(uuid.UUID(v).int and str(uuid.UUID(v)) == v for v in ids.values()), 'headers')
    origin=(a,h,f)
    need(origin==owner_identity and u not in fence.seen and len(fence.seen)<256,'stream-source')
    need(type(key) is str or key is None,'key')
    fence.seen.add(u)
    fence.active=u
    prior=last=gaps=None
    for raw in records:
        need(fence.active==u,'retired')
        need(8 < len(raw) <= 524288 and raw.startswith(b'data: {') and raw.endswith(b'}\n\n')
             and b'\r' not in raw and raw.count(b'\n')==2, 'framing')
        marker=b',"snapshot":'
        start=raw.find(marker)
        need(6<start<=4102 and raw.count(marker)==1 and raw.endswith(b'}}\n\n')
             and len(raw)-3-start-len(marker)<=520192,'snapshot-budget')
        if raw==last:
            fence.duplicates+=1
            continue  # no sequence, progress timer or evidence credit
        last=raw
        x=decode(raw[6:-2])
        validate(x)
        s = x['snapshot']
        need(x['activation']==a==s['activation'] and x['subscription']==u and x['key']==key
             and (s['hostRun'],s['feed'])==(h,f), 'identity')
        n = x['sequence']
        need(s['sequence']==n and bool(re.fullmatch('[1-9][0-9]{0,19}', n))
             and int(n)<2**64 and x['baseline'] is (prior is None)
             and (prior is None or int(n)==prior+1), 'order')
        need(int(n)>fence.floor.get(origin,0),'cross-subscription')
        prior=int(n)
        fence.floor[origin]=prior
        need(type(x['historyGap']) is bool and type(s['historyGap']) is bool
             and (not s['historyGap'] or x['historyGap']), 'gap')
        pair=(x['historyGap'],s['historyGap'])
        need(gaps is None or gaps==pair,'gap-changed')
        gaps=pair
        fence.incomplete |= pair[0]
        rows = unique([(row['key'],row) for row in s['rows']])
        need(key is None or key in rows, 'selection')
        for k,row in rows.items():
            ordinal = k.split('/')[-1]
            need(bool(re.fullmatch('[1-9][0-9]*',ordinal)) and
                 k==f"{h.replace('-','')}/{f.replace('-','')}/{ordinal}"
                 and row['label']=='Registration '+ordinal, 'physical-key')
        yield x,rows
    need(prior is not None and intended_end(u) is True,'unexpected-eof')




