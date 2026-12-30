"""Separate, normally disabled export step. No upload API."""
from contracts import need, decode
from browser import pixels,sha
import json,struct,re,os
from pathlib import Path
def stage(root,policy,invocation):
    need(policy['route']=='public-synthetic' and os.environ['CONFIRM_PIXELS']=='true' and os.environ['APPROVED_MERGE']==policy['commit']==os.environ['GITHUB_SHA'],'delivery')
    need(root.is_absolute() and root.resolve()==root and root.parent==Path(os.environ['RUNNER_TEMP']).resolve(),'scope')
    guest=decode((root/'guest.json').read_bytes())
    need(guest['outcome']=='GUEST_COMPLETE_PENDING_EXTERNAL_REVIEW'
         and guest['invocation']==invocation and root.name=='visual-'+invocation
         and guest['job']['GITHUB_RUN_ID']==os.environ['GITHUB_RUN_ID']
         and guest['job']['GITHUB_SHA']==policy['commit'],'job')
    views=(root/'views.json').read_bytes()
    need(sha(views)==guest['artifacts']['views.json'],'views')
    grades=decode(views)['views']
    need(len(grades)==2,'captures')
    files={}
    hashes={}
    for width in (1440,390):
        name=str(width)+'.png'
        src=root/name
        need(src.is_file() and src.stat().st_nlink==1 and src.resolve()==src
             and src.stat().st_size<=6000000,'image-path')
        raw=src.read_bytes()
        need(sha(raw)==guest['artifacts'][name],'image')
        raster=pixels(raw,width)
        grade=grades[0 if width==1440 else 1]
        dom=grade[4]
        need(grade[-2]==sha(raw) and grade[-1]==raster and dom['width']==width and dom['height']==820
             and dom['label']=='Choose a registration' and dom['status']=='No registrations observed' and dom['count']=='0'
             and dom['scrollX']==dom['scroll']==0,'empty-view')
        # Only critical RGB(A) image chunks. No profile, annotation or text metadata.
        image=raw[:8]
        at=8
        while at<len(raw):
            n,t=struct.unpack_from('>I4s',raw,at)
            end=at+n+12
            if t in (b'IHDR',b'IDAT',b'IEND'):
                image+=raw[at:end]
            at=end
        need(pixels(image,width)==raster,'preserve-pixels')
        files[name]=image
        hashes[name]=sha(image)
    for key in ('same-job.zip','build.json','views.json','page.sse','snapshot.json'):
        value=guest['artifacts'][key]
        need(type(value) is str and bool(re.fullmatch('[0-9a-f]{64}',value)),'hash')
        hashes[key]=value
    # Regrade the persisted guest journal independently of the top-level outcome.
    job=guest['job']
    need(all(job[k]==os.environ[k] for k in job) and job['GITHUB_RUN_NUMBER']=='11' and job['GITHUB_RUN_ATTEMPT']=='1'
         and bool(re.fullmatch('[0-9a-f]{32}',invocation)) and bool(re.fullmatch('[1-9][0-9]{0,19}',job['GITHUB_RUN_ID']))
         and job['ImageOS']=='win25-vs2026' and job['ImageVersion']=='20261213.340.1','provenance')
    for key,n in [('tree',40),('commit',40),('workflow_sha256',64)]:
        need(bool(re.fullmatch('[a-fA-F0-9]{'+str(n)+'}',policy[key])),'source-digest')
    raw=(root/'journal.jsonl').read_bytes()
    need(sha(raw)==guest['artifacts']['journal.jsonl'] and raw.endswith(b'\n') and b'\r' not in raw.replace(b'\r\n',b''),'journal')
    records=[decode(line) for line in raw.splitlines()]
    need(all(x[0]==invocation and type(x[1]) is int for x in records)
         and all(x[1]<=y[1] for x,y in zip(records,records[1:])),'journal-owner')
    def one(tag):
        values=[x[3] for x in records if x[2]==tag]
        need(len(values)==1,'journal-cardinality')
        return values[0]
    markers=('session-delete','browser-exit','driver-exit','driver-settled','descendant-exit',
             'dashboard-stop','inactive','console-drain','console-settled','free','inventory',
             'registry','archive-check','manifest-check','log-drain','terminal')
    need([x[2] for x in records if x[2] in markers]==list(markers)
         and all(one(k) is True for k in markers) and one('outcome')==[None,[]],'cleanup')
    final=one('retired')
    status=one('chrome-code')
    need(records[-1][2]=='retired' and final[:2]==[0,0] and all(type(n) is int for n in final[:2])
         and len(final)==5 and all(v is True for v in final[2:]) and status[0]==one('chrome')['pid']
         and type(status[1]) is int and status[1]==0 and 'fixture' not in {f.name for f in root.iterdir()},'retirement')
    need([x[3][1] for x in records if x[2]=='command-result']==['status','start','status','stop','status']
         and len([x for x in records if x[2]=='cli-settled' and x[3] is True])==5,'cli')
    provenance=dict(invocation=invocation,run=job['GITHUB_RUN_ID'],attempt=1,run_number=11,
        commit=policy['commit'],tree=policy['tree'],workflow_sha256=policy['workflow_sha256'].lower(),
        image=job['ImageOS'],image_version=job['ImageVersion'])
    cleanup=dict(host_graceful=one('console-drain'),host_exit=final[0],browser_exit=status[1],driver_exit=final[1],
        browser_group_empty=one('descendant-exit'),pipes_absent=final[2],port8787_free=final[3],port9515_free=final[4],
        inventory_unchanged=one('inventory'),fixture_absent=True,forced_retirement=bool(one('outcome')[1]),
        provider_disposal='unverified')
    files['summary.json']=json.dumps(dict(schema=1,provenance=provenance,cleanup=cleanup,scope='empty console, two initial views',
        outcome='guest evidence only, external job review required',digests=hashes),sort_keys=True).encode()
    target=root.parent/'dashboard-empty-public'
    target.mkdir()
    for name,data in files.items():
        with (target/name).open('xb') as f:
            f.write(data)
    need({i.name for i in target.iterdir()}==set(files) and
         all((target/k).read_bytes()==v for k,v in files.items()),'allowlist')
    need(not target.lstat().st_file_attributes&1024 and all(not f.lstat().st_file_attributes&1024
         and f.stat().st_nlink==1 for f in target.iterdir()),'regular')
    return target

