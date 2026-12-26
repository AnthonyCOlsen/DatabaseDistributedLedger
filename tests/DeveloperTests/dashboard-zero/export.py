"""Separate, normally disabled export step. No upload API."""
from contracts import need, decode
from browser import pixels,sha
import json,struct,re,os
from pathlib import Path
def stage(root,policy,invocation):
    need(policy['route']=='public-synthetic' and policy['public_synthetic_authorized'] is True,'delivery')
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
             and dom['label']==dom['status']=='No registrations observed' and dom['count']=='0'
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
    files['summary.json']=json.dumps(dict(scope='empty console, two initial views',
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

