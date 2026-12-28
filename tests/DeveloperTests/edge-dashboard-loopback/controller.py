"""Manual Windows hosted guest."""
import ctypes as c
from ctypes import wintypes as w
import json, os, re, subprocess as sp, time, uuid, zipfile, stat
from pathlib import Path
from contracts import Hold, ZIP, need, decode, digest, receipt, ERRORS, STATES


PIPES={'uddl.dashboard.v1','uddl-ledger-service-v1'}


# A single invocation. Source sites refer only to the pinned test modules.
_PHASE = 'BOOT'
_FIRST = None
_FORCED = False
_STEP = 'NA'
_COMPILER = 'NOT_STARTED'
_LAST = 'BOOT'
_FILES = {'controller.py':'C','contracts.py':'K'}

def _phase(name):
    global _PHASE, _LAST
    if _FIRST is None:
        _LAST = _PHASE
    _PHASE = name

def _fault(exc):
    global _FIRST
    if _FIRST is not None:
        return
    _FIRST = (_PHASE,'UNKNOWN','X000','X000',_STEP)
    try:
        category = next((name for cls,name in (
            (Hold,'CHECK'),((TimeoutError,sp.TimeoutExpired),'TIMEOUT'),
            (sp.CalledProcessError,'CHILD'),(OSError,'IO'),(KeyError,'KEY'),
            (TypeError,'TYPE'),(ValueError,'FORMAT'),(RuntimeError,'ERROR'))
            if isinstance(exc,cls)), 'UNKNOWN')
        outer = inner = 'X000'
        tb = exc.__traceback__
        while tb:
            code = tb.tb_frame.f_code
            path = Path(code.co_filename)
            if path.parent == Path(__file__).parent and path.name in _FILES and 1 <= tb.tb_lineno <= 999:
                site = _FILES[path.name] + format(tb.tb_lineno,'03d')
                if outer == 'X000':
                    outer = site
                if code.co_name != 'need':
                    inner = site
            tb = tb.tb_next
        _FIRST = (_PHASE,category,outer,inner,_STEP)
    except BaseException:
        pass

def verify(path,expected):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path and path.is_file()
         and path.stat().st_nlink==1 and not path.lstat().st_file_attributes&1024,'regular')
    with path.open('rb') as f:
        need(digest(f)==expected.lower(),'digest')
    return path

def inventory(dest,files):
    need(set(files)=={p.name for p in dest.iterdir()},'extra')
    for name,h in files.items():
        verify(dest/name,h)

def extract(archive,manifest,dest,archive_hash,manifest_hash):
    m=decode(verify(manifest,manifest_hash).read_bytes())
    files=m['files']
    need(len(files)==341 and m['version']=='10.0.16' and m['rid']=='win-x64','bundle')
    with verify(archive,archive_hash).open('rb') as stream:
        need(digest(stream)==archive_hash,'archive')
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            infos=z.infolist()
            need(len(infos)==341 and {i.filename for i in infos}==set(files)
                 and len({n.casefold() for n in files})==341
                 and sum(i.file_size for i in infos)<=512*1024**2,'inventory')
            dest.mkdir()
            for i in infos:
                n=i.filename
                need(n==i.orig_filename and bool(re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.+-]*',n))
                     and not n.endswith('.') and not os.path.isreserved(n)
                     and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG)
                     and not i.external_attr&0x410 and not i.flag_bits&1,'member')
                with z.open(i) as src,(dest/n).open('xb') as dst:
                    while data:=src.read(65536):
                        dst.write(data)
                    need(dst.tell()==i.file_size,'size')
    inventory(dest,files)
    return files

def namespace():
    return PIPES.intersection(s.lower() for s in os.listdir('\\\\.\\pipe\\'))

def listeners(port):
    # IP Helper TCP_TABLE_OWNER_PID_LISTENER. Check IPv4 and IPv6 without shell startup.
    import socket,struct
    table=c.WinDLL('iphlpapi').GetExtendedTcpTable
    entries=[]
    for family,row,port_at,pid_at in ((socket.AF_INET,24,8,20),(socket.AF_INET6,56,20,52)):
        size=w.DWORD(1048576)
        buf=c.create_string_buffer(size.value)
        need(table(buf,c.byref(size),False,family,3,0)==0,'tcp-table')
        count=struct.unpack_from('<I',buf)[0]
        need(4+row*count<=size.value,'tcp-size')
        for start in range(4,4+count*row,row):
            if struct.unpack_from('>H',buf,start+port_at)[0]!=port:
                continue
            raw=buf[start+4:start+8] if family==socket.AF_INET else buf[start:start+16]
            entries.append((socket.inet_ntop(family,raw),struct.unpack_from('<I',buf,start+pid_at)[0]))
    return sorted(entries)

def birth(proc):
    k=c.WinDLL('kernel32')
    h=w.HANDLE(int(proc._handle))
    times=[w.FILETIME() for _ in range(4)]
    k.GetProcessId.restype=w.DWORD
    need(k.GetProcessId(h)==proc.pid and bool(k.GetProcessTimes(h,*map(c.byref,times))),'process')
    return (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime

def pipe_owner(host,identity,endpoint):
    # One separate local connection. No command bytes or mutation on the probe.
    k=c.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.restype=w.HANDLE
    need(endpoint in PIPES,'unexpected-pipe')
    path=c.c_wchar_p('\\\\.\\pipe\\'+endpoint)
    need(host.poll() is None and birth(host)==identity['birth'],'host-before')
    deadline=time.monotonic_ns()+2_000_000_000
    need(bool(k.WaitNamedPipeW(path,2000)),'pipe-wait')
    handle=w.HANDLE(k.CreateFileW(path,0,0,None,3,0x00100000,None))
    need(handle.value not in (None,w.HANDLE(-1).value),'pipe-open')
    try:
        pid=w.DWORD()
        need(bool(k.GetNamedPipeServerProcessId(handle,c.byref(pid))) and pid.value==host.pid
             and host.poll() is None and birth(host)==identity['birth'],'pipe-owner')
        # While this instance is occupied, require another available instance.
        # Recheck our held connection, not a claim about the CLI's later handle.
        sampled=time.monotonic_ns()
        remaining=(deadline-sampled)//1_000_000
        need(remaining>0 and bool(k.WaitNamedPipeW(path,remaining)),'replacement')
        need(bool(k.GetNamedPipeServerProcessId(handle,c.byref(pid))) and pid.value==host.pid
             and host.poll() is None and birth(host)==identity['birth'],'owner-recheck')
        need(time.monotonic_ns()<deadline,'replacement-deadline')
        return [sampled,pid.value,identity['birth']]
    except BaseException as error:
        _fault(error)
        raise
    finally:
        need(bool(k.CloseHandle(handle)),'pipe-close')

def probe(proc,expected):
    # Exact native module sampling via the original process handle, never by name.
    k=c.WinDLL('kernel32',use_last_error=True)
    h=w.HANDLE(int(proc._handle))
    ts=[w.FILETIME() for _ in range(4)]
    need(bool(k.GetProcessTimes(h,*[c.byref(t) for t in ts])),'birth')
    born=(ts[0].dwHighDateTime<<32)|ts[0].dwLowDateTime
    names={}
    need(born==birth(proc),'handle')
    limit=time.monotonic()+6
    while proc.poll() is None and time.monotonic()<limit:
        mods=(w.HMODULE*1024)()
        size=w.DWORD()
        if k.K32EnumProcessModules(h,mods,c.sizeof(mods),c.byref(size)):
            need(size.value<=c.sizeof(mods),'module-budget')
            names={}
            for m in mods[:size.value//c.sizeof(w.HMODULE)]:
                buf=c.create_unicode_buffer(32768)
                if 0<k.K32GetModuleFileNameExW(h,w.HMODULE(m),buf,len(buf))<len(buf):
                    path=Path(buf.value)
                    name=path.name.casefold()
                    if name in expected:
                        need(name not in names and expected[name][0]==path,'module-location')
                        names[name]=path
            if names.keys()==expected.keys():
                for name,path in names.items():
                    verify(path,expected[name][1])
                return dict(pid=proc.pid,birth=born,modules={n:e[1] for n,e in expected.items()})
        time.sleep(.002)
    raise RuntimeError('incomplete-module-attribution')

def closed_inventory(sink):
    # Only the empty-console writer may have contributed to this fresh sink.
    def identify(path,directory):
        info=path.lstat()
        need(not info.st_file_attributes&1024 and info.st_ino!=0 and path.resolve(strict=True)==path
             and (stat.S_ISDIR(info.st_mode) if directory else
                  stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<=info.st_size<=1048576),'sink-type')
        return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns
    files={}
    dirs={}
    def names(folder,limit):
        dirs[folder]=identify(folder,True)
        result=set()
        for entry in folder.iterdir():
            need(len(result)<limit and entry.name not in result,'sink-budget')
            result.add(entry.name)
        return result
    def enroll(path,empty=False):
        key=identify(path,False)
        need(not empty or key[2]==0,'lock-content')
        files[path]=key
    top=names(sink,6)
    fixed={'allocation.lock','rotation.v1.json','health','custody.v3'}
    segments=sorted(top-fixed)
    need(fixed<=top and 1<=len(segments)<=2,'sink-layout')
    enroll(sink/'allocation.lock',True)
    enroll(sink/'rotation.v1.json')
    retained={}
    writer=None
    count=0
    for name in segments:
        need(bool(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{3}[.]jsonl',name)),'segment-name')
        path=sink/name
        enroll(path)
        retained[str(path)]=count+1
        raw=path.read_bytes()
        need(raw.endswith(b'\n'),'partial-segment')
        for line in raw.splitlines():
            row=decode(line)
            if writer is None:
                writer=row['writer_id']
                need(type(writer) is str and writer==str(uuid.UUID(writer)) and uuid.UUID(writer).int!=0,'writer-id')
            count+=1
            need(row['writer_id']==writer and row['sequence']==str(count),'writer-order')
    need(count==3,'service-records')
    health=sink/'health'
    custody=sink/'custody.v3'
    owner=custody/writer
    need(names(health,1)=={writer+'.json'} and names(custody,2)=={'capacity.lock',writer}
         and names(owner,3)=={'owner.lock','state.lock','state.v3.json'},'writer-layout')
    for path in (custody/'capacity.lock',owner/'owner.lock',owner/'state.lock'):
        enroll(path,True)
    receipt=health/(writer+'.json')
    index=owner/'state.v3.json'
    enroll(receipt)
    enroll(index)
    state=decode(index.read_bytes())
    need(set(state)==set('Version Writer Revision Allocated Captured Readable RetentionRevision OldestRetained HealthRoot Health Retained Deleting Pending Prepared'.split())
         and all(type(state[n]) is int for n in ('Version','Allocated','Captured','Readable','OldestRetained'))
         and type(state['Retained']) is dict and all(type(v) is int for v in state['Retained'].values()),'state-keys')
    revision=state['Revision']
    retention=state['RetentionRevision']
    need(type(revision) is int and revision>0 and type(retention) is int and retention>=0
         and state['Version']==4 and state['Writer']==writer and state['Health']=='CLOSED'
         and state['HealthRoot']==str(sink) and state['Allocated']==state['Captured']==state['Readable']==3
         and state['Prepared']=={} and state['Pending']=={} and state['Deleting']==[]
         and state['OldestRetained']==1 and state['Retained']==retained,'closed-custody')
    need(decode(receipt.read_bytes())==dict(schema_version=2,writer_id=writer,state='CLOSED',
         revision=str(revision),retention_revision=str(retention),captured_through='3',readable_through='3',
         pending_count='0',oldest_retained_sequence='1',error_code=None),'closed-health')
    return files,dirs

def closed_log(root):
    witness=closed_inventory(root/'fixture/state/eventlog')
    rows=[]
    paths=sorted((root/'fixture/state/eventlog').glob('*.jsonl'))
    need(1<=len(paths)<=2,'segments')
    for path in paths:
        need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=1048576,'segment')
        raw=path.read_bytes()
        need(raw.endswith(b'\n'),'partial')
        rows.extend(decode(line) for line in raw.splitlines())
    need(len({r['writer_id'] for r in rows})==1 and len({r['record_id'] for r in rows})==len(rows),'writer')
    need(all(r['component']=='LEDGER_SERVICE' and r['sink']=='SERVICE' and r['evidence_origin']=='OBSERVED'
             and r['sequence']==str(i) for i,r in enumerate(rows,1)),'continuity')
    need([(r['event'],r['details']) for r in rows]==[
        ('COMPONENT_STARTED',{'reason':'PROCESS_START'}),
        ('COMPONENT_READY',{'ready_scope':'HOST'}),
        ('COMPONENT_STOPPED',{'reason':'CLEAN_SHUTDOWN'})],'service-lifecycle')
    hashes=[digest_path(path) for path in paths]
    need(witness==closed_inventory(root/'fixture/state/eventlog'),'changed-log')
    return hashes,witness

def prepare(p,root,env,recheck):
    # Separate, freshly verified job only. No import of any retained ZIP.
    need(not namespace() and not listeners(8787),'preflight')
    verify(p['dotnet'],p['dotnet_sha'])
    import shutil
    need(Path(shutil.which('dotnet.exe')).resolve()==Path(p['dotnet']),'toolchain')
    checkout=Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    ps=verify(p['pwsh'],p['pwsh_sha'])
    def script(name,seconds,*argv):
        source=verify(Path(__file__).resolve().with_name(name),p['scripts'][name])
        global _STEP
        step=Path(os.environ['VISUAL_RESULT']+'.'+uuid.uuid4().hex)
        try:
            with (root/'private.log').open('ab') as log:
                sp.run([ps,'-NoLogo','-NonInteractive','-NoProfile','-File',source,'-Work',root,*argv],
                   cwd=checkout,stdout=log,stderr=log,timeout=seconds,check=True,
                    env=dict(os.environ,VISUAL_STEP=str(step)))
        except BaseException as error:
            try:
                with step.open('rb') as f:
                    value=f.read(48).decode('ascii')
                if value in 'INIT SDK LIST PACKAGE BUNDLE ledgerctl_RESTORE UDDL.DashboardHost_RESTORE ledgerctl_BUILD UDDL.DashboardHost_BUILD ISOLATION CLI_FILES MANIFEST ZIP SID ROOT DESCRIPTOR CREATE CHECK'.split():
                    _STEP=value
            except BaseException:
                pass
            _fault(error)
            raise
    global _COMPILER
    _phase('PACKAGE')
    _COMPILER='UNKNOWN'
    script('stage.ps1',1200,'-Commit',env['GITHUB_SHA'],'-Tree',p['tree'],'-Sdk',p['sdk'],
           '-ApprovedExe',p['dotnet'],'-ApprovedDigest',p['dotnet_sha'])
    _phase('VERIFY_BUNDLE')
    b=decode((root/'build.json').read_bytes())
    need(b['commit']==env['GITHUB_SHA'] and b['tree']==p['tree'] and b['sdk']==p['sdk']
         and b['run']==env['GITHUB_RUN_ID'] and b['attempt']=='1' and b['runtime']=='10.0.16','build')
    need(verify(b['dotnet'],p['dotnet_sha'])==Path(p['dotnet']),'sdk-host')
    _phase('ARCHIVE')
    archive=verify(root/'same-job.zip',b['archive'])
    manifest=verify(root/'stage/host-manifest.json',b['manifest'])
    need(b['archive'].lower()!=ZIP and decode(manifest.read_bytes())['source']=='Online','distinct')
    files=extract(archive,manifest,root/'host',b['archive'].lower(),b['manifest'].lower())
    folder=checkout/'src/ledgerctl/bin/Release/net10.0'
    _phase('CLI_INVENTORY')
    inventory(folder,b['cli'])
    cli=folder/'ledgerctl.exe'
    runtime={Path(k):v for k,v in p['runtime'].items()}
    need({path.name.lower() for path in runtime}=={'coreclr.dll','hostpolicy.dll'} and len(runtime)==2,'core')
    for path,h in runtime.items():
        verify(path,h)
    modules={cli.name:(cli,b['cli'][cli.name]),**{path.name.lower():(path,h) for path,h in runtime.items()}}
    def acl(mode):
        script('roots.ps1',20,'-Principal',p['sid'],'-Mode',mode)
    recheck()
    _phase('ROOTS')
    acl('Create')
    fixture=root/'fixture'
    def directory_id(path):
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_ino!=0 and not info.st_file_attributes&1024
             and path.resolve(strict=True)==path,'fixture-directory')
        return info.st_dev,info.st_ino
    owned={x:directory_id(x) for x in (root,fixture,*(fixture/n for n in ('input','service','checkpoint','state')))}
    state=fixture/'state'
    rid=str(uuid.uuid4())
    catalog=dict(format='UDDL-SERVICE-REGISTRY',version=3,registry_id=rid,service_principal=p['sid'],
                 databases=[],automatic_locations=dict(service_parent=str(fixture/'service'),
                 checkpoint_parent=str(fixture/'checkpoint')))
    source=fixture/'input/catalog.json'
    with source.open('xb') as f:
        f.write(json.dumps(catalog,separators=(',',':')).encode())
    registry=state/'registry.json'
    need(not any(state.iterdir()) and not namespace() and not listeners(8787),'prepublish')
    _phase('PUBLISH')
    child=sp.Popen([cli,'service','registry-publish','--input',source,'--output',registry],
                   stdout=sp.PIPE,stderr=sp.PIPE)
    try:
        sampled=probe(child,modules)
        out,err=child.communicate(timeout=30)
        need(child.returncode==0 and not err and birth(child)==sampled['birth']
             and len(out)<4096 and out.count(b'\n')==1 and out.endswith(b'\n'),'publish')
    except BaseException as error:
        _fault(error)
        raise
    finally:
        if child.poll() is None:
            global _FORCED
            _FORCED=True
            child.kill()
            child.wait(timeout=5)
    _phase('READBACK')
    child._handle.Close()
    need(child._handle.closed is True,'publisher-handle')
    ack=decode(out)
    reg_hash=digest_path(registry)
    need(ack==dict(ok=True,operation='service.registry-publish',registry_id=rid,contexts=0,
                  sha256=reg_hash,outcome='published_and_read_back',activation='not_started',publication='not_implied')
         and ack['ok'] is True and type(ack['contexts']) is int,'readback')
    marker=state/'eventlog-host.v1.json'
    marker_hash=digest_path(marker)
    def validate():
        acl('Validate')
        need(decode(verify(registry,reg_hash).read_bytes())==catalog and
             decode(verify(marker,marker_hash).read_bytes())==dict(format='UDDL-EVENTLOG-HOST',version=1,
               registry_id=rid,service_principal=p['sid'],locations=[]) and
             not Path(str(registry)+'.dashboard.json').exists(),'binding')
        inventory(folder,b['cli'])
    validate()
    sink=state/'eventlog'
    need(sink.is_dir() and sink.resolve()==sink and not sink.lstat().st_file_attributes&1024 and
         all((sink/n).is_file() for n in ['allocation.lock','rotation.v1.json'])
         and not any(sink.glob('*.jsonl')),'log-storage')
    (root/'private-setup.json').write_text(json.dumps([ack,sampled,marker_hash]),encoding='utf8')
    owned[sink]=directory_id(sink)
    need({f.name for f in sink.iterdir()}=={'allocation.lock','rotation.v1.json'},'sink-not-fresh')
    def retire(witness):
        # Success only, after complete log and inventory checks. Preserve private log bytes.
        def check():
            for path,key in owned.items():
                need(directory_id(path)==key,'fixture-replaced')
        check()
        validate()
        need(not namespace() and not listeners(8787),'retirement-busy')
        need(set(fixture.iterdir())=={fixture/n for n in ('service','checkpoint','input','state')}
             and set(source.parent.iterdir())=={source} and set(state.iterdir())=={registry,marker,sink}
             and decode(source.read_bytes())==catalog,'unexpected-fixture')
        entries=[source,registry,marker]
        def confirm():
            check()
            need(closed_inventory(sink)==witness,'writer-replaced')
        confirm()
        sink_files,sink_dirs=witness
        dirs=[path for path in sink_dirs if path!=sink]
        entries.extend(sink_files)
        for path in dirs:
            owned[path]=sink_dirs[path][:2]
        def file_id(path):
            info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_ino!=0
                 and not info.st_file_attributes&1024 and path.resolve(strict=True)==path,'fixture-file')
            return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns
        identities={f:file_id(f) for f in entries}
        need(sum(i[2] for i in identities.values())<=8388608,'fixture-budget')
        for i,f in enumerate(sorted(sink.glob('*.jsonl'))):
            with (root/('private-segment-'+str(i))).open('xb') as dst:
                dst.write(f.read_bytes())
        confirm()
        need(all(file_id(path)==key for path,key in identities.items()),'inventory-changed')
        for f,key in identities.items():
            need(file_id(f)==key,'changed')
            f.unlink()
        for path in [*reversed(dirs),sink,state,source.parent,fixture/'service',fixture/'checkpoint',fixture]:
            need(directory_id(path)==owned[path],'directory-changed')
            path.rmdir()
        need(directory_id(root)==owned[root] and fixture not in set(root.iterdir()),'fixture-remains')
    return files,cli,registry,rid,modules,validate,b,retire

def digest_path(f):
    with f.open('rb') as stream:
        return digest(stream)

