"""Review-only Windows hosted guest. No runnable approval or network bootstrap."""
import ctypes as c
from ctypes import wintypes as w
import json, os, re, signal, subprocess as sp, time, uuid, zipfile, stat
from pathlib import Path
from contracts import APPROVED, ZIP, need, decode, digest, receipt
from browser import Page, request

ENV='GITHUB_REPOSITORY GITHUB_SHA GITHUB_WORKFLOW_REF GITHUB_WORKFLOW_SHA GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_JOB RUNNER_ENVIRONMENT RUNNER_NAME RUNNER_OS RUNNER_ARCH ImageOS ImageVersion'.split()
PIPES={'uddl.dashboard.v1','uddl-ledger-service-v1'}
from admission import ASSETS,admit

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
    need(bool(k.WaitNamedPipeW(path,2000)),'pipe-wait')
    handle=w.HANDLE(k.CreateFileW(path,0,0,None,3,0x00100000,None))
    need(handle.value not in (None,w.HANDLE(-1).value),'pipe-open')
    try:
        pid=w.DWORD()
        need(bool(k.GetNamedPipeServerProcessId(handle,c.byref(pid))) and pid.value==host.pid
             and host.poll() is None and birth(host)==identity['birth'],'pipe-owner')
        return [time.monotonic_ns(),pid.value,identity['birth']]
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

def closed_log(root):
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
    return [digest_path(path) for path in paths]

def prepare(p,root,env):
    # Separate, freshly verified job only. No import of any retained ZIP.
    need(not namespace() and not listeners(8787) and not listeners(9515),'preflight')
    verify(p['dotnet'],p['dotnet_sha'])
    import shutil
    need(Path(shutil.which('dotnet.exe')).resolve()==Path(p['dotnet']),'toolchain')
    checkout=Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    ps=verify(p['pwsh'],p['pwsh_sha'])
    def script(name,seconds,*argv):
        source=verify(Path(__file__).resolve().with_name(name),p['scripts'][name])
        with (root/'private.log').open('ab') as log:
            sp.run([ps,'-NoLogo','-NonInteractive','-NoProfile','-File',source,'-Work',root,*argv],
                   cwd=checkout,stdout=log,stderr=log,timeout=seconds,check=True)
    script('stage.ps1',1200,'-Commit',env['GITHUB_SHA'],'-Tree',p['tree'],'-Sdk',p['sdk'])
    b=decode((root/'build.json').read_bytes())
    need(b['commit']==env['GITHUB_SHA'] and b['tree']==p['tree'] and b['sdk']==p['sdk']
         and b['run']==env['GITHUB_RUN_ID'] and b['attempt']=='1' and b['runtime']=='10.0.16','build')
    need(verify(b['dotnet'],p['dotnet_sha'])==Path(p['dotnet']),'sdk-host')
    archive=verify(root/'same-job.zip',b['archive'])
    manifest=verify(root/'stage/host-manifest.json',b['manifest'])
    need(b['archive'].lower()!=ZIP and decode(manifest.read_bytes())['source']=='Online','distinct')
    files=extract(archive,manifest,root/'host',b['archive'].lower(),b['manifest'].lower())
    folder=checkout/'src/ledgerctl/bin/Release/net10.0'
    inventory(folder,b['cli'])
    cli=folder/'ledgerctl.exe'
    runtime={Path(k):v for k,v in p['runtime'].items()}
    need({path.name.lower() for path in runtime}=={'coreclr.dll','hostpolicy.dll'} and len(runtime)==2,'core')
    for path,h in runtime.items():
        verify(path,h)
    modules={cli.name:(cli,b['cli'][cli.name]),**{path.name.lower():(path,h) for path,h in runtime.items()}}
    def acl(mode):
        script('roots.ps1',20,'-Principal',p['sid'],'-Mode',mode)
    acl('Create')
    fixture=root/'fixture'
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
    child=sp.Popen([cli,'service','registry-publish','--input',source,'--output',registry],
                   stdout=sp.PIPE,stderr=sp.PIPE)
    try:
        sampled=probe(child,modules)
        out,err=child.communicate(timeout=30)
        need(child.returncode==0 and not err and birth(child)==sampled['birth']
             and len(out)<4096 and out.count(b'\n')==1 and out.endswith(b'\n'),'publish')
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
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
    return files,cli,registry,rid,modules,validate,b

def run():
    p=APPROVED
    need(p is not None and os.name=='nt' and c.sizeof(c.c_void_p)==8,'not-approved')
    env={n:os.environ[n] for n in ENV}
    p=admit(p,env,verify)
    need(p['chrome_version'].split('.')[:3]==p['driver_version'].split('.')[:3],'driver-pair')
    invocation=uuid.uuid4().hex
    root=Path(os.environ['RUNNER_TEMP']).resolve(strict=True)/('visual-'+invocation)
    root.mkdir()
    dest=root/'host'
    driver,chrome=[verify(p[n],p[n+'_sha']) for n in ('driver','chrome')]
    files,cli,registry,rid,cli_modules,validate,build=prepare(p,root,env)
    need(p['chrome_version'].split('.')[:3]==p['driver_version'].split('.')[:3],'driver-pair')
    need(not namespace() and not listeners(8787) and not listeners(9515),'occupied')
    exe=dest/'UDDL.DashboardHost.exe'
    required={n.lower():(dest/n,files[n]) for n in [exe.name,'coreclr.dll','hostpolicy.dll']}
    journal=root/'journal.jsonl'
    def record(label,data):
        with journal.open('a',encoding='utf8') as f:
            print(json.dumps([invocation,time.monotonic_ns(),label,data]),file=f)
            f.flush()
            os.fsync(f.fileno())
    record('inputs',[env,build['tree'],build['archive'],build['manifest'],rid,p['driver_sha'],p['chrome_sha']])
    host=drv=page=browser=group=None
    primary=None
    cleanup=[]
    result=None
    def settle(label,action):
        try:
            action()
            record(label,True)
            return True
        except BaseException as exc:
            cleanup.append([label,type(exc).__name__])
            return False
    def force(proc,label):
        def finish():
            if proc.poll() is None:
                cleanup.append([label,'forced'])
                proc.kill()
                proc.wait(timeout=5)
        settle(label+'-settled',finish)
    def guard():
        need(host.poll() is None and namespace()==PIPES and birth(host)==identity['birth'],'host-owner')
    def web(active):
        guard()
        ports=listeners(8787)
        need(ports==([('127.0.0.1',host.pid)] if active else []),'web-owner')
        guard()
        return [time.monotonic_ns(),identity['birth'],ports]
    def command(verb,states,before,after):
        nonce=uuid.uuid4().hex
        verify(cli,build['cli'][cli.name])
        ownership={endpoint:pipe_owner(host,identity,endpoint) for endpoint in sorted(PIPES)}
        prior=web(before)
        record('command-intent',[nonce,verb,ownership,prior])
        need(all(time.monotonic_ns()-sample[0]<2_000_000_000 for sample in ownership.values()) and host.poll() is None,'probe-age')
        child=sp.Popen([cli,'service','dashboard',verb],stdout=sp.PIPE,stderr=sp.PIPE)
        try:
            stamp=birth(child)
            # Hash verification may outlive the child. Keep its original handle through exit.
            try:
                token=probe(child,cli_modules)
            except Exception:
                record('missed-module-sample',[nonce,child.pid,stamp])
                raise
            out,err=child.communicate(timeout=25)
            need(not err and birth(child)==stamp==token['birth'],'cli-identity')
            state=receipt(child.returncode,out,verb,states)
            record('command-result',[nonce,verb,token,child.returncode,state,decode(out),web(after)])
        finally:
            force(child,'cli')
    def driver_guard():
        need(drv.poll() is None and birth(drv)==driver_identity['birth'],'driver-birth')
        ports=listeners(9515)
        need(('127.0.0.1',drv.pid) in ports and all(ip in ('127.0.0.1','::1') and pid==drv.pid
             for ip,pid in ports) and drv.poll() is None,'driver-port')
        return [time.monotonic_ns(),driver_identity['birth'],ports]
    def delete():
        proof=driver_guard()
        page.call('',method='DELETE')
        record('delete-owner',proof)
    def browser_exit():
        try:
            need(k.WaitForSingleObject(w.HANDLE(browser),10000)==0,'browser-wait')
            code=w.DWORD()
            need(bool(k.GetExitCodeProcess(w.HANDLE(browser),c.byref(code))),'exit-code')
            record('chrome-code',[page.browser_pid,code.value])
            need(code.value==0,'chrome-abnormal')
        finally:
            need(bool(k.CloseHandle(w.HANDLE(browser))),'browser-handle')
    def stop_driver():
        driver_guard()
        request(9515,'GET','/shutdown')
        need(drv.wait(timeout=10)==0,'driver-exit')
    def stop_host():
        need(host.poll() is None,'unexpected-exit')
        host.send_signal(signal.CTRL_BREAK_EVENT)
        need(host.wait(timeout=45)==0,'host-exit')
        lines=(root/'host.out').read_bytes().splitlines()
        need(len(lines)==2 and decode(lines[1])==dict(ok=True,operation='service.stopped',
             registry_id=rid) and not (root/'host.err').stat().st_size,'host-stop')
    try:
        validate()
        need(not namespace() and not listeners(8787),'pre-launch')
        with (root/'host.out').open('xb') as out,(root/'host.err').open('xb') as err:
            host=sp.Popen([exe,'service','run','--registry',registry],stdout=out,stderr=err,
                          creationflags=sp.CREATE_NEW_PROCESS_GROUP)
        identity=probe(host,required)
        record('incarnation',identity)
        limit=time.monotonic()+30
        while not (root/'host.out').read_bytes().endswith(b'\n') or namespace()!=PIPES:
            need(host.poll() is None and time.monotonic()<limit,'startup')
            time.sleep(.05)
        created=decode((root/'host.out').read_bytes())
        need(created['ok'] is True and created['operation']=='service.host_created'
             and created['registry_id']==rid and created['contexts']==created['configured_contexts']==0
             and type(created['contexts']) is type(created['configured_contexts']) is int
             and created['degraded'] is False and created['publication']=='not_implied'
             and created['projection']=='not_installed','ready')
        record('ready',created)
        command('status',('stopped','disabled'),False,False)
        command('start',('running',),False,True)
        command('status',('running',),True,True)
        need(listeners(8787)==[('127.0.0.1',host.pid)],'binding')
        drv=sp.Popen([driver,'--port=9515'],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        group=DriverGroup(drv)
        driver_identity=probe(drv,{driver.name.lower():(driver,p['driver_sha'])})
        limit=time.monotonic()+10
        while not listeners(9515):
            need(drv.poll() is None and time.monotonic()<limit,'driver-ready')
            time.sleep(.05)
        record('driver',[driver_identity,driver_guard()])
        ready=decode(request(9515,'GET','/status',cap=65536)[1])
        need(ready['value']['ready'] is True and time.monotonic()<limit,'driver-status')
        driver_guard()
        page=Page(9515,root,ASSETS)
        page.session(p,root/'profile')
        k=c.WinDLL('kernel32')
        k.OpenProcess.restype=w.HANDLE
        browser=k.OpenProcess(0x100410,False,page.browser_pid)
        need(bool(browser),'chrome-handle')
        group.confirm(browser)
        record('chrome',probe(BrowserHandle(browser,page.browser_pid),{chrome.name.lower():(chrome,p['chrome_sha'])}))
        result=page.observe(lambda:[web(True),driver_guard()])
        need(result['pixels']=='REVIEW_REQUIRED' and result['cancelled'][-1]=='ERR_ABORTED' and len(result['views'])==2 and result['assets']==ASSETS and result['bytes']>0,'views')
        guard()
        need(listeners(8787)==[('127.0.0.1',host.pid)],'binding-changed')
    except BaseException as exc:
        primary=exc
    finally:
        if page and page.sid:
            settle('session-delete',delete)
        if browser:
            settle('browser-exit',browser_exit)
        if drv:
            settle('driver-exit',stop_driver)
            force(drv,'driver')
        if group:
            settle('descendant-exit',group.close)
        if host:
            if primary is None:
                if settle('dashboard-stop',lambda:command('stop',('stopped','disabled'),True,False)):
                    settle('inactive',lambda:command('status',('stopped','disabled'),False,False))
            settle('console-drain',stop_host)
            force(host,'console')
        settle('free',lambda:need(not namespace() and not listeners(8787) and not listeners(9515),'residual'))
        settle('inventory',lambda:inventory(dest,files))
        settle('registry',validate)
        settle('archive-check',lambda:verify(root/'same-job.zip',build['archive']))
        settle('manifest-check',lambda:verify(root/'stage/host-manifest.json',build['manifest']))
        settle('log-drain',lambda:record('log-hashes',closed_log(root)))
        settle('terminal',lambda:record('outcome',[type(primary).__name__ if primary else None,cleanup]))
    if primary is not None:
        raise primary
    need(not cleanup and result is not None,'unsettled')
    outcome=dict(outcome='GUEST_COMPLETE_PENDING_EXTERNAL_REVIEW',invocation=invocation,
                job=env,artifacts={f.name:digest_path(f) for f in root.iterdir() if f.is_file()})
    (root/'guest.json').write_text(json.dumps(outcome),encoding='utf8')
    from export import stage
    stage(root,p,invocation)
    return outcome

def digest_path(f):
    with f.open('rb') as stream:
        return digest(stream)

class DriverGroup:
    """Create before session allocation. No process-name cleanup or breakaway."""
    def __init__(self,drv):
        self.k=c.WinDLL('kernel32')
        self.k.CreateJobObjectW.restype=w.HANDLE
        self.h=w.HANDLE(self.k.CreateJobObjectW(None,None))
        need(bool(self.h),'group')
        if not self.k.AssignProcessToJobObject(self.h,w.HANDLE(int(drv._handle))):
            self.k.CloseHandle(self.h)
            raise RuntimeError('group-attach')
    def confirm(self,browser):
        owned=w.BOOL()
        need(bool(self.k.IsProcessInJob(w.HANDLE(browser),self.h,c.byref(owned)) and owned.value),'browser-owner')
    def close(self):
        def empty():
            # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, DWORD ActiveProcesses at byte 40
            raw=c.create_string_buffer(48)
            need(bool(self.k.QueryInformationJobObject(self.h,1,raw,48,None)),'group-query')
            return w.DWORD.from_buffer(raw,40).value==0
        try:
            limit=time.monotonic()+8
            while not empty():
                if time.monotonic()>limit:
                    self.k.TerminateJobObject(self.h,1)
                    raise RuntimeError('descendants-unsettled')
                time.sleep(.05)
        finally:
            self.k.CloseHandle(self.h)

class BrowserHandle:
    def __init__(self,h,pid):
        self._handle,self.pid=h,pid
    def poll(self):
        return None if c.WinDLL('kernel32').WaitForSingleObject(w.HANDLE(self._handle),0)==258 else 1

if __name__=='__main__':
    try:
        result=run()
        need(result['outcome']=='GUEST_COMPLETE_PENDING_EXTERNAL_REVIEW','incomplete')
    except BaseException:
        raise SystemExit('HOLD PRIVATE EVIDENCE') from None
    print('GUEST_COMPLETE_PENDING_EXTERNAL_REVIEW')

