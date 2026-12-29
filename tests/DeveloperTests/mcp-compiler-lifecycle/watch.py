"""Windows x64 compiler process ownership and bounded job settlement."""
import ctypes as ct,os,threading,subprocess,time,json
from pathlib import Path
P,D,W,Z=ct.c_void_p,ct.c_uint32,ct.c_wchar_p,ct.c_size_t
class Info(ct.Structure):
 _fields_=[('process',P),('thread',P),('pid',D),('tid',D)]
class Start(ct.Structure):
 _fields_=[('cb',D),('reserved',W),('desktop',W),('title',W),('coords',D*7),
           ('flags',D),('show',ct.c_uint16),('size',ct.c_uint16),('ptr',P),
           ('input',P),('output',P),('error',P),('attrs',P)]
class Accounting(ct.Structure):
 _fields_=[('times',ct.c_int64*4),('faults',D),('total',D),('active',D),('terminated',D)]
def need(v,why):
 if not v:raise RuntimeError('HOLD '+why)
def left(cut):
 n=(cut-time.monotonic_ns())//1000000
 need(0<n<0xffffffff,'original build deadline')
 return int(n)
class Admission:
 # No handle ownership here. Only admission and the first rejection are serialized.
 def __init__(self,cut):
  self.work=cut-8_000_000_000
  self.lock=threading.Lock()
  self.ready=threading.Event()
  self.eligible=0
  self.failure=None
  self.rejected=threading.Event()
 def stop(self,side,kind):
  # Never wait beyond the work deadline for a stalled resume. After
  # that instant the immutable cutoff itself forbids any admission.
  self.rejected.set()
  stamp=time.monotonic_ns()
  if self.lock.acquire(timeout=max(0,self.work-stamp)/1e9):
   try:
    if self.failure is None:self.failure=(side,kind,stamp)
   finally:self.lock.release()
  self.ready.set()
 def check(self,side,work):
  # Called with lock held. A suspended creation never by itself grants execution.
  need(not self.rejected.is_set() and self.failure is None and (side!='second-relocated' or self.eligible),'admission closed')
  left(work)
def run_pair(exe,recipe,folders,role,cut,between):
 need(Path(exe).name.lower()=='pwsh.exe' and recipe.name=='role.ps1' and role=='C.wrapper' and
      tuple(str(p) for p in folders)==tuple(str(Path.cwd()/side/role)
      for side in ('first','second-relocated')),'build roots')
 need(os.environ.get('MCP_PAIR')=='COMPILE_ONLY','worker mode')
 need(os.environ.get('POWERSHELL_TELEMETRY_OPTOUT')=='1' and
      os.environ.get('DOTNET_CLI_TELEMETRY_OPTOUT')=='1','pre-start telemetry settings')
 gate=Admission(cut)
 work=cut-8_000_000_000
 owners=[];totals=[];errors=[]
 try:
  for folder in folders:
   side=folder.parent.name
   if owners:
    need(gate.ready.wait(left(work)/1000),'first principal deadline')
    with gate.lock:gate.check(side,work)
    between()
   with gate.lock:gate.check(side,work)
   argv=[exe,'-NoProfile','-NonInteractive','-File',str(recipe),str(folder),role]
   owners.append(_bounded(argv,folder,role,cut,gate))
 except BaseException as ex:
  gate.stop('supervisor',type(ex).__name__);errors.append(ex)
 finally:
  # Always attempt both joins under the same absolute deadline.
  for finish in owners:
   try:totals.append(finish())
   except BaseException as ex:
    gate.stop('join',type(ex).__name__);errors.append(ex)
 if errors:raise RuntimeError('HOLD '+repr(gate.failure)) from errors[0]
 need(not gate.rejected.is_set() and gate.failure is None and len(totals)==2,'both retirements')
 left(work)
 return totals
def _bounded(argv,folder,role,cut,gate):
 side=folder.parent.name if role=='C.wrapper' else role
 import msvcrt
 exe=argv[0]
 need(os.name=='nt' and ct.sizeof(P)==8 and ct.sizeof(Start)==112 and Start.attrs.offset==104 and ct.sizeof(Accounting)==48,'x64 layout')
 k=ct.WinDLL('kernel32',use_last_error=True)
 for n,t,r in [('CreateJobObjectW',[P,W],P),('SetInformationJobObject',[P,D,P,D],D),
     ('InitializeProcThreadAttributeList',[P,D,D,P],D),('DeleteProcThreadAttributeList',[P],None),
     ('UpdateProcThreadAttribute',[P,D,Z,P,Z,P,P],D),('ResumeThread',[P],D),
     ('CreateProcessW',[W,P,P,P,D,D,P,W,P,P],D),('IsProcessInJob',[P,P,P],D),
     ('QueryFullProcessImageNameW',[P,D,P,P],D),('GetProcessTimes',[P,P,P,P,P],D),
     ('WaitForSingleObject',[P,D],D),('GetExitCodeProcess',[P,P],D),
     ('QueryInformationJobObject',[P,D,P,D,P],D),('CloseHandle',[P],D),('TerminateJobObject',[P,D],D)]:
  f=getattr(k,n);f.argtypes=t;f.restype=r
 # This thread is the sole owner. The caller waits under the same immutable
 # aggregate cutoff, including a CreateProcessW which hasn't yet returned.
 # Reserve the final eight seconds INSIDE cut. Never renew a missed budget.
 clock=time.monotonic_ns
 work=cut-8_000_000_000
 left(work)
 lost=threading.Event();outcome=[];phase='starting'
 def save(tag,**values):
  data=(json.dumps(dict(role=role,side=side,event=tag,ns=clock(),work=work,cut=cut,**values),
                   sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
  path=folder/('watch-'+tag+'.json')
  with path.open('xb') as stream:
   need(stream.write(data)==len(data),'short record')
   stream.flush();os.fsync(stream.fileno())
  with path.open('rb') as stream:need(stream.read(len(data)+1)==data,'record readback')
 def run():
  nonlocal phase
  pi=Info();ok=False;created=False;attrs=None;job=None;errors=[]
  closed={};null=log=None;first=None;settling=False;op=None
  def fault(kind,**values):
   nonlocal first
   gate.stop(side,kind)
   failure=dict(phase=phase,kind=kind,observedNs=clock(),**values)
   if first is None:first=failure
   else:errors.append(failure)
  def record(tag,**values):
   try:save(tag,**values)
   except BaseException as ex:
    fault('record',tag=tag,winerror=getattr(ex,'winerror',None))
    if not settling:raise
  def refuse(kind,**values):
   fault(kind,**values)
   raise RuntimeError('HOLD '+kind)
  def account(tag=None):
   info=Accounting();got=D()
   rc=k.QueryInformationJobObject(job,1,ct.byref(info),ct.sizeof(info),ct.byref(got))
   err=0 if rc else ct.get_last_error()
   stamp=clock()
   valid=bool(rc and got.value==48)
   counts=[info.total,info.active,info.terminated] if valid else None
   # Capture even a failed untagged poll before another Win32 operation.
   if not valid or (not settling and (info.total<1 or info.active>info.total or info.terminated or (tag=='final' and info.active))):
    refuse('accounting',sample=tag or 'poll',accountNs=stamp,accountError=err,
           succeeded=bool(rc),length=got.value,counts=counts)
   if tag:
    # Separate job-scoped observation. Never select a process for action by PID.
    buf=(Z*257)();size=D()
    listed=k.QueryInformationJobObject(job,3,ct.byref(buf),ct.sizeof(buf),ct.byref(size))
    why=0 if listed else ct.get_last_error()
    at=clock()
    assigned,n=(D*2).from_buffer(buf)
    complete=bool(listed and n<=256 and 8+8*n<=size.value<=ct.sizeof(buf) and n==assigned)
    sample=dict(accountNs=stamp,accountError=err,length=got.value,counts=counts,
                listNs=at,listError=why,listBytes=size.value,assigned=assigned if listed else None,
                members=list(buf[1:1+n]) if complete else None)
    if complete and (len(set(sample['members']))!=n or 0 in sample['members']):complete=False
    if not complete or (tag in ('final','after-stop') and n):
     fault('membership',tag=tag,**sample)
    record(tag,**sample)
    if not settling and first is not None:raise RuntimeError('HOLD membership')
   return info
  def principal(tag,ms):
   wait=k.WaitForSingleObject(pi.process,ms)
   error=ct.get_last_error() if wait==0xffffffff else 0
   stamp=clock();code=D()
   read=wait==0 and k.GetExitCodeProcess(pi.process,ct.byref(code))
   if wait==0 and not read:error=ct.get_last_error()
   event=dict(waitObservedNs=stamp,wait=wait,error=error,code=code.value if read else None)
   if not read or (not settling and code.value):fault('principal',tag=tag,**event)
   record(tag,**event)
   return code.value if read else None
  try:
   def live():
    need(not lost.is_set(),'cancelled')
    return left(work)
   live()
   op='CreateJobObjectW'
   job=k.CreateJobObjectW(None,None)
   if not job:
    err=ct.get_last_error()
    refuse('win32',operation=op,winerror=err)
   op=None
   # JOBOBJECT_EXTENDED_LIMIT_INFORMATION win-x64 size 144. Basic.LimitFlags at 16.
   limits=(ct.c_uint64*18)();D.from_buffer(limits,16).value=0x2000
   op='SetInformationJobObject.KillOnClose'
   if not k.SetInformationJobObject(job,9,ct.byref(limits),ct.sizeof(limits)):
    err=ct.get_last_error()
    refuse('win32',operation=op,winerror=err)
   op=None
   size=Z()
   op='InitializeProcThreadAttributeList.Size'
   sized=k.InitializeProcThreadAttributeList(None,2,0,ct.byref(size))
   err=None if sized else ct.get_last_error()
   if not sized and err!=122:refuse('win32',operation=op,winerror=err)
   if sized or not size.value:refuse('evidence',operation=op,returned=sized,size=size.value,winerror=err)
   op=None
   store=ct.create_string_buffer(size.value)
   op='InitializeProcThreadAttributeList.Init'
   if not k.InitializeProcThreadAttributeList(store,2,0,ct.byref(size)):
    err=ct.get_last_error()
    refuse('win32',operation=op,winerror=err)
   attrs=store;op=None
   with open(os.devnull,'rb') as null,(folder/'build.log').open('xb') as log:
    handles=(P*2)(msvcrt.get_osfhandle(null.fileno()),msvcrt.get_osfhandle(log.fileno()))
    jobs=(P*1)(job)
    for key,items in [(0x20002,handles),(0x2000D,jobs)]:
     op='UpdateProcThreadAttribute.HandleList' if key==0x20002 else 'UpdateProcThreadAttribute.JobList'
     if not k.UpdateProcThreadAttribute(attrs,0,key,ct.byref(items),ct.sizeof(items),None,None):
      err=ct.get_last_error()
      refuse('win32',operation=op,winerror=err)
     op=None
    si=Start();si.cb=ct.sizeof(si);si.flags=0x100;si.attrs=ct.addressof(store)
    si.input=handles[0];si.output=si.error=handles[1]
    cmd=ct.create_unicode_buffer(subprocess.list2cmdline(argv))
    # No concurrent creator. Only these temporary log/null handles can be inherited.
    for x,op in zip(handles,('Inherit.Enable.null','Inherit.Enable.log')):
     os.set_handle_inheritable(x,True)
    op=None
    live()
    phase='create'
    op='CreateProcessW'
    # Linearize permission before the blocking call. A failure while blocked
    # fences the suspended child at the separately serialized resume gate.
    with gate.lock:
     gate.check(side,work)
     eligible=gate.eligible
     admitted=clock()
    rc=k.CreateProcessW(exe,cmd,None,None,1,0x08080004,None,str(folder),ct.byref(si),ct.byref(pi))
    if not rc:
     err=ct.get_last_error()
     refuse('win32',operation=op,winerror=err)
    created=True
    observed=clock()
    if not (pi.process and pi.thread and pi.pid and pi.tid):
     refuse('evidence',operation=op,detail='incomplete_process_information')
    op=None
    phase='identity'
    for x,op in zip(handles,('Inherit.Restore.null','Inherit.Restore.log')):
     os.set_handle_inheritable(x,False)
     if os.get_handle_inheritable(x):refuse('evidence',operation=op,detail='still_inheritable')
    restored=clock()
    op=None
    member=D()
    op='IsProcessInJob'
    if not k.IsProcessInJob(pi.process,job,ct.byref(member)):
     err=ct.get_last_error()
     refuse('win32',operation=op,winerror=err)
    if member.value!=1:refuse('evidence',operation=op,member=member.value)
    op=None
    image=ct.create_unicode_buffer(32768);length=D(len(image))
    op='QueryFullProcessImageNameW'
    if not k.QueryFullProcessImageNameW(pi.process,0,image,ct.byref(length)):
     err=ct.get_last_error()
     refuse('win32',operation=op,winerror=err)
    if (length.value!=len(exe) or os.path.normcase(image.value)!=os.path.normcase(exe)
        or not os.path.samefile(image.value,exe)):
     refuse('evidence',operation=op,detail='image_mismatch',length=length.value)
    op=None
    times=[ct.c_uint64() for _ in range(4)]
    op='GetProcessTimes'
    if not k.GetProcessTimes(pi.process,*(ct.byref(t) for t in times)):
     err=ct.get_last_error()
     refuse('win32',operation=op,winerror=err)
    if not times[0].value:refuse('evidence',operation=op,detail='zero_creation_time')
    op=None
    record('created',pid=pi.pid,tid=pi.tid,creationFileTime=times[0].value,observedNs=observed,
           admittedNs=admitted,eligibleNs=eligible,restoredNs=restored)
    phase='resume'
    live()
    op='ResumeThread'
    with gate.lock:
     gate.check(side,work)
     previous=k.ResumeThread(pi.thread)
     err=ct.get_last_error() if previous==0xffffffff else None
    if previous==0xffffffff:
     refuse('win32',operation=op,winerror=err)
    if previous!=1:refuse('evidence',operation=op,previous=previous)
    op=None
    phase='principal'
    result=principal('principal',live())
    need(result is not None,'role wait or exit query')
    need(result==0,'build failure '+role)
    phase='account'
    info=account('first')
    if side=='first':
     # The original process exited zero, both handles were reset and
     # the complete first accounting/list record was flushed and read back.
     with gate.lock:
      gate.check(side,work)
      gate.eligible=clock()
      gate.ready.set()
    phase='drain'
    while True:
     live()
     need(info.total>=1 and info.terminated==0,'build job accounting')
     if not info.active:break
     time.sleep(min(live(),20)/1000)
     live();info=account()
    info=account('final')
    need(info.total>=1 and info.terminated==0 and info.active==0,'final accounting')
    need(first is None and not errors,'incomplete evidence')
    count=info.total
    phase='streams'
   live();ok=True
  except BaseException as ex:
   if first is None:fault('operation',operation=op,exception=type(ex).__name__,winerror=getattr(ex,'winerror',None))
  finally:
   settling=True
   if first is not None:record('failure',first=first)
   if not ok and job:
    phase='before-stop'
    try:account('before-stop')
    except BaseException:errors.append('pre-stop query')
    phase='stop'
    try:
     stopped=k.TerminateJobObject(job,87)
     reason=0 if stopped else ct.get_last_error()
     record('stop',ok=bool(stopped),error=reason)
     if not stopped:errors.append('job termination unresolved')
    except BaseException:errors.append('job termination error')
    phase='settle'
    end=min(cut-1_000_000_000,clock()+5_000_000_000)
    if created:
     try:
      if principal('after-stop-exit',max(0,(end-clock())//1_000_000)) is None:
       errors.append('unconfirmed exit')
     except BaseException:errors.append('exit query')
    try:
     while clock()<end and account().active:
      time.sleep(min(.02,max(0,end-clock())/1e9))
    except BaseException:errors.append('settlement query')
    try:
     if account('after-stop').active:errors.append('active after stop')
    except BaseException:errors.append('post-stop query')
   phase='close'
   if attrs is not None:
    try:k.DeleteProcThreadAttributeList(attrs)
    except BaseException:
     gate.stop(side,'attribute cleanup');errors.append('attribute cleanup')
   for name,f in [('thread',pi.thread if created else None),('process',pi.process if created else None),('job',job)]:
    if f:
     op='CloseHandle.'+name
     try:
      rc=k.CloseHandle(f)
      err=None if rc else ct.get_last_error()
      closed[name]=bool(rc)
      if not rc:
       gate.stop(side,op)
       errors.append(dict(phase='close',role=role,operation=op,kind='win32',winerror=err,observedNs=clock()))
     except BaseException as ex:
      gate.stop(side,op)
      closed[name]=False
      errors.append(dict(phase='close',role=role,operation=op,kind='exception',
                         exception=type(ex).__name__,winerror=getattr(ex,'winerror',None),observedNs=clock()))
   if ok and (closed!={'thread':True,'process':True,'job':True} or not log.closed or not null.closed or errors):
    fault('retirement')
   record('creator',first=first,body=ok,closed=closed,settlement=errors,
          logClosed=log.closed if log else None,nullClosed=null.closed if null else None)
   outcome.append((ok and first is None and not errors,first,errors,count if ok else 0))
   phase='returned'
 def owner():
  try:run()
  except BaseException:
   gate.stop(side,'owner')
   raise
 worker=threading.Thread(target=owner,daemon=True)
 worker.start()
 def finish():
  try:
   worker.join(max(0,work-clock())/1e9)
   late=worker.is_alive() or clock()>=work
   timeoutRecorded=None
   if late:
    lost.set()
    gate.stop(side,'deadline')
    try:save('timeout',phase=phase,alive=worker.is_alive());timeoutRecorded=True
    except BaseException:timeoutRecorded=False
    worker.join(max(0,cut-clock()-500_000_000)/1e9)
   joined=not worker.is_alive()
   single=joined and len(outcome)==1
   accepted,first,issues,total=outcome[0] if single else (False,None,['creator not retired'],0)
   save('join',joined=joined,outcome=single,creatorOk=accepted,late=late,phase=phase,
        timeoutRecorded=timeoutRecorded,first=first,settlement=issues)
   need(accepted,'creator or retirement')
   need(not late,'late creator')
   left(work)
   return total
  finally:lost.set()
 return finish
