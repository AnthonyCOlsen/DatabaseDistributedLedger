"""Offline replay of an independently captured supervisor transcript. No process launch or deletion."""
import hashlib, re
def require(ok):
    if not ok: raise ValueError("HOLD")
def digest(data):
    return hashlib.sha256(data).hexdigest().upper()
def shape(rebuild):
    return ("""WORKER_OWNED pid={c} atomic=1 member=1 sole=1 suspended=1
preflight owner_start owner_member_{a} owner_line owner_ALLOW_WRITER owner_modules phase_60_{setup}
writer_start writer_member_{b} writer_line
counter {lo} {hi} {freq}
open-clock {tick} {freq}
writer_line """+("""writer_diagnostic native_reconstruct owner_send_reconstruct owner_line owner_ALLOW_READY writer_send_ready writer_line writer_opened """ if rebuild else "")+"""writer_diagnostic native_ok writer_modules owner_send_opened
owner_line owner_ALLOW_SEED writer_send_seed writer_line writer_schema writer_diagnostic native_ok owner_send_schema
owner_line owner_ALLOW_INSERT writer_send_insert writer_line writer_inserted writer_diagnostic native_ok owner_send_inserted
owner_line owner_SIGNED_ACK_READY phase_90_{seed}
owner_line owner_ALLOW_FINISH phase_15_{finish}
writer_send_finish writer_line writer_finished writer_exit writer_closed
owner_send_writer_exited_clean owner_line owner_DRAINED_REQUIRE_EXTERNAL_CLEANUP owner_exit owner_closed
postverify DRAIN_DIGEST_{drained} phase_30_{drain}
HOLD_FOR_JOB_AND_ARTIFACT_AUDIT
JOB active=0 total=3 worker=0 clean=1""")
def transcript(rebuild,values):
    lines=[]
    for line in shape(rebuild).format(**values).splitlines():
        lines.extend([line] if line.startswith(("WORKER_","counter ","open-clock ","JOB ")) else line.split())
    return ("\n".join(lines)+"\n").encode("ascii")
def gate(output,stderr,drained,proof):
    require(0<len(output)<=8192 and not stderr and 0<len(drained)<=262144)
    require(type(proof["exit"]) is int and proof["exit"]==0)
    require(type(proof["elapsed_ms"]) is int and 0<proof["elapsed_ms"]<210000)
    lines=output.decode("ascii").splitlines()
    def numbers(expr):
        hits=[m for line in lines if (m:=re.fullmatch(expr,line))]
        require(len(hits)==1)
        return [int(x) for x in hits[0].groups()]
    c,=numbers(r"WORKER_OWNED pid=([0-9]+) atomic=1 member=1 sole=1 suspended=1")
    a,=numbers(r"owner_member_([0-9]+)")
    b,=numbers(r"writer_member_([0-9]+)")
    require(len({a,b,c})==3 and min(a,b,c)>0 and max(a,b,c)<2**32)
    lo,hi,freq=numbers(r"counter ([0-9]+) ([0-9]+) ([0-9]+)")
    tick,f=numbers(r"open-clock ([0-9]+) ([0-9]+)")
    require(0<lo<=tick<=hi<2**63 and 0<freq==f<2**63)
    times={}
    for phase,key in zip((60,90,15,30),("setup","seed","finish","drain")):
        ms,=numbers("phase_"+str(phase)+"_([0-9]+)")
        require(ms<phase*1000)
        times[key]=ms
    # Python integers are unbounded. Allow one millisecond of timestamp quantization.
    require((hi-lo)*1000 <= (times["seed"]+1)*freq)
    require(sum(times.values())<=proof["elapsed_ms"])
    require(output.replace(b"\r\n",b"\n")==transcript("native_reconstruct" in lines,dict(
        c=c,a=a,b=b,lo=lo,hi=hi,tick=tick,freq=freq,drained=digest(drained),**times)))
    return digest(output)
# This digest remains blank until independent review of destination-specific
# proof of actual removal, preserved baseline, release and containment.
CLEANUP_APPROVAL=""
def finalize(output,stderr,drained,proof,cleanup,binding=b''):
    import json
    trace=gate(output,stderr,drained,proof)
    require(digest(cleanup)==CLEANUP_APPROVAL)
    report=strict(cleanup)
    require(report["trace"]==trace and report["drain"]==digest(drained) and report["outer"]==proof)
    require(report["release"]==strict(drained)["release"])
    for k in ("qualification","ownerAuthorization","before","after","CLOSED","handles","job","modules"):
        require(re.fullmatch("[A-F0-9]{64}",report[k]))
    require(report["removed"]==["registry","north","service","checkpoints","spool","reservation"])
    require(report["unresolved"]==[] and report["sharedPreserved"] is True)
    require(digest(binding)==report["binding"] and 0<len(binding)<=262144)
    verify_absence(report,strict(drained),strict(binding))
    return "OWNER_ONLY_PASS"


def strict(raw):
    import json
    def distinct(pairs):
        require(len(pairs)==len(dict(pairs)))
        return dict(pairs)
    return json.loads(raw,object_pairs_hook=distinct)

def bound(report,drain,binding,profile,local,profile_path,machine):
    from pathlib import PureWindowsPath as P
    require(report["machine"]==binding["machine"]==machine)
    require(binding["release"]==report["release"]==drain["release"])
    require(binding["local"]==local and binding["profilePath"]==profile_path)
    require(binding["profile"]==drain["profile"]==digest(profile))
    require(type(binding["existingClient"]) is bool and drain["clientParentsBefore"]==
            ("existing" if binding["existingClient"] else "absent"))
    document=strict(profile)
    require(type(document["version"]) is int and document["version"]==1)
    root=document["root"]
    require(root==binding["root"]==report["runRoot"])
    for path in (root,local,profile_path):
        p=P(path)
        require(str(p)==path and re.fullmatch("[A-Za-z]:",p.drive) and p.is_absolute()
                and len(p.parts)>1 and ".." not in p.parts)
    app=P(local)/"UDDL"
    paths=[root,*(str(P(root)/name) for name in ("registry","database","service","checkpoints")),
           local,str(app),str(app/"ClientRequests")]
    keys=binding["identities"]
    require(len(keys)==8 and set(keys)==set(paths) and len(set(keys.values()))==8)
    for key in keys.values():require(re.fullmatch("[A-F0-9]{40}",key))
    return keys

def verified(expected,observed):
    require(expected==observed)

def verify_absence(report,drain,binding):
    import os,stat,ctypes as c
    from ctypes import wintypes as w
    from pathlib import Path
    from contextlib import ExitStack
    require(os.name=="nt")
    k=c.WinDLL("kernel32",use_last_error=True)
    def folder(number):
        s=c.create_unicode_buffer(260)
        require(c.windll.shell32.SHGetFolderPathW(None,number,None,0,s)==0)
        return s.value
    local=folder(28)
    profile=Path(folder(35))/"UDDL"/"disposable-host.json"
    machine=c.create_unicode_buffer(256)
    require(k.GetComputerNameW(machine,c.byref(w.DWORD(256))))
    release=drain["release"]
    target=drain["target"]
    require(re.fullmatch("[0-9a-f]{32}",release) and re.fullmatch("[0-9a-f]{64}",target))
    def regular(p,folder):
        for q in [*reversed(p.parents),p]:
            s=q.lstat()
            require(not (s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT))
            require((stat.S_ISDIR if q!=p or folder else stat.S_ISREG)(s.st_mode))
    regular(profile,False)
    require(0<profile.stat().st_size<=4096)
    keys=bound(report,drain,binding,profile.read_bytes(),local,str(profile),machine.value)
    root=Path(binding["root"])
    app=Path(local)/"UDDL"
    k.CreateFileW.restype=w.HANDLE
    k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
    def close(h):require(k.CloseHandle(h))
    with ExitStack() as hold:
        def observe(path):
            regular(Path(path),True)
            h=w.HANDLE(k.CreateFileW(path,0,3,None,3,0x02200000,None))
            require(h.value not in (None,c.c_void_p(-1).value))
            hold.callback(close,h)
            info=(w.DWORD*13)()
            require(k.GetFileInformationByHandle(h,c.byref(info)) and (info[0]&0x410)==0x10)
            buf=c.create_unicode_buffer(32768)
            require(0<k.GetFinalPathNameByHandleW(h,buf,32768,0)<32768 and buf.value=="\\\\?\\"+path)
            return "".join("%08X"%info[i] for i in (7,11,12,2,1))
        verified(keys,{p:observe(p) for p in keys})
        for leaf in [root/x/release for x in ("registry","database","service","checkpoints")]+[
                     app/"ClientRequests"/target,app/("client-setup-"+target+".v1")]:
            require(str(leaf.parent) in keys)
            try: leaf.lstat()
            except FileNotFoundError: continue
            raise ValueError("retained or replaced artifact")
        verified(keys,{p:observe(p) for p in keys})
        regular(profile,False)
        require(profile.stat().st_size<=4096 and digest(profile.read_bytes())==binding["profile"])

