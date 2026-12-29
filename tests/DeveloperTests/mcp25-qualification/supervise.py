"""Disabled hosted build adapter. No product or fixture payload execution."""
import ctypes, hashlib, json, os, re, runpy, stat, sys, time
from pathlib import Path

Q = Path(__file__).absolute().parent
TEMP = Path(os.environ['RUNNER_TEMP'])
WORK = TEMP / 'mcp25-build'
DRAFT = Q / 'materials'     # Hash-bound test source only.
ROOTS = dict(SDK=Path(r'C:\Program Files\dotnet'),
             VS=Path(r'C:\Program Files\Microsoft Visual Studio\18\Enterprise'),
             KIT=Path(r'C:\Program Files (x86)\Windows Kits\10'))
SENDER = 'AD25E2C28096A9BDB5B648C96ED17271467B0A50A93D5A959CCA68526CFEDE44'
WITNESS = 'FCF6A381E010AB402591DD1F6FAE4078CE3005E32BC51D087BA411952E38FFF3'
NATIVE = '5F66F1424D394B773BFCFB8CB3BC59332EFFC9479B0CFFD302430A35D4F10273'
WATCH = 'CB425AC23F7F7D0C6BD60AA0751967AF5E4B52F14302DB5BDA391637F4763503'
SIDES = ('A','B')
STEP = 'ADMISSION'
FIRST = None
JOINS = 'JNA'
ROLE,OP = 'main','verify'
ALLOWED = re.compile(r'(?:ADMISSION|TOOLS|FEED|SOURCE|BUILD|RECEIVER|RETIRE|LAYOUT|WATCH|starting|create|identity|resume|principal|account|drain|streams|before-stop|stop|settle|close|returned)\|(?:main|both-products|[AB]-(?:B|[CD]\.(?:wrapper|observer|owner|supervisor)|sender|receiver|fixtures|products)|pair-(?:sender|receiver))\|(?:verify|admit|prepare|start|ready|retirement|accounting|membership|record|operation|win32|evidence|wait|exit-query|nonzero-exit|owner|deadline|attribute-cleanup|CloseHandle\.(?:process|thread|job))')

SENDER_FAILURE = re.compile(r'(?:BUILD|RETIRE)\|(?:[AB]-sender\|(?:files|lock|image|log|command|arguments|analyzer|output)|pair-sender\|compare)')

def require(ok):
    if not ok:
        raise ValueError('incomplete')

def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj

def parse(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)

def plain(path):
    require(path.is_absolute() and '..' not in path.parts)
    for p in (path, *path.parents):
        require(not p.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    s = path.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size > 0)

def digest(path, algorithm='sha256'):
    plain(path)
    with path.open('rb') as f:
        return hashlib.file_digest(f,algorithm).hexdigest().upper()

def checked(path, pin):
    require(digest(path)==pin)
    return path

def put(path, src, pin, algorithm='sha256'):
    require(digest(src,algorithm)==pin)
    path.parent.mkdir(parents=True, exist_ok=True)
    with src.open('rb') as f, path.open('xb') as g:
        while block := f.read(1024*1024):
            require(g.write(block)==len(block))
    require(digest(path,algorithm)==pin)

def source(pin):
    require(re.fullmatch('[0-9A-F]{64}',pin))
    return checked(DRAFT/'text'/catalog['files'][pin],pin)

def product(side):
    base = TEMP/'mcp25-static'/('build'+side)
    stages = {'PACKAGE':(base/'bundle','app/'), 'PROOF':(base/'inputs/proof/stage','stage/'),
              'NORTH':(base/'inputs/north/stage','stage/'), 'WRAPPER':(base/'wrapper','')}
    found = {}
    for item in pins['Candidate']:
        label = item['Label']
        root,prefix = stages[label.split()[0]]
        name = proposal['fileNames'][label]
        require(name.startswith(prefix) and label not in found)
        found[label] = checked(root/name[len(prefix):],item['Hash'])
    require(len(found)==81)
    return found

def absent(path, directory=False):
    # Never interpret a bad file, inaccessible parent or broken link as a miss.
    for entry in (*reversed(path.parents),path):
        try:
            attrs=entry.lstat().st_file_attributes
        except FileNotFoundError as exc:
            require(exc.winerror in (2,3))
            return True
        require(not attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        require(bool(attrs & stat.FILE_ATTRIBUTE_DIRECTORY)==(entry!=path or directory))
    return False

def local_feed():
    # A pre-existing reviewed feed must already be complete. Only a new feed
    # gets a missing list after both cache paths have been examined.
    if not absent(feed, directory=True):
        require(feed.is_dir() and {p.name for p in feed.iterdir()}==set(recipe['feedSHA512']))
        return ()
    cache=Path(os.environ.get('NUGET_PACKAGES') or Path.home()/'.nuget/packages')
    require(cache.is_absolute() and re.fullmatch('[A-Za-z]:',cache.drive) and '..' not in cache.parts)
    drive=ctypes.WinDLL('kernel32').GetDriveTypeW
    drive.argtypes=[ctypes.c_wchar_p]
    drive.restype=ctypes.c_uint
    require(drive(cache.anchor)==3)
    feed.mkdir()
    missing=[]
    for name,h in recipe['feedSHA512'].items():
        archive=cache/name.removesuffix('.10.0.16.nupkg')/'10.0.16'/name
        if absent(archive):
            missing.append(name)
        else:
            put(feed/name,archive,h,'sha512')
    return tuple(sorted(missing))

def portable_b():
    # The plan/* records and dormant input templates describe the previous
    # build, not compiler inputs. No private driver belongs on the runner.
    return {n:h for n,h in inv['B14'].items()
            if not n.startswith('plan/') and n not in ('managed.ps1.in','native.cmd.in')}

def fixed_inputs(missing=()):
    global STEP
    STEP = 'TOOLS'
    require(len(inv['tools'])==19 and len(pins['Package'])==22 and len(pins['Scripts'])==9)
    for name,h in inv['tools'].items():
        kind,leaf = name.split('/',1)
        checked(ROOTS[kind]/leaf,h)
    for item in pins['Package']:
        checked(shell.parent/item['Name'],item['Hash'])
    STEP = 'FEED'
    # Never copy a local developer cache. Only pre-existing runner packages or
    # separately reviewed official package materialization may satisfy this.
    require(len(recipe['feedSHA512'])==2 and recipe['lockSha256']==inv['supervisorLock'])
    require({p.name for p in feed.iterdir()}==set(recipe['feedSHA512'])-set(missing))
    for name,h in recipe['feedSHA512'].items():
        require(name.endswith('.10.0.16.nupkg'))
        if name not in missing:
            require(digest(feed/name,'sha512')==h)
    STEP = 'SOURCE'
    require(inv['receiverSources'] is not None and proposal['receiverSet']==os.environ['MCP25_RECEIVER_SET'])
    require(len(inv['B14'])==55 and sum(map(len,inv['PG14'].values()))==81)
    require(len(inv['senderInputs'])==9 and recipe['exe']==SENDER)
    for item in pins['Scripts']:
        source(item['Hash'])
    for h in (*inv['receiverSources'].values(),*inv['senderInputs'].values(),inv['supervisorLock'],NATIVE):
        source(h)
    for n,h in portable_b().items():
        if n not in ('out/native/sqlite3.c','out/native/sqlite3.h') and not n.startswith('src/'):
            source(h)
    for files in inv['PG14'].values():
        for n,h in files.items():
            if not n.startswith('stage/app/'):
                source(h)

def prepare(r,side,role):
    r.mkdir(parents=True)
    if role=='products':
        h=inv['senderInputs']['src/global.json']
        put(r/'global.json',source(h),h)
        return
    for leaf in ('temp','packages','home','http','feed'):
        (r/leaf).mkdir()
    if role=='B':
        for n,h in portable_b().items():
            if n.startswith('src/'):
                src=TEMP/('mcp25-source-'+side)/n[4:]
            elif n in ('out/native/sqlite3.c','out/native/sqlite3.h'):
                src=TEMP/'mcp25-static'/('build'+side)/'ordinary'/Path(n).name
            else:
                src=source(h)
            put(r/n,src,h)
    elif role in inv['PG14']:
        refs=product(side)
        for n,h in inv['PG14'][role].items():
            if n.startswith('stage/app/'):
                label,=[k for k,v in proposal['fileNames'].items() if k.startswith('NORTH ') and v==n]
                src=refs[label]
            else:
                src=source(h)
            put(r/'src'/n,src,h)
        if role.endswith(('.wrapper','.observer')):
            put(r/'native.cmd',source(NATIVE),NATIVE)
    elif role=='sender':
        for n,h in inv['senderInputs'].items():
            if n.startswith('sender/') or n in ('src/Locks02.cs','src/global.json','src/NuGet.Config'):
                put(r/(Path(n).name if n.endswith(('global.json','NuGet.Config')) else n),source(h),h)
        h=inv['supervisorLock']
        put(r/'sender/packages.lock.json',source(h),h)
        for name,h in recipe['feedSHA512'].items():
            put(r/'feed'/name,feed/name,h,'sha512')
        for name in ('app','local','plugins'):
            (r/name).mkdir()
    elif role=='receiver':
        require(len(inv['receiverSources'])==46)
        for n,h in inv['receiverSources'].items():
            put(r/n,source(h),h)
        h=sma_pin()
        put(r/'ref/System.Management.Automation.dll',shell.parent/'System.Management.Automation.dll',h)
        # Only reached after two original sender exports and their digest checks.
        anchor=bytes.fromhex(SENDER)
        with (r/'src/ApprovedController05.sha256.bin').open('xb') as stream:
            require(stream.write(anchor)==32)
        receiver_inputs(r)
    else:
        raise ValueError('unapproved role')

def sma_pin():
    item,=[x for x in pins['Package'] if x['Name']=='System.Management.Automation.dll']
    return item['Hash']

def receiver_inputs(r):
    resource='src/ApprovedController05.sha256.bin'
    require({p.relative_to(r).as_posix() for p in (r/'src').rglob('*') if not p.is_dir()}
            ==set(inv['receiverSources'])|{resource})
    for name,h in inv['receiverSources'].items():
        checked(r/name,h)
    require(checked(r/resource,rx['resource']).read_bytes()==bytes.fromhex(SENDER))
    checked(r/'ref/System.Management.Automation.dll',sma_pin())
    require(len(list((r/'ref').iterdir()))==1)
    require(all(not any((r/n).iterdir()) for n in ('feed','packages')))

def receiver(side):
    r=WORK/side/'receiver'
    receiver_inputs(r)
    raw=r/'out/bin/Coordinator/release'
    result=[dict(Name=x['Name'],Hash=digest(raw/x['Name'])) for x in rx['images']]
    require([x['Name'] for x in result]==proposal['receiverFiles'] and result==rx['images'])
    require(hashlib.sha256(json.dumps(result,separators=(',',':')).encode('ascii')).hexdigest().upper()
            ==rx['coordinatorSet']==proposal['receiverSet'])
    require({p.name for p in raw.iterdir()}<=set(proposal['receiverFiles'])|{'Coordinator.pdb'})
    rc=parse(raw/'Coordinator.runtimeconfig.json')['runtimeOptions']
    deps=parse(raw/'Coordinator.deps.json')
    target='.NETCoreApp,Version=v10.0'
    require(rc['tfm']=='net10.0' and rc['framework']['name']=='Microsoft.NETCore.App')
    require(deps['runtimeTarget']['name']==target and
            'Coordinator.dll' in deps['targets'][target]['Coordinator/1.0.0']['runtime'])
    return result

def fixtures(side):
    table={}
    for item in pins['Exports']:
        label,h=item['Label'],item['Hash']
        role,leaf=label.split('/')
        root=WORK/side/('B' if role in ('observer','B.wrapper','B.proof','B.probe') else role)/'out'
        if role=='B.proof':
            folder=root/'proof/bin/Proof/release'
        elif role.endswith('.owner'):
            folder=root/'bin/North/release'
        elif role.endswith('.supervisor'):
            folder=root/'bin/Supervisor/release'
        else:
            folder=root/'native'
        table[label]=checked(folder/leaf,h)
    require(len(table)==22)
    # Managed JSON companions have their own pins and can be identical.
    originals=set(row['Hash'] for row in pins['Candidate'])
    require([x['Label'] for x in pins['Exports'] if x['Label'].endswith(('.exe','.dll')) and x['Hash'] in originals]==['B.probe/probe.exe'])
    require(digest(table['B.probe/probe.exe'])==digest(product(side)['PROOF 24']))
    return table

def compiler_command(log, csc):
    # MSBuild logs the tool path separately from its arguments. Do not split
    # an unquoted Program Files path, or mistake PathToTool for a command.
    prefix = re.compile(r'^(?:' + re.escape(csc) + r'|"' + re.escape(csc) + r'")[ \t]+')
    candidates = []
    for raw in re.split(r'\r\n|\n', log):
        line = raw.strip(' \t')
        # An isolated tool path could be a second command cut before its
        # arguments. PathToTool and CompilerServer messages include context.
        require(line not in (csc, '"'+csc+'"'))
        match = prefix.match(line)
        if match:
            candidates.append(line[match.end():])
        else:
            # A second, conflicting command cannot hide behind another path,
            # executable, task prefix, or malformed quoting.
            require(not re.search(r'(?i)(?:^|[ \t"])[/-](?:noconfig\b|out:|analyzer:)|'
                                  r'csc\.(?:exe|dll)"?[ \t]+', line))
    require(len(candidates) == 1)
    return candidates[0]

def compiler_arguments(tail, r):
    global OP
    require(not any(ord(c) < 32 and c != '\t' for c in tail))
    tokens = re.findall(r'(?:[^\s"]|"[^"]*")+', tail)
    require(' '.join(tokens) == re.sub(r'[ \t]+', ' ', tail))
    args = [s.replace('"', '') for s in tokens]
    flags = [s.lower() for s in args]
    require(args[:1] == ['/noconfig'] and
            sum(f in ('/noconfig','-noconfig') for f in flags) == 1)
    require(all(f and f != '--' and not f.startswith(('@','/skipanalyzers','-skipanalyzers'))
                and not f.endswith(('csc.exe','csc.dll')) for f in flags))
    OP = 'analyzer'
    analyzer = r/'packages/microsoft.net.illink.tasks/10.0.16/analyzers/dotnet/cs/ILLink.RoslynAnalyzer.dll'
    require(args.count('/analyzer:' + str(analyzer)) == 1)
    require(sum(f.count('illink.roslynanalyzer.dll') for f in flags
                if f.startswith(('/analyzer:', '-analyzer:', '/a:', '-a:'))) == 1)
    OP = 'output'
    require(args.count('/out:' + str(r/'out/obj/DirectSupervisor06/release_win-x64/DirectSupervisor06.dll')) == 1)
    require(sum(f.startswith(('/out:', '-out:')) for f in flags) == 1)
    # Explicit Compile items in DirectSupervisor06.csproj. Both measured
    # publish logs place these source operands after the ILLink analyzer.
    OP = 'arguments'
    start = args.index('/analyzer:' + str(analyzer))
    for source in ('../src/Locks02.cs', 'Admission06.cs', 'Original06.cs',
                   'Serve06.cs', 'North06.cs', 'HostedAuthority06.cs'):
        require(args.count(source) == 1 and args.index(source) > start)

def sender(side):
    global ROLE, OP
    ROLE, OP = side+'-sender', 'files'
    r=WORK/side/'sender'
    name='DirectSupervisor06.exe'
    require({p.name for p in (r/'published').iterdir()} <= {name,'DirectSupervisor06.pdb'})
    OP = 'lock'
    checked(r/'sender/packages.lock.json',inv['supervisorLock'])
    OP = 'image'
    checked(r/'published'/name,SENDER)
    OP = 'log'
    log=(r/'build.log').read_text('utf-8-sig')
    OP = 'command'
    tail = compiler_command(log, str(ROOTS['SDK']/'sdk/10.0.405/Roslyn/bincore/csc.exe'))
    OP = 'arguments'
    compiler_arguments(tail, r)
    OP = 'files'
    return {p.name:digest(p) for p in (r/'published').iterdir()}

def verify_senders():
    global ROLE, OP
    a, b = sender('A'), sender('B')
    ROLE, OP = 'pair-sender', 'compare'
    require(a == b)
    OP = 'verify'

def build(cut,missing):
    global STEP,FIRST,JOINS,ROLE,OP
    watcher=runpy.run_path(str(checked(Q/'build_watch.py',WATCH)))
    gate=watcher['Admission'](cut)
    finishes=[]
    pending=unwinding=False
    def start(side,role):
        global STEP,ROLE,OP
        nonlocal pending
        STEP='RECEIVER' if role=='receiver' else 'BUILD'
        ROLE,OP=side+'-'+role,'admit'
        folder=WORK/side/role
        with gate.lock:
            gate.check(role,gate.work)
        OP='prepare'
        prepare(folder,side,role)
        argv=[str(shell),'-NoProfile','-NonInteractive','-File',str(Q/'BuildRole.ps1'),str(folder),role]
        if role=='products' and missing:
            argv.extend(['-Missing','+'.join(missing)])
        OP='admit'
        with gate.lock:
            gate.check(role,gate.work)
            gate.ready.clear()
            before=gate.eligible
        OP='start'
        pending=True
        finishes.append((ROLE,watcher['_bounded'](argv,folder,side+'-'+role,cut,gate)))
        pending=False
        OP='ready'
        require(gate.ready.wait(watcher['left'](gate.work)/1000))
        with gate.lock:
            gate.check(role,gate.work)
            require(gate.eligible>before)
    try:
        start('both','products')
        ROLE,OP='main','verify'
        fixed_inputs()  # Both verified archives mandatory from here through retirement.
        STEP='BUILD'
        for side in SIDES:
            ROLE=side+'-products'
            product(side)
        # Front-load native work. Exit zero and the first accounting observation
        # admit the next principal. Each previous OS job continues draining.
        for role in ('B','C.wrapper','D.wrapper','C.observer','D.observer',
                     'C.owner','D.owner','C.supervisor','D.supervisor','sender'):
            for side in SIDES:
                start(side,role)
        for side in SIDES:
            ROLE,OP=side+'-fixtures','verify'
            fixtures(side)
        verify_senders()
        STEP='RECEIVER'
        for side in SIDES:
            start(side,'receiver')
    except BaseException:
        unwinding=True
        FIRST=(STEP,ROLE,OP)
        gate.stop('main',STEP,FIRST)
        raise
    finally:
        bad=False
        for label,finish in finishes:
            try:
                require(finish()>=1)
            except BaseException:
                gate.stop('join','retirement',('RETIRE',label,'retirement'))
                bad=True
        JOINS='JHOLD' if bad or pending else ('JOK' if finishes else 'JNA')
        first=gate.diagnostic.get('first')
        if first is not None:FIRST=first[3]
        if bad and not unwinding:
            raise RuntimeError('unresolved retirement')
    STEP='RETIRE'
    ROLE,OP='main','verify'
    require(len(finishes)==23 and not gate.rejected.is_set() and gate.failure is None and not gate.diagnostic)
    watcher['left'](gate.work)
    fixed_inputs()
    STEP='RETIRE'
    for side in SIDES:
        ROLE=side+'-products'
        product(side)
        ROLE=side+'-fixtures'
        fixtures(side)
    verify_senders()
    ROLE='pair-receiver'
    require(receiver('A')==receiver('B'))
    ROLE='main'
    watcher['left'](gate.work)
    STEP='LAYOUT'
    # Only a source path projection exists. Grants and reviewed layout remain unbound.
    # No behavioral entry may consume the earlier binding-proposal.json.
    # Source proposal C01. Keep the unconditional layout stop above until final review.
    release=os.environ['MCP25_RELEASE_PIN']
    layout_hash=os.environ['MCP25_LAYOUT_SHA256']
    spec=checked(Q/'reviewed.json',layout_hash)
    data=parse(spec)
    ids=[data['Release']]+[s['Release'] for s in data['Stages']]
    require(len(set(ids))==len(ids)==4 and ids[0]==release and
            all(re.fullmatch('[0-9a-f]{32}',i) and int(i,16) for i in ids))
    require(data['SupervisorDigest']==SENDER and data['CoordinatorSet']==rx['coordinatorSet']
            and data['Inputs']==WITNESS and data['Job']=='qualification')
    # The aggregate and all source files were compared on both sides after retirement.
    # Read only this VM's A products. Never fall back to the other root on failure.
    products=product('A')
    files={**products,**fixtures('A')}
    files.update({'coordinator/'+x['Name']:WORK/'A'/'receiver/out/bin/Coordinator/release'/x['Name']
                  for x in rx['images']})
    files.update({'powerShell/'+x['Name']:shell.parent/x['Name'] for x in pins['Package']})
    files.update({x['Label']:source(x['Hash']) for x in pins['Scripts']})
    for name in ('PG14/D.owner/TypedRead.cs','PG14/D.owner/North.cs','PG14/D.supervisor/Supervisor.cs'):
        files[name]=source(catalog['bindings'][name])
    files.update({'fixtureInventory':Q/'fixture-inventory.txt','north32':Q/'north.sha256',
                  'C/north32':Q/'north.sha256','C/approval':Q/'owner-only.approved',
                  'D/approval':Q/'typed-only.approved','candidateInventory':
                  TEMP/'mcp25-source-A/tests/DeveloperTests/mcp-hosted/build/candidate.sha256'})
    for label,p in products.items():
        group,ordinal=label.split()
        if group=='PROOF' and int(ordinal) not in (13,14,15,21,24):
            files['B/'+label]=p
        if group=='NORTH' and int(ordinal) not in (20,21,22):
            for stage in 'CD':
                files[stage+'/'+label]=p
    table=unique([(a['Name'],a) for a in data['Assets']])
    require(set(table)==set(files) and len(table)==227)
    depot=TEMP/('mcp25-'+release)
    items=[(a['Relative'],files[a['Name']],a['Hash']) for a in data['Assets']]
    items+=[('DirectSupervisor06.exe',WORK/'A'/'sender/published/DirectSupervisor06.exe',SENDER),
            ('reviewed.json',spec,layout_hash)]
    # Only fixed leaf names in the independently reviewed layout. No link or rename reuse.
    def physical(p,folder):
        for part in (p,*p.parents):
            require(not part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        f=p.stat()
        require(f.st_ino and (stat.S_ISDIR(f.st_mode) if folder else
                              stat.S_ISREG(f.st_mode) and f.st_nlink==1))
        return f.st_dev,f.st_ino
    roots={TEMP:physical(TEMP,True)}
    outputs={}
    def fresh(path):
        path.mkdir()
        roots[path]=physical(path,True)
    watcher['left'](gate.work)
    fresh(depot)
    for rel,src,h in items:
        watcher['left'](gate.work)
        parts=rel.split('\\')
        require(all(re.fullmatch('[a-zA-Z0-9_.-]+',p) and not p.endswith('.') for p in parts))
        d=depot
        for sub in parts[:-1]:
            d=d/sub
            if d not in roots:
                fresh(d)
            require(physical(d,True)==roots[d])
        dst=d/parts[-1]
        require(dst not in outputs and re.fullmatch('[A-F0-9]{64}',h))
        put(dst,src,h)
        outputs[dst]=(physical(dst,False),h)
    require(len(set(k for k,h in outputs.values()))==len(items))
    for path,(key,h) in outputs.items():
        watcher['left'](gate.work)
        require(physical(checked(path,h),False)==key)
    require(all(physical(d,True)==key for d,key in roots.items()))
    # Run.ps1 and the original sender must independently reopen, pin and hold this depot.
    watcher['left'](gate.work)
    print('PREPARED',flush=True)

def main():
    global pins,inv,proposal,recipe,shell,feed,STEP,catalog,rx
    require(os.name=='nt' and sys.version_info>=(3,11) and sys.maxsize==2**63-1)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    require(os.environ.get('MCP25_BUILD')=='BOUND' and os.environ['MCP25_RECEIVER_SET']!='UNBOUND')
    require(os.environ['MCP25_RELEASE']==os.environ['MCP25_RELEASE_PIN'])
    require(re.fullmatch('[A-F0-9]{64}',os.environ['MCP25_LAYOUT_SHA256']))
    require(Q==TEMP/'mcp25-review/tests/DeveloperTests/mcp25-qualification')
    require(re.fullmatch(r'[A-Za-z]:\\[A-Za-z0-9_\\.-]+',str(TEMP)))
    tick=ctypes.WinDLL('kernel32').GetTickCount64
    tick.argtypes=[]
    tick.restype=ctypes.c_ulonglong
    ns=time.monotonic_ns()
    elapsed=tick()-int(os.environ['MCP25_ARMED_MS'])
    require(0<=elapsed<1492000)
    cut=ns+(1500000-elapsed)*1000000
    shell=Path(os.environ['MCP_PWSH'])
    require(shell.name.lower()=='pwsh.exe')
    feed=TEMP/'mcp25-reviewed-feed'
    pins=parse(checked(Q/'inputs.json',WITNESS))
    proposal=parse(Q/'binding-proposal.json')
    inv=parse(Q/'source-inventory.json')
    recipe=parse(checked(Q/'sender-recipe.json','EB5B1685E6037FC70D911361050A8F3F6E02181B5AFA17C53D9C12693E4CC2BA'))
    catalog=parse(checked(DRAFT/'catalog.json','BCF17D1DE167CAAC0B5BF7A5B934C2700CA87342FC29E5BFA96323CD82C231E7'))
    require(len(catalog['files'])==135 and len(catalog['bindings'])==169)
    require(set(catalog['files'])==set(catalog['bindings'].values()))
    for key,name in catalog['files'].items():
        require(catalog['bindings'][name]==key)
        source(key)
    rx=parse(checked(Q/'receiver-recipe.json','6CE081659795D59BB48BE34E91E5FF7D7DB464B79F395787955D544E6E252E44'))
    WORK.mkdir()
    STEP = 'FEED'
    missing=local_feed()
    fixed_inputs(missing)
    build(cut,missing)

def failure_line():
    reason='|'.join(FIRST or (STEP,ROLE,OP))
    if not (ALLOWED.fullmatch(reason) or SENDER_FAILURE.fullmatch(reason)):
        reason='WATCH|main|operation'
    return 'HOLD|'+reason+'|'+JOINS

if __name__=='__main__':
    try:
        main()
    except BaseException:
        print(failure_line(),flush=True)
        sys.exit(1)
