"""Offline Windows regression checks for sender verification. No build or child process."""
import hashlib
import importlib.util
import os
from pathlib import Path
import runpy
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent

def load(path):
    spec = importlib.util.spec_from_file_location('offline_supervise', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def check(ok):
    if not ok:
        raise AssertionError('sender regression')

sources = '../src/Locks02.cs Admission06.cs Original06.cs Serve06.cs North06.cs HostedAuthority06.cs'

def command(s, side):
    r = s.WORK/side/'sender'
    compiler = str(s.ROOTS['SDK']/'sdk/10.0.405/Roslyn/bincore/csc.exe')
    analyzer = '/analyzer:"' + str(r/'packages/microsoft.net.illink.tasks/10.0.16/analyzers/dotnet/cs/ILLink.RoslynAnalyzer.dll') + '"'
    output = '/out:"' + str(r/'out/obj/DirectSupervisor06/release_win-x64/DirectSupervisor06.dll') + '"'
    return compiler, '/noconfig /analyzer:"C:\\Program Files\\SDK\\Other.dll" '+analyzer+' '+output+' '+sources

def exercise(s, watcher):
    # Run the real build verification and join paths. Replace every process
    # creator and unrelated stage. Stop at the receiver verification boundary.
    class Done(Exception):
        pass

    a = s.WORK/'A/sender'
    b = s.WORK/'B/sender'
    for root in (a,b):
        (root/'published').mkdir(parents=True)
        (root/'sender').mkdir()
        (root/'published/DirectSupervisor06.exe').write_bytes(b'fixture')
        (root/'published/DirectSupervisor06.pdb').write_bytes(b'symbols')
        (root/'sender/packages.lock.json').write_bytes(b'lock')
    s.SENDER = hashlib.sha256(b'fixture').hexdigest().upper()
    s.inv = {'supervisorLock': hashlib.sha256(b'lock').hexdigest().upper()}
    s.prepare = s.fixed_inputs = s.fixtures = s.product = lambda *args: None
    s.shell = 'unused'
    s.Q = watcher.parent
    def stop(side):
        check(side == 'A' and s.STEP == 'RETIRE')
        raise Done
    s.receiver = stop
    watch = runpy.run_path(str(s.checked(watcher, s.WATCH)))
    s.runpy = SimpleNamespace(run_path=lambda _: watch)
    c, tail = command(s, 'A')
    d, other = command(s, 'B')
    raw, quoted = c+' '+tail, '"'+c+'" '+tail
    log = a/'build.log'
    (b/'build.log').write_text(d+' '+other, encoding='utf-8')
    counts = [0,0]
    def trial(line, expected=None, *, late=False, failed_join=False):
        s.FIRST = None
        s.JOINS = 'JNA'
        starts, joins = [], []
        log.write_bytes(line if isinstance(line, bytes) else line.encode())
        def fake(argv, folder, role, cut, gate):
            starts.append(role)
            gate.eligible += 1
            gate.ready.set()
            def finish():
                joins.append(role)
                if late and role == 'B-receiver':
                    log.write_bytes(b'no command')
                return 0 if failed_join and role == 'A-sender' else 1
            return finish
        watch['_bounded'] = fake
        try:
            s.build(time.monotonic_ns()+30_000_000_000, ())
        except Done:
            check(expected is None and s.FIRST is None)
            counts[0] += 1
        except (ValueError, OSError):
            check(expected is not None)
            phase = 'RETIRE' if late else 'BUILD'
            join = 'JHOLD' if failed_join else 'JOK'
            receipt = s.failure_line()
            check(receipt == 'HOLD|'+phase+'|'+expected+'|'+join and len(receipt)+2 <= 64)
            counts[1] += 1
        else:
            raise AssertionError('unexpected continuation')
        check(joins == starts and len(starts) == (23 if late or expected is None else 21))
        check(('A-receiver' in starts) == (late or expected is None))

    for ok in (raw, quoted, c+'\t'+tail, '\ufeff  '+raw+'\r\n',
               'Compilation request X, PathToTool='+c+'\n'+quoted+'\nCompilerServer: tool'):
        trial(ok)
    for path in (c, '"'+c+'"'):
        trial('  '+path+'\t\n'+quoted, 'A-sender|command')
        trial(raw+'\r\n\t'+path+' ', 'A-sender|command')
    trial(raw+'\nCompilation request X, PathToTool='+c+
          "\nCompilerServer: tool - using command line tool by design '"+c+"' - X")
    last = 'HostedAuthority06.cs'
    trial(quoted.replace(last, '"'+last+'"'))
    trial(raw[:raw.index(' /out:')], 'A-sender|output')
    trial(raw.split(' ../src/Locks02.cs')[0], 'A-sender|arguments')
    for source in sources.split():
        trial(raw.replace(' '+source, ''), 'A-sender|arguments')
        trial(raw+' '+source, 'A-sender|arguments')
    for decoy in ('Other.cs', 'path/'+last, '/reference:'+last, last+'.tmp', 'X'+last):
        trial(raw.replace(last, decoy), 'A-sender|arguments')
    trial(raw.replace(' '+last, '').replace('/noconfig', '/noconfig '+last), 'A-sender|arguments')
    trial(raw.replace(' '+last, '')+'\n'+last, 'A-sender|arguments')
    for wrong in (c[:-1], c+'x', c.lower(), 'wrong.exe', '"'+c, c+'"', '"'+c+'x"', 'dotnet exec csc.dll'):
        trial(wrong+' '+tail, 'A-sender|command')
        trial(raw+'\n'+wrong+' '+tail, 'A-sender|command')
    for wrong in ('', c+tail, '"'+c+'"'+tail, raw+'\n'+raw, quoted+'\n'+raw,
                  raw+'\nC:\\Other\\csc.exe @args', raw+'\n1>'+quoted):
        trial(wrong, 'A-sender|command')
    for extra in (' /noconfig',' -NOCONFIG',' @args',' "@args"',' --',' /skipanalyzers',
                  ' -skipAnalyzers+',' /ski"panalyzers"', ' "', ' '+chr(0)):
        trial(raw+extra, 'A-sender|arguments')
    trial(raw.replace('/noconfig','/unsafe'), 'A-sender|arguments')
    for extra in (' /a:ILLink.RoslynAnalyzer.dll',' -Analyzer:OTHER\\illink.roslynanalyzer.DLL',
                  ' /analyzer:a.dll,ILLink.RoslynAnalyzer.dll'):
        trial(raw+extra, 'A-sender|analyzer')
    trial(raw.replace('ILLink.RoslynAnalyzer','Other'), 'A-sender|analyzer')
    trial(raw+' '+tail[tail.rindex('/analyzer:'):tail.index(' /out:')], 'A-sender|analyzer')
    trial(raw.replace('release_win-x64','debug_win-x64'), 'A-sender|output')
    trial(raw+' '+tail[tail.index('/out:'):], 'A-sender|output')
    trial(raw+' -OUT:other.dll', 'A-sender|output')
    trial(b'\xff', 'A-sender|log')
    trial(raw, 'A-sender|command', late=True)
    trial('', 'A-sender|command', failed_join=True)
    for file, expected in (('build.log','B-sender|command'), ('sender/packages.lock.json','B-sender|lock'),
                           ('published/DirectSupervisor06.exe','B-sender|image'),
                           ('published/DirectSupervisor06.pdb','pair-sender|compare')):
        original = (b/file).read_bytes()
        (b/file).write_bytes(b'changed')
        trial(raw, expected)
        (b/file).write_bytes(original)
    (b/'published/extra').write_bytes(b'other')
    trial(raw, 'B-sender|files')
    return counts

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as scratch:
        os.environ['RUNNER_TEMP'] = scratch
        subject = load(HERE/'supervise.py')
        positive, refused = exercise(subject, HERE/'build_watch.py')
    print('SENDER OFFLINE', positive, refused)
