"""One Windows x64 compiler pair. No generated fixture is ever executed."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import sys
import time

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'fixture'
SIDES = ('first', 'second-relocated')
ROLE = 'C.wrapper'
TOOLS = ('dev cl link lib nmake dumpbin c1 c1xx c2 rc header kernel32 advapi32 '
         'bcrypt onecore psapi hostexe cli nethost').split()
VERSIONS = 'vs vc kit sdk pack compiler linker ps'.split()
WATCH = runpy.run_path(str(HERE / 'watch.py'))
need, left = WATCH['need'], WATCH['left']
clock = time.monotonic_ns
SECOND = 1_000_000_000
PHASE = 'ADMISSION'


def identity(path, directory):
    item = path.lstat()
    check = stat.S_ISDIR if directory else stat.S_ISREG
    need(check(item.st_mode) and item.st_ino and
         not item.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT and
         (directory or item.st_nlink == 1), 'physical input')
    return item.st_dev, item.st_ino


def read(path, limit=1024 * 1024):
    key = identity(path, False)
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    need(len(data) <= limit and key == identity(path, False), 'file changed')
    return data


def inputs():
    # Git sources end in one LF. Preserve the original compiler fixture's
    # final CRLF or extra LF in both physical copies, without changing tokens.
    return {name: read(SOURCE / name).removesuffix(b'\n') + end for name, end in (
        ('owner-job.c', b'\r\n'), ('Creator02.h', b'\n\n'), ('trace04.h', b'\r\n'))}


def roots(root):
    return [root / side / ROLE for side in SIDES]


def boundary(root):
    ids = [identity(root, True)]
    for folder in roots(root):
        for part in (folder.parent, folder, folder / 'src', folder / 'temp', folder / 'out',
                     folder / 'out/native', folder / 'home', folder / 'http', folder / 'packages'):
            ids.append(identity(part, True))
        expected = inputs()
        need({p.name for p in (folder / 'src').iterdir()} == set(expected), 'source set')
        for name, data in expected.items():
            file = folder / 'src' / name
            ids.append(identity(file, False))
            need(read(file) == data, 'source drift')
    need(len(set(ids)) == len(ids), 'overlapping roots')
    return ids


def trace(folder, role, cut):
    tags = ('created', 'principal', 'first', 'final', 'creator', 'join')
    side = folder.parent.name if role == ROLE else role
    need({p.name for p in folder.glob('watch-*')} ==
         {f'watch-{tag}.json' for tag in tags}, 'unexpected settlement record')
    rows = []
    for tag in tags:
        row = json.loads(read(folder / f'watch-{tag}.json'))
        need((row['role'], row['side'], row['event']) == (role, side, tag) and
             row['cut'] == cut and row['work'] == cut - 8 * SECOND and
             0 < row['ns'] < row['work'], 'role or deadline')
        rows.append(row)
    a, p, f, z, c, j = rows
    need(a['pid'] > 0 and a['tid'] > 0 and a['creationFileTime'] > 0 and
         0 < a['admittedNs'] <= a['observedNs'] <= a['restoredNs'] <= a['ns'] <=
         p['waitObservedNs'] <= p['ns'] <= f['accountNs'] <= f['listNs'] <= f['ns'] <=
         z['accountNs'] <= z['listNs'] <= z['ns'] <= c['ns'] <= j['ns'], 'chronology')
    need(p['wait'] == p['error'] == p['code'] == 0, 'principal')
    for item in (f, z):
        total, active, terminated = item['counts']
        need(item['accountError'] == item['listError'] == terminated == 0 and
             item['length'] == 48 and total >= 1 and 0 <= active <= total and
             item['assigned'] == len(item['members']) == len(set(item['members'])) <= 256 and
             all(pid > 0 for pid in item['members']) and
             8 + 8 * item['assigned'] <= item['listBytes'] <= 2056, 'account or list')
    need(z['counts'][0] >= f['counts'][0] and z['counts'][1] == z['assigned'] == 0,
         'natural drain')
    need(c['body'] is c['logClosed'] is c['nullClosed'] is True and
         c['closed'] == dict(process=True, thread=True, job=True) and
         j['joined'] is j['outcome'] is j['creatorOk'] is True and j['late'] is False and
         j['phase'] == 'returned' and j['timeoutRecorded'] is None and
         all(row['first'] is None and row['settlement'] == [] for row in (c, j)), 'closure')
    log = read(folder / 'build.log', 4 << 20)
    need(not re.search(rb'\b(?:D9002|D9025|LNK4044|LNK4075)\b', log), 'ignored switch')
    return a, p, f, z, j


def measure(root, cut):
    for folder in roots(root):
        folder.mkdir(parents=True)
        for sub in ('src', 'temp', 'out', 'out/native', 'home', 'http', 'packages'):
            (folder / sub).mkdir()
        for name, data in inputs().items():
            with (folder / 'src' / name).open('xb') as stream:
                need(stream.write(data) == len(data), 'copy')
    original = boundary(root)
    def between():
        need(original == boundary(root), 'boundary')
    totals = WATCH['run_pair'](os.environ['MCP_PWSH'], HERE / 'role.ps1',
                               roots(root), ROLE, cut, between)
    between()
    for folder, total in zip(roots(root), totals, strict=True):
        need(trace(folder, ROLE, cut)[3]['counts'][0] == total, 'accounting')
    with (root / 'roots.json').open('x', encoding='ascii') as stream:
        json.dump(original, stream)
    left(cut - 8 * SECOND)


def inventory(folders):
    a, b = [read(folder / 'tools.json') for folder in folders]
    need(a == b, 'different inventories')
    data = json.loads(a)
    versions, hashes = data['versions'], data['hashes']
    need(set(versions) == set(VERSIONS) and set(hashes) == set(data['paths']) == set(TOOLS),
         'tool inventory')
    receipt = []
    for name in VERSIONS:
        value = versions[name]
        need(re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}', value), 'version')
        receipt.append(f'VERSION {name} {value}')
    for name in TOOLS:
        digest = hashes[name]
        need(re.fullmatch('[A-F0-9]{64}', digest), 'tool hash')
        path = Path(data['paths'][name])
        need(path.is_absolute() and path.is_file(), 'tool path')
        with path.open('rb') as stream:
            need(hashlib.file_digest(stream, 'sha256').hexdigest().upper() == digest, 'tool drift')
        receipt.append(f'TOOL {name} {digest}')
    return receipt


def verdict(root, cut):
    need(json.loads(read(root / 'roots.json')) == [list(x) for x in boundary(root)], 'identity')
    folders = roots(root)
    traces = [trace(folder, ROLE, cut) for folder in folders]
    a, b = traces
    need((a[0]['pid'], a[0]['creationFileTime']) != (b[0]['pid'], b[0]['creationFileTime']) and
         a[0]['eligibleNs'] == 0 and a[2]['ns'] <= b[0]['eligibleNs'] <= b[0]['admittedNs'] and
         a[4]['ns'] <= b[4]['ns'], 'pair chronology')
    receipt = inventory(folders)
    for side, (created, principal, initial, final, _) in zip(SIDES, traces, strict=True):
        run = (principal['waitObservedNs'] - created['observedNs']) // 1_000_000
        drain = (final['accountNs'] - principal['waitObservedNs']) // 1_000_000
        receipt.append(f"ROLE {side} {run} {drain} {initial['counts'][1]} {final['counts'][0]}")
    # This ordering alone cannot prove two helpers were active simultaneously.
    receipt.append('SECOND_BEFORE_FIRST_FINAL ' + str(int(b[0]['observedNs'] < a[3]['accountNs'])))
    same = True
    for name in ('owner-job.obj', 'job.exe'):
        files = [folder / 'out/native' / name for folder in folders]
        need(identity(files[0], False) != identity(files[1], False), 'output alias')
        x, y = (read(file, 16 << 20) for file in files)
        need(x and y and (name.endswith('.obj') or (x.startswith(b'MZ') and y.startswith(b'MZ'))),
             'output')
        same &= x == y
    return receipt, same


def main():
    global PHASE
    start = clock()
    need(os.name == 'nt' and sys.version_info >= (3, 11) and sys.maxsize == 2**63 - 1 and
         sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
         os.environ['MCP_PAIR'] == 'COMPILE_ONLY' and os.environ['RUNNER_ENVIRONMENT'] == 'github-hosted'
         and os.environ['GITHUB_RUN_NUMBER'] == os.environ['GITHUB_RUN_ATTEMPT'] == '1', 'admission')
    root = Path(os.environ['RUNNER_TEMP']) / ('mcp-pair-' + os.environ['GITHUB_RUN_ID'])
    need(re.fullmatch('[1-9][0-9]{0,18}', os.environ['GITHUB_RUN_ID']) and root.is_absolute(), 'id')
    identity(root.parent, True)
    if len(sys.argv) == 3 and sys.argv[1] == 'worker':
        cut = int(sys.argv[2])
        need(Path.cwd() == root and start < cut <= start + 1200 * SECOND, 'worker')
        measure(root, cut)
        return
    need(len(sys.argv) == 1, 'mode')
    root.mkdir()
    key = identity(root, True)
    PHASE = 'WORKER'
    cut, outer = start + 1200 * SECOND, start + 1440 * SECOND
    argv = [sys.executable, '-I', '-B', '-S', str(Path(__file__).resolve()), 'worker', str(cut)]
    try:
        total = WATCH['_bounded'](argv, root, 'monitor', outer, WATCH['Admission'](outer))()
    except BaseException:
        # Last known phase per role, never inferred root cause or cleanup credit.
        for side, folder in zip(SIDES, roots(root), strict=True):
            try:
                stage = read(folder / 'stage', 32).decode('ascii')
                if stage in ('DISCOVERY', 'ENVIRONMENT', 'TOOLS', 'INVENTORY',
                             'COMPILER', 'VERIFY', 'RETURN'):
                    print('LAST', side, stage)
            except Exception:
                pass
        raise
    PHASE = 'RECONCILE'
    need(trace(root, 'monitor', outer)[3]['counts'][0] == total, 'outer')
    receipt, same = verdict(root, cut)
    PHASE = 'CLEANUP'
    need(identity(root, True) == key and root.parent == Path(os.environ['RUNNER_TEMP']), 'root')
    for path in root.rglob('*'):
        identity(path, path.is_dir())
    shutil.rmtree(root)
    need(not os.path.lexists(root), 'cleanup')
    left(outer - 8 * SECOND)
    print('PYTHON', '.'.join(map(str, sys.version_info[:3])))
    print(*receipt, sep='\n')
    if not same:
        print('HOLD OUTPUT_DIFFERENCE NATURAL_DRAIN')
        return 1
    print('PASS HOSTED_PAIR NATURAL_DRAIN EQUAL_OUTPUTS')
    return 0


if __name__ == '__main__':
    try:
        status = main()
    except BaseException:
        print('HOLD', PHASE, 'UNCONFIRMED')
        status = 1
    sys.exit(status)
