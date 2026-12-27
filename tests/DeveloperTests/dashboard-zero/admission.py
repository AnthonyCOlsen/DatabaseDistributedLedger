"""Verify workflow measurements and operator gates."""
import os, re, sys, subprocess as sp, shutil, hashlib
from pathlib import Path
from contracts import need,decode,digest

PRODUCT='daeaa6dac58175932ed3a1f39d3cd191cbc3e253'
PRODUCT_TREE='d618b8f456637942805f5d5c6e8f6461c6829952'
REPO='AnthonyCOlsen/DatabaseDistributedLedger'
FLOW='.github/workflows/dashboard-visual.yml'
SUITE='tests/DeveloperTests/dashboard-zero/'
FILES=('controller.py','contracts.py','browser.py','dom.js','roots.ps1','stage.ps1','export.py','admission.py')
ASSET_PATH='src/UDDL.DashboardHost/Assets/'
ASSET_ROWS="""8bba241e6f8b8b0de09ec06f253d2093aa1b79292a7d84b69a7bdd4ec2bb6dd7 f488397b344d9a7b83c9d713288828c817f07a04 2826 src/UDDL.DashboardHost/Assets/bootstrap.mjs
76b962011da66a1c9deba9571a388fb3607d4ea29aa9f585f6ed5a7092021d26 8f3b68e6b3fc8fded794d0b9c119e23ac636236c 3435 src/UDDL.DashboardHost/Assets/client.mjs
80143a43ce40fa364c36e698791483b9979999a79cfb76d9ee550fc77a75b64e b4def9be862d0f1c98cb1199bb59121206a2fbd5 2786 src/UDDL.DashboardHost/Assets/dashboard.css
034523b6fd277dac5cb158f1ca4749a9b10fb3dff37d3e642330a7093040a6d9 00ae720c155ade4fd63a8af439607d2248241c1a 3836 src/UDDL.DashboardHost/Assets/index.html
8bf1469132beed63734aabf3e3f68f6b69c31ee1306f5917e9777df72af2ecec dffa9a114fc1e2aa3bd2452f22a7a9243913d4e8 8180 src/UDDL.DashboardHost/Assets/receiver.mjs
99eb8ca98b2a54de935a8c29a1fac777da316fa2a1c41cf713e1feec1cf42479 e5d0e2d3b6b750665274bc580d83f6705f83c2e0 1829 src/UDDL.DashboardHost/Assets/wire.mjs"""
ASSETS={('' if name.endswith('/index.html') else name.split('/')[-1]):sha
        for sha,oid,size,name in (line.split() for line in ASSET_ROWS.splitlines())}

def admit(policy,env,verify):
    # The external policy (not committed into its own hash domain) must be
    # reviewed after the final harness merge. Nothing here grants permission.
    # No runtime IDs, SIDs, credentials or user-supplied workflow inputs in static policy.
    need(policy is not None and not set(policy).intersection(('sid','job','run','invocation')),'authority')
    need(set(policy)==set(('commit tree workflow_sha256 scripts image route '
        'sdk runtime chrome chrome_version chrome_sha driver driver_version '
        'driver_sha dotnet dotnet_sha pwsh pwsh_sha python python_sha').split()),'static-policy-shape')
    need(os.environ['GITHUB_ACTOR']==os.environ['GITHUB_TRIGGERING_ACTOR']=='AnthonyCOlsen','actor')
    need(all(env.values()) and env['GITHUB_REPOSITORY']==REPO and env['GITHUB_JOB']=='empty'
        and env['GITHUB_SHA']==env['GITHUB_WORKFLOW_SHA']==policy['commit']
        and env['GITHUB_WORKFLOW_REF']==REPO+'/'+FLOW+'@refs/heads/main'
        and os.environ['GITHUB_REF']=='refs/heads/main' and os.environ['GITHUB_EVENT_NAME']=='workflow_dispatch'
        and env['GITHUB_RUN_ATTEMPT']=='1' and re.fullmatch('[1-9][0-9]*',env['GITHUB_RUN_ID']) is not None
        and env['RUNNER_ENVIRONMENT']=='github-hosted' and env['RUNNER_ARCH']=='X64'
        and env['RUNNER_OS']=='Windows' and env['ImageOS']=='win25-vs2026'
        and env['ImageVersion']==policy['image'],'dispatch')
    pr=os.environ['APPROVED_PR']
    need(re.fullmatch('[1-9][0-9]{0,8}',pr) and os.environ['CONFIRM_TRIAL']==os.environ['CONFIRM_PIXELS']=='true','consent')
    need(decode(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes()).get('inputs') == {
        'trial':'true','public_pixels':'true','approved_pr':pr},'inputs')
    need(policy['route']=='public-synthetic' and policy['image']=='20261213.340.1'
         and policy['sdk']=='10.0.405' and policy['chrome_version']==policy['driver_version']=='159.0.8154.59'
         and os.environ['APPROVED_MERGE']==env['GITHUB_SHA'] and env['GITHUB_RUN_NUMBER']=='11','scope')
    root=Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    need(root==Path.cwd() and Path(__file__).resolve().parent==root/SUITE,'checkout')
    def git(*args):
        return sp.check_output(['git','--no-replace-objects',*args],cwd=root,timeout=15)
    need(git('rev-parse','HEAD').decode().strip()==policy['commit'] and
         git('rev-parse','HEAD^{tree}').decode().strip()==policy['tree'] and
         git('rev-parse',PRODUCT+'^{tree}').decode().strip()==PRODUCT_TREE,'source')
    git('merge-base','--is-ancestor',PRODUCT,'HEAD')
    baseline='63ce1b64ac5c89faecc4249777cf1903ed353fa2'
    need(git('rev-parse',baseline+'^{tree}').decode().strip()=='361c484772cb3508d2187c745aec882e7a789a4c','baseline')
    git('merge-base','--is-ancestor',baseline,'HEAD')
    previous='8c3167fea5bef2ae5ff42d6a032247d07923111c'
    need(git('rev-parse',previous+'^{tree}').decode().strip()=='0b0899ffcc33962e1ebbb9c9c1e6765f8f48cfe4','trial-base')
    git('merge-base','--is-ancestor',previous,'HEAD')
    second='9a9b59cddfc63259835058170de79c4f6b491e79'
    need(git('rev-parse',second+'^{tree}').decode().strip()=='7eaa0bc540ea60d640a35ab3f2b4ab28104bb57e','second')
    git('merge-base','--is-ancestor',second,'HEAD')
    third='460f73c3074cde1d39ccf3551492da81b29104cf'
    fourth='a99864eeba9aa4d30e10be4d119d1bc4ac26dd38'
    fifth='c7850fefff1b82abd07d9bb45b823ca9c8f01935'
    sixth='10303f2aac79211798bfd01977b2e847f8713dd9'
    seventh='76d05ed0a2f7ad6585f2aeaf61a4d5e1f28c3e8d'
    need(git('rev-parse',third+'^{tree}').decode().strip()=='5e34e8930b3561abe1a7ae2ffc2112d74d9cc22a','third')
    need(git('rev-parse',fourth+'^{tree}').decode().strip()=='0d732e7fafeb9d8c3b17f863e09194c40fea14b3','fourth')
    need(git('rev-parse',fifth+'^{tree}').decode().strip()=='bb4113d91bb06704d8030c0ecfd9a62b023c1ca5','fifth')
    need(git('rev-parse',sixth+'^{tree}').decode().strip()=='d38eea1a09aa0cc5231ceef431d0847b6d13a7f6','sixth')
    need(git('rev-parse',seventh+'^{tree}').decode().strip()=='398821e5558a85b2838f1a7398fb8160be3507bb','seventh')
    git('merge-base','--is-ancestor',third,'HEAD')
    git('merge-base','--is-ancestor',fourth,'HEAD')
    git('merge-base','--is-ancestor',fifth,'HEAD')
    git('merge-base','--is-ancestor',sixth,'HEAD')
    git('merge-base','--is-ancestor',seventh,'HEAD')
    paths={'.github/workflows/dashboard-zero.yml':'405c06e02941f31a6830be8fcf89be0e6bd29ebc640598e30b629e60c5a9ef16',FLOW:policy['workflow_sha256'],**{SUITE+f:policy['scripts'][f] for f in FILES}}
    need(set(policy['scripts'])==set(FILES) and git('status','--porcelain')==b'','clean')
    pilot='fbe5b8eba36b4af78199013fe4b3a49270c99d89'
    head=os.environ['APPROVED_HEAD']
    need(re.fullmatch('[a-f0-9]{40}',head) and
         git('rev-list','--parents','-n','1','HEAD').decode().split()==[env['GITHUB_SHA'],pilot,head] and
         git('rev-list','--parents','-n','1',head).decode().split()==[head,pilot] and
         git('rev-parse',head+'^{tree}').decode().strip()==policy['tree'] and
         git('rev-parse',pilot+'^{tree}').decode().strip()=='5c392c5f5ba9a9c27860ce9b3276a7f9655b432c','parents')
    allowed=[FLOW]+[SUITE+f for f in ('admission.py','browser.py','export.py','roots.ps1','stage.ps1')]
    need(sorted(git('diff','--no-renames','--name-status',pilot,'HEAD').decode().splitlines())==
         sorted('M\t'+f for f in allowed),'modified')
    pilot_pins={'tests/DeveloperTests/approved-synthetic/test_request.py':'f6062cf26014e6378fa8f510a0071569a461b4d6',
                '.github/uddl-pilot/standing-grant.txt':'bf290b46b386b74d92122a0f1ff6e58bd94ebc90',
                '.github/uddl-test-requests/721f63294b641d8c5f07e29d6d807d2344c10755.txt':'5441fc9542e7b6bef7ea9f2fddf770506a88584d',
                '.github/uddl-pilot/channel.py':'69164cea8980c77a6541980bf5902050b0e63f3c',
                '.github/workflows/approved-synthetic.yml':'9a7e1bc51f82b8d33378884abb70118d88676938'}
    for name,expected in pilot_pins.items():
        need(git('ls-tree','HEAD','--',name).decode().rstrip('\n')=='100644 blob '+expected+'\t'+name
             and (root/name).read_bytes()==git('cat-file','blob','HEAD:'+name),'pilot')
    changes=git('diff','--no-renames','--name-status',PRODUCT,'HEAD').decode().splitlines()
    need(sorted(changes)==sorted('A\t'+f for f in (*paths,*pilot_pins)),'additions-only')
    for name,h in paths.items():
        b=git('cat-file','blob','HEAD:'+name)
        need(git('ls-tree','HEAD','--',name).startswith(b'100644 blob ') and
             verify(root/name,h).read_bytes()==b,'script-or-workflow')
    need(len(ASSETS)==6,'asset-count')
    for row in ASSET_ROWS.splitlines():
        h,oid,size,name=row.split()
        raw=git('cat-file','blob','HEAD:'+name)
        need(name.startswith(ASSET_PATH) and git('rev-parse',PRODUCT+':'+name).decode().strip()==oid
             and git('rev-parse','HEAD:'+name).decode().strip()==oid and b'\r' not in raw
             and len(raw)==int(size) and hashlib.sha256(raw).hexdigest()==h
             and verify(root/name,h).read_bytes()==raw,'asset-lf')
    for tool in ('chrome','driver','dotnet','pwsh','python'):
        verify(policy[tool],policy[tool+'_sha'])
    need(Path(sys.executable).resolve()==Path(policy['python']) and sys.version_info>=(3,13)
         and Path(shutil.which('dotnet.exe')).resolve()==Path(policy['dotnet']),'toolchain')
    for path,h in policy['runtime'].items():
        verify(path,h)
    need(sys.version_info[:2]>=(3,13) and re.fullmatch(r'\d+\.\d+\.\d+\.\d+',policy['chrome_version']) is not None
         and policy['chrome_version'].split('.')[:3]==policy['driver_version'].split('.')[:3],'pair')
    sid=sp.check_output([policy['pwsh'],'-NoProfile','-NonInteractive','-Command',
        '[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value'],timeout=10).decode().strip()
    need(bool(re.fullmatch('S-1-[0-9]+(?:-[0-9]+)+',sid)),'existing-runner')
    return dict(policy,sid=sid)

