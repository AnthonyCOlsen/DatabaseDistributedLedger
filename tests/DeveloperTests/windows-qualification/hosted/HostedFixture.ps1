#requires -Version 7.2
# Manual hosted fixture. Approval flags are fixed in the reviewed source.
[CmdletBinding()]param([Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ManifestSha,[Parameter(Mandatory)][string]$ClientSha)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$progressPreference='SilentlyContinue'
$release=$true # Only a separately reviewed source revision may release this job.
$fixtureStorageApproved=$true
$qualificationApproved=$true # A full fixture run would use the one conditional service slot.
$phase='ADMISSION'
$observer=$null
$graded=$false
$exercised=$false
$first=$null
$cleanup=$null
$owned=$false
$registered=$false
$requested=$false
$startRow=$null
$readyRow=$null
$active=$null
$hostStamp=0L
$launchUtc=0L
$offline=$null
$installation=$null
$service='UDDLLedgerService'
$sid='S-1-5-19'
$serviceAccount='NT AUTHORITY\LocalService'
$installerPin='A7E8A1D28890FA2563B37BF1C098DBB6DBAD1AC45DB703F2E52A1340D4456120'
function Need([bool]$ok) { if (!$ok) { throw 'Fixture requirement unmet' } }
function Status([string]$label) {
    Need ($label -cmatch '^[A-Z0-9_ ]{1,96}$')
    Write-Host $label
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value ('- '+$label)
}
function Inspect-Service {
    Get-CimInstance Win32_Service -Filter "Name='UDDLLedgerService'" -OperationTimeoutSec 8 -ErrorAction Stop
}
function Bound-Service([string]$state) {
    $record=Inspect-Service
    Need ($null -ne $record -and $record.PathName -ceq $image -and $record.StartMode -eq 'Manual' -and
        $record.StartName -ieq $serviceAccount -and ($state -eq '*' -or $record.State -eq $state))
    Need ([Security.Principal.NTAccount]::new($record.StartName).Translate([Security.Principal.SecurityIdentifier]).Value -ceq $sid)
    if ($record.State -eq 'Stopped') { Need ($record.ProcessId -eq 0) }
    return $record
}
function Budget-Left($timer,[int]$cap) {
    $left=75000-$timer.ElapsedMilliseconds
    Need ($left -gt 0)
    return [int][Math]::Min([long]$cap,[long]$left)
}
function Run-OwnedSc([ValidateSet('stop','delete','query')][string]$verb,$timer) {
    $limit=Budget-Left $timer 12000
    $psi=[Diagnostics.ProcessStartInfo]::new($sc)
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.ArgumentList.Add($verb)
    $psi.ArgumentList.Add($service)
    $op=[Diagnostics.Process]::Start($psi)
    try {
        $out=$op.StandardOutput.ReadToEndAsync()
        $err=$op.StandardError.ReadToEndAsync()
        Need ($op.WaitForExit($limit) -and $out.Wait((Budget-Left $timer 1000)) -and
              $err.Wait((Budget-Left $timer 1000)))
        return $op.ExitCode
    } finally { $op.Dispose() }
}
function Inspect-Actor([int]$actor) {
    $retained=$null
    $process=[Diagnostics.Process]::GetProcessById($actor)
    try {
        $stamp=$process.StartTime.ToUniversalTime().Ticks
        $retained=[RetainedProcess]::new($actor,$stamp)
        Need (!$process.HasExited -and $process.MainModule.FileName -ieq "$bin\ledgerctl.exe")
        $item=Get-CimInstance Win32_Process -Filter ("ProcessId="+$actor) -OperationTimeoutSec 5
        Need ($null -ne $item -and $item.ProcessId -eq $actor -and $item.CommandLine -ceq $image)
        $owner=Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid -OperationTimeoutSec 5
        Need ($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $sid -and !$process.HasExited)
        Need (!$retained.WaitForExit(0))
        return @{Process=$retained; Stamp=$stamp}
    } catch {
        if ($null -ne $retained) { $retained.Dispose() }
        throw
    } finally { $process.Dispose() }
}
function Bind-Running($record) {
    Assert-Owner
    Need ($registered -and $requested -and $record.ProcessId -gt 0 -and $record.State -eq 'Running')
    $observed=Inspect-Actor $record.ProcessId
    $keep=$false
    try {
        Need ($observed.Stamp -ge $launchUtc -and $observed.Process.Id -eq $record.ProcessId)
        if ($null -ne $active) {
            Need (!$active.WaitForExit(0) -and $active.Id -eq $record.ProcessId -and $hostStamp -eq $observed.Stamp)
        }
        Need ((Bound-Service 'Running').ProcessId -eq $record.ProcessId -and !$observed.Process.WaitForExit(0))
        if ($null -eq $active) {
            $script:active=$observed.Process
            $script:hostStamp=$observed.Stamp
            $keep=$true
        }
    } finally { if (!$keep) { $observed.Process.Dispose() } }
}
function Stop-Owned {
    # The launcher must no longer be able to start anything. No blind stop by name.
    Need ($registered -and $requested -and $null -eq $installation)
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $sent=$false
    $seen=0
    while ($true) {
        Assert-Owner
        $null=Budget-Left $timer 1000
        $current=Bound-Service '*'
        $null=Budget-Left $timer 1000
        if ($current.State -eq 'Stopped') {
            Need ($current.ProcessId -eq 0)
            if ($null -eq $active) {
                # No confirmed process exit. This is cleanup only, never qualification.
                Need ($null -ne $first)
                return $false
            }
            # Report uncertain exit separately. The owner and stopped registration
            # are checked again before deletion even when exit observation failed.
            try {
                Need ($active.WaitForExit((Budget-Left $timer 45000)))
                $code=$active.ReadExitCode()
                return ($sent -and $code -is [uint32] -and $code -eq 0)
            } catch { return $false }
        }
        if ($current.ProcessId -gt 0) {
            Need (($seen -eq 0 -or $seen -eq $current.ProcessId) -and
                ($null -eq $active -or $active.Id -eq $current.ProcessId))
            $seen=$current.ProcessId
        }
        if ($current.State -eq 'Running') {
            if (!$sent) {
                Bind-Running $current
                Need (!$active.WaitForExit(0))
                Need ((Run-OwnedSc 'stop' $timer) -eq 0)
                $sent=$true
            } else { Need ($current.ProcessId -eq $active.Id) }
        } else {
            Need ($current.State -eq 'Stop Pending' -or (!$sent -and $current.State -eq 'Start Pending'))
        }
        Start-Sleep -Milliseconds (Budget-Left $timer 250)
    }
}
function Remove-OwnedRegistration {
    Assert-Owner
    Need ($registered -and $null -eq $installation)
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $null=Bound-Service 'Stopped'
    Need ((Run-OwnedSc 'delete' $timer) -eq 0)
    do {
        $rc=Run-OwnedSc 'query' $timer
        if ($rc -eq 1060) {
            Need ($null -eq (Inspect-Service))
            $null=Budget-Left $timer 1000
            return
        }
        Need ($rc -in 0,1072)
        Start-Sleep -Milliseconds (Budget-Left $timer 250)
    } while ($true)
}
function Check-Ancestors([string]$directory) {
    # Mirror the installed binary ancestor descriptor check without classifying accounts.
    $depth=0
    $script:phase="ANCESTORS_LOOKUP_$depth"
    $item=Get-Item -Force -LiteralPath $directory
    while ($null -ne $item) {
        # Parent returns a DirectoryInfo without the provider-added PSIsContainer property.
        $script:phase="ANCESTORS_DIRECTORY_$depth"
        Need ($item -is [IO.DirectoryInfo] -and $item.Exists)
        $script:phase="ANCESTORS_REPARSE_$depth"
        Need (!($item.Attributes -band [IO.FileAttributes]::ReparsePoint))
        $script:phase="ANCESTORS_ACL_$depth"
        $acl=Get-Acl -LiteralPath $item.FullName
        $descriptor=$acl.GetSecurityDescriptorBinaryForm()
        $script:phase="ANCESTORS_DACL_$depth"
        Need ($null -ne [Security.AccessControl.RawSecurityDescriptor]::new($descriptor,0).DiscretionaryAcl)
        $depth++
        $script:phase="ANCESTORS_LOOKUP_$depth"
        $item=$item.Parent
    }
}
function Invoke-Observer([ValidateSet('preflight','exercise','grade')][string]$mode,[int]$seconds) {
    Assert-Owner
    $argsList=@('-IBu',"$PSScriptRoot\runner.py",$mode,$root)
    $psi=[Diagnostics.ProcessStartInfo]::new($python)
    $psi.UseShellExecute=$false
    $psi.WorkingDirectory=$product
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.Environment['UDDL_TEST_RELEASE']='REVIEWED_LOCAL_SERVICE_ONCE'
    $psi.Environment['PW_EXECUTABLE']="$PSHOME\pwsh.exe"
    $psi.Environment['DOTNET_ROOT']=$dotroot
    $psi.Environment['APPLICATION_ROOT']=$profileRoot
    if ($mode -ne 'preflight') {
        $psi.Environment['HOST_PID']=$hostPid.ToString()
        $psi.Environment['HOST_START']=$hostStamp.ToString()
        $psi.Environment['HOST_WRITER']=$startRow.writer_id
        $psi.Environment['LAUNCH_QPC']=$launchQpc
    }
    foreach($arg in $argsList) { $psi.ArgumentList.Add($arg) }
    $script:observer=[Diagnostics.Process]::Start($psi)
    $stdout=$observer.StandardOutput.ReadToEndAsync()
    $stderr=$observer.StandardError.ReadToEndAsync()
    if (!$observer.WaitForExit(1000*$seconds)) {
        # Only this directly owned process tree. Forced termination cannot pass.
        $observer.Kill($true)
        $null=$observer.WaitForExit(10000)
        throw 'Observer timeout'
    }
    Need ($stdout.Wait(3000) -and $stderr.Wait(3000))
    $line=$stdout.Result.TrimEnd([char]13,[char]10)
    $code=$observer.ExitCode
    $observer.Dispose()
    $script:observer=$null
    if ($line -cmatch '^HOLD (ADMISSION|VERIFIER|PINS|BIND|MODULE_(WRITER|READER|SERVICE)|LOG_(WRITER|READER|SERVICE)|CLIENT_PROVISION|OPEN_(WRITER|READER)|BASE_COMMIT|APPEND_REPLAY|REOPEN|MCP|POST_MCP|CLIENT_CLOSE|DRAINED_EVIDENCE)$') { Status $line }
    Need ($code -eq 0 -and !$stderr.Result -and $line -ceq ('VERIFIED '+$mode.ToUpperInvariant()))
}
function Check-Inventory([string]$path) {
    Need ((Get-FileHash -LiteralPath $manifest).Hash -eq $ManifestSha)
    Need (@(Get-ChildItem -LiteralPath $path -File -Force -Recurse).Count -eq $packageInfo.files.Count)
    foreach ($entry in $packageInfo.files) {
        $p=[IO.Path]::GetFullPath([IO.Path]::Combine($path,$entry.path))
        Need ($p.StartsWith($path+'\',[StringComparison]::OrdinalIgnoreCase))
        $file=Get-Item -LiteralPath $p -Force
        Need (!($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $file.Length -eq $entry.bytes -and
            (Get-FileHash -LiteralPath $p).Hash -eq $entry.sha256)
    }
    Need ((Get-FileHash -LiteralPath "$path\installation\Install-EventLog.ps1").Hash -ceq $installerPin)
}
function Installer([string]$action,[string]$expected) {
    $argsList=@('-NoLogo','-NoProfile','-NonInteractive','-File',$installer,'-Action',$action,
        '-Deployment',$deployment,'-StateRoot',$stateRoot,'-ServiceSid',$sid,'-CollectorSid',$collector)
    if ($expected) { $argsList+=@('-ExpectedConfiguration',$expected) }
    $start=[Diagnostics.ProcessStartInfo]::new("$PSHOME\pwsh.exe")
    $start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    foreach($arg in $argsList) { $start.ArgumentList.Add($arg) }
    $script:installation=[Diagnostics.Process]::Start($start)
    $stdout=$installation.StandardOutput.ReadToEndAsync()
    $stderr=$installation.StandardError.ReadToEndAsync()
    Need ($installation.WaitForExit(90000) -and $stdout.Wait(3000) -and $stderr.Wait(3000))
    $result=@($stdout.Result.TrimEnd([char]13,[char]10) -split '\r?\n')
    $rc=$installation.ExitCode
    $installation.Dispose()
    $script:installation=$null
    Need ($rc -eq 0 -and !$stderr.Result -and $result.Count -eq 1 -and $result[0] -cmatch '^[0-9a-f]{64}$')
    if ($expected) { Need ($result[0] -ceq $expected) }
    return $result[0]
}
function Assert-Owner {
    Need ($owned -and $root -ceq [IO.Path]::Combine($parent,('UDDL-'+$id)) -and
        [ReceiptNative]::Identity($root,$true) -ceq $fileId)
}
function Assert-HostEvent([string]$event,[string]$writer) {
    $rows=@(foreach($file in Get-ChildItem -LiteralPath "$stateRoot\eventlog" -Filter '*.jsonl' -File) {
        foreach($line in [IO.File]::ReadLines($file.FullName)) {
            $row=ConvertFrom-Json -AsHashtable -InputObject $line
            if ($row.component -ceq 'LEDGER_SERVICE' -and $row.sink -ceq 'SERVICE' -and
                $row.evidence_origin -ceq 'OBSERVED' -and $row.event -ceq $event) { $row }
        }
    })
    Need ($rows.Count -eq 1 -and [guid]$rows[0].writer_id -ne [guid]::Empty)
    if ($writer) { Need ($rows[0].writer_id -ceq $writer) }
    return $rows[0]
}
try {
    $phase='ADMISSION_RELEASE'
    Need $release
    $phase='ADMISSION_STORAGE'
    Need $fixtureStorageApproved
    $phase='ADMISSION_QUALIFICATION'
    Need $qualificationApproved
    $phase='ADMISSION_WINDOWS'
    Need $IsWindows
    $phase='ADMISSION_X64'
    Need ([Environment]::Is64BitProcess)
    $phase='ADMISSION_RUNNER'
    Need ($env:RUNNER_ENVIRONMENT -ceq 'github-hosted')
    $phase='ADMISSION_REPOSITORY'
    Need ($env:GITHUB_REPOSITORY -ceq 'AnthonyCOlsen/DatabaseDistributedLedger')
    $phase='ADMISSION_EVENT'
    Need ($env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch')
    $phase='ADMISSION_ATTEMPT'
    Need ($env:GITHUB_RUN_ATTEMPT -ceq '1')
    $phase='ADMISSION_REF'
    Need ($env:GITHUB_REF -ceq 'refs/heads/main')
    $phase='ADMISSION_IMAGE'
    Need ($env:ImageOS -cin 'win25','win25-vs2026')
    $phase='PREREQUISITES'
    $me=[Security.Principal.WindowsIdentity]::GetCurrent()
    $collector=$me.User.Value
    Need ([Security.Principal.NTAccount]::new($serviceAccount).Translate([Security.Principal.SecurityIdentifier]).Value -ceq $sid)
    Need ($null -eq (Inspect-Service))
    $sc="$env:SystemRoot\System32\sc.exe"
    $null=& $sc query $service 2>&1
    Need ($LASTEXITCODE -eq 1060)
    $parent=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($env:RUNNER_TEMP))
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($parent))
    Need ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS')
    $phase='ANCESTORS'
    Check-Ancestors $parent
    $phase='BUILD_PINS'
    $manifest=Join-Path (Split-Path $Package) 'package-manifest.json'
    $packageInfo=Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json
    Need ($packageInfo.files.Count -eq 19 -and $packageInfo.wal.installed -eq $false)
    Check-Inventory $Package
    $client=Join-Path $parent 'snapshot-compile\snapshot.exe'
    Need ((Get-FileHash -LiteralPath $client).Hash -ceq $ClientSha)
    $installer=Join-Path $Package 'installation\Install-EventLog.ps1'
    $parseErrors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($installer,[ref]$null,[ref]$parseErrors)
    $defs=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('public static class ReceiptNative {')},$true))
    Need ($parseErrors.Count -eq 0 -and $defs.Count -eq 1)
    Add-Type -TypeDefinition $defs[0].Value
    Add-Type -Path "$PSScriptRoot\FreshDirectory.cs"
    $phase='FRESH_STORAGE'
    $id=[guid]::NewGuid().ToString('N')
    $root=Join-Path $parent ('UDDL-'+$id)
    $work="$root\work"
    $deployment="$root\receipt"
    $bin="$root\bin"
    $setup="$root\setup"
    $stateRoot="$work\state"
    $registry="$stateRoot\registry.json"
    $image='"'+$bin+'\ledgerctl.exe" service dispatch --registry "'+$registry+'"'
    [FreshDirectory]::Create($root,'Traverse')
    $fileId=[ReceiptNative]::Identity($root,$true)
    $owned=$true
    [FreshDirectory]::Create($deployment,'Operator')
    [FreshDirectory]::Create($work,'Workspace')
    [FreshDirectory]::Create($bin,'Read')
    [FreshDirectory]::Create($setup,'Read')
    foreach ($path in @($bin,$setup)) {
        foreach ($entry in $packageInfo.files) {
            $dst=Join-Path $path $entry.path
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst))
            [IO.File]::Copy((Join-Path $Package $entry.path),$dst,$false)
        }
        Check-Inventory $path
    }
    $phase='COMPILE_SETUP'
    $dotnet=(Get-Command dotnet.exe -CommandType Application).Source
    $sdk=& $dotnet --version
    Need ($LASTEXITCODE -eq 0 -and $sdk -match '^10\.0\.4\d\d$')
    $dotroot=[IO.Path]::GetDirectoryName($dotnet)
    $csc="$dotroot\sdk\$sdk\Roslyn\bincore\csc.dll"
    $refs=@(Get-ChildItem -LiteralPath "$dotroot\packs\Microsoft.NETCore.App.Ref\10.0.16\ref\net10.0" -Filter '*.dll' | ForEach-Object { '/r:'+$_.FullName })
    Need ($refs.Count -gt 0)
    [IO.File]::WriteAllText("$setup\ReceiptNative.cs",$defs[0].Value)
    $build=@(& $dotnet $csc /nologo /target:exe /nostdlib+ /platform:x64 /warnaserror+ @refs "/r:$setup\UserDimensions.Ledger.dll" "/out:$setup\OfflineSetup.dll" "$setup\ReceiptNative.cs" "$PSScriptRoot\OfflineSetup.cs" 2>&1)
    Need ($LASTEXITCODE -eq 0)
    $phase='RUNTIME'
    $installedRoot=Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions\x64' -Name InstallLocation
    Need ([IO.Path]::IsPathFullyQualified($installedRoot))
    foreach ($binding in @('host\fxr\10.0.*\hostfxr.dll','shared\Microsoft.NETCore.App\10.0.*\coreclr.dll')) {
        Need (@(Get-Item -Path (Join-Path $installedRoot $binding)).Count -gt 0)
    }
    Need ([IO.File]::Exists("$bin\ledgerctl.exe") -and [IO.File]::Exists("$setup\OfflineSetup.dll"))
    $phase='NON_SERVICE_PREFLIGHT'
    $product=(Get-Location).Path
    $profileRoot=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    Need ([IO.Directory]::Exists($profileRoot))
    $python=& py.exe -3.12 -IB -c 'import sys; print(sys.executable)'
    Need ($LASTEXITCODE -eq 0 -and [IO.Path]::IsPathFullyQualified($python) -and [IO.File]::Exists($python))
    [FreshDirectory]::Create("$root\client",'Operator')
    [IO.File]::Copy($client,"$root\client\snapshot.exe",$false)
    Invoke-Observer 'preflight' 120
    $phase='SERVICE_CONTEXT_ACQUIRE'
    try { $probe=[ReceiptNative]::LocalServiceIdentity() }
    catch {
        # Report only the pinned helper's failure category and bounded native error.
        $cause=$_.Exception
        while (($cause -is [Management.Automation.MethodInvocationException] -or
                $cause -is [Reflection.TargetInvocationException]) -and $null -ne $cause.InnerException) {
            $cause=$cause.InnerException
        }
        if ($cause.GetType() -eq [ComponentModel.Win32Exception]) {
            $phase='SERVICE_CONTEXT_LOGON'
            $native=$cause.NativeErrorCode
            if ($native -ge 1 -and $native -le 65535) { $phase+='_WIN32_'+$native }
        } elseif ($cause -is [InvalidOperationException] -and $cause.Message -ceq 'Invalid LocalService token.') {
            $phase='SERVICE_CONTEXT_INVALID_TOKEN'
        } elseif ($cause -is [ArgumentException] -or $cause -is [Security.SecurityException]) {
            $phase='SERVICE_CONTEXT_IDENTITY'
        } elseif ($cause -is [DllNotFoundException] -or $cause -is [EntryPointNotFoundException] -or
                  $cause -is [BadImageFormatException] -or $cause -is [Runtime.InteropServices.MarshalDirectiveException]) {
            $phase='SERVICE_CONTEXT_INTEROP'
        }
        throw
    }
    $phase='SERVICE_CONTEXT_SID_READ'
    try {
        $observedSid=$probe.User.Value
        $phase='SERVICE_CONTEXT_SID_MISMATCH'
        Need ($observedSid -ceq $sid)
        $phase='SERVICE_CONTEXT_DISPOSE'
    } finally { $probe.Dispose() }
    $phase='SERVICE_CONTEXT_STATUS'
    Status 'NON_SERVICE_PREFLIGHT_VERIFIED'
    $phase='REGISTER'
    Assert-Owner
    Need ($null -eq (Inspect-Service))
    $null=& $sc create $service type= own start= demand binPath= $image obj= $serviceAccount 2>&1
    Need ($LASTEXITCODE -eq 0)
    $registered=$true
    $null=Bound-Service 'Stopped'
    $phase='OFFLINE'
    $psi=[Diagnostics.ProcessStartInfo]::new($dotnet)
    $psi.UseShellExecute=$false
    $psi.WorkingDirectory=$setup
    $psi.RedirectStandardError=$true
    $psi.RedirectStandardOutput=$true
    $psi.Environment['UDDL_TEST_RELEASE']='REVIEWED_LOCAL_SERVICE_ONCE'
    foreach($arg in @('exec','--depsfile',"$setup\ledgerctl.deps.json",'--runtimeconfig',"$setup\ledgerctl.runtimeconfig.json","$setup\OfflineSetup.dll",$id)) {
        $psi.ArgumentList.Add($arg)
    }
    $offline=[Diagnostics.Process]::Start($psi)
    $out=$offline.StandardOutput.ReadToEndAsync()
    $err=$offline.StandardError.ReadToEndAsync()
    Need ($offline.WaitForExit(120000) -and $out.Wait(3000) -and $err.Wait(3000))
    if ($err.Result.Trim() -cmatch '^HOLD (SERVICE_TOKEN|FRESH_ROOTS|INSTANCE|GENESIS|REGISTRY_INPUT|PROVISION|REGISTRY_PUBLISH|SERVICE_LOG)$') {
        Status ($err.Result.Trim())
    }
    Need ($offline.ExitCode -eq 0 -and $out.Result.Trim() -ceq 'OFFLINE_PROVISION_VERIFIED' -and !$err.Result)
    $null=Bound-Service 'Stopped'
    $phase='READBACK'
    $inputData=Get-Content -LiteralPath "$stateRoot\input.json" -Raw | ConvertFrom-Json -AsHashtable
    $finalData=Get-Content -LiteralPath $registry -Raw | ConvertFrom-Json -AsHashtable
    Need (($inputData|ConvertTo-Json -Depth 12 -Compress) -ceq ($finalData|ConvertTo-Json -Depth 12 -Compress))
    Need ($finalData.service_principal -ceq $sid -and [guid]$finalData.registry_id -eq [guid]$id -and
        $finalData.databases.Count -eq 1 -and $finalData.databases[0].target.database_path -ceq "$work\data\ABC.DLDB")
    foreach ($leaf in @('sqlite3.projector.dll','projection-engine.v1.json')) {
        Need ((Get-FileHash -LiteralPath "$bin\projector\$leaf").Hash -ceq (Get-FileHash -LiteralPath "$work\service\instance\$leaf").Hash)
    }
    Need (Test-Path -LiteralPath "$work\data\ABC\.uddl-wal-stages" -PathType Container)
    Status 'PROVISION_AND_REGISTRY_VERIFIED'
    $phase='INSTALLER'
    $installer="$bin\installation\Install-EventLog.ps1"
    Check-Inventory $bin
    $config=Installer 'Create' ''
    $null=Installer 'Verify' $config
    $phase='LAUNCH'
    $launchQpc=([double][Diagnostics.Stopwatch]::GetTimestamp()/[Diagnostics.Stopwatch]::Frequency).ToString('R',[Globalization.CultureInfo]::InvariantCulture)
    $startClock=[Diagnostics.Stopwatch]::StartNew()
    $launchUtc=[DateTime]::UtcNow.Ticks
    $requested=$true
    $null=Installer 'Launch' $config
    $record=Bound-Service 'Running'
    Bind-Running $record
    $null=Installer 'Verify' $config
    Need ((Bound-Service 'Running').ProcessId -eq $active.Id -and !$active.WaitForExit(0))
    $phase='HOST_LOG'
    $startRow=Assert-HostEvent 'COMPONENT_STARTED' ''
    $readyRow=Assert-HostEvent 'COMPONENT_READY' $startRow.writer_id
    Need ($readyRow.details.ready_scope -ceq 'HOST' -and [long]$startRow.sequence -lt [long]$readyRow.sequence -and
         $startClock.Elapsed.TotalSeconds -le 300)
    Status 'HOST_READY_VERIFIED'
    $hostPid=$active.Id
    $phase='CLIENTS'
    Invoke-Observer 'exercise' 1000
    Need (!$active.WaitForExit(0) -and (Bound-Service 'Running').ProcessId -eq $hostPid)
    $null=Installer 'Verify' $config
    Check-Inventory $bin
    $exercised=$true
    Status 'SNAPSHOTS_REPLAY_REOPEN_AND_MCP_VERIFIED'
} catch {
    $first=$phase
} finally {
    try {
        if ($owned) { Assert-Owner }
        $phase='PROCESS_CONFIRMATION'
        if ($null -ne $observer) { Need ($observer.HasExited); $observer.Dispose() }
        if ($null -ne $installation) {
            if (!$installation.WaitForExit(12000)) {
                # Settle only our own stuck Launch child before inspecting SCM.
                Need ($requested -and $first -eq 'LAUNCH')
                if (!$installation.HasExited) { $installation.Kill() }
                Need ($installation.WaitForExit(5000))
            }
            $installation.Dispose()
            $installation=$null
        }
        if ($null -ne $offline) { Need ($offline.HasExited); $offline.Dispose() }
        if ($registered) {
            if ($requested) {
                $phase='STOP'
                $cleanExit=Stop-Owned
                if (!$cleanExit) { $cleanup='EXIT_UNCONFIRMED' }
                $null=Bound-Service 'Stopped'
                $phase='DRAIN'
                try {
                    Need ($null -ne $startRow -and $null -ne $readyRow)
                    $stopped=Assert-HostEvent 'COMPONENT_STOPPED' $startRow.writer_id
                    Need ($stopped.details.reason -ceq 'CLEAN_SHUTDOWN' -and [long]$stopped.sequence -gt [long]$readyRow.sequence)
                    Status 'SCM_STOP_AND_DRAIN_VERIFIED'
                } catch { if (!$cleanup) { $cleanup='DRAIN' } }
                if ($exercised -and !$cleanup) {
                    $phase='GRADE'
                    try {
                        Invoke-Observer 'grade' 120
                        Check-Inventory $bin
                        $graded=$true
                        Status 'TWO_SIGNED_BATCHES_ACK_AND_DRAINED_LAYOUT_VERIFIED'
                    } catch { if (!$first) { $first='GRADE' } }
                }
            }
            $phase='UNREGISTER'
            Remove-OwnedRegistration
            Status 'REMOVAL_VERIFIED'
        }
        # Job-local storage is destroyed with the disposable VM. Never walk
        # or delete pre-existing directories, profiles or unresolved state.
    } catch { $cleanup=$phase }
    finally { if ($null -ne $active) { $active.Dispose() } }
}
if ($first) { Status ("HOLD PRIMARY "+$first) }
if ($cleanup) { Status ("HOLD CLEANUP "+$cleanup) }
if ($first -or $cleanup -or !$registered -or !$requested -or !$graded) { exit 1 }
Status 'PASS INSTALLED SYNTHETIC WAL AND MCP'
exit 0
