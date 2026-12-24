#requires -Version 7.2
# Manual hosted fixture. Approval flags are fixed in the reviewed source.
[CmdletBinding()]param([Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ManifestSha,[Parameter(Mandatory)][string]$ClientSha)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$progressPreference='SilentlyContinue'
$release=$true # Dedicated missing-image job only.
$fixtureStorageApproved=$true
$qualificationApproved=$true
$priorWriter=$null
$removed=$false
$removeAttempted=$false
$removalQuery=$null
$removalAbsent=$false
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
$setupRequested=$false
$barrierStep='ENTER'
$setupExit=$null
$provisionDetail=$null
$projectorSample=0
$setupRemoved=$false
$stopIssued=$false
$scPending=$false
$seenActor=0
$installation=$null
$service='UDDLLedgerService'
$sid='S-1-5-19'
$serviceAccount='NT AUTHORITY\LocalService'
$installerPin='2CE29D8FA6767D1BEF3FC59C1B521A90525401FF66091B802EB680692D4AE663'
function Need([bool]$ok) { if (!$ok) { throw 'Fixture requirement unmet' } }
function Status([string]$label) {
    Need ($label -cmatch '^[A-Z0-9_ ]{1,96}$')
    Write-Host $label
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value ('- '+$label)
}
function Inspect-Service {
    Get-CimInstance Win32_Service -Filter "Name='UDDLLedgerService'" -OperationTimeoutSec 8 -ErrorAction Stop
}
function Evidence-Reason([int]$number) {
    if ($number -lt 0x3000000 -or $number -ge 0x4000000) {return}
    $names=@(
        'INPUT','ANCHOR','WORK_PIN','WORK_IDENTITY','PARENT_PIN',
        'PARENT_IDENTITY','ROOT_PIN','ROOT_IDENTITY','ENUMERATE','EMPTY',
        'MULTIPLE','NAME','FILE_PIN','FILE_IDENTITY','ATTRIBUTES',
        'UNSAFE_ATTRIBUTES','PARENT_DESCRIPTOR','FILE_DESCRIPTOR','ENCODE','ANCHOR_CHANGED',
        'ROOT_CHANGED','ENUMERATE_AGAIN','NAME_CHANGED','FILE_CHANGED','ATTRIBUTES_CHANGED',
        'PARENT_DESCRIPTOR_CHANGED','FILE_DESCRIPTOR_CHANGED','TEMP_ROOT','MEDIA','LAYOUT',
        'TOKEN','PUBLISH','CALLBACK','MISSING_CALLBACK','PUBLISHED_IDENTITY',
        'CLEANUP'
    )
    $i=($number-0x3000000) -shr 16
    if ($i -ge $names.Count) {return}
    $reason=$names[$i]
    $native=$number -band 65535
    if ($native) {$reason+='_WIN32_'+$native}
    return $reason
}
function Assert-EvidenceSample([int]$number) {
    $reason=Evidence-Reason $number
    if ($reason) { Status ('SELFTEST_HOLD '+$reason); throw 'Evidence collection failed' }
    if ($number -lt 10000000 -or $number -ge 10002187) {
        Status 'SELFTEST_HOLD INVALID_RESULT'
        throw 'Missing self-test receipt'
    }
    $n=$number-10000000
    foreach ($key in 'INHERITED_ACE','FILE_PROTECTED','PARENT_PROTECTED','READONLY','DELETE','DELETE_CHILD','ADD_FILE') {
        $digit=$n%3
        if (!$digit) {Status ('SELFTEST_HOLD UNKNOWN_'+$key); throw 'Incomplete evidence'}
        if ($key -eq 'READONLY' -and $digit -ne 1) {Status 'SELFTEST_HOLD READONLY'; throw 'Unexpected attributes'}
        $n=[int][Math]::Floor($n/3)
    }
}
function Invoke-EvidenceSelfTest {
    Assert-Owner
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=$dotnet
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    foreach ($arg in @('exec','--depsfile',"$setup\ledgerctl.deps.json",'--runtimeconfig',
                       "$setup\ledgerctl.runtimeconfig.json","$setup\OfflineSetup.dll",'--evidence-self-test')) {
        $info.ArgumentList.Add($arg)
    }
    $exited=$false
    $childHandle=$null
    $probe=[Diagnostics.Process]::Start($info)
    try {
        $childHandle=$probe.SafeHandle
        Need ($null -ne $childHandle -and !$childHandle.IsInvalid -and !$childHandle.IsClosed)
        $out=$probe.StandardOutput.ReadToEndAsync()
        $err=$probe.StandardError.ReadToEndAsync()
        $exited=$probe.WaitForExit(30000)
        if (!$exited) { Status 'SELFTEST_HOLD TIMEOUT'; throw 'Self-test timeout' }
        Need ($out.Wait(2000) -and $err.Wait(2000) -and !$out.Result.Length -and !$err.Result.Length)
        Assert-EvidenceSample $probe.ExitCode
        Status 'NON_SERVICE_EVIDENCE_VERIFIED'
    } finally {
        if (!$exited) {
            # Only the original Process and its retained handle. Never reopen by PID.
            try {
                Need ($null -ne $childHandle -and !$childHandle.IsInvalid -and !$childHandle.IsClosed -and
                    [object]::ReferenceEquals($probe.SafeHandle,$childHandle))
                $exited=$probe.WaitForExit(0)
                if (!$exited) {
                    try { $probe.Kill() } catch { } # It may have exited between checks.
                    $exited=$probe.WaitForExit(5000)
                }
            } catch { $exited=$false }
            if (!$exited) { $script:cleanup='SELFTEST_EXIT_UNCONFIRMED' }
            try { $probe.Dispose() } catch { } # Preserve the first failure.
        } else { $probe.Dispose() }
    }
}
function Provision-Label([uint32]$detail) {
    $script:projectorSample=0
    $script:projectorReason=$null
    if ($detail -ge 0x3000000 -and $detail -lt 0x4000000) {
        $script:projectorReason=Evidence-Reason $detail
        if ($script:projectorReason) { return 'EXIT_6 POSSIBLE_EFFECT IO_ERROR RENAME_PROJECTOR WIN32_5' }
        return
    }
    if ($detail -ge 10000000 -and $detail -lt 10002187) {
        $sample=$detail-10000000
        if ([Math]::Floor($sample/27)%3 -eq 0) { return } # a verified sample always knows read-only
        $script:projectorSample=$sample
        return 'EXIT_6 POSSIBLE_EFFECT IO_ERROR RENAME_PROJECTOR WIN32_5'
    }
    if ($detail -ge 0x100000 -and $detail -lt 0x290000) {
        $prefix='EXIT_6 POSSIBLE_EFFECT IO_ERROR '
        if ($detail -eq 0x100000) { return ($prefix+'UNKNOWN') }
        if ($detail -eq 0x110000) { return ($prefix+'AMBIGUOUS') }
        $native=$detail -band 65535
        $slot=($detail -shr 16)-0x12
        $operations=@(
            'CREATE_STAGE','RENAME_SERVICE_ROOT','RENAME_CHECKPOINT_ROOT','RENAME_STAGE',
            'RENAME_PROJECTOR','RENAME_DESCRIPTOR','RENAME_CREDENTIAL','RENAME_CHECKPOINT_IDENTITY',
            'RENAME_CHECKPOINT_REQUESTS','RENAME_CHECKPOINT_REGISTRATIONS','RENAME_CHECKPOINT_HISTORY',
            'RENAME_SERVICE_REQUESTS','RENAME_SERVICE_REGISTRATIONS','RENAME_SERVICE_HISTORY',
            'RENAME_CANDIDATES','RENAME_SLOT','RENAME_PENDING','RENAME_STATE','RENAME_CONFIRM',
            'RENAME_COMMIT','RENAME_BINDING','RENAME_RESTORE','RENAME_PENDING_OR_RESTORE'
        )
        if ($native -notin 0,80,183 -and $slot -ge 0 -and $slot -lt $operations.Count) {
            return ($prefix+$operations[$slot]+' WIN32_'+$native)
        }
        return
    }
    # Mirror OfflineSetup.ProvisionError. Decode only assigned combinations.
    $local=@('','CALL_EXCEPTION','UNEXPECTED_STDERR','SUCCESS_RECEIPT_INVALID','SUCCESS_CONTRACT','SCM_PROGRESS')
    if ($detail -ge 80001 -and $detail -le 80005) { return $local[$detail-80000] }
    if ($detail -lt 81000 -or $detail -ge 90000) { return }
    $exitGroup=[int][Math]::Floor(($detail-80000)/1000)
    if ($exitGroup -notin 1,2,3,4,5,6,9) { return }
    $exitLabel=if ($exitGroup -eq 9) { 'OTHER' } else { [string]$exitGroup }
    $outcome=[int][Math]::Floor(($detail%1000)/100)
    $index=$detail%100
    if ($outcome -eq 3) {
        $errors=@('','OVERSIZED','INVALID_FIELDS','INVALID_JSON')
        if ($index -in 1,2,3) { return ('EXIT_'+$exitLabel+' RECEIPT_'+$errors[$index]) }
        return
    }
    $outcomes=@('OUTCOME_MISSING','NOT_STARTED','POSSIBLE_EFFECT','','OUTCOME_INVALID')
    $codes=@(
        'OTHER', 'ADMINISTRATION_FAILED', 'INVALID_ARGUMENT', 'SERVICE_CONFIGURATION_UNAVAILABLE',
        'SERVICE_IDENTITY_REQUIRED', 'SERVICE_REGISTRY_INVALID', 'SERVICE_BINDING_MISMATCH',
        'SERVICE_STORAGE_UNTRUSTED', 'DUPLICATE_INSTANCE', 'IDENTITY_MISMATCH', 'GENESIS_CONFLICT',
        'RESOURCE_LIMIT', 'INTERRUPTED', 'IO_ERROR', 'INTERNAL_ERROR', 'ACCESS_DENIED', 'OUTPUT_EXISTS',
        'DURABILITY_UNCERTAIN', 'RECOVERY_REQUIRED', 'SERVICE_SETUP_RECOVERY_REQUIRED',
        'PROJECTOR_NOT_INSTALLED', 'PROJECTION_ENGINE_MISMATCH', 'PROJECTION_STAGE_INVALID',
        'PROJECTION_RECOVERY_REQUIRED', 'JOURNAL_CREDENTIAL_UNAVAILABLE', 'CHECKPOINT_CONFLICT',
        'CHECKPOINT_IDENTITY_MISMATCH', 'CHECKPOINT_INVALID', 'CHECKPOINT_MISSING',
        'CHECKPOINT_ROLLBACK', 'CHECKPOINT_UNKNOWN', 'LEDGER_HISTORY_INCOMPLETE',
        'LEDGER_IDENTITY_MISMATCH', 'HISTORY_EVIDENCE_UNAVAILABLE', 'CONFIG_CORRUPT',
        'UNSUPPORTED_PLATFORM', 'EVENT_LOG_PERSISTENCE_FAILED', 'REQUEST_CONFLICT',
        'REQUEST_EVIDENCE_INVALID', 'REQUEST_EVIDENCE_UNAVAILABLE', 'REQUEST_RECOVERY_REQUIRED',
        'BLOCK_GUID_CONFLICT', 'DEPENDENCY_UNRESOLVED', 'CONFIG_IDENTITY_MISMATCH', 'CONFIG_LOAD_FAILED',
        'CONFIG_PUBLICATION_UNCERTAIN', 'LOCATION_UNAVAILABLE', 'LOCATION_IDENTITY_UNAVAILABLE',
        'UNSUPPORTED_VERSION', 'GENESIS_MISMATCH', 'GENESIS_BINDING_INCOMPLETE', 'HASH_MISMATCH',
        'LEDGER_HISTORY_CORRUPT', 'HISTORY_CHECKPOINT_UNKNOWN', 'BAD_SIGNATURE', 'BAD_FRAME',
        'NOT_AUTHORIZED', 'AUTHORITY_UNRESOLVED', 'RECOVERY_UNCERTAIN', 'DATABASE_PROOF_INVALID',
        'DATABASE_PROOF_REQUIRED', 'SERVICE_OPERATION_REQUIRED', 'SERVICE_ROUTING_REQUIRED'
    )
    if ($outcome -lt $outcomes.Count -and $index -lt $codes.Count) {
        return ('EXIT_'+$exitLabel+' '+$outcomes[$outcome]+' '+$codes[$index])
    }
}

function Provision-Presence([string]$relative,[bool]$directory) {
    # Walk fixed fixture leaves only. Never follow a reparse point or read contents.
    $path=$root
    $parts=$relative.Split('\')
    for ($i=0; $i -lt $parts.Count; $i++) {
        $path=[IO.Path]::Combine($path,$parts[$i])
        try { $attr=[IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException] { return 'ABSENT' }
        catch [IO.DirectoryNotFoundException] { return 'ABSENT' }
        catch { return 'UNKNOWN' }
        if ($attr -band [IO.FileAttributes]::ReparsePoint) { return 'UNKNOWN' }
        try { $null=Resource-Id $path ($directory -or $i -lt $parts.Count-1) }
        catch { return 'UNKNOWN' }
    }
    return 'PRESENT'
}

function Report-Provision {
    if (!$provisionDetail) { return }
    Status ('SETUP_PROVISION '+$provisionDetail)
    if (!$setupRemoved -or !$setupRequested -or $requested -or
        (!$provisionDetail.EndsWith(' ADMINISTRATION_FAILED',[StringComparison]::Ordinal) -and
         $provisionDetail -cnotmatch '^EXIT_6 POSSIBLE_EFFECT IO_ERROR( |$)')) { return }
    Assert-Owner
    if ($provisionDetail -ceq 'EXIT_6 POSSIBLE_EFFECT IO_ERROR RENAME_PROJECTOR WIN32_5') {
        if ($script:projectorReason) { Status ('SETUP_EVIDENCE_HOLD '+$script:projectorReason) }
        # Mirror ProjectorEvidence.Encode. A missing observation proves nothing.
        $fields=@('PARENT_ADD_FILE','PARENT_DELETE_CHILD','FILE_DELETE','FILE_READONLY',
                  'PARENT_PROTECTED','FILE_PROTECTED','FILE_INHERITED_ACE')
        $states=@('UNKNOWN','FALSE','TRUE')
        $n=$script:projectorSample
        for ($i=$fields.Count-1; $i -ge 0; $i--) {
            Status ('SETUP_ACCESS '+$fields[$i]+' '+$states[$n%3])
            $n=[int][Math]::Floor($n/3)
        }
        $reparse=if ($script:projectorSample) { 'FALSE' } else { 'UNKNOWN' }
        Status ('SETUP_ACCESS REPARSE '+$reparse)
        Status 'SETUP_ACCESS ENFORCEMENT UNKNOWN'
    }
    $markers=[ordered]@{
        SERVICE_ROOT='work\service\instance'
        CHECKPOINT_ROOT='work\checkpoints\instance'
        STAGE='work\data\ABC\.uddl-wal-stages'
        PROJECTOR='work\service\instance\sqlite3.projector.dll'
        DESCRIPTOR='work\service\instance\projection-engine.v1.json'
        CREDENTIAL='work\service\instance\journal-credential.v1'
        CHECKPOINT_IDENTITY='work\checkpoints\instance\identity'
    }
    foreach ($key in $markers.Keys) {
        $state=Provision-Presence $markers[$key] ($key -in 'SERVICE_ROOT','CHECKPOINT_ROOT','STAGE')
        Status ('SETUP_MARKER '+$key+' '+$state)
    }
}

function Setup-ExitLabel($record) {
    # CIM exposes both as uint32. Only ERROR_SERVICE_SPECIFIC_ERROR gives
    # meaning to the second code. Phase numbers follow OfflineSetup.Phase.
    $code=$null
    try {
        $code=$record.ExitCode
        if ($code -isnot [uint32]) { return 'WIN32_UNKNOWN' }
        $label='WIN32_'+$code
        if ($code -ne 1066) { return $label }
        $detail=$record.ServiceSpecificExitCode
        if ($detail -is [uint32]) {
            $names=@('UNKNOWN','DISPATCH','ADMISSION','IDENTITY','FRESH_ROOTS','INSTANCE','GENESIS',
                'REGISTRY_INPUT','PROVISION','REGISTRY_PUBLISH','SERVICE_LOG','ACCESS','STOP')
            $name=if ($detail -lt $names.Count) { $names[$detail] } else { 'UNKNOWN' }
            $script:provisionDetail=Provision-Label $detail
            if ($provisionDetail) { $name='PROVISION' }
            return ($label+' SPECIFIC_'+$detail+' '+$name)
        }
    } catch { if ($code -isnot [uint32]) { return 'WIN32_UNKNOWN' } }
    return 'WIN32_1066 SPECIFIC_UNKNOWN'
}
function Bound-Service([string]$state) {
    $record=Inspect-Service
    Need ($null -ne $record -and $record.PathName -ceq $image -and $record.StartMode -eq 'Manual' -and
        $record.ServiceType -eq 'Own Process' -and
        $record.StartName -ieq $serviceAccount -and ($state -eq '*' -or $record.State -eq $state))
    Need ([Security.Principal.NTAccount]::new($record.StartName).Translate([Security.Principal.SecurityIdentifier]).Value -ceq $sid)
    if ($record.State -eq 'Stopped') {
        Need ($record.ProcessId -eq 0)
        if ($setupRequested -and !$setupExit -and ($phase -eq 'SETUP_BARRIER' -or $first -eq 'SETUP_BARRIER')) {
            # Snapshot the first bound observation before registration removal.
            $where=if ($stopIssued) { 'AFTER_STOP' } elseif ($first) { 'CLEANUP' } else { 'BARRIER' }
            $script:setupExit=$where+' '+(Setup-ExitLabel $record)
        }
    }
    return $record
}
function Budget-Left($timer,[int]$cap) {
    $left=75000-$timer.ElapsedMilliseconds
    Need ($left -gt 0)
    return [int][Math]::Min([long]$cap,[long]$left)
}
function Run-OwnedSc([ValidateSet('create','start','config','stop','delete','query')][string]$verb,$timer) {
    Need (!$scPending)
    $limit=Budget-Left $timer 12000
    $psi=[Diagnostics.ProcessStartInfo]::new($sc)
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.ArgumentList.Add($verb)
    $psi.ArgumentList.Add($service)
    if ($verb -eq 'create') {
        foreach ($arg in @('type=','own','start=','demand','binPath=',$image,'obj=',$serviceAccount)) {
            $psi.ArgumentList.Add($arg)
        }
    } elseif ($verb -eq 'config') {
        $psi.ArgumentList.Add('binPath=')
        $psi.ArgumentList.Add($dispatchImage)
    }
    $op=[Diagnostics.Process]::Start($psi)
    $script:scPending=$true
    try {
        $out=$op.StandardOutput.ReadToEndAsync()
        $err=$op.StandardError.ReadToEndAsync()
        Need ($op.WaitForExit($limit))
        $script:scPending=$false
        Need ($out.Wait((Budget-Left $timer 1000)) -and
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
        Need (!$process.HasExited -and $process.MainModule.FileName -ieq $actorPath)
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
    Need ($registered -and ($setupRequested -xor $requested) -and $record.ProcessId -gt 0 -and $record.State -eq 'Running')
    Need (!$seenActor -or $seenActor -eq $record.ProcessId)
    $script:seenActor=$record.ProcessId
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
    Need ($registered -and ($setupRequested -xor $requested) -and !$scPending -and $null -eq $installation)
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $sent=$stopIssued
    $seen=$seenActor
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
                $script:stopIssued=$true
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
    Need ($registered -and !$scPending -and $null -eq $installation)
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $null=Bound-Service 'Stopped'
    Need ((Run-OwnedSc 'delete' $timer) -eq 0)
    do {
        $rc=Run-OwnedSc 'query' $timer
        if ($rc -eq 1060) {
            $script:removalQuery=$rc
            $script:removalAbsent=($null -eq (Inspect-Service))
            Need $removalAbsent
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
    if ($line -cmatch '\A(HOLD OPEN_WRITER (LAUNCH|CLOCK_READ|CLOCK_CHECK|FIRST_RESPONSE|PROJECTOR_UNAVAILABLE|RECONSTRUCT_STATUS|REOPEN_RESPONSE|OPEN_CHECK|INITIAL_STATUS|CLIENT_EXIT|DLL_LOAD|DLL_PATH|PATH_ENCODING|QPC|ARGUMENTS|STATUS_REPLY|PROJECTION_FAILED) CLOCK_[01] EXIT_[012X] (NO_RESULT|RC_([0-9]|1[0-9]|2[0-8])_([0-9]{1,5}|NONE) (UNKNOWN|PROJECTOR_UNAVAILABLE|PROJECTOR_NOT_INSTALLED|REPLAY_IN_PROGRESS|REPLAY_RECOVERY_REQUIRED|PROJECTION_RECOVERY_REQUIRED|RECOVERY_REQUIRED|REPLAY_REOPEN_REQUIRED|PROJECTION_LEASE_UNRESOLVED|SERVICE_BINDING_MISMATCH|SERVICE_RESPONSE_INVALID|SERVICE_OPERATION_REQUIRED|EVENT_LOG_UNAVAILABLE|EVENT_LOG_PERSISTENCE_FAILED|AUTHENTICATION_FAILED|NATIVE_TARGET_UNAVAILABLE|REPLAY_FAILED|PROJECTION_UNAVAILABLE|NATIVE_ADAPTER_FAILURE|CLIENT_BINDING_UNAVAILABLE|PROJECTION_FENCE_UNAVAILABLE|READ_BARRIER_UNAVAILABLE|NATIVE_CALL_INVALID|RESOURCE_LIMIT|IDENTITY_MISMATCH|SIGNING_IDENTITY_UNAVAILABLE|LOCATION_IDENTITY_UNAVAILABLE|SQL_LOGIC_ERROR)))(?:\r?\n(OPEN_STATUS (UNKNOWN|READY|UNAVAILABLE|APPLICATION_OFFLINE|NOT_INSTALLED|FAILED|FAILED_SCHEMA|FAILED_GUID|FAILED_EVENT|FAILED_VALUE|FAILED_CORRUPT|FAILED_NOTADB|FAILED_REPLAY|SKIPPED) LOG_SUFFIX_[01]))?(?:\r?\n(BRIDGE RC_[0-9]{1,5} (?:NATIVE_CALL_INVALID|NATIVE_ADAPTER_FAILURE|READ_BARRIER_UNAVAILABLE|PROJECTION_FENCE_UNAVAILABLE|REPLAY_FAILED|REPLAY_IN_PROGRESS|SERVICE_RESPONSE_INVALID|EVENT_LOG_PERSISTENCE_FAILED|MULTIPLE|CONFIG_FAILED|NONE|OTHER)))?\z') {
        $primary=$Matches[1]
        $extra=$Matches[7]
        $bridge=$Matches[9]
        Status $primary
        if ($extra) { Status $extra }
        if ($bridge) { Status $bridge }
    }
    if ($line -cmatch '\A(HOLD LOG_WRITER)\r?\n(WRITER_CHECK (?:UNKNOWN|LOG_READ|LOG_DIRECTORY|LOG_SEGMENT|LOG_OPEN|LOG_COMPLETE|LOG_JSON|LOG_SEQUENCE|START_RECORDS|START_SET|START_UNIQUE|OBSERVATION|PROCESS|ASSEMBLY|CLIENT_BINDING|MODULES|READY|READY_CLOCK|READY_RECORDS|READY_START|READY_SEQUENCE|READY_MISSING|READY_INPUT|READY_LOCATION|READY_GENERATION|READY_DATABASE|READY_ORDER|SQLITE3_COUNT|SQLITE3_MATCH|NETHOST_COUNT|NETHOST_MATCH|HOSTFXR_COUNT|HOSTFXR_MATCH|CORECLR_COUNT|CORECLR_MATCH))\z') {
        $primary=$Matches[1]
        $detail=$Matches[2]
        Status $primary
        Status $detail
    }
    if ($line -cmatch '\A(HOLD APPEND_REPLAY)\r?\n(APPEND_CHECK SNAPSHOTS (?:TIMEOUT|CLIENT_PIPE|IO|FORMAT|CLIENT_SIGNAL|MANAGEMENT|TARGET|PROJECTION_FAILED|REPLAY_FAILED|SIBLINGS|REDIRECTION|FILE_KIND|IDENTITY|STAGING|JOURNAL|COMPANIONS|PRIOR_HISTORY|EFFECT_COUNT|PAYLOAD|EVENT_KIND|ASSERTION|OTHER))\r?\n(SNAP_CHECK (?:UNKNOWN|FRESH_(?:OPEN|PREPARE|ROW_[1-6]|DONE|FINALIZE|CLOSE)|HELD_(?:ROW_[23]|DONE|FINALIZE|CLOSE)|RETAINED_(?:OPEN|PREPARE)) (?:UNKNOWN|NO_RETURN|RETURNED|UNEXPECTED_RC|INTEGER_TYPE|INTEGER_VALUE|TEXT_TYPE|TEXT_SIZE|TEXT_VALUE|BLOB_TYPE_SIZE|BLOB_VALUE|READONLY|OPEN_RESULT) (?:NO_RC|RC_(?:[0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])) (?:UNCONFIRMED|EXIT_[012]|EXIT_OTHER))\r?\n(SNAP_DETAIL (?:UNKNOWN|READ_BARRIER_UNAVAILABLE|REPLAY_IN_PROGRESS|PROJECTION_LEASE_UNRESOLVED|PROJECTION_CHECKPOINT_CHANGED|GENERATION_UNAVAILABLE|DATABASE_LOCKED) MS_(?:UNAVAILABLE|[0-9]{1,6}))\z') {
        $primary=$Matches[1]
        $detail=$Matches[2]
        $snapshotCheck=$Matches[3]
        $snapshotDetail=$Matches[4]
        Status $primary
        Status $detail
        Status $snapshotCheck
        Status $snapshotDetail
    }
    if ($line -cmatch '\A(HOLD APPEND_REPLAY)\r?\n(APPEND_CHECK (?:READER_WINDOW|INITIAL_LAYOUT|APPEND_COMMIT|APPEND_HISTORY|APPEND_EFFECTS|APPEND_STATUS|APPEND_CHECKPOINT|SNAPSHOTS|COMMIT_LAYOUT|REPLAY_REQUEST|REPLAY_ACK|RETIRE|REPLAY_STATUS|REPLAY_CHECKPOINT|FRESH_READ|REPLAY_LAYOUT|REPLAY_HISTORY) (?:TIMEOUT|CLIENT_PIPE|IO|FORMAT|CLIENT_SIGNAL|MANAGEMENT|TARGET|PROJECTION_FAILED|REPLAY_FAILED|SIBLINGS|REDIRECTION|FILE_KIND|IDENTITY|STAGING|JOURNAL|COMPANIONS|PRIOR_HISTORY|EFFECT_COUNT|PAYLOAD|EVENT_KIND|ASSERTION|OTHER))\z') {
        $primary=$Matches[1]
        $detail=$Matches[2]
        Status $primary
        Status $detail
    }
    if ($line -cmatch '^HOLD (ADMISSION|VERIFIER|PINS|BIND|MODULE_(WRITER|READER|SERVICE)|LOG_(WRITER|READER|SERVICE)|CLIENT_PROVISION|OPEN_(WRITER|READER)|BASE_COMMIT|APPEND_REPLAY|REOPEN|MCP|POST_MCP|CLIENT_CLOSE|DRAINED_EVIDENCE)$') { Status $line }
    Need ($code -eq 0 -and !$stderr.Result -and $line -ceq ('VERIFIED '+$mode.ToUpperInvariant()))
}
function Check-Inventory([string]$path,[int]$extra=0) {
    Need ((Get-FileHash -LiteralPath $manifest).Hash -eq $ManifestSha)
    Need (@(Get-ChildItem -LiteralPath $path -File -Force -Recurse).Count -eq ($packageInfo.files.Count+$extra))
    foreach ($entry in $packageInfo.files) {
        $p=[IO.Path]::GetFullPath([IO.Path]::Combine($path,$entry.path))
        Need ($p.StartsWith($path+'\',[StringComparison]::OrdinalIgnoreCase))
        $file=Get-Item -LiteralPath $p -Force
        Need (!($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $file.Length -eq $entry.bytes -and
            (Get-FileHash -LiteralPath $p).Hash -eq $entry.sha256)
    }
    Need ((Get-FileHash -LiteralPath "$path\installation\Install-EventLog.ps1").Hash -ceq $installerPin)
}
function Check-SetupInputs {
    Check-Inventory $setup 2
    foreach ($file in $setupPins.Keys) {
        Need ((Get-FileHash -LiteralPath $file).Hash -ceq $setupPins[$file])
    }
}
function Wait-SetupBarrier($timer) {
    do {
        $script:barrierStep='OWNER'
        Assert-Owner
        $script:barrierStep='DEADLINE'
        Need ($timer.ElapsedMilliseconds -lt 120000)
        $script:barrierStep='OBSERVE'
        $record=Bound-Service '*'
        $script:barrierStep='DEADLINE'
        Need ($timer.ElapsedMilliseconds -lt 120000)
        $script:barrierStep='PID'
        if ($record.ProcessId -gt 0) {
            Need (!$seenActor -or $seenActor -eq $record.ProcessId)
            $script:seenActor=$record.ProcessId
        }
        if ($record.State -eq 'Running') {
            $script:barrierStep='BIND'
            Bind-Running $record
            $script:barrierStep='DEADLINE'
            Need ($timer.ElapsedMilliseconds -lt 120000)
            return
        }
        $script:barrierStep='STATE'
        Need ($record.State -eq 'Start Pending')
        Start-Sleep -Milliseconds 250
    } while ($true)
}
function Resource-Id([string]$path,[bool]$directory) {
    return [ReceiptNative]::Identity($path,$directory)
}
function Check-SetupProof {
    Assert-Owner
    Need ((Resource-Id $proof $false) -ceq $proofId)
    Need ([IO.FileInfo]::new($proof).Length -le 65536)
    $bytes=[IO.File]::ReadAllBytes($proof)
    Need ($bytes.Length -le 65536 -and
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -ceq $proofHash)
    $row=[Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable
    Need ($row -is [Collections.IDictionary] -and $row.format -ceq 'UDDL-SCM-PROVISION' -and
        $row.version -is [long] -and $row.version -eq 1 -and $row.process_id -is [long] -and
        $row.start_ticks -is [string] -and $row.access_sha256 -is [string] -and
        $row.access_sha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $row.registry_id -ceq ([guid]$id).ToString('D') -and $row.service_sid -ceq $sid -and
        $row.process_id -eq $active.Id -and $row.start_ticks -ceq $hostStamp.ToString() -and
        $row.state_id -ceq (Resource-Id $stateRoot $true) -and
        $row.log_id -ceq (Resource-Id "$stateRoot\eventlog" $true) -and
        $row.registry_file_id -ceq (Resource-Id $registry $false) -and
        $row.registry_sha256 -ceq (Get-FileHash -LiteralPath $registry).Hash.ToLowerInvariant() -and
        (Resource-Id $proof $false) -ceq $proofId)
}
function Installer([string]$action,[string]$expected) {
    $argsList=@('-NoLogo','-NoProfile','-NonInteractive','-File',$installer,'-Action',$action,
        '-Deployment',$deployment,'-StateRoot',$stateRoot,'-ServiceSid',$sid,'-CollectorSid',$collector,
        '-ScmProvisioningSha256',$proofHash)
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
        # Only live observations must coexist with the service's read/write segment.
        $share=if ($event -ceq 'COMPONENT_STOPPED') { [IO.FileShare]::Read } else { [IO.FileShare]::ReadWrite }
        $stream=[IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share)
        try {
            # Snapshot the initial extent only. A record is complete only after its LF.
            $length=$stream.Length
            if (!$length) { continue }
            Need ($length -le 16MB)
            $bytes=[byte[]]::new($length)
            $stream.ReadExactly($bytes,0,$bytes.Length)
            Need ($bytes[-1] -eq 10)
        } finally { $stream.Dispose() }
        foreach($line in [Text.UTF8Encoding]::new($false,$true).GetString($bytes,0,$bytes.Length-1).Split([char]10)) {
            Need (![string]::IsNullOrWhiteSpace($line))
            $row=ConvertFrom-Json -AsHashtable -InputObject $line
            if ($row.component -ceq 'LEDGER_SERVICE' -and $row.sink -ceq 'SERVICE' -and
                $row.evidence_origin -ceq 'OBSERVED' -and $row.event -ceq $event -and
                (!$priorWriter -or $row.writer_id -cne $priorWriter)) { $row }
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
    $dispatchImage='"'+$bin+'\ledgerctl.exe" service dispatch --registry "'+$registry+'"'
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
    $setupPins=@{}
    foreach ($file in @($dotnet,"$setup\ReceiptNative.cs","$setup\OfflineSetup.dll")) {
        $setupPins[$file]=(Get-FileHash -LiteralPath $file).Hash
    }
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
    # Future same-job separately pinned probe build only. No fallback.
    $reconPin=$env:RECONSTRUCTION_PIN
    Need ($reconPin -cmatch '^[0-9a-f]{64}$')
    $probe=Join-Path $parent 'snapshot-compile\reconstruct.exe'
    Need ((Get-FileHash -LiteralPath $probe).Hash -eq $reconPin)
    Assert-Owner
    [FreshDirectory]::Create("$root\reserve",'Operator')
    [FreshDirectory]::Create("$root\reconstruction",'Operator')
    $reserveId=[ReceiptNative]::Identity("$root\reserve",$true)
    $roleId=[ReceiptNative]::Identity("$root\reconstruction",$true)
    Need ($reserveId -cne $roleId -and @(Get-ChildItem -Force -LiteralPath "$root\reserve").Count -eq 0)
    $staged="$root\reconstruction\reconstruct.exe"
    [IO.File]::Copy($probe,$staged,$false)
    $probeId=[ReceiptNative]::Identity($staged,$false)
    Need ((Get-FileHash -LiteralPath $staged).Hash -eq $reconPin -and
        [ReceiptNative]::Identity($staged,$false) -ceq $probeId)
    Invoke-Observer 'preflight' 120
    Status 'NON_SERVICE_PREFLIGHT_VERIFIED'
    $phase='EVIDENCE_SELFTEST'
    Check-SetupInputs
    Invoke-EvidenceSelfTest
    $phase='SETUP_INPUTS'
    Check-SetupInputs
    $actorPath=$dotnet
    $image='"'+$dotnet+'" exec --depsfile "'+$setup+'\ledgerctl.deps.json" --runtimeconfig "'+
        $setup+'\ledgerctl.runtimeconfig.json" "'+$setup+'\OfflineSetup.dll" '+$id+' '+$sid
    $phase='REGISTER'
    Assert-Owner
    Need ($null -eq (Inspect-Service))
    Need ((Run-OwnedSc 'create' ([Diagnostics.Stopwatch]::StartNew())) -eq 0)
    $registered=$true
    $null=Bound-Service 'Stopped'
    $phase='SETUP_START'
    Assert-Owner
    $setupClock=[Diagnostics.Stopwatch]::StartNew()
    $launchUtc=[DateTime]::UtcNow.Ticks
    $setupRequested=$true
    Need ((Run-OwnedSc 'start' $setupClock) -eq 0)
    $phase='SETUP_BARRIER'
    Wait-SetupBarrier $setupClock
    # RUNNING here is a finite setup barrier only. No serving readiness.
    $phase='SETUP_PROOF'
    $proof="$stateRoot\scm-provision.v1.json"
    $proofId=Resource-Id $proof $false
    $proofHash=(Get-FileHash -LiteralPath $proof).Hash.ToLowerInvariant()
    Check-SetupProof
    Check-SetupInputs
    Bind-Running (Bound-Service 'Running')
    $phase='SETUP_STOP'
    Need (Stop-Owned)
    $stoppedSetup=Bound-Service 'Stopped'
    Need ($null -ne $stoppedSetup.ExitCode -and $stoppedSetup.ExitCode -eq 0)
    $phase='SETUP_CONTINUITY'
    Check-SetupProof
    Check-SetupInputs
    Status 'SCM_PROVISION_EXIT_VERIFIED'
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
    $phase='DISPATCH_BINDING'
    Check-SetupProof
    $null=Bound-Service 'Stopped'
    Need ((Run-OwnedSc 'config' ([Diagnostics.Stopwatch]::StartNew())) -eq 0)
    $image=$dispatchImage
    $actorPath="$bin\ledgerctl.exe"
    $null=Bound-Service 'Stopped'
    Check-SetupProof
    $active.Dispose()
    $active=$null
    $setupRequested=$false
    $stopIssued=$false
    $seenActor=0
    $hostStamp=0L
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
    # QAC08. Same existing SCM owner scope, unchanged normal dispatch only.
    # Retain the launch process until confirmed exit. Never grant from this patch.
    $phase='RECOVERY_CLIENTS'
    Need ([ReceiptNative]::Identity("$root\reserve",$true) -ceq $reserveId -and
        [ReceiptNative]::Identity("$root\reconstruction",$true) -ceq $roleId -and
        [ReceiptNative]::Identity($staged,$false) -ceq $probeId -and
        (Get-FileHash -LiteralPath $staged).Hash -eq $reconPin)
    $psi=[Diagnostics.ProcessStartInfo]::new($python)
    $psi.UseShellExecute=$false
    $psi.WorkingDirectory=$product
    $psi.RedirectStandardInput=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
    $psi.Environment['UDDL_TEST_RELEASE']='REVIEWED_LOCAL_SERVICE_ONCE'
    $psi.Environment['PW_EXECUTABLE']="$PSHOME\pwsh.exe"
    $psi.Environment['DOTNET_ROOT']=$dotroot
    $psi.Environment['APPLICATION_ROOT']=$profileRoot
    $psi.Environment['HOST_PID']=$hostPid.ToString()
    $psi.Environment['HOST_START']=$hostStamp.ToString()
    $psi.Environment['HOST_WRITER']=$startRow.writer_id
    $psi.Environment['LAUNCH_QPC']=$launchQpc
    $psi.Environment['INSTALL_CONFIG']=$config
    $psi.Environment['OWNER_DISPATCH']=$dispatchImage
    $psi.Environment['RECONSTRUCTION_PIN']=$reconPin
    $psi.Environment['MISSING_FIXTURE_OWNER']=$root
    foreach($arg in @('-IBu',"$PSScriptRoot\observer_entry.py",$root)) { $psi.ArgumentList.Add($arg) }
    $budget=[Diagnostics.Stopwatch]::StartNew()
    $observer=[Diagnostics.Process]::Start($psi)
    try {
        $stderr=$observer.StandardError.ReadToEndAsync()
        foreach($expected in @('STOP1','OBSERVE','OBSERVE','OBSERVE','RESTART','STOP2','REMOVE','COMPARED')) {
            $remaining=1000000-$budget.ElapsedMilliseconds
            Need ($remaining -gt 0)
            $line=$observer.StandardOutput.ReadLineAsync()
            Need ($line.Wait([int]$remaining))
            $word=$line.Result
            if ($expected -ceq 'STOP1' -and $word -is [string] -and $word.Length -le 448 -and $word -cmatch '\AHOLD INCOMPLETE FINAL_CHECKPOINT UNKNOWN PREDICATE (CHECKPOINT (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER) KEYS (?:MATCH|DIFFER|NA)) (ID (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) GENERATION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE))) (HISTORY_REVISION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) APPLIED_EVENT_COUNT (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE))) (STATE (?:READY|REBUILDING|RECONCILING|FAILED|NOT_INSTALLED|UNAVAILABLE|NULL|MISSING|OTHER) GATE (?:REPLAY_IN_PROGRESS|RECOVERY_REQUIRED|RECONSTRUCTION_REQUIRED|REPLAY_FAILED|NOT_INSTALLED|PROJECTOR_UNAVAILABLE|NULL|MISSING|OTHER)) (PROJECTOR (?:AVAILABLE|OWNERSHIP_UNRESOLVED|APPLICATION_OFFLINE|CONNECTION_UNAVAILABLE|UNKNOWN|NULL|MISSING|OTHER)) (LAST_GENERATION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) CURRENT_GENERATION (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER) CURRENT_COUNT (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER))\z') {
                $parts = $Matches
                Status 'HOLD INCOMPLETE'
                Status 'RECOVERY_CHECK FINAL_CHECKPOINT UNKNOWN PREDICATE'
                foreach ($index in 1..6) { Status $parts[$index] }
                throw 'incomplete'
            }
            if ($word -cmatch '\AHOLD INCOMPLETE (?:ADMISSION|VERIFIER|LEASE|JOB|PROBE_PIN|OWNER|REGISTRY|RESERVE|BINDINGS|CLIENTS|CLIENT_PROVISION|MODULE_SERVICE|LOG_SERVICE|OPEN_WRITER|MODULE_WRITER|LOG_WRITER|BASE_COMMIT|OPEN_READER|MODULE_READER|LOG_READER|APPEND_REPLAY|REOPEN|MCP|POST_MCP|CLIENT_CLOSE|BASELINE|REPLAY_LOOKUP|REPLAY_STATE|REPLAY_GENERATION|FINAL_CHECKPOINT|BATCH_COUNT|FINAL_BINDINGS|FINAL_HISTORY|SPOOL|RESULT_ENCODE|RESULT_EXCLUSIVE|PRE_STOP|LIVE_GROUP|UNKNOWN) (?:NONE|UNKNOWN|MAPPED_NAMES|MAIN_NAMES|LIVE_IDS|UNEXPECTED_MEMBER|MISSING_LEAF|DEPLOYMENT|CONFIGURATION|REGISTRATION|INITIAL_PINS|LAUNCH|CLOCK_READ|CLOCK_CHECK|FIRST_RESPONSE|PROJECTOR_UNAVAILABLE|RECONSTRUCT_STATUS|REOPEN_RESPONSE|OPEN_CHECK|INITIAL_STATUS|CLIENT_EXIT|DLL_LOAD|DLL_PATH|PATH_ENCODING|QPC|ARGUMENTS|STATUS_REPLY|PROJECTION_FAILED|READER_WINDOW|INITIAL_LAYOUT|APPEND_COMMIT|APPEND_HISTORY|APPEND_EFFECTS|APPEND_STATUS|APPEND_CHECKPOINT|SNAPSHOTS|COMMIT_LAYOUT|REPLAY_REQUEST|REPLAY_ACK|RETIRE|REPLAY_STATUS|REPLAY_CHECKPOINT|FRESH_READ|REPLAY_LAYOUT|REPLAY_HISTORY) (?:TIMEOUT|CLIENT_PIPE|IO|FORMAT|CLIENT_SIGNAL|MANAGEMENT|TARGET|PROJECTION_FAILED|REPLAY_FAILED|SIBLINGS|REDIRECTION|FILE_KIND|IDENTITY|STAGING|JOURNAL|COMPANIONS|PRIOR_HISTORY|EFFECT_COUNT|PAYLOAD|EVENT_KIND|ASSERTION|OTHER|PREDICATE)\z') {
                Status 'HOLD INCOMPLETE'
                Status ('RECOVERY_CHECK '+$word.Substring(16))
                throw 'incomplete'
            }
            if ($word -cmatch '\AHOLD (COMPANIONS_RETAINED|PRESENT_BEFORE_OPEN|ACTIVITY_BEFORE_OPEN|PROJECTOR_UNAVAILABLE|INCOMPLETE)\z') {
                Status $word
                throw 'incomplete'
            }
            Need ($word -ceq $expected)
            if ($word -ceq 'COMPARED') {break}
            Assert-Owner
            Need ($registered -and !$setupRequested -and !$scPending -and $image -ceq $dispatchImage)
            if ($word -in 'STOP1','STOP2') {
                $phase='STOP'
                Need ($requested -and !$stopIssued)
                Bind-Running (Bound-Service 'Running')
                Need (!$active.WaitForExit(0) -and $active.Id -eq $hostPid)
                $null=Installer 'Verify' $config
                Check-Inventory $bin
                Need (Stop-Owned)
                $requested=$false
                $phase='DRAIN'
                $stopped=Assert-HostEvent 'COMPONENT_STOPPED' $startRow.writer_id
                Need ($stopped.details.reason -ceq 'CLEAN_SHUTDOWN' -and [long]$stopped.sequence -gt [long]$readyRow.sequence)
            }
            $current=Bound-Service 'Stopped'
            Need (!$requested -and $stopIssued -and $active.WaitForExit(0) -and
                $active.Id -eq $hostPid -and $active.ReadExitCode() -eq 0 -and
                $null -ne $current.ExitCode -and $current.ExitCode -eq 0)
            $null=Installer 'Verify' $config
            Check-Inventory $bin
            $result=[ordered]@{verb=$word;job=([guid]$id).ToString('D');dispatch=$image;config=$config;
                service_sid=$sid;pid=$hostPid;stamp=$hostStamp.ToString();writer=$startRow.writer_id;
                current=$current.ProcessId;state=$current.State;exit=$active.ReadExitCode()}
            if ($word -ceq 'RESTART') {
                $phase='RESTART'
                Need ($budget.ElapsedMilliseconds -lt 900000 -and !$observer.HasExited)
                $priorWriter=$startRow.writer_id
                $priorStamp=$hostStamp
                $active.Dispose()
                $active=$null
                $seenActor=0
                $stopIssued=$false
                $hostStamp=0L
                $startRow=$null
                $readyRow=$null
                $launchQpc=([double][Diagnostics.Stopwatch]::GetTimestamp()/[Diagnostics.Stopwatch]::Frequency).ToString('R',[Globalization.CultureInfo]::InvariantCulture)
                $startClock=[Diagnostics.Stopwatch]::StartNew()
                $launchUtc=[DateTime]::UtcNow.Ticks
                $requested=$true
                $phase='LAUNCH'
                $null=Installer 'Launch' $config
                Bind-Running (Bound-Service 'Running')
                $null=Installer 'Verify' $config
                Need ($hostStamp -gt $priorStamp -and (Bound-Service 'Running').ProcessId -eq $active.Id -and !$active.WaitForExit(0))
                $hostPid=$active.Id
                $phase='RESTART_HOST'
                $startRow=Assert-HostEvent 'COMPONENT_STARTED' ''
                $readyRow=Assert-HostEvent 'COMPONENT_READY' $startRow.writer_id
                Need ($startRow.writer_id -cne $priorWriter -and $readyRow.details.ready_scope -ceq 'HOST' -and
                    [long]$startRow.sequence -lt [long]$readyRow.sequence -and $startClock.Elapsed.TotalSeconds -le 300)
                $result=[ordered]@{verb=$word;job=([guid]$id).ToString('D');dispatch=$image;config=$config;
                    service_sid=$sid;pid=$hostPid;stamp=$hostStamp.ToString();writer=$startRow.writer_id;clock=$launchQpc}
                $phase='RECOVERY_READ'
            } elseif ($word -ceq 'REMOVE') {
                $phase='UNREGISTER'
                $removeAttempted=$true
                Remove-OwnedRegistration
                $registered=$false
                $removed=$true
                $result['query']=$removalQuery
                $result['absent']=$removalAbsent
                Status 'REMOVAL_VERIFIED'
            }
            $observer.StandardInput.WriteLine(($result|ConvertTo-Json -Compress))
        }
        $remaining=1000000-$budget.ElapsedMilliseconds
        Need ($remaining -gt 0 -and $observer.WaitForExit([int]$remaining))
        Need ($observer.ExitCode -eq 0 -and $stderr.Wait(3000) -and !$stderr.Result -and
            !$observer.StandardOutput.ReadToEnd() -and $removed)
        $graded=$true
    } finally {
        if (!$observer.HasExited) {
            $observer.StandardInput.Close()
            if (!$observer.WaitForExit(10000)) {
                $observer.Kill($true)
                Need ($observer.WaitForExit(10000))
                throw 'observer cleanup incomplete'
            }
        }
    }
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
        Need (!$scPending)
        if ($setupRequested) {
            $phase='SETUP_CLEANUP'
            # No repeated stop. Retain ambiguous state on any actor mismatch.
            if (!(Stop-Owned)) { $cleanup='SETUP_EXIT_UNCONFIRMED' }
            $null=Bound-Service 'Stopped'
            if ($null -ne $active) { Need ($active.WaitForExit(0)) }
        }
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
            Need (!$removeAttempted)
            $removeAttempted=$true
            Remove-OwnedRegistration
            $removed=$true
            $registered=$false
            $setupRemoved=$setupRequested
            Status 'REMOVAL_VERIFIED'
        }
        # Job-local storage is destroyed with the disposable VM. Never walk
        # or delete pre-existing directories, profiles or unresolved state.
    } catch { $cleanup=$phase }
    finally { if ($null -ne $active) { $active.Dispose() } }
}
if ($first) { Status ("HOLD PRIMARY "+$first) }
if ($cleanup) { Status ("HOLD CLEANUP "+$cleanup) }
if ($first -eq 'SETUP_BARRIER') {
    try {
        Status ('SETUP_BARRIER_CHECK '+$barrierStep)
        if ($setupExit) { Status ('SETUP_SCM_STOPPED '+$setupExit) }
        else { Status 'SETUP_SCM_STOPPED_UNOBSERVED' }
        Report-Provision
    } catch { } # Supplemental reporting must not replace the primary failure.
}
if ($first -or $cleanup -or $registered -or !$removed -or !$graded) { exit 1 }
Status 'PRIVATE RECOVERY OBSERVATIONS COMPLETE'
exit 0
