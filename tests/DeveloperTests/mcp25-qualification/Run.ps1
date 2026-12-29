# Review draft only. The parent is always this job's foreground pwsh.
param([Parameter(Mandatory)][ValidateSet('Build','Foreground')][string]$Phase)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Check([bool]$ok){if(!$ok){throw 'HOLD'}}
function Remaining([int]$end){
    $elapsed=[Environment]::TickCount64-[long]$env:MCP25_ARMED_MS
    Check ($elapsed -ge 0 -and $elapsed -lt $end)
    [int]($end-$elapsed)
}
function VersionAt($file){([Diagnostics.FileVersionInfo]::GetVersionInfo($file).ProductVersion -split ' @Commit: ')[0]}
function Highest($directory,[bool]$framework){
    $items=@(foreach($dir in Get-ChildItem -LiteralPath $directory -Directory){
        $v=[version]$dir.Name
        Check ($v.Revision -lt 0 -and $v.Build -ge 0 -and $dir.Name -ceq $v.ToString())
        if(!$framework -or ($v.Major -eq 10 -and $v.Minor -eq 0)){$v}
    })
    Check ($items.Count -gt 0)
    $v=$items|Sort-Object -Descending|Select-Object -First 1
    Check ($v.Minor -eq 0 -and (($v.Major -eq 10 -and $v.Build -ge 16) -or (!$framework -and $v.Major -eq 11 -and $v.Build -ge 1)))
    $v.ToString()
}
function Installed {
    Check ($IsWindows -and [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -eq 'X64' -and
           $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and $env:ImageVersion -ceq '20261213.340.1' -and
           [Environment]::OSVersion.Version.Build -eq 26100 -and (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR -eq 34034)
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
    Check ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -ceq 'NTFS')
    $base='C:\Program Files\dotnet'
    $hive=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry32')
    try{
        $key=$hive.OpenSubKey('SOFTWARE\dotnet\Setup\InstalledVersions\x64')
        try{Check ($key.GetValueKind('InstallLocation') -eq 'String' -and $key.GetValue('InstallLocation').TrimEnd('\') -ceq $base)}
        finally{$key.Dispose()}
    }finally{$hive.Dispose()}
    $fw=Highest "$base\shared\Microsoft.NETCore.App" $true
    $fx=Highest "$base\host\fxr" $false
    # The existing B14 probe has exact module path literals beyond the RP03 minima.
    Check ($fx -ceq '11.0.1' -and $fw -ceq '10.0.16')
    $mux=[version](VersionAt "$base\dotnet.exe")
    Check ($mux.Minor -eq 0 -and $mux.Revision -lt 0 -and (($mux.Major -eq 10 -and $mux.Build -ge 16) -or ($mux.Major -eq 11 -and $mux.Build -ge 1)))
    Check ((VersionAt "$base\host\fxr\$fx\hostfxr.dll") -ceq $fx -and
           (VersionAt "$base\shared\Microsoft.NETCore.App\$fw\hostpolicy.dll") -ceq $fw)
    foreach($key in 'CL','_CL_','LINK','_LINK_','INCLUDE','LIB','LIBPATH','MSBuildSDKsPath','MSBUILD_EXE_PATH','DOTNET_ROLL_FORWARD','DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','DirectoryBuildPropsPath','DirectoryBuildTargetsPath'){
        Check (![Environment]::GetEnvironmentVariable($key))
    }
}
$script:BuildFailure=$null
function Wait-Original([Diagnostics.ProcessStartInfo]$info,[int]$limit,[int]$max){
    $info.UseShellExecute=$false
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $proc=[Diagnostics.Process]::new()
    $proc.StartInfo=$info
    $started=$false
    try {
        [void](Remaining 1500000)
        $started=$proc.Start()
        Check ($started -and !$proc.SafeHandle.IsInvalid -and $proc.Id -gt 0)
        $output=$proc.StandardOutput.BaseStream
        $errorStream=$proc.StandardError.BaseStream
        $buffer=[byte[]]::new($max+1)
        $bad=[byte[]]::new(1)
        # A completed short ReadAtLeastAsync implies EOF. Hitting either cap fails.
        $out=$output.ReadAtLeastAsync([Memory[byte]]::new($buffer),$buffer.Length,$false,[Threading.CancellationToken]::None).AsTask()
        $err=$errorStream.ReadAsync($bad,0,1)
        Check ($proc.WaitForExit((Remaining $limit)))
        $rc=$proc.ExitCode
        if($Phase -cne 'Build'){Check ($rc -eq 0)}
        Check ($out.Wait((Remaining $limit)) -and $err.Wait((Remaining $limit)) -and $err.Result -eq 0 -and $out.Result -le $max)
        $output.Dispose()
        $errorStream.Dispose()
        $text=[Text.UTF8Encoding]::new($false,$true).GetString($buffer,0,$out.Result)
        [void](Remaining $limit)
        if($rc -ne 0){
            $allowed='\AHOLD\|(?:ADMISSION|TOOLS|FEED|SOURCE|BUILD|RECEIVER|RETIRE|LAYOUT|WATCH|starting|create|identity|resume|principal|account|drain|streams|before-stop|stop|settle|close|returned)\|(?:main|both-products|[AB]-(?:B|[CD]\.(?:wrapper|observer|owner|supervisor)|sender|receiver|fixtures|products)|pair-(?:sender|receiver))\|(?:verify|admit|prepare|start|ready|retirement|accounting|membership|record|operation|win32|evidence|wait|exit-query|nonzero-exit|owner|deadline|attribute-cleanup|CloseHandle\.(?:process|thread|job))\|(?:JNA|JOK|JHOLD)\r?\n\z'
            $senderAllowed='\AHOLD\|(?:BUILD|RETIRE)\|(?:[AB]-sender\|(?:files|lock|image|log|command|arguments|analyzer|output)|pair-sender\|compare)\|(?:JNA|JOK|JHOLD)\r?\n\z'
            if($Phase -ceq 'Build' -and ($text -cmatch $allowed -or $text -cmatch $senderAllowed)){$script:BuildFailure=$text.TrimEnd()}
            throw 'HOLD'
        }
        return $text
    }finally{
        try{if($started -and !$proc.HasExited){$proc.Kill($true);throw 'HOLD FORCED'}}
        finally{$proc.Dispose()}
    }
}
function Build {
    $env:MCP_PWSH=[Environment]::ProcessPath
    $python=(Get-Command python.exe -CommandType Application|Select-Object -First 1).Source
    $info=[Diagnostics.ProcessStartInfo]::new($python)
    foreach($arg in '-I','-B','-S',"$PSScriptRoot\supervise.py"){$info.ArgumentList.Add($arg)}
    $info.WorkingDirectory=$PSScriptRoot
    $line=Wait-Original $info 1500000 64
    Check ($line -ceq ("PREPARED"+[Environment]::NewLine))
}
function Foreground {
    # Windows directory handles deny delete-sharing across validation and creation.
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class HeldDepot {
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
  static extern SafeFileHandle CreateFileW(string p,uint access,uint sharing,IntPtr sa,uint how,uint flags,IntPtr t);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
  static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder s,uint size,uint flags);
  [DllImport("kernel32.dll",ExactSpelling=true)]
  static extern bool GetFileInformationByHandle(SafeFileHandle h,[Out] uint[] info);
  public static void Verify(SafeFileHandle h,string path,bool directory){
    var name=new StringBuilder(32768);
    var v=new uint[13];
    var n=GetFinalPathNameByHandleW(h,name,32768,0);
    if(n==0 || n>=32768 || name.ToString()!=@"\\?\"+path || !GetFileInformationByHandle(h,v) ||
       (v[0]&0x410)!=(directory?16u:0u) || (v[11]|v[12])==0 || (!directory&&v[10]!=1))
      throw new IOException();
  }
  public static SafeFileHandle Anchor(string path){
    var h=CreateFileW(path,128,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
    try{Verify(h,path,true);return h;}catch{h.Dispose();throw;}
  }
}
"@
    $depot=Join-Path $env:RUNNER_TEMP ("mcp25-"+$env:MCP25_RELEASE)
    $exe=Join-Path $depot 'DirectSupervisor06.exe'
    $layout=Join-Path $depot 'reviewed.json'
    $chain=[Collections.Generic.Stack[string]]::new()
    for($d=[IO.DirectoryInfo]::new($depot);$null -ne $d;$d=$d.Parent){$chain.Push($d.FullName)}
    $locks=[Collections.Generic.Stack[IDisposable]]::new()
    try {
        foreach($dir in $chain){$locks.Push([HeldDepot]::Anchor($dir))}
        foreach($item in $exe,$layout) {
            $file=[IO.File]::Open($item,'Open','Read','Read')
            $locks.Push($file)
            [HeldDepot]::Verify($file.SafeFileHandle,$item,$false)
            $pin=if($item -ceq $exe){'9047B0577976DA76263A68743EEEE06596C1485B11BFE5E8AE4B829D39B05EAA'}else{$env:MCP25_LAYOUT_SHA256}
            Check ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($file)) -ceq $pin)
        }
        $info=[Diagnostics.ProcessStartInfo]::new($exe)
        $info.WorkingDirectory=$depot
        $line=Wait-Original $info 2030000 4096
        Check ($line.EndsWith([Environment]::NewLine,[StringComparison]::Ordinal))
        $s=$line.Substring(0,$line.Length-2)
        $fields=$s.Split('|')
        Check ($fields.Count -eq 24 -and ($fields[0..5] -join '|') -ceq
          (@(('MCP25_'+'LOCAL04'),$env:MCP25_RELEASE,$env:MCP25_ALLOCATION,$env:GITHUB_RUN_ID,'qualification',$env:GITHUB_SHA) -join '|'))
        $phases='SPENT','BOUND','B','C','D','CLOSED'
        for($i=0;$i -lt 6;$i++){
            $j=6+3*$i
            Check ($fields[$j] -ceq $phases[$i])
            foreach($v in $fields[($j+1)..($j+2)]){Check ($v -cmatch '\A[A-F0-9]{64}\z' -and $v -cne ('0'*64))}
        }
    }finally{
        $failed=$false
        while($locks.Count){try{$locks.Pop().Dispose()}catch{$failed=$true}}
        Check (!$failed)
    }
    [void](Remaining 2010000)
    Write-Host $s
}
try{
    Check ($env:MCP25_BUILD -ceq 'BOUND' -and $env:MCP25_RECEIVER_SET -cmatch '\A[A-F0-9]{64}\z' -and
      $env:MCP25_LAYOUT_SHA256 -cmatch '\A[A-F0-9]{64}\z' -and $env:MCP25_RELEASE -ceq $env:MCP25_RELEASE_PIN -and
      $env:MCP25_RELEASE -cmatch '\A[a-f0-9]{32}\z' -and $env:MCP25_ALLOCATION -cmatch '\A[A-F0-9]{64}\z')
    Installed
    if($Phase -ceq 'Build'){Build}else{Foreground}
}catch{
    if($script:BuildFailure){Write-Host $script:BuildFailure}else{Write-Host "HOLD $Phase UNCONFIRMED"}
    exit 1
}
exit 0
