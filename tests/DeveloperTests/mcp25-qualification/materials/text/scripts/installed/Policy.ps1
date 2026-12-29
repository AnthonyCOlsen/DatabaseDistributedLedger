# Test-only. No process start, product loading or release authority.
function Assert-RP([bool]$ok){if(!$ok){throw 'HOLD runtime'}}
function Read-RPVersion([object]$value,[bool]$framework){
 Assert-RP ($value -is [string] -and $value -cmatch '\A(10|11)\.0\.(0|[1-9][0-9]{0,8})\z')
 $v=[version]$value
 Assert-RP (($v.Major -eq 10 -and $v.Build -ge 16) -or (!$framework -and $v.Major -eq 11 -and $v.Build -ge 1))
 $v
}
function Select-RPVersion([string[]]$dirs,[bool]$framework){
 $selected=$null
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($item in $dirs){
  Assert-RP ($item -cmatch '\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z')
  Assert-RP ($seen.Add($item))
  $v=[version]$item
  if($framework -and ($v.Major -ne 10 -or $v.Minor -ne 0)){continue}
  if(!$selected -or $v -gt $selected){$selected=$v}
 }
 Assert-RP ($null -ne $selected)
 (Read-RPVersion ($selected.ToString()) $framework).ToString()
}
function Confirm-RPObservation($plan,$obs,[bool]$managed){
 $root='C:\Program Files\dotnet'
 foreach($key in 'root','architecture','fxr','framework','policyPath','corePath','fxrPath'){
  Assert-RP ($plan[$key] -is [string] -and $obs[$key] -is [string] -and [string]::Equals($plan[$key],$obs[$key],[StringComparison]::Ordinal))
 }
 Assert-RP ($plan.root -ceq $root -and [string]::Equals($plan.root,$root,[StringComparison]::Ordinal) -and [string]::Equals($plan.architecture,'X64',[StringComparison]::Ordinal))
 $null=Read-RPVersion $plan.fxr $false
 $null=Read-RPVersion $plan.framework $true
 $null=Read-RPVersion $plan.muxer $false
 $shared="$root\shared\Microsoft.NETCore.App\$($plan.framework)"
 foreach($pair in @(@('corePath',"$shared\coreclr.dll"),@('policyPath',"$shared\hostpolicy.dll"),@('fxrPath',"$root\host\fxr\$($plan.fxr)\hostfxr.dll"))){
  Assert-RP ([string]::Equals($plan[$pair[0]],$pair[1],[StringComparison]::Ordinal))
 }
 if($managed){
  foreach($pair in @(@('processPath',"$root\dotnet.exe"),@('muxer',$plan.muxer),@('reported',$plan.framework))){
   Assert-RP ($obs[$pair[0]] -is [string] -and [string]::Equals($obs[$pair[0]],$pair[1],[StringComparison]::Ordinal))
  }
 }
}
function Read-RPAttributes([IO.FileSystemInfo]$node){$node.Attributes}
function Assert-RPNode([IO.FileSystemInfo]$node){
 $node.Refresh()
 Assert-RP ($node.Exists -and !(((Read-RPAttributes $node) -band [IO.FileAttributes]::ReparsePoint)))
}
function Test-RPPath([string]$path){
 $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
 Assert-RP ([string]::Equals($item.FullName,$path,[StringComparison]::Ordinal))
 while($item){
  Assert-RPNode $item
  if($item -is [IO.DirectoryInfo]){
   if($null -eq $item.Parent){Assert-RP ([string]::Equals($item.FullName,[IO.Path]::GetPathRoot($path),[StringComparison]::Ordinal))}
   $item=$item.Parent
  }else{
   Assert-RP ($item -is [IO.FileInfo] -and $null -ne $item.Directory)
   $item=$item.Directory
  }
 }
}
function Read-RPImage([string]$path){
 Test-RPPath $path
 $stream=[IO.File]::OpenRead($path)
 try{
  $pe=[System.Reflection.PortableExecutable.PEReader]::new($stream)
  try{Assert-RP ($pe.PEHeaders.CoffHeader.Machine.ToString() -ceq 'Amd64' -and $pe.PEHeaders.PEHeader.Magic.ToString() -ceq 'PE32Plus')}finally{$pe.Dispose()}
 }finally{$stream.Dispose()}
 [Diagnostics.FileVersionInfo]::GetVersionInfo($path).ProductVersion
}
function Get-RPInstalled {
 Assert-RP ($IsWindows -and [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'X64' -and [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -eq 'X64')
 $reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry32')
 try{$key=$reg.OpenSubKey('SOFTWARE\dotnet\Setup\InstalledVersions\x64')
  try{Assert-RP ($key.GetValueKind('InstallLocation') -eq 'String');$root=$key.GetValue('InstallLocation')}finally{$key.Dispose()}
 }finally{$reg.Dispose()}
 Assert-RP ($root -cmatch '\AC:\\Program Files\\dotnet\\?\z')
 $root=$root.TrimEnd('\')
 $f="$root\host\fxr";$s="$root\shared\Microsoft.NETCore.App"
 Test-RPPath $f;Test-RPPath $s
 $fx=Select-RPVersion @(Get-ChildItem -LiteralPath $f -Directory -Force -Name -ErrorAction Stop) $false
 $fw=Select-RPVersion @(Get-ChildItem -LiteralPath $s -Directory -Force -Name -ErrorAction Stop) $true
 $dir="$s\$fw"
 $p=@{root=$root;architecture='X64';fxr=$fx;framework=$fw;fxrPath="$f\$fx\hostfxr.dll";corePath="$dir\coreclr.dll";policyPath="$dir\hostpolicy.dll"}
 foreach($pair in @(@('muxer',"$root\dotnet.exe"),@('fxr',$p.fxrPath),@('framework',$p.policyPath))){
  $report=Read-RPImage $pair[1]
  Assert-RP ($report -cmatch '\A([0-9.]+)(?: @Commit: [a-f0-9]{40})?\z')
  $version=(Read-RPVersion $Matches[1] ($pair[0] -eq 'framework')).ToString()
  if($pair[0] -eq 'muxer'){$p.muxer=$version}else{Assert-RP ($version -ceq $p[$pair[0]])}
 }
 Test-RPPath "$dir\.version"
 $lines=[IO.File]::ReadAllLines("$dir\.version")
 Assert-RP ($lines.Count -eq 2 -and $lines[0] -cmatch '\A[a-f0-9]{40}\z' -and [string]::Equals($lines[1],$fw,[StringComparison]::Ordinal))
 $core=Read-RPImage $p.corePath
 Assert-RP ($core -cmatch '\A(?:10,0,[0-9]+,[0-9]+|10\.0\.[0-9]+) @Commit: ([a-f0-9]{40})\z' -and $Matches[1] -ceq $lines[0])
 if($core.StartsWith('10.')){Assert-RP ($core.StartsWith("$fw @Commit: ",[StringComparison]::Ordinal))}
 $p
}

