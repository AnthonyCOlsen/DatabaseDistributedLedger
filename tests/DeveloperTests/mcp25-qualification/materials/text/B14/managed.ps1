# Dormant template. All variables supplied by independently reviewed build authority.
if($reviewed09 -cne 'MEASURE_ONLY' -or $PSScriptRoot -cne $root){throw 'BUILD_ONLY'}
$ErrorActionPreference='Stop'
$src="$root\src"
$b="$root\out"
$project="$b\inputs\proof\Proof.csproj"
$env:BUILD_HOME=$b
$env:BUILD_SOURCE=$src
$env:DOTNET_CLI_HOME="$root\home"
$env:NUGET_PACKAGES="$root\packages"
$env:NUGET_HTTP_CACHE_PATH="$root\http"
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:TEMP=$env:TMP="$root\temp"
Push-Location "$b\inputs\proof"
try {
  if((& $exe --version) -cne '10.0.405' -or $LASTEXITCODE){throw 'SDK'}
  $flags=@('--artifacts-path',"$b\proof",'--disable-build-servers','-p:NuGetAudit=true','-p:Deterministic=true',"-p:PathMap=$src=X:\src%2C$b=X:\out")
  & $exe restore $project --locked-mode @flags
  if($LASTEXITCODE){throw 'RESTORE'}
  & $exe build $project -c Release --no-restore @flags
  if($LASTEXITCODE){throw 'PROOF'}
} finally {Pop-Location}
$rsp=(Get-Content "$b\native\common.rsp.in" -Raw).Replace('%GITHUB_WORKSPACE%',$src)
[IO.File]::WriteAllText("$b\native\common.rsp",$rsp+[Environment]::NewLine,[Text.Encoding]::ASCII)
Push-Location $root
try {
  & "$root\native.cmd"
  if($LASTEXITCODE){throw 'NATIVE'}
} finally {Pop-Location}
