$path="$b/bridge/bin/UserDimensions.Ledger/release/UserDimensions.Ledger.dll"
$stream=[IO.File]::OpenRead($path)
try{
$pe=[System.Reflection.PortableExecutable.PEReader]::new($stream)
$md=[System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
$id=$md.GetGuid($md.GetModuleDefinition().Mvid)
$methods=@($md.MethodDefinitions|ForEach-Object {$md.GetString($md.GetMethodDefinition($_).Name)}|Where-Object {$_ -eq 'EmbeddedReadRoleV1'})
if($methods.Count -ne 1 -or $id -eq [guid]::Empty){throw 'role'}
"dedicated $id $((Get-FileHash $path).Hash) $projector"|Set-Content "$v/role.txt"
}finally{$pe.Dispose();$stream.Dispose()}
$pin=($id.ToByteArray() -join ',')
$tokens=$pin.Split(',')
if($tokens.Count -ne 16 -or [guid]::new([byte[]]$tokens) -ne $id){throw 'pin'}
foreach($t in $tokens){if($t -cnotmatch '^(0|[1-9][0-9]{0,2})$' -or [int]$t -gt 255){throw 'byte'}}
"#define UDDL_MCP_BRIDGE_MVID $pin"|Set-Content "$v/pin.h" -Encoding ascii
Set-Location "$b/embedded"
