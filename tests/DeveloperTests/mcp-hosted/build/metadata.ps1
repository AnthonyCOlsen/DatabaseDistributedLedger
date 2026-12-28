$stream=[IO.File]::OpenRead("$b/bundle/UserDimensions.Ledger.dll")
try {
$pe=[System.Reflection.PortableExecutable.PEReader]::new($stream)
$md=[System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
$meta=@{}
foreach($ah in $md.GetAssemblyDefinition().GetCustomAttributes()){
  $attr=$md.GetCustomAttribute($ah)
  if($attr.Constructor.Kind -ne 'MemberReference'){continue}
  $ref=$md.GetMemberReference([System.Reflection.Metadata.MemberReferenceHandle]$attr.Constructor)
  if($ref.Parent.Kind -ne 'TypeReference'){continue}
  $name=$md.GetString($md.GetTypeReference([System.Reflection.Metadata.TypeReferenceHandle]$ref.Parent).Name)
  if($name -ne 'AssemblyMetadataAttribute'){continue}
  $reader=$md.GetBlobReader($attr.Value)
  if($reader.ReadUInt16() -ne 1){throw 'attribute'}
  $key=$reader.ReadSerializedString()
  if($key.StartsWith('UddlMcp')){$meta.Add($key,$reader.ReadSerializedString())}
}
if($meta.Count -ne 8){throw 'metadata'}
foreach($m in ([xml](Get-Content "$v/pins.targets" -Raw)).Project.ItemGroup.AssemblyMetadata){if($meta[$m.Include] -cne $m.Value){throw 'mismatch'}}
$meta|ConvertTo-Json|Set-Content "$v/metadata.json"
} finally {$stream.Dispose()}
