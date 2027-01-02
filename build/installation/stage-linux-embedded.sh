#!/bin/bash
# Optional companion stage only. Run in a fresh Linux package build after
# generating the matching fork amalgamation. Does not install or launch a host.
set -euo pipefail
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]
src=$(pwd -P)
native="$src/artifacts/native-eventlog"
test -f "$native/sqlite3.c" && test -f "$native/sqlite3.h" || exit 2
stage="$src/artifacts/linux-embedded"
mkdir "$stage"
out="$stage/embedded"
mkdir "$out" "$stage/metadata"
root=/usr/share/dotnet
inputs=$(python3 -I build/installation/linux_dotnet.py "$root")
mapfile -t paths <<< "$inputs"
opts=(-c Release -p:RestoreSources=/opt/uddl-nuget -p:NuGetAudit=false -p:UseSharedCompilation=false -m:1)
"$root/dotnet" build src/UserDimensions.Ledger/UserDimensions.Ledger.csproj "${opts[@]}" \
    -p:RestoreLockedMode=true -p:UddlWalTargetReader=true -p:UddlEmbeddedMcpBridge=true \
    --artifacts-path "$stage/bridge"
bridge="$stage/bridge/bin/UserDimensions.Ledger/release"
cp "$bridge"/{UserDimensions.Ledger.dll,UserDimensions.Ledger.{deps,runtimeconfig}.json,BouncyCastle.Cryptography.dll,SharpCompress.dll} "$out/"
cp "$root/${paths[0]}" "$out/libnethost.so"

# Inspect metadata only. Do not load the target assembly or invoke the bridge.
cat > "$stage/metadata/Pin.csproj" <<'XML'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup>
</Project>
XML
cat > "$stage/metadata/Program.cs" <<'CS'
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using var file = System.IO.File.OpenRead(args[0]);
using var pe = new PEReader(file);
var md = pe.GetMetadataReader();
var id = md.GetGuid(md.GetModuleDefinition().Mvid);
System.Console.WriteLine("#define UDDL_MCP_BRIDGE_MVID " + string.Join(",", id.ToByteArray()));
CS
"$root/dotnet" build "$stage/metadata/Pin.csproj" "${opts[@]}"
"$root/dotnet" "$stage/metadata/bin/Release/net10.0/Pin.dll" "$out/UserDimensions.Ledger.dll" > "$stage/pin.h"
gcc-13 -D_GNU_SOURCE -include dlfcn.h -include "$stage/pin.h" -O2 -fPIC -DSQLITE_THREADSAFE=1 \
    -DSQLITE_ENABLE_UDDL_STEP2A=1 -DSQLITE_ENABLE_UDDL_NATIVE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1 \
    -DUDDL_WAL_TARGET_READER=1 -DUDDL_MCP_EMBEDDED_READER=1 -shared "$native/sqlite3.c" \
    -o "$out/libsqlite3-uddl.so" -Wl,-z,defs -ldl -lm -pthread
gcc-13 -O2 -I"$native" tools/ai/uddl-mcp/embedded_linux.c -o "$out/uddl-embedded-read" -ldl
# Import into the optional host build only, alongside the existing lock targets.
roles=(Helper Reader Bridge NetHost Crypto Compress Deps RuntimeConfig)
files=(uddl-embedded-read libsqlite3-uddl.so UserDimensions.Ledger.dll libnethost.so
       BouncyCastle.Cryptography.dll SharpCompress.dll UserDimensions.Ledger.deps.json UserDimensions.Ledger.runtimeconfig.json)
(
    cd "$out"
    sha256sum "${files[@]}" > ../embedded.SHA256SUMS
    echo "<Project><ItemGroup Condition=\"'\$(MSBuildProjectName)' == 'UserDimensions.Ledger'\">"
    for i in "${!roles[@]}"; do
        hash=$(sha256sum "${files[i]}" | cut -d' ' -f1)
        printf '  <AssemblyMetadata Include="UddlMcp%sSha256" Value="%s" />\n' "${roles[i]}" "$hash"
    done
    echo '</ItemGroup></Project>'
) > "$stage/embedded.targets"
