#!/bin/bash
set -euo pipefail
umask 022
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo "Linux x86-64 required" >&2; exit 2; }
src=$(pwd -P)
test -f "$src/UserDimensions.Ledger.slnx"
test ! -e "$src/package"
package_name=package-linux-x64.tar.gz
isolated=false
if [[ ${1:-} == --isolated-step3 ]]; then
    isolated=true
    shift
fi
variant=()
if [[ $# == 1 && "$1" == "-p:UddlReplayTest=true" ]]; then
    variant=("$1")
    package_name=package-replay-test-linux-x64.tar.gz
elif [[ $# != 0 ]]; then
    echo "Usage: package-linux.sh [--isolated-step3] [-p:UddlReplayTest=true]" >&2
    exit 2
fi
variant+=(-p:UddlWalTargetReader=true -p:UddlWalPilot=false)
test ! -e "$src/$package_name"
export SOURCE_DATE_EPOCH=0 LC_ALL=C TZ=UTC
export HOME=/app/eventlog/home DOTNET_CLI_HOME=/app/eventlog/home NUGET_PACKAGES=/app/eventlog/packages DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet_root=/usr/share/dotnet
inputs=$(python3 -I "$src/build/installation/linux_dotnet.py" "$dotnet_root")
mapfile -t runtime_paths <<< "$inputs"
P="$src/package"
managed="$P/managed"
if $isolated; then
    managed="$src/src/ledgerctl/bin/Release/net10.0"
    # Build from fresh output so the seal cannot include stale dependencies.
    test ! -e "$managed"
    # Parse only data before invoking either toolchain.
    selection=$(python3 -I "$src/build/installation/isolated_profile.py" "$src")
    mapfile -t selected <<< "$selection"
    mkdir -p "$managed"
fi
mkdir -p "$P/installation" "$managed" "$P/projector" "$P/receipts" artifacts/native-eventlog
if $isolated; then
    "$dotnet_root/dotnet" build src/ledgerctl/ledgerctl.csproj "${variant[@]}" -c Release -p:RestoreSources=/opt/uddl-nuget -p:RestoreLockedMode=true -p:NuGetAudit=false -p:UseSharedCompilation=false -m:1
    cp src/UserDimensions.Ledger/bin/Release/net10.0/UserDimensions.Ledger.{runtimeconfig,deps}.json "$managed/"
else
    "$dotnet_root/dotnet" publish src/ledgerctl/ledgerctl.csproj "${variant[@]}" -c Release --no-self-contained -o "$managed" --artifacts-path "$src/artifacts" -p:RestoreSources=/opt/uddl-nuget -p:RestoreLockedMode=true -p:NuGetAudit=false -p:UseSharedCompilation=false -m:1
    cp artifacts/bin/UserDimensions.Ledger/release/UserDimensions.Ledger.{runtimeconfig,deps}.json "$managed/"
fi
cp LICENSE THIRD_PARTY_NOTICES.txt "$managed/"
install -m 0644 build/installation/receipt.py build/installation/linux_supervisor.py "$P/installation/"
install -m 0755 build/installation/install-linux.py "$P/installation/"
install -m 0644 docs/architecture/UDDL_EVENT_LOG_CONTRACT.md "$P/receipts/"
"$dotnet_root/dotnet" --version > "$P/receipts/sdk.txt"
chmod 0644 "$managed/LICENSE" "$managed/THIRD_PARTY_NOTICES.txt"
cp uddl-projector-setup.json "$P/"
cd artifacts/native-eventlog
make -f ../../src/sqlite/Makefile.linux-generic -j2 sqlite3.c sqlite3.h shell.c B.cc=gcc-13 T.cc=gcc-13 B.tclsh=/usr/bin/tclsh8.6 TCLSH_CMD=/usr/bin/tclsh8.6
common=(-D_GNU_SOURCE -include dlfcn.h -O2 -fPIC -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_UDDL_STEP2A=1 -DSQLITE_ENABLE_UDDL_NATIVE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1)
link=(-Wl,-z,defs -ldl -lm -pthread)
reader="$managed/libsqlite3-uddl.so"
writer="$P/projector/libsqlite3.projector.so"
gcc-13 "${common[@]}" -DUDDL_WAL_TARGET_READER=1 -shared sqlite3.c -o "$reader" "${link[@]}"
gcc-13 "${common[@]}" -Wl,-Bsymbolic -I. -shared "$src/src/UserDimensions.Ledger/NativeInterop/RegisteredWalProjector.c" -o "$writer" "${link[@]}"
gcc-13 -D_GNU_SOURCE -include dlfcn.h -O2 -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1 -I. shell.c -L"$managed" -Wl,-rpath,'$ORIGIN' -l:libsqlite3-uddl.so -o "$managed/uddl-sqlite3" -ldl -lm -pthread
cp "$dotnet_root/${runtime_paths[0]}" sqlite3.h "$managed/"
nm -D --defined-only "$writer" > "$P/receipts/projector-exports.txt"
nm -D --defined-only "$reader" > "$P/receipts/reader-exports.txt"
grep -aFq WAL_SNAPSHOT_ACQUIRED "$reader"
grep -Eq ' T sqlite3_extended_errcode$' "$P/receipts/reader-exports.txt"
if grep -Fq uddlLedgerWal "$P/receipts/reader-exports.txt"; then exit 5; fi
for symbol in uddlLedgerWalOpen uddlLedgerWalClose uddlLedgerWalPages; do
    grep -Eq " T $symbol$" "$P/receipts/projector-exports.txt"
done
digest=$(sha256sum "$P/projector/libsqlite3.projector.so" |cut -d' ' -f1)
printf '{"format":"UDDL-PROJECTION-ENGINE","version":1,"sqlite_sha256":"%s"}\n' "$digest" > "$P/projector/projection-engine.v1.json"
readelf -h "$managed/libsqlite3-uddl.so" > "$P/receipts/native-elf.txt"
readelf --dyn-syms --wide "$managed/libsqlite3-uddl.so" > "$P/receipts/native-exports.txt"
grep -qw sqlite3_open_v2 "$P/receipts/native-exports.txt"
grep -qw sqlite3_file_control "$P/receipts/native-exports.txt"
if $isolated; then
    if [[ "${selected[1]}" == libsqlite3.so ]]; then
        install -m 0644 "$managed/libsqlite3-uddl.so" "$managed/libsqlite3.so"
    fi
    python3 -I "$src/build/installation/isolated_profile.py" "$src" "$managed" "$selection" "$P"
    cp -a "$managed/." "$P/"
    managed="$P"
    install -m 0644 "$src/build/installation/isolated_profile.py" "$P/installation/"
fi
find "$P" -type d -exec chmod 0755 {} +
find "$P" -type f -exec chmod 0644 {} +
chmod 0755 "$managed/uddl-sqlite3" "$managed/ledgerctl" "$P/installation/install-linux.py"
if [[ "$package_name" == package-replay-test-linux-x64.tar.gz ]]; then
    install -m 0755 "$src/build/installation/launch-replay-test.py" "$P/installation/"
fi
cd "$dotnet_root"
find dotnet "${runtime_paths[1]}" "${runtime_paths[2]}" -type f -print0 |sort -z |xargs -0 sha256sum > "$P/receipts/runtime.SHA256SUMS"
cd "$P"
find . -type f ! -name SHA256SUMS -print0 |sort -z |xargs -0 sha256sum > SHA256SUMS
sha256sum --check --quiet SHA256SUMS
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - . | gzip -n > "$src/$package_name"
