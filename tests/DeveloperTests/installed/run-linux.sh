#!/bin/bash
# From the repository root: bash tests/DeveloperTests/installed/run-linux.sh IMAGE startup|publication|history|whole-image|failed-replay|replay|replay-interrupted|replay-before|replay-after|wal-before|wal-after|custody-possible|custody-prepared|custody-partial|optional0|optional1|optional2|shared
set -euo pipefail
# Opt in with: bash tests/DeveloperTests/installed/run-linux.sh IMAGE publication /absolute/nuget/packages
# One fresh pair per mode. A refused completion can leave real private custody debt.
# bash tests/DeveloperTests/installed/run-linux.sh CACHED_IMAGE registered-logs MODE
log_case=
if [[ $# == 3 && $2 == registered-logs ]]; then
    case "$3" in
        exchange|enclosing|ambient-cancel|outer-deadline|context-deadline|exhausted|write-failure|nested|flush|restart)
            log_case=$3 ;;
        *) echo "Unknown registered logging case" >&2; exit 2 ;;
    esac
    set -- "$1" optional2
fi
cache=
if [[ $# == 3 && $2 == publication && $3 == /* ]]; then
    cache=$3
    set -- "$1" "$2"
fi
if [[ $# != 2 || ( "$2" != startup && "$2" != publication && "$2" != history && "$2" != whole-image && "$2" != failed-replay && "$2" != replay && "$2" != replay-interrupted && "$2" != replay-before && "$2" != replay-after && "$2" != wal-before && "$2" != wal-after && "$2" != custody-possible && "$2" != custody-prepared && "$2" != custody-partial && "$2" != shared && "$2" != optional[012] ) ]]; then
    echo "Usage: bash $0 CACHED_IMAGE startup|publication|history|whole-image|failed-replay|replay|replay-interrupted|replay-before|replay-after|wal-before|wal-after|custody-possible|custody-prepared|custody-partial|optional0|optional1|optional2|shared" >&2
    exit 2
fi
test -f UserDimensions.Ledger.slnx
image=$(docker image inspect --format '{{.Id}}' -- "$1")
revision=$(git rev-parse HEAD)
# UDDL_TEST_VISIBILITY=1 bash tests/DeveloperTests/installed/run-linux.sh IMAGE publication
visibility=${UDDL_TEST_VISIBILITY:-0}
[[ $visibility == 0 || ( $visibility == 1 && "$2" == publication && -z $cache ) ]] || exit 2
unsafe_case=${UDDL_TEST_UNSAFE:-none}
[[ $unsafe_case == none || ( "$2" == whole-image && -z $cache &&
   ( $unsafe_case == identity || $unsafe_case == unpaired || $unsafe_case == storage ) ) ]] || exit 2
# UDDL_TEST_SUBSCRIBERS=1 bash tests/DeveloperTests/installed/run-linux.sh IMAGE optional2
subscribers=${UDDL_TEST_SUBSCRIBERS:-0}
[[ $subscribers == 0 || ( $subscribers == 1 && "$2" == optional2 ) ]] || exit 2
[[ -z $log_case || $subscribers == 0 ]] || exit 2
echo "BUILD $2 $revision $image"
# Only the five pinned signed archives may supplement the tracked inputs.
extra=()
sources=()
if [[ $subscribers == 1 || -n $log_case ]]; then sources=(tests/UserDimensions.Ledger.Tests); fi
if [[ -n $cache ]]; then
    pins=$(git show "$revision:tests/DeveloperTests/installed/mcp.sha512")
    while read -r digest file; do
        [[ $file =~ ^([a-z0-9.]+)\.([0-9]+\.[0-9]+\.[0-9]+)\.nupkg$ ]] || exit 2
        path="$cache/${BASH_REMATCH[1]}/${BASH_REMATCH[2]}/$file"
        [[ -f $path && ! -L $path ]] || exit 2
        actual=$(sha512sum < "$path")
        [[ ${actual%% *} == "$digest" ]] || { echo "Archive mismatch: $file" >&2; exit 2; }
        extra+=("--add-file=$path")
    done <<< "$pins"
    [[ ${#extra[@]} == 5 ]] || exit 2
    sources=(tools/ai/uddl-mcp)
fi
# Never mount the host checkout or a Docker socket. Volumes are disposable.
git archive "${extra[@]}" "$revision" -- "${sources[@]}" src build scripts docs/architecture tests/DeveloperTests/installed \
    Directory.Build.props global.json UserDimensions.Ledger.slnx LICENSE THIRD_PARTY_NOTICES.txt \
    uddl-installation.json uddl-projector-setup.json |
    docker run --rm --init --network=none --pull=never -i \
        --mount type=volume,dst=/data,volume-nocopy \
        --mount type=volume,dst=/home/app,volume-nocopy \
        --mount type=volume,dst=/home/ubuntu,volume-nocopy \
        --entrypoint /usr/bin/timeout "$image" -k 60 1800 bash -euc '
        test "$(findmnt -n -o FSTYPE -T /data)" = ext4
        test "$(findmnt -n -o FSTYPE -T /home/app)" = ext4
        test "$(findmnt -n -o FSTYPE -T /home/ubuntu)" = ext4
        test "$(id -u app)" != "$(id -u ubuntu)"
        install -d -m 0700 -o ubuntu -g ubuntu /home/ubuntu \
            /home/ubuntu/.local /home/ubuntu/.local/share
        test ! -e /etc/uddl && test ! -e /run/uddl || exit 2
        install -d -m 0700 -o app -g app /data/src /home/app/.dotnet \
            /app/eventlog/home /app/eventlog/packages
        cd /data/src
        as_app() { setpriv --reuid=app --regid=app --clear-groups "$@"; }
        as_app tar --no-same-owner -xf -
        if [[ "$1" == shared || "$1" == optional[012] ]]; then
            as_app bash build/installation/package-linux.sh
            archive=package-linux-x64.tar.gz
        elif [[ "$1" == failed-replay || "$1" == replay || "$1" == replay-interrupted || "$1" == replay-before || "$1" == replay-after || "$1" == wal-before || "$1" == wal-after || "$1" == custody-* ]]; then
            as_app bash build/installation/package-linux.sh --isolated-step3 -p:UddlReplayTest=true
            archive=package-replay-test-linux-x64.tar.gz
        else
            as_app bash build/installation/package-linux.sh --isolated-step3
            archive=package-linux-x64.tar.gz
        fi
        sha256sum "$archive"
        mkdir /data/package
        tar --no-same-owner --same-permissions -xzf "$archive" -C /data/package
        (cd /data/package && sha256sum -c --quiet SHA256SUMS)
        (cd /usr/share/dotnet && sha256sum -c --quiet /data/package/receipts/runtime.SHA256SUMS)
        if [[ "$1" == shared || "$1" == optional[012] ]]; then
            as_app gcc-13 -Wall -Wextra -Werror -pthread -I/data/package/managed \
                tests/DeveloperTests/installed/optional.c -L/data/package/managed \
                -Wl,-rpath,/data/package/managed -l:libsqlite3-uddl.so -o client
            install -m 0755 client /data/client
            if [[ "$5" == 1 || -n "$6" ]]; then
                (
                    export HOME=/app/eventlog/home DOTNET_CLI_HOME=/app/eventlog/home
                    export NUGET_PACKAGES=/app/eventlog/packages DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
                    as_app dotnet build tests/UserDimensions.Ledger.Tests -c Release -o /data/src/observer \
                        -p:RestoreSources=/opt/uddl-nuget -p:RestoreLockedMode=true -p:UseSharedCompilation=false -m:1
                )
                install -d -m 0755 /data/observer
                install -m 0644 observer/UserDimensions.Ledger.Tests.{dll,deps.json,runtimeconfig.json} /data/observer/
                install -m 0644 /data/package/managed/{UserDimensions.Ledger,BouncyCastle.Cryptography,SharpCompress}.dll /data/observer/
                cmp /data/package/managed/UserDimensions.Ledger.dll /data/observer/UserDimensions.Ledger.dll
            fi
            if [[ -n "$6" ]]; then
                exec python3 -IBu tests/DeveloperTests/installed/optional.py registered-logs "$6"
            fi
            export UDDL_TEST_SUBSCRIBERS="$5"
            exec python3 -IBu tests/DeveloperTests/installed/optional.py "${1#optional}"
        fi
        source_file=client.c
        export UDDL_TEST_VISIBILITY="$3" UDDL_TEST_UNSAFE="$4"
        if [[ "$3" == 1 ]]; then source_file=visibility.c; fi
        as_app gcc-13 -Wall -Wextra -Werror -I/data/package "tests/DeveloperTests/installed/$source_file" \
            -L/data/package -Wl,-rpath,/data/package -l:libsqlite3-uddl.so -o client
        install -m 0755 client /data/client
        unset UDDL_TEST_MCP
        if [[ "$2" == 5 ]]; then
            mkdir feed
            mv ./*.nupkg feed/
            (cd feed && sha512sum --strict --check ../tests/DeveloperTests/installed/mcp.sha512)
            m=tools/ai/uddl-mcp
            (
                # The package builder exports its CLI environment only in its own process.
                export HOME=/data/src/mcp-home DOTNET_CLI_HOME=/data/src/mcp-home
                export NUGET_PACKAGES=/data/src/mcp-cache DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
                as_app mkdir -m 0700 "$DOTNET_CLI_HOME" "$NUGET_PACKAGES"
                as_app test -w "$DOTNET_CLI_HOME"
                as_app test -w "$NUGET_PACKAGES"
                for archive in feed/*.nupkg; do
                    as_app dotnet nuget verify --all "$archive"
                done
                as_app dotnet restore "$m/Uddl.Mcp.csproj" --locked-mode --source "$PWD/feed" --packages /data/src/mcp-cache
                as_app dotnet publish "$m/Uddl.Mcp.csproj" --no-restore -c Release -o /data/src/mcp-out
            )
            as_app gcc-13 -Wall -Wextra -Werror -I/data/package "$m/read.c" -ldl -o mcp-out/uddl-read
            install -d -m 0755 /data/mcp
            cp -R mcp-out/. /data/mcp/
            install -m 0644 "$m/tests/stdio.py" /data/mcp/stdio.py
            sha256sum /data/mcp/Uddl.Mcp.dll /data/mcp/uddl-read /data/mcp/stdio.py
            export UDDL_TEST_MCP=1
        fi
        echo "SETUP $1"
        exec python3 -Iu tests/DeveloperTests/installed/scenario.py "$1"
    ' test "$2" "${#extra[@]}" "$visibility" "$unsafe_case" "$subscribers" "$log_case"
