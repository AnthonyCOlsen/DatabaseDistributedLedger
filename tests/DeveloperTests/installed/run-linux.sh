#!/bin/bash
# From the repository root: bash tests/DeveloperTests/installed/run-linux.sh IMAGE startup|publication|replay|replay-interrupted|replay-before|replay-after|optional0|optional1|optional2|shared
set -euo pipefail
if [[ $# != 2 || ( "$2" != startup && "$2" != publication && "$2" != replay && "$2" != replay-interrupted && "$2" != replay-before && "$2" != replay-after && "$2" != shared && "$2" != optional[012] ) ]]; then
    echo "Usage: bash $0 CACHED_IMAGE startup|publication|replay|replay-interrupted|replay-before|replay-after|optional0|optional1|optional2|shared" >&2
    exit 2
fi
test -f UserDimensions.Ledger.slnx
image=$(docker image inspect --format '{{.Id}}' -- "$1")
revision=$(git rev-parse HEAD)
echo "BUILD $2 $revision $image"
# Use only tracked inputs from this tree. Never mount the host checkout or a
# Docker socket. The anonymous volumes belong to this one disposable run.
git archive "$revision" -- src build scripts docs/architecture tests/DeveloperTests/installed \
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
        elif [[ "$1" == replay || "$1" == replay-interrupted || "$1" == replay-before || "$1" == replay-after ]]; then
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
            exec python3 -IBu tests/DeveloperTests/installed/optional.py "${1#optional}"
        fi
        as_app gcc-13 -Wall -Wextra -Werror -I/data/package tests/DeveloperTests/installed/client.c \
            -L/data/package -Wl,-rpath,/data/package -l:libsqlite3-uddl.so -o client
        install -m 0755 client /data/client
        echo "SETUP $1"
        exec python3 -Iu tests/DeveloperTests/installed/scenario.py "$1"
    ' test "$2"
