#!/usr/bin/env bash
set -eu -o pipefail
umask 077

cd -- "$(dirname -- "$0")/.."
mkdir -p artifacts
batch=$(mktemp -d "$PWD/artifacts/$(date +%F)-linux-qualification-XXXXXX")
printf 'Developer evidence: %s\n' "$batch"
trap 'printf "%s\n" "Independent historical QA: NOT RUN"' EXIT

mkdir "$batch/home" "$batch/tmp" "$batch/packages"
export HOME="$batch/home" TMPDIR="$batch/tmp" DOTNET_CLI_HOME="$batch/home"
export NUGET_PACKAGES="$batch/packages" DOTNET_NOLOGO=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
ulimit -c 0

dotnet build UserDimensions.Ledger.slnx -c Release --artifacts-path "$batch/build" \
    --nologo -m:1 /p:BuildInParallel=false /p:UseSharedCompilation=false \
    /p:MSBuildEnableWorkloadResolver=false /p:RestoreLockedMode=true 2>&1 | tee "$batch/build.log"

assembly="$batch/build/bin/UserDimensions.Ledger.Tests/release/UserDimensions.Ledger.Tests.dll"
failed=0
run_suite() {
    local name=$1
    shift
    if dotnet "$assembly" "$@" 2>&1 | tee "$batch/$name.log"; then
        printf '%s: PASS\n' "$name"
    else
        printf '%s: FAILED\n' "$name" >&2
        failed=1
    fi
}

run_suite default
run_suite linux-local-persistence --linux-local-persistence "$batch/ledger"
run_suite intent-progress-journal --intent-progress-journal
run_suite frozen-intent-store --frozen-intent-store
run_suite event-log --event-log
exit "$failed"
