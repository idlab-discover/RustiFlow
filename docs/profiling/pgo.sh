#!/usr/bin/env bash
# Build the full-feature CLI with profile-guided optimization on Linux.
# Run from the repository root. Optional arguments are training pcaps.
set -euo pipefail

profdata="$(rustc --print target-libdir)/../bin/llvm-profdata"
if [[ ! -x "$profdata" ]]; then
    echo 'Missing llvm-profdata. Install llvm-tools-preview for the project toolchain.' >&2
    exit 1
fi
for pcap in "$@"; do
    if [[ ! -r "$pcap" || ! -f "$pcap" ]]; then
        echo "Cannot read training pcap $pcap" >&2
        exit 1
    fi
done

# Isolate both builds from target/release. A fresh absolute path also
# invalidates Cargo's cached profile-use invocation when the inputs change.
out="$PWD/target/pgo"
mkdir -p "$out"
work=$(mktemp -d "$out/training.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/raw"
build=(cargo rustc --locked --release --target-dir "$out" -p rustiflow --bin rustiflow)
if [[ -n ${RUSTIFLOW_PGO_FEATURES:-} ]]; then
    build+=(--features "$RUSTIFLOW_PGO_FEATURES")
fi
"${build[@]}" -- -Cprofile-generate="$work/raw"

if [[ $# == 0 ]]; then
    python3 docs/profiling/generate_pcap.py "$work/mixed.pcap"
    set -- "$work/mixed.pcap"
fi
(
    export LLVM_PROFILE_FILE="$work/raw/%p.profraw"
    train=("$out/release/rustiflow" -f rustiflow --threads 4 --export-path /dev/null)
    replay=("${train[@]}" replay-bench --packets 3000000)
    "${replay[@]}" --flows 4096
    "${replay[@]}" --flows 30000 --ipv6
    "${replay[@]}" --flows 100000
    "${replay[@]}" --flows 30000
    "${replay[@]}" --flows 4096 --ipv6
    for pcap in "$@"; do
        "${train[@]}" pcap "$pcap"
    done
)

"$profdata" merge -o "$work/merged.profdata" "$work/raw"
"${build[@]}" -- -Cprofile-use="$work/merged.profdata"
cp "$out/release/rustiflow" "$work/rustiflow"
mv -f "$work/rustiflow" "$out/rustiflow"
echo "Built $out/rustiflow"
