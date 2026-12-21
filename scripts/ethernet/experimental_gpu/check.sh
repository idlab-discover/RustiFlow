#!/bin/sh
# Usage: cd target/ordered-gpu && ../../scripts/ethernet/experimental_gpu/check.sh
set -eu
./probe ordered.cubin 1 1 1 1 2
./probe ordered.cubin 1 4097 3 4096 2
./probe ordered.cubin 7 52453 3 10003 1
./probe ordered.cubin 300000 6291456 2 16381 2
./probe-wide wide.cubin 7 52453 3 10003 1
./probe-wide wide.cubin 300000 6291456 2 16381 2
if ./probe wide.cubin 2 1024 1 32 1; then
    echo "Expected mismatched row layout to fail" >&2
    exit 1
fi
if ./probe ordered.cubin 2 1024 1 0 1; then
    echo "Expected invalid batch size to fail" >&2
    exit 1
fi
