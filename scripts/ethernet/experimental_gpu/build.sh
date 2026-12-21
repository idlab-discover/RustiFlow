#!/bin/sh
# Build on a CUDA development machine. Copy only matching executable/module pairs.
set -eu
cd "$(dirname "$0")"
: "${CUDA_HOME:=/usr/local/cuda}"
: "${CUDA_ARCH:=sm_120}"
: "${BUILDDIR:=../../../target/ordered-gpu}"
: "${CC:=cc}"
mkdir -p "$BUILDDIR"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" \
    -L"$CUDA_HOME/lib64" -L"$CUDA_HOME/lib" compile.c -l:libnvrtc.so.13 -o "$BUILDDIR/compile"
build_probe() {
    "$CC" -std=gnu11 -O3 -ffp-contract=off -Wall -Wextra -Werror "$1" \
        -I"$CUDA_HOME/include" probe.c -l:libcuda.so.1 -o "$BUILDDIR/$2"
    LD_LIBRARY_PATH="$CUDA_HOME/lib64:$CUDA_HOME/lib:${LD_LIBRARY_PATH:-}" \
        "$BUILDDIR/compile" "--gpu-architecture=$CUDA_ARCH" "$BUILDDIR/$3" "$1"
    sha256sum "$BUILDDIR/$2" "$BUILDDIR/$3"
}
"$CC" -std=gnu11 -O3 -ffp-contract=off -Wall -Wextra -Werror -DWIDE \
    test_wide.c -o "$BUILDDIR/test-wide"
"$BUILDDIR/test-wide"
build_probe -DMOMENTS probe ordered.cubin
build_probe -DWIDE probe-wide wide.cubin
