#!/bin/sh
# Build on a CUDA development machine. Copy only the two output files.
set -eu
cd "$(dirname "$0")"
: "${CUDA_HOME:=/usr/local/cuda}"
: "${CUDA_ARCH:=sm_120}"
: "${BUILDDIR:=../../../target/ordered-gpu}"
: "${CC:=cc}"
mkdir -p "$BUILDDIR"
"$CC" -std=gnu11 -O3 -ffp-contract=off -Wall -Wextra -Werror \
    -I"$CUDA_HOME/include" probe.c -l:libcuda.so.1 -o "$BUILDDIR/probe"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" \
    -L"$CUDA_HOME/lib64" -L"$CUDA_HOME/lib" compile.c -l:libnvrtc.so.13 -o "$BUILDDIR/compile"
LD_LIBRARY_PATH="$CUDA_HOME/lib64:$CUDA_HOME/lib:${LD_LIBRARY_PATH:-}" \
    "$BUILDDIR/compile" "--gpu-architecture=$CUDA_ARCH" "$BUILDDIR/ordered.cubin"
sha256sum "$BUILDDIR/probe" "$BUILDDIR/ordered.cubin"
