#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${CUDA_HOME:=/usr/local/cuda}"
: "${CUDA_ARCH:=sm_120}"
: "${BUILDDIR:=../../../../target/folds}"
: "${CC:=cc}"
mkdir -p "$BUILDDIR"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$CUDA_HOME/include" \
    -L"$CUDA_HOME/lib64" -L"$CUDA_HOME/lib" ../compile.c -l:libnvrtc.so.13 -o "$BUILDDIR/compile"
LD_LIBRARY_PATH="$CUDA_HOME/lib64:$CUDA_HOME/lib:${LD_LIBRARY_PATH:-}" \
    "$BUILDDIR/compile" "--gpu-architecture=$CUDA_ARCH" "$BUILDDIR/folds.cubin" -DRF_GPU
(
    cd "$BUILDDIR"
    ld -r -b binary folds.cubin -o blob.o
    objcopy --rename-section .data=.rodata,alloc,load,readonly,data,contents blob.o
)
"$CC" -std=gnu11 -O3 -fPIC -shared -Wall -Wextra -Werror -I"$CUDA_HOME/include" \
    library.c "$BUILDDIR/blob.o" -Wl,-z,noexecstack,-z,defs,--version-script=exports.map \
    -l:libcuda.so.1 -o "$BUILDDIR/librf_gpu.so"
sha256sum "$BUILDDIR/librf_gpu.so"
for tool in test benchmark; do
    "$CC" -std=gnu11 -O3 -ffp-contract=off -Wall -Wextra -Werror "$tool.c" \
        -L"$BUILDDIR" -lrf_gpu -Wl,-rpath,'$ORIGIN' -o "$BUILDDIR/$tool"
done
