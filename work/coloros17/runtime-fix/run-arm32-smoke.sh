#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
runtime=${1:?pass the extracted candidate runtime root}
platform=${2:?pass the ARM32 platform library directory}
qemu=${3:?pass the checksum-verified qemu-arm executable}
out=${4:?pass a new directory for the host-only smoke test}

mkdir -- "$out"
mkdir -p -- "$out/root/system/bin"
install -m755 -- "$runtime/bin/linker" "$out/root/system/bin/linker"
bionic="$runtime/lib/bionic"

clang --target=armv7a-linux-androideabi30 -fuse-ld=lld -nostdlib -pie \
    -Wl,--dynamic-linker=/system/bin/linker "$source_dir/arm32-smoke.S" \
    "$bionic/libc.so" "$bionic/libdl.so" "$bionic/libm.so" -o "$out/smoke"
readelf -W -h -l -d -V "$out/smoke" > "$out/elf.txt"
grep -q 'Requesting program interpreter: /system/bin/linker' "$out/elf.txt"

"$qemu" -L "$out/root" -E "LD_LIBRARY_PATH=$bionic:$platform" "$out/smoke" 2> "$out/qemu.stderr" | tee "$out/console.txt"
grep -qx 'ARM32 Bionic smoke passed' "$out/console.txt"
