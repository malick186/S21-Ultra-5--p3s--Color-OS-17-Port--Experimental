#!/usr/bin/env bash
set -euo pipefail

runtime=${1:?pass the extracted candidate runtime root}
inputs=${2:?pass the extracted stock vendor and VNDK inputs}
platform=${3:?pass the staged platform ARM32 library directory}
qemu=${4:?pass the checksum-verified qemu-arm executable}
out=${5:?pass a new directory for the link-only logs}

mkdir -- "$out"
search="$runtime/lib/bionic:$inputs/stock/lib:$inputs/vndk/lib:$platform"
for path in bin/boringssl_self_test32 bin/hw/android.hardware.audio.service \
    bin/hw/android.hardware.cas@1.2-service-lazy bin/hw/android.hardware.drm@1.3-service.widevine \
    bin/hw/android.hardware.media.omx@1.0-service bin/wvkprov; do
    name=${path##*/}
    status=0
    timeout 20s "$qemu" -E "LD_LIBRARY_PATH=$search" "$runtime/bin/linker" --list \
        "$inputs/stock/$path" > "$out/$name.txt" 2>&1 || status=$?
    printf '%s %s\n' "$status" "$name"
done | tee "$out/status.txt"
