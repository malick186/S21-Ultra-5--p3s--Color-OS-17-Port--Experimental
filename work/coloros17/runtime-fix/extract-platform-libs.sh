#!/usr/bin/env bash
set -euo pipefail

workspace=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
output=${1:?pass a new directory for the retained platform providers}
tools=${ANDROID_TOOLS_DIR:-/opt/codex-rom/monsterrom-p3s/source/out/tools/bin}
prior="$workspace/validation/platform-probe/prior-android17-system.img"

mkdir -- "$output"
output=$(cd -- "$output" && pwd -P)
mkdir -- "$output/lib" "$output/metadata"

for name in ld-android.so liblog.so libvndksupport.so libbinder_ndk.so libEGL.so libcgrouprc.so \
    libGLESv1_CM.so libGLESv2.so libGLESv3.so libnativewindow.so libsync.so \
    libgraphicsenv.so libaconfig_storage_read_api_cc.so libegl_flags.so libnativebridge_lazy.so \
    libnativeloader_lazy.so libSurfaceFlingerProp.so server_configurable_flags.so; do
    image_path="/system/lib/$name"
    if "$tools/extract.erofs" -i "$prior" -P "$image_path" > "$output/metadata/$name.txt" &&
       grep -Eq '^Extract: type=FILE' "$output/metadata/$name.txt"; then
        "$tools/dump.erofs" --cat "--path=$image_path" "$prior" > "$output/lib/$name"
        readelf -W -h "$output/lib/$name" | grep -q 'Machine:.* ARM$'
    fi
done
