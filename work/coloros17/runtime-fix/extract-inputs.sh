#!/usr/bin/env bash
set -euo pipefail

workspace=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
output=${1:?pass a new directory for the extracted inputs}
android_tools=${ANDROID_TOOLS_DIR:-/opt/codex-rom/monsterrom-p3s/source/out/tools/bin}
analysis="$workspace/validation/vintf-vndk30"
stock="$workspace/stock-vendor-c2/partitions/vendor.img"

mkdir -- "$output"
output=$(cd -- "$output" && pwd -P)
mkdir -- "$output/donor" "$output/prior" "$output/stock" "$output/vndk" "$output/metadata"

"$android_tools/extract.erofs" -i "$analysis/donor-runtime-payload.img" -p > "$output/metadata/donor-runtime.txt"
"$android_tools/extract.erofs" -i "$analysis/donor-runtime-payload.img" -x -o "$output/donor" > "$output/metadata/donor-extract.txt"

for partition in bin lib lib64 etc; do
    debugfs -R "rdump /$partition $output/prior" "$analysis/prior-runtime-payload.img"
    test -d "$output/prior/$partition"
done

debugfs -R "rdump /lib $output/stock" "$stock"
test -d "$output/stock/lib"
debugfs -R "rdump /lib $output/vndk" "$analysis/vndk30-payload.img"
debugfs -R "rdump /etc $output/vndk" "$analysis/vndk30-payload.img"
test -f "$output/vndk/etc/llndk.libraries.30.txt"

cp -a -- "$analysis/stock/bin" "$output/stock/bin"

for item in /bin/linker /bin/crash_dump32 /lib /lib/bionic; do
    debugfs -R "stat $item" "$analysis/prior-runtime-payload.img"
done > "$output/metadata/prior-arm32-fs.txt"
