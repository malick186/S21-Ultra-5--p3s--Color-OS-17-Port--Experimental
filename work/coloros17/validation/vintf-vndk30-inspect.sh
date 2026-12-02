#!/usr/bin/env bash
set -euo pipefail

validation_dir=$(cd -- "$(dirname -- "$0")" && pwd)
probe="$validation_dir/vintf-vndk30"
project=$(cd -- "$validation_dir/.." && pwd)
stock="$project/stock-vendor-c2/partitions/vendor.img"
debugfs=/usr/sbin/debugfs

mkdir -p -- "$probe/stock"
"$debugfs" -R "rdump /bin $probe/stock" "$stock"
find "$probe/stock/bin" -type f -print0 | sort -z | while IFS= read -r -d '' path; do
    info=$(readelf -h -l -W "$path" 2>/dev/null || true)
    [[ "$info" == *ELF32* ]] || continue
    printf '%s ' "${path#"$probe/stock"}"
    awk -F': |]' '/Requesting program interpreter/ { print $2; found=1 } END { if (!found) print "no PT_INTERP" }' <<< "$info"
done
