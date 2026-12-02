#!/usr/bin/env bash
set -euo pipefail

validation_dir=$(cd -- "$(dirname -- "$0")" && pwd)
checker="$validation_dir/vintf-aosp-tools/bin/checkvintf"
root_parent=${1:-"$validation_dir/vintf-roots"}
kernel=${2:-}
options=(--property ro.product.first_api_level=30)
if [[ -n "$kernel" ]]; then
    options+=(--kernel "$kernel")
fi

for root in "$root_parent"/*; do
    name=$(basename -- "$root")
    log="$validation_dir/vintf-${name}${kernel:+-kernel}.log"
    maps=()
    for partition in system vendor product system_ext odm apex; do
        maps+=(--dirmap "/$partition:$root/$partition")
    done
    status=0
    "$checker" --check-compat "${maps[@]}" "${options[@]}" > "$log" 2>&1 || status=$?
    printf '\nExit status: %s\n' "$status" >> "$log"
    printf '%s exit %s\n' "$name" "$status"
    grep -E 'COMPATIBLE|incompatible|cannot check|vintf .*ERROR|FATAL' "$log" | tail -16 || true
done
