#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project directory}")
fixtures=$(realpath -- "${2:?Pass the host fixture directory}")
kernel=$(realpath -- "${3:?Pass the verified rebuilt kernel configuration}")
expected=${4:-policy-blocked}
logs=$(realpath -- "${5:-$fixtures}")
[[ $expected == policy-blocked || $expected == compatible ]] || exit 2
if [[ ${P3S_VINTF_PRIVATE:-} != 1 ]]; then
    exec unshare --mount --propagation private env P3S_VINTF_PRIVATE=1 bash "$0" "$project" "$fixtures" "$kernel" "$expected" "$logs"
fi

scratch=$(mktemp -d /tmp/p3s-vintf-fixture.XXXXXXXX)
sys="$scratch/system-image"
ext="$scratch/system-ext-image"
meta="$scratch/metadata"
cleanup() {
    for mount in "$ext" "$sys"; do
        if mountpoint -q -- "$mount"; then umount -- "$mount" || return 1; fi
    done
    [[ $scratch == /tmp/p3s-vintf-fixture.* ]] || return 1
    rm -rf -- "$scratch"
}
trap cleanup EXIT

mkdir -p -- "$sys" "$ext" "$meta"/{system,system_ext}/etc
mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$fixtures/system.host-fixture.erofs" "$sys"
mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$fixtures/system_ext.host-fixture.erofs" "$ext"
cp -R -- "$sys/system/etc/vintf" "$meta/system/etc/"
cp -R -- "$ext/etc/vintf" "$meta/system_ext/etc/"
reference="$project/validation/vintf-roots/donor-stock-vendor"
for partition in vendor product odm apex; do
    cp -R -- "$reference/$partition" "$meta/"
done

checker="$project/validation/vintf-aosp-tools/bin/checkvintf"
maps=()
for partition in system vendor product system_ext odm apex; do
    maps+=(--dirmap "/$partition:$meta/$partition")
done
run_check() {
    local logfile=$1 status=0
    "$checker" --check-compat "${maps[@]}" --property ro.product.first_api_level=30 --kernel "5.4.304:$kernel" > "$logfile" 2>&1 || status=$?
    printf '%s\n' "$status" > "$logfile.exit"
}
run_check "$logs/assembled-vintf.log"
if [[ $expected == compatible ]]; then
    [[ $(cat -- "$logs/assembled-vintf.log.exit") == 0 ]]
    grep -x COMPATIBLE "$logs/assembled-vintf.log"
    exit 0
fi
[[ $(cat -- "$logs/assembled-vintf.log.exit") == 65 ]]
grep -i 'Sepolicy version 30.0' "$logs/assembled-vintf.log"

# Separate temporary control for the checker's later HAL and VNDK checks.
# The host filesystem fixture remains mounted read-only.
python3 -B - "$project/validation/vintf-probe.py" "$meta" <<'PYTHON'
from pathlib import Path
import runpy
import sys

runpy.run_path(sys.argv[1])["declare_policy"](Path(sys.argv[2]))
PYTHON
run_check "$logs/assembled-vintf-policy-declaration-control.log"
[[ $(cat -- "$logs/assembled-vintf-policy-declaration-control.log.exit") == 0 ]]
grep '^COMPATIBLE' "$logs/assembled-vintf-policy-declaration-control.log"
