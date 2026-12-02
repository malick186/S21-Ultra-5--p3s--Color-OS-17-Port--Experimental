#!/usr/bin/env bash
set -euo pipefail

project=${1:?Pass the ColorOS workspace path}
dump=${2:?Pass the EROFS read tool}
out=${3:?Pass a new output directory}
donor="$project/firmware/donor-eu203/core-images"
stock="$project/stock-vendor-c2/partitions/vendor.img"
[[ ! -e $out ]]
mkdir -p -- "$out/"{system,system_ext,product,vendor}

names=(file_contexts property_contexts service_contexts hwservice_contexts)
for partition in system system_ext product; do
    context_root=/etc/selinux
    prefix=$partition
    if [[ $partition == system ]]; then
        context_root=/system"$context_root"
        prefix=plat
    fi
    for name in "${names[@]}"; do
        entry="${prefix}_$name"
        "$dump" --cat "--path=$context_root/$entry" "$donor/$partition.img" > "$out/$partition/$entry"
    done
done
for name in "${names[@]}"; do
    entry="vendor_$name"
    debugfs -R "cat /etc/selinux/$entry" "$stock" > "$out/vendor/$entry"
    test -s "$out/vendor/$entry"
done
