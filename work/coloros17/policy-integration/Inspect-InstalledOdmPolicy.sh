#!/usr/bin/env bash
set -euo pipefail

archive=${1:?Pass the local Stability 1.3 RC1 archive}
dump=${2:?Pass the EROFS read tool}
out=${3:?Pass a new output directory}
expected_transfer=$'4\n1024\n0\n0\nnew 2,0,1024'
expected_sha=962ca755af108003f0739687d648e25ed023557a1a27b30b4e7b3979ab10e94a
[[ $(unzip -p "$archive" odm.transfer.list | tr -d '\r') == "$expected_transfer" ]]
[[ ! -e $out ]]
mkdir -p -- "$out"

image="$out/odm.img"
unzip -p "$archive" odm.new.dat.br | brotli -d -c > "$image"
[[ $(stat -c %s "$image") == 4194304 ]]
printf '%s  %s\n' "$expected_sha" "$image" | sha256sum -c
"$dump" --ls --path=/etc/selinux "$image" > "$out/selinux-listing.txt"

for name in precompiled_sepolicy precompiled_sepolicy.{plat,system_ext,product}_sepolicy_and_mapping.sha256; do
    "$dump" --cat "--path=/etc/selinux/$name" "$image" > "$out/$name"
done
sha256sum "$out/precompiled_sepolicy" > "$out/binary-sha256.txt"
