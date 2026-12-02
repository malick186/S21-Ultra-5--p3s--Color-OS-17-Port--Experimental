#!/usr/bin/env bash
set -euo pipefail

probe=${1:?Pass the path to the existing platform-probe directory}
dump=${2:?Pass the EROFS read tool}
out=${3:?Pass a new output directory}
vendor=${4:?Pass the prior p3s vendor image}
product=${5:-}
mkdir -p -- "$out/"{system,system_ext,vendor,product}

system="$probe/prior-android17-system.img"
expected_system=084f0f4d59f01702acc8d112b8734b76cf1809a37e337378fdcdf6c8fffececc
expected_vendor=8f47ed72049897f0b881909d5a26514b3be8b42a79b9311533ce25bedda21b8b
expected_product=fdfa83dc4f453f62b07077c6f2057848b0ffdbba2a8025d54cbdb551df2a9fad
printf '%s  %s\n' "$expected_system" "$system" "$expected_vendor" "$vendor" | sha256sum -c

extract_file() {
    local image=$1 source=$2 target=$3
    "$dump" --cat "--path=$source" "$image" > "$target"
    test -s "$target"
}

extract_file "$system" /system/etc/selinux/plat_sepolicy.cil "$out/system/plat_sepolicy.cil"
extract_file "$system" /system/system_ext/etc/selinux/system_ext_sepolicy.cil "$out/system_ext/system_ext_sepolicy.cil"
for name in plat_pub_versioned.cil vendor_sepolicy.cil plat_sepolicy_vers.txt; do
    extract_file "$vendor" "/etc/selinux/$name" "$out/vendor/$name"
done
if [[ -n $product ]]; then
    printf '%s  %s\n' "$expected_product" "$product" | sha256sum -c
    extract_file "$product" /etc/selinux/product_sepolicy.cil "$out/product/product_sepolicy.cil"
fi
sha256sum "$out/"*/*.cil > "$out/policy-input-sha256.txt"
