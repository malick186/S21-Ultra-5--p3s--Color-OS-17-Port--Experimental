#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project directory}")
policy=$(realpath -- "${2:?Pass the final strict compiled policy}")
kernel=$(realpath -- "${3:?Pass the matching rebuilt kernel config}")
fixtures="$project/policy-release/fixtures"
probe="$project/validation/platform-probe"
selection="$project/policy-release/selection"
donor="$project/firmware/donor-eu203/core-images"
export LC_ALL=C
grep -qx 'CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y' "$kernel"
grep -qx '# CONFIG_SECURITY_SELINUX_ALWAYS_PERMISSIVE is not set' "$kernel"
grep -qx '# CONFIG_SECURITY_SELINUX_DISABLE is not set' "$kernel"
lib="$probe/compiler-source/libsepol-3.11"
cc -O2 -Wall -Wextra -Werror "-I$lib/include" "$probe/inspect_policy_binary.c" "$lib/src/libsepol.a" -o "$project/policy-release/check-release-policy"
"$project/policy-release/check-release-policy" "$policy" --require-enforcing | tee "$fixtures/compiled-policy-gate.txt"

fs=/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs
odm="$fixtures/odm.policy-fixture.img"
installed_digest=$(debugfs -R 'cat /etc/selinux/precompiled_sepolicy' "$odm" 2>/dev/null | sha256sum)
candidate_digest=$(sha256sum < "$policy")
[[ $installed_digest == "$candidate_digest" ]]

compare_stamp() {
    local marker=$1 image=$2 location=$3 original compiled expected
    expected=$(<"$selection/$marker")
    original=$("$fs" --cat "--path=$location/$marker" "$image")
    compiled=$(debugfs -R "cat /etc/selinux/precompiled_sepolicy.$marker" "$odm" 2>/dev/null)
    [[ $original == "$compiled" && $compiled == "$expected" ]]
    printf '%s %s\n' "$marker" "$compiled"
}
{
    printf 'precompiled_policy_sha256 %s\n' "${candidate_digest%% *}"
    compare_stamp plat_sepolicy_and_mapping.sha256 "$fixtures/system.host-fixture.erofs" /system/etc/selinux
    compare_stamp system_ext_sepolicy_and_mapping.sha256 "$fixtures/system_ext.host-fixture.erofs" /etc/selinux
    compare_stamp product_sepolicy_and_mapping.sha256 "$donor/product.img" /etc/selinux
} | tee "$fixtures/installed-policy-selection.txt"
