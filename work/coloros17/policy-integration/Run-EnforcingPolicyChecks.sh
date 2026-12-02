#!/usr/bin/env bash
# Strict Android split-policy checks against verified p3s and ColorOS inputs.
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
probe="$project/validation/platform-probe"
prior="$project/policy-integration/prior"
compiler="$probe/compiler-source/secilc-3.11/secilc-local"
platform=${1:?Pass prior or donor}
vendor=${2:?Pass prior or stock}
out=${3:?Pass a new results directory}
extra_cil=${4:-}

case $platform in
    prior) platform_root=$prior ;;
    donor) platform_root=$probe/cil ;;
    *) printf 'Unrecognized platform: %s\n' "$platform" >&2; exit 2 ;;
esac
case $vendor in
    prior) vendor_root=$prior/vendor ;;
    stock) vendor_root=$probe/cil/vendor ;;
    *) printf 'Unrecognized vendor: %s\n' "$vendor" >&2; exit 2 ;;
esac

[[ $(<"$vendor_root/plat_sepolicy_vers.txt") == 30.0 ]]
[[ ! -e $out ]]
mkdir -p -- "$out"
references=(
    "$platform_root/system/plat_sepolicy.cil"
    "$probe/prior-verified/system/30.0.cil"
    "$probe/prior-verified/system/30.0.compat.cil"
    "$platform_root/system_ext/system_ext_sepolicy.cil"
    "$probe/prior-verified/system_ext/30.0.cil"
    "$probe/prior-verified/system_ext/30.0.compat.cil"
    "$platform_root/product/product_sepolicy.cil"
    "$vendor_root/plat_pub_versioned.cil"
    "$vendor_root/vendor_sepolicy.cil"
)
if [[ -n $extra_cil ]]; then
    references+=("$extra_cil")
fi
sha256sum -- "$compiler" "${references[@]}" > "$out/input-sha256.txt"

status=0
"$compiler" -v -m -M true -G -c 31 -o "$out/checked.policy" -f "$out/checked.contexts" \
    "${references[@]}" > "$out/strict.log" 2>&1 || status=$?
printf '%s\n' "$status" > "$out/strict.exit"
printf '%s platform, %s vendor, strict exit %s\n' "$platform" "$vendor" "$status"
python3 -B "$project/policy-integration/Summarize-CilConflicts.py" "$out/strict.log" "$out/conflicts.json"
