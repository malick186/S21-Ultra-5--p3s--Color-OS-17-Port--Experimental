#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
project=$(cd -- "$here/.." && pwd -P)
probe="$project/validation/platform-probe"
compiler="$probe/compiler-source/secilc-3.11/secilc-local"
vendor="$project/policy-release/compiler/subtraction-bridged/vendor_sepolicy.strict-subtraction.cil"
public=${4:-"$here/v5-ownership-classified/plat_pub_versioned.cil"}
mode=${1:?Pass diagnostic or strict}
output=${2:?Pass a new compiler receipt directory}
overlay=${3:-}
options=(-m -M true -G -c 31)
case $mode in
    diagnostic) options+=(-N) ;;
    strict) [[ -s $overlay ]] ;;
    *) printf 'Unexpected compiler mode: %s\n' "$mode" >&2; exit 2 ;;
esac
inputs=(
    "$probe/cil/system/plat_sepolicy.cil"
    "$probe/prior-verified/system/30.0.cil"
    "$probe/prior-verified/system/30.0.compat.cil"
    "$probe/cil/system_ext/system_ext_sepolicy.cil"
    "$probe/prior-verified/system_ext/30.0.cil"
    "$probe/prior-verified/system_ext/30.0.compat.cil"
    "$probe/cil/product/product_sepolicy.cil"
    "$public"
    "$vendor"
)
if [[ -n $overlay ]]; then
    inputs+=("$overlay")
fi
mkdir -- "$output"
sha256sum -- "$compiler" "${inputs[@]}" > "$output/input-sha256.txt"
status=0
"$compiler" "${options[@]}" -o "$output/policy" -f "$output/contexts" "${inputs[@]}" \
    > "$output/compiler.log" 2>&1 || status=$?
printf '%s\n' "$status" > "$output/compiler.exit"
printf 'V5 %s compilation exit %s\n' "$mode" "$status"
exit "$status"
