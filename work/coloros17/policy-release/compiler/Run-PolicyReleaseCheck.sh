#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
project=$(cd -- "$here/../.." && pwd -P)
probe="$project/validation/platform-probe"
mode=${1:?Pass collect or strict}
out=${2:?Pass a new result directory}
deny=${3:-}
vendor=${4:-"$probe/cil/vendor/vendor_sepolicy.cil"}
vendor_public=${5:-"$probe/cil/vendor/plat_pub_versioned.cil"}

case "$mode" in
    collect) compiler="$here/instrumented/secilc-resolved-conflicts" ;;
    strict) compiler="$probe/compiler-source/secilc-3.11/secilc-local" ;;
    *) printf 'Unknown compile mode: %s\n' "$mode" >&2; exit 2 ;;
esac

mkdir -- "$out"
inputs=(
    "$probe/cil/system/plat_sepolicy.cil"
    "$probe/prior-verified/system/30.0.cil"
    "$probe/prior-verified/system/30.0.compat.cil"
    "$probe/cil/system_ext/system_ext_sepolicy.cil"
    "$probe/prior-verified/system_ext/30.0.cil"
    "$probe/prior-verified/system_ext/30.0.compat.cil"
    "$probe/cil/product/product_sepolicy.cil"
    "$vendor_public"
    "$vendor"
)
if [[ -n $deny ]]; then
    inputs+=("$deny")
fi
sha256sum -- "$compiler" "${inputs[@]}" > "$out/input-sha256.txt"
status=0
"$compiler" -m -M true -G -c 31 -o "$out/compiler-check-only.policy" -f "$out/contexts" \
    "${inputs[@]}" > "$out/strict.log" 2>&1 || status=$?
printf '%s\n' "$status" > "$out/strict.exit"
printf '%s strict compiler exit %s\n' "$mode" "$status"
