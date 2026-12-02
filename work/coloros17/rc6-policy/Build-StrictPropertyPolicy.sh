#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
project=$(cd -- "$here/.." && pwd -P)
baseline="$project/policy-release/compiler/strict-precise-v4/compiler-check-only.policy"
probe="$project/validation/platform-probe"
sepol="$probe/compiler-source/libsepol-3.11"
dump_erofs=${1:?Pass the verified EROFS inspection tool}
classification="$here/v5-ownership-classified"
raw="$here/v5-raw-diagnostic"
final="$here/v5-final"
overlay="$here/odm_sepolicy.v5.cil"
printf "%s  %s\n" 2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85 "$baseline" | sha256sum -c

python3 -B "$here/Plan-PropertyOwnership.py" "$project" "$dump_erofs" "$classification"
python3 -B "$here/Prepare-DiffReader.py" "$project/policy-release/compiler/Compare-ConcretePolicy.c" \
    "$here/Compare-PropertyPolicy.c"
gcc -std=gnu11 -O2 -Wall -Wextra -Werror -I"$sepol/include" \
    "$here/Compare-PropertyPolicy.c" "$sepol/src/libsepol.a" -o "$here/compare-property-policy"

compare() {
    local after=$1 report=$2 status=0
    "$here/compare-property-policy" "$baseline" "$after" > "$report" || status=$?
    if [[ $status -ne 1 ]] || ! grep -q '^SUMMARY' "$report"; then
        printf 'Unexpected compiled property policy diff result %s\n' "$status" >&2
        return 1
    fi
}

bash "$here/Compile-PropertyPolicy.sh" diagnostic "$raw"
compare "$raw/policy" "$raw/v4-delta.tsv"
python3 -B "$here/Write-PropertyOverlay.py" stage "$classification/property-plan.json" \
    "$raw/v4-delta.tsv" "$overlay"
bash "$here/Compile-PropertyPolicy.sh" strict "$final" "$overlay"
compare "$final/policy" "$final/v4-delta.tsv"
python3 -B "$here/Write-PropertyOverlay.py" verify "$classification/property-plan.json" \
    "$baseline" "$final/policy" "$final/v4-delta.tsv" "$overlay"
"$probe/inspect-policy-binary" "$final/policy" > "$final/binary-features.txt"
python3 -B "$project/policy-integration/Audit-PolicyContexts.py" "$project/policy-integration/exact-contexts" \
    "$project/policy-integration/check-policy-contexts" "$final/policy" "$final/context-audit.json"
sha256sum -- "$final/policy" "$classification/plat_pub_versioned.cil" "$overlay" > "$final/SHA256SUMS.txt"
python3 -B "$here/Verify-PropertyPolicyInputs.py" "$project/policy-release/compiler/strict-precise-v4" "$final"
