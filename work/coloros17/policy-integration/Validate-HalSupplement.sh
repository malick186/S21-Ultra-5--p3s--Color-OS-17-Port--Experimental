#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
policy="$root/policy-integration"
validation="$root/validation"
kernel=${1:?Pass kernel version and verified config as version:config}
staging="$policy/hal-vintf-roots"
original="$validation/vintf-roots/donor-overlay-stock-vendor"
hardware="$staging/p3s-exact-hal-source"
policy_probe="$staging/p3s-exact-hal-policy-declaration-probe"
matrix=compatibility_matrix.p3s-stock-hal.xml
mkdir -- "$staging"
cp -a -- "$original" "$hardware"
cp -- "$policy/hal-supplement/system/etc/vintf/$matrix" "$hardware/system/etc/vintf/$matrix"

# Keep the official hardware overlay's other inputs unchanged. Use a duplicate
# only to expose VNDK, because checkvintf reports the missing policy level first.
cp -a -- "$hardware" "$policy_probe"
python3 -B -c '
import runpy
import sys
from pathlib import Path
runpy.run_path(sys.argv[1])["declare_policy"](Path(sys.argv[2]))
' "$validation/vintf-probe.py" "$policy_probe"

bash "$validation/vintf-run.sh" "$staging" "$kernel"
primary_log="$validation/vintf-p3s-exact-hal-source-kernel.log"
probe_log="$validation/vintf-p3s-exact-hal-policy-declaration-probe-kernel.log"
grep -Fq 'Exit status: 65' "$primary_log"
grep -Fq 'Exit status: 65' "$probe_log"
grep -Fq 'Sepolicy version 30.0' "$primary_log"
grep -Fq 'Vndk version 30 is not supported' "$probe_log"
if grep -Fq 'instances are in the device manifest but not specified' "$primary_log" "$probe_log"; then
    printf 'Unresolved HAL declarations remain after the exact p3s supplement\n' >&2
    exit 1
fi
printf 'Stock HAL declaration errors cleared. SELinux and VNDK gates remain.\n'
