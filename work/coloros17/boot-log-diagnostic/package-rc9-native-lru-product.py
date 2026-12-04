#!/usr/bin/env python3
"""Owner-sign preflight, install, and rollback for the audited P3S native LRU fix."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
LABEL = "native-lru-product"
TARGET = "9fcc0a1c4e231ee881d8a89e49b32f376e899e4158a4e6cc6757e30f6cee9e35"
FIXED_SCRIPT = "cb6dd732031c7d62d8fe46363018cdc90816cc3504b5b6b94c1ffdb501f17b62"
BLOCKS = [37911, 37912, 37913, 39923, 39926, 40223, 40239]
BOOT = "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9"
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
SYSTEM_EXT = "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837"
ODM = "82b688549eb8f6bec8cdf0df8dfa0df45334e7b18966e1c2a0c8d2d091e9cbe4"
VENDOR = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"
MOUNTS = "product|tmp/product|mnt/product|system/product|mnt/system/product"


def guard(before, after, image_bytes, companions):
    checks = "\n".join(f'    check_hash "${index}" {checksum} {name}'
                       for index, (name, checksum) in enumerate(companions.items(), 3))
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 native LRU: %s\\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "not a block device: $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch"
}}
case "$1" in
check)
    check_hash /dev/block/by-name/boot {BOOT} boot
    check_hash /dev/block/by-name/recovery {RECOVERY} recovery
    check_hash /dev/block/by-name/vendor_boot {VENDOR_BOOT} vendor_boot
    test -b "$2" || fail 'invalid Product mapper'
    target=$(readlink -f "$2") || fail 'cannot resolve Product mapper'
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail 'cannot identify Product mapper'
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail 'invalid Product identity'
    mounts=$(cat /proc/self/mountinfo) || fail 'cannot inspect mounts'
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({MOUNTS})(/| )"; then
        fail 'Product is mounted'
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes} || fail 'unexpected Product size'
{checks}
    check_hash "$2" {before} product
    ;;
verify)
    sync || fail 'Product sync failed'
    check_hash "$2" {after} product
    ;;
*) exit 1 ;;
esac
'''.encode()


def build(updater, source, staged, output, system_sha256):
    if not re.fullmatch(r"[a-f0-9]{64}", system_sha256):
        raise ValueError("Expected the exact lowercase SHA-256 of the verified System companion")
    stage = runpy.run_path(str(SIGNING / "stage-rc9-native-lru-product.py"))
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    receipt = json.loads((staged / "product-unsigned-receipt.json").read_bytes())
    expected = {"model": "SM-G998B", "source_product_sha256": stage["SOURCE"], "product_sha256": TARGET,
                "image_bytes": stage["IMAGE_BYTES"], "only_changed_file": stage["TARGET"],
                "source_script_sha256": stage["SOURCE_SCRIPT"], "script_sha256": FIXED_SCRIPT,
                "changed_blocks": BLOCKS, "standalone_avb_algorithm": "NONE",
                "erofs_and_standalone_avb_verified": True, "nand_swap_backend_changed": False,
                "selinux_policy_changed": False, "owner_zip_signed": False}
    if any(receipt.get(name) != value for name, value in expected.items()):
        raise ValueError("The staged Product receipt differs from the exact inspected change")
    candidate = staged / "product-unsigned.img"
    dump = stage["EROFS"] / "dump.erofs"
    original = subprocess.check_output([dump, "--cat", f"--path={stage['TARGET']}", source])
    revised = subprocess.check_output([dump, "--cat", f"--path={stage['TARGET']}", candidate])
    if revised != stage["replace_action"](original) or sha256(revised).hexdigest() != FIXED_SCRIPT:
        raise ValueError("The staged Product script differs from the verified edit")

    def validate_delta(ranges, _positions, block):
        indices = [index for start, end in ranges for index in range(start, end)]
        if block != stage["BLOCK"] or indices != BLOCKS:
            raise ValueError("Sparse replay must use only the seven audited Product blocks")

    companions = {"system": system_sha256, "system_ext": SYSTEM_EXT, "odm": ODM, "vendor": VENDOR}
    common["build_pair"](
        updater, source, candidate, output, partition="product", label=LABEL,
        expected_hashes=(stage["SOURCE"], TARGET), image_bytes=stage["IMAGE_BYTES"],
        mount_pattern=MOUNTS, validate_delta=validate_delta,
        guard_factory=lambda before, after: guard(before, after, stage["IMAGE_BYTES"], companions),
        companion_hashes=companions, include_preflight=True, reproducible=True,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("updater", "source", "staged", "output"):
        cli.add_argument(f"--{name}", type=Path, required=True)
    cli.add_argument("--system-sha256", required=True)
    build(**vars(cli.parse_args()))
