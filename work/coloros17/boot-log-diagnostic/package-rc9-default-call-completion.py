#!/usr/bin/env python3
"""Package the verified RC9 default-handler call completion fix and rollback."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
SOURCE_SYSTEM = "af53962e976a5059a75768cf40008021c8a3775fac1baa0c1f8355194fb16cb3"
SOURCE_JAR = "55c3923577a69f2e17395059008d3d8f3e279372cbaeaba3ca91baddce90b303"
BOOT = "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9"
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
SYSTEM_EXT = "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837"
ODM = "82b688549eb8f6bec8cdf0df8dfa0df45334e7b18966e1c2a0c8d2d091e9cbe4"
LABEL = "default-call-completion"
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"
SHA256 = re.compile(r"[a-f0-9]{64}\Z")


def guard(before, after, image_bytes, companions):
    checks = "\n".join(f'    check_hash "${index}" {digest} {name}'
                       for index, (name, digest) in enumerate(companions.items(), 3))
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 call completion: %s\\n' "$*" >&2; exit 1; }}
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
    test -b "$2" || fail "invalid System mapper"
    target=$(readlink -f "$2") || fail "cannot resolve System mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify System mapper"
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid System identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({MOUNTS})(/| )"; then
        fail "System or System Ext is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes} || fail "unexpected System size"
{checks}
    check_hash "$2" {before} system
    ;;
verify)
    sync || fail "System sync failed"
    check_hash "$2" {after} system
    ;;
*) exit 1 ;;
esac
'''.encode()


def build(updater, source, staged, output, vendor_sha256):
    if not SHA256.fullmatch(vendor_sha256):
        raise ValueError("Use the exact lowercase SHA-256 of the selected Vendor companion")
    stage = runpy.run_path(str(SIGNING / "stage-rc9-exynos-telephony.py"))
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    image_bytes, core_bytes = stage["IMAGE_BYTES"], stage["CORE_BYTES"]
    jar, sidecar = stage["JAR"], stage["VERITY"]
    receipt = json.loads((staged / "system-receipt.json").read_bytes())
    dex = json.loads((staged / "telephony-dex-receipt.json").read_bytes())
    source_fields = {
        "model": "SM-G998B", "source_sha256": SOURCE_SYSTEM, "image_bytes": image_bytes,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
        "only_changed_files": [str(jar), str(sidecar)],
    }
    dex_fields = {
        "source_telephony_sha256": SOURCE_JAR,
        "changed_class": "com/android/internal/telephony/GsmCdmaCallTracker.smali",
        "default_completion_events": [102, 103], "dex_roundtrip_verified": True,
    }
    if any(receipt.get(name) != value for name, value in source_fields.items()) or any(
            dex.get(name) != value for name, value in dex_fields.items()):
        raise ValueError("Expected the audited System and default call-completion DEX receipts")
    target = receipt["system_sha256"]
    target_jar = receipt["jar_sha256"]
    if (not SHA256.fullmatch(target) or target == SOURCE_SYSTEM or not SHA256.fullmatch(target_jar)
            or target_jar == SOURCE_JAR or target_jar != dex.get("patched_telephony_sha256")):
        raise ValueError("Unexpected candidate System or telephony package identity")

    candidate = staged / "system.img"
    dump = stage["TOOLS"] / "dump.erofs"
    for image, wanted in ((source, SOURCE_JAR), (candidate, target_jar)):
        content = subprocess.check_output([dump, "--cat", f"--path=/{jar}", image])
        verity = subprocess.check_output([dump, "--cat", f"--path=/{sidecar}", image])
        if hashlib.sha256(content).hexdigest() != wanted or verity != stage["verity_metadata"](content):
            raise ValueError(f"Unverified telephony JAR or fs-verity sidecar in {image}")

    def validate_delta(ranges, _positions, block):
        if not any(start * block < core_bytes for start, _ in ranges) or not any(
                end * block > core_bytes for _, end in ranges):
            raise ValueError("Expected both EROFS and hashtree blocks in the delta")

    companions = {"system_ext": SYSTEM_EXT, "odm": ODM, "vendor": vendor_sha256}
    common["build_pair"](
        updater, source, candidate, output, partition="system", label=LABEL, mount_pattern=MOUNTS,
        expected_hashes=(SOURCE_SYSTEM, target), image_bytes=image_bytes, validate_delta=validate_delta,
        guard_factory=lambda before, after: guard(before, after, image_bytes, companions),
        companion_hashes=companions, include_preflight=True, reproducible=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater", "source", "staged", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--vendor-sha256", required=True)
    build(**vars(parser.parse_args()))
