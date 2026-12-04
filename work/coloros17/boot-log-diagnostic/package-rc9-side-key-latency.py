#!/usr/bin/env python3
"""Owner-sign the narrow RC9 System Ext Side-key fix, preflight, and rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
COMPANIONS = {
    "system": "b0d8888a4d0a4cdb20601297b6050b08f250892d5570bcd8053e732ce7204c6b",
    "odm": "ad2bdb923ce59b5c2876508bc68af90c850d4b343ac90e2c86f77c9bc9393e55",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
}
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
MOUNT_PATTERN = "system_ext|system/system_ext|system_root/system/system_ext|tmp/system_ext|mnt/system_ext"


def guard(before, after, image_bytes):
    companions = "\n".join(
        f'    check_hash "${index}" {digest} {name}'
        for index, (name, digest) in enumerate(COMPANIONS.items(), 3)
    )
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 Side-key: %s\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "not a block device: $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch (${{measured%% *}})"
}}
case "$1" in
check)
    check_hash /dev/block/by-name/recovery {RECOVERY} recovery
    check_hash /dev/block/by-name/vendor_boot {VENDOR_BOOT} vendor_boot
    test -b "$2" || fail "invalid System Ext mapper"
    target=$(readlink -f "$2") || fail "cannot resolve System Ext mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify System Ext mapper"
    printf '%s\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid System Ext identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({MOUNT_PATTERN})(/| )"; then
        fail "System Ext is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes} || fail "unexpected System Ext size"
{companions}
    check_hash "$2" {before} system_ext
    ;;
verify)
    sync || fail "System Ext sync failed"
    check_hash "$2" {after} system_ext
    ;;
*) exit 1 ;;
esac
'''.encode()


def build(updater_archive, original, staged, output):
    stage = runpy.run_path(str(SIGNING / "stage-rc9-side-key-latency.py"))
    codec = runpy.run_path(str(SIGNING / "stage-rc9-codec-boost.py"))
    tools = runpy.run_path(str(SIGNING / "stage-rc7-system.py"))
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    receipt = json.loads((staged / "system_ext-receipt.json").read_bytes())
    image_bytes, core_bytes = codec["IMAGE_BYTES"], codec["CORE_BYTES"]
    start, end = stage["EXTENT"][4:6]
    old_opcode = stage["branch_link"](stage["GET_SERVICE"])
    new_opcode = stage["branch_link"](stage["CHECK_SERVICE"])
    offset = stage["CALL_OFFSET"]
    expected = {
        "model": "SM-G998B", "image_bytes": image_bytes, "source_sha256": stage["SOURCE_SHA"],
        "changed_library": stage["LIBRARY"], "source_library_sha256": stage["SOURCE_LIB_SHA"],
        "library_sha256": stage["TARGET_LIB_SHA"], "library_file_byte_offset": offset,
        "old_opcode": old_opcode.hex(), "new_opcode": new_opcode.hex(), "library_bytes_changed": 1,
        "binder_instance": stage["INSTANCE"], "old_lookup": "AServiceManager_getService",
        "new_lookup": "AServiceManager_checkService", "changed_filesystem_byte_range": [start, end],
        "erofs_metadata_identical": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
    }
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the verified exact Side-key System Ext receipt")
    candidate = staged / "system_ext.img"
    candidate_hash = receipt.get("system_ext_sha256", "")
    if not isinstance(candidate_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", candidate_hash) or candidate_hash == stage["SOURCE_SHA"]:
        raise ValueError("Expected a distinct, exact System Ext candidate hash")

    artifact = f'--path={stage["LIBRARY"]}'
    dump = tools["EROFS"] / "dump.erofs"
    baseline, changed = (tools["read"](dump, "--cat", artifact, file) for file in (original, candidate))
    if (sha256(baseline).hexdigest() != stage["SOURCE_LIB_SHA"] or baseline[offset:offset + 4] != old_opcode
            or changed != baseline[:offset] + new_opcode + baseline[offset + 4:]
            or sha256(changed).hexdigest() != stage["TARGET_LIB_SHA"]):
        raise ValueError("System Ext readback differs from the exact verified branch replacement")

    def validate_delta(ranges, _positions, block):
        if not any(low * block < core_bytes for low, _ in ranges) or not any(
                high * block > core_bytes for _, high in ranges):
            raise ValueError("The transfer must contain the native patch and regenerated integrity data")
        if any(not (start <= low * block < high * block <= end
                       or core_bytes <= low * block < high * block <= image_bytes) for low, high in ranges):
            raise ValueError("The transfer changes sectors outside the approved library extent and integrity tail")

    common["build_pair"](
        updater_archive, original, candidate, output, partition="system_ext", label="side-key-latency",
        mount_pattern=MOUNT_PATTERN, expected_hashes=(stage["SOURCE_SHA"], candidate_hash), image_bytes=image_bytes,
        validate_delta=validate_delta, guard_factory=lambda before, after: guard(before, after, image_bytes),
        companion_hashes=COMPANIONS, include_preflight=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater-archive", "original", "staged", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
