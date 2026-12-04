#!/usr/bin/env python3
"""Owner-sign a guarded RC9 framework trial and exact System rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
LABEL = "phonemanager-cpu-trial"
BASELINE = "b0d8888a4d0a4cdb20601297b6050b08f250892d5570bcd8053e732ce7204c6b"
COMPANIONS = {
    "system_ext": "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837",
    "odm": "ad2bdb923ce59b5c2876508bc68af90c850d4b343ac90e2c86f77c9bc9393e55",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
}
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
FILES = {
    "system/framework/framework.jar": (
        "33b57c1750189a76a58ed00563fa5fa7bfe7860187055754fc32ad32b7db89dc",
        "49fb44f6a9fac3e046055db9b843381e154bbf13dd79197710bb9bc79f68e341",
    ),
    "system/framework/framework.jar.fsv_meta": (
        "75cf91e605b5a101277b6370190c38254a82b163584d7755091fed212a56f1b5",
        "31438af885be0699fde47dfbcf48502dc1752a165dcb650a7ba2cc67fb53a92b",
    ),
}
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"


def guard(before, after, image_bytes):
    companions = "\n".join(
        f'    check_hash "${index}" {digest} {name}'
        for index, (name, digest) in enumerate(COMPANIONS.items(), 3)
    )
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 framework trial: %s\\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "not a block device: $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch (${{measured%% *}})"
}}
case "$1" in
check)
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
{companions}
    check_hash "$2" {before} system
    ;;
verify)
    sync || fail "System sync failed"
    check_hash "$2" {after} system
    ;;
*) exit 1 ;;
esac
'''.encode()


def build(updater_archive, original, staged, output):
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    tools = runpy.run_path(str(SIGNING / "stage-rc7-system.py"))
    image_bytes, core_bytes = tools["IMAGE_BYTES"], tools["CORE_BYTES"]
    receipt = json.loads((staged / "system-receipt.json").read_bytes())
    expected = {
        "model": "SM-G998B", "image_bytes": image_bytes, "source_sha256": BASELINE,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
    }
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the verified RC9 framework System staging receipt")
    if (sorted(receipt.get("only_changed_files", [])) != sorted(FILES)
            or receipt.get("added_filesystem_paths") or receipt.get("removed_filesystem_paths")):
        raise ValueError("Expected only framework.jar and its fs-verity metadata to change")
    candidate = staged / "system.img"
    candidate_hash = receipt.get("system_sha256", "")
    if not isinstance(candidate_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", candidate_hash) or candidate_hash == BASELINE:
        raise ValueError("Expected a distinct, exact System trial hash")

    dump = tools["EROFS"] / "dump.erofs"
    for name, digests in FILES.items():
        for image, digest in zip((original, candidate), digests, strict=True):
            content = tools["read"](dump, "--cat", f"--path=/{name}", image)
            if sha256(content).hexdigest() != digest:
                raise ValueError(f"System image does not contain the verified {name}: {image}")

    def validate_delta(ranges, _positions, block):
        if not any(start * block < core_bytes for start, _ in ranges) or not any(
                end * block > core_bytes for _, end in ranges):
            raise ValueError("The System delta must include both EROFS data and integrity metadata")

    common["build_pair"](
        updater_archive, original, candidate, output, partition="system", label=LABEL,
        mount_pattern=MOUNTS, expected_hashes=(BASELINE, candidate_hash), image_bytes=image_bytes,
        validate_delta=validate_delta, guard_factory=lambda before, after: guard(before, after, image_bytes),
        companion_hashes=COMPANIONS, include_preflight=True, full_rollback=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater-archive", "original", "staged", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
