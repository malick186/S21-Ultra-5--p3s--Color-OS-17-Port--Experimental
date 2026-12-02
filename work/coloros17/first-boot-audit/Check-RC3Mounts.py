#!/usr/bin/env python3
"""Cross-check the RC3 ramdisks extracted by Android's unpack_bootimg tool."""

import gzip
import hashlib
import json
from pathlib import Path
import runpy


AUDIT = Path(__file__).resolve().parent
PROJECT = AUDIT.parent
RC2 = AUDIT / "rc2-official-unpack"
RC3 = AUDIT / "rc3-official-unpack"
FSTAB_PATHS = ("fstab.exynos2100", "first_stage_ramdisk/fstab.exynos2100")
REFERENCE = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def entries(path):
    return {name: (mode, data) for name, mode, data in REFERENCE["entries"](gzip.decompress(path.read_bytes()))}


def read_fstab(data):
    rows = [line.split() for line in data.decode().splitlines() if line.strip() and not line.lstrip().startswith("#")]
    require(all(len(columns) == 5 for columns in rows), "Malformed first-stage fstab entry")
    return rows


def main():
    old = entries(RC2 / "boot/ramdisk")
    new = entries(RC3 / "boot/ramdisk")
    require(old.keys() == new.keys(), "Generic ramdisk names differ between RC2 and RC3")
    require({name for name in old if old[name] != new[name]} == set(FSTAB_PATHS),
            "Something besides the two fstab copies changed in the generic ramdisk")
    require(new[FSTAB_PATHS[0]][1] == new[FSTAB_PATHS[1]][1], "The two first-stage fstab copies differ")
    require(all(old[name][0] == new[name][0] for name in FSTAB_PATHS), "Existing fstab modes changed")

    for relative in ("boot/kernel", "vendor_boot/vendor_ramdisk", "vendor_boot/dtb"):
        require((RC2 / relative).read_bytes() == (RC3 / relative).read_bytes(), f"RC3 changed {relative}")

    expected = json.loads((RC2 / "early-mount-readback.json").read_text())["normal_boot_merged_logical_mounts"]
    before = read_fstab(old[FSTAB_PATHS[0]][1])
    after = read_fstab(new[FSTAB_PATHS[0]][1])
    expected_after = [row[:4] + [",".join(flag for flag in row[4].split(",") if flag != "avb=vbmeta")]
                      if row[0] in expected else row for row in before]
    require(after == expected_after, "RC3 changed mount data beyond the logical AVB flag")
    logical = {name: filesystem for name, target, filesystem, options, flags in after
               if target == f"/{name}" and options.split(",")[0] == "ro"
               and flags.split(",") == ["wait", "logical", "first_stage_mount"]}
    require(logical == expected, "RC3's 13 direct logical mount entries differ from its measured filesystems")

    vendor = entries(RC3 / "vendor_boot/vendor_ramdisk")
    merged = {**vendor, **new}
    require(all(merged[name] == new[name] for name in FSTAB_PATHS), "The vendor ramdisk won a first-stage overlay")
    result = {
        "model": "SM-G998B",
        "release": "RC3",
        "boot_overlay_paths": FSTAB_PATHS,
        "fstab_sha256": hashlib.sha256(new[FSTAB_PATHS[0]][1]).hexdigest(),
        "normal_boot_merged_logical_mounts": logical,
        "kernel_sha256": hashlib.sha256((RC3 / "boot/kernel").read_bytes()).hexdigest(),
        "logical_mounts_use_direct_device_mapper": True,
        "physical_mount_rows_match_rc2": True,
        "generic_changes_limited_to_fstab_contents": True,
        "vendor_ramdisk_and_dtb_match_rc2": True,
        "booted_hardware": False,
        "scope": "Offline AOSP container extraction and independent ramdisk contents comparison.",
    }
    output = json.dumps(result, indent=2) + "\n"
    (RC3 / "early-mount-readback.json").write_text(output)
    print(output, end="")


if __name__ == "__main__":
    main()
