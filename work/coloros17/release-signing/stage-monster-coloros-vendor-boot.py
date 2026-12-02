#!/usr/bin/env python3
"""Stage a MonsterROM Vendor BOOT with the ColorOS trial's filesystem layout."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
DONOR = (b"my_carrier", b"my_heytap", b"my_bigball", b"my_region", b"my_product", b"my_stock")


def fstab(original):
    updated = original
    for partition in (b"vendor", b"odm"):
        pattern = rb"^(" + partition + rb"[ \t]+/" + partition + rb"[ \t]+)erofs([ \t]+ro[ \t]+wait,logical,first_stage_mount\r?)$"
        updated, count = re.subn(pattern, rb"\g<1>ext4\2", updated, flags=re.M)
        if count != 1:
            raise ValueError(f"Unexpected MonsterROM mount row for {partition.decode()}")
    for partition in (b"my_manifest", b"my_engineering"):
        if not re.search(rb"^" + partition + rb" /" + partition + rb" erofs .*first_stage_mount", original, re.M):
            raise ValueError(f"The measured MonsterROM mount for {partition.decode()} is missing")
    rows = []
    for partition in DONOR:
        if re.search(rb"^" + partition + rb"[ \t]", original, re.M):
            raise ValueError(f"Unexpected existing donor row {partition.decode()}")
        rows.append(partition + b" /" + partition + b" erofs ro,nosuid,nodev,noexec wait,logical,first_stage_mount,nofail\n")
    return updated.rstrip(b"\n") + b"\n" + b"".join(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "snapshot-receipt", "key", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    receipt = json.loads(args.snapshot_receipt.read_bytes())
    source = args.source.read_bytes()
    measured = {"bytes": len(source), "sha256": sha256(source).hexdigest()}
    if (receipt["model"], receipt["bootloader"], receipt["android_build"]) != (
        "SM-G998B", "G998BXXSJHZC2", "S942BXXU5CZJJ"
    ) or measured != receipt["partitions"]["vendor_boot"]:
        raise ValueError("Expected the exact handset-matched MonsterROM Vendor BOOT snapshot")
    if not args.output.is_dir() or any((args.output / name).exists() for name in ("vendor_boot.img", "vendor-boot-receipt.json")):
        raise ValueError("Use an existing staging directory with unused Vendor BOOT output names")
    repack = runpy.run_path(str(HERE / "build-monster-mount-diagnostic.py"))["candidate"]
    with tempfile.TemporaryDirectory(prefix="monster-coloros-vendor-boot-", dir=args.output) as temp:
        scratch = Path(temp)
        result = repack(source, args.key, scratch, transform=fstab)
        report = {"source": measured, "sha256": sha256(result).hexdigest(), "bytes": len(result),
                  "first_stage_ext4": ["vendor", "odm"], "added_erofs_mounts": [name.decode() for name in DONOR],
                  "unchanged_dtb_and_other_ramdisk_entries": True, "footer_verified": True,
                  "handset_boot_verified": False}
        (scratch / "vendor-boot-receipt.json").write_text(json.dumps(report, indent=2) + "\n")
        for name in ("vendor-boot-receipt.json", "vendor_boot.img"):
            (scratch / name).rename(args.output / name)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
