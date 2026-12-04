#!/usr/bin/env python3
"""Stage the SM-G998B RC9 charger voltage correction for owner signing."""

import argparse
import gzip
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
VENDOR_BOOT_SHA = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
VENDOR_BOOT_SIZE = 67_108_864
MODULE_PATH = b"lib/modules/sec-battery.ko"
MODULE_SHA = "69d181e55015f2f373ca579826c35491c1eb9c4f885b8e24d4711dea66de9adc"
TEXT_SHA = "399d9a98acefa6e74b3a23fdcfe3a0a64729fdad31d93fe6dc0324b1b941ee4c"
TEXT_OFFSET = 0x13000
GETTERS = {
    "sec_usb_get_property": (0x145A8, 0x145AC, 9),
    "sec_ac_get_property": (0x146FC, 0x14704, 10),
    "sec_wireless_get_property": (0x16240, 0x16244, 9),
}


def digest(data):
    return sha256(data).hexdigest()


def voltage_module(original):
    parse_elf = runpy.run_path(str(PROJECT / "first-boot-audit/Check-EarlyModules.py"))["elf_sections"]
    if digest(original) != MODULE_SHA or original.endswith(b"~Module signature appended~\n"):
        raise ValueError("Expected the exact unsigned sec-battery module from active Vendor Boot")
    sections = parse_elf(original)
    text = sections[b".text"]
    if digest(text) != TEXT_SHA or original[TEXT_OFFSET:TEXT_OFFSET + len(text)] != text:
        raise ValueError("Unexpected sec-battery executable layout")
    relocation_offsets = {offset for offset, _, _ in struct.iter_unpack("<QQq", sections[b".rela.text"])}

    revised = bytearray(original)
    for name, (move, keep, register) in GETTERS.items():
        # MOVZ and MOVK formerly loaded 0x186a0. Keep the register and clear the high half.
        original_words = (0x5290D400 | register, 0x72A00020 | register)
        revised_words = (0x52807D00 | register, 0x72A00000 | register)
        for offset, before, after in zip((move, keep), original_words, revised_words):
            if offset in relocation_offsets or struct.unpack_from("<I", text, offset)[0] != before:
                raise ValueError(f"Unexpected or relocated voltage instruction in {name}")
            struct.pack_into("<I", revised, TEXT_OFFSET + offset, after)

    revised = bytes(revised)
    result = parse_elf(revised)
    if (result.keys() != sections.keys()
            or {key for key, value in result.items() if sections[key] != value} != {b".text"}):
        raise ValueError("The voltage correction changed an unrelated module section")
    return revised


def stage(source, output):
    if output.exists() or not output.parent.is_dir():
        raise ValueError("Choose an unused output directory with an existing parent")
    original = source.read_bytes()
    if len(original) != VENDOR_BOOT_SIZE or digest(original) != VENDOR_BOOT_SHA:
        raise ValueError("Expected the exact active owner Vendor Boot image")
    avb = runpy.run_path(str(PROJECT / "donor-research/aosp-avbtool-native.py"))
    footer_check = runpy.run_path(str(HERE / "sign-owner-boot-footers.py"))
    footer, header, key, descriptors = footer_check["read_footer"](original, avb)
    descriptor, = descriptors
    footer_check["check_image"](original, "vendor_boot", avb, header, key, descriptor)

    raw = original[:footer.original_image_size]
    boot = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))
    parse_cpio = runpy.run_path(str(HERE / "Stage-TwrpOwnerRecovery.py"))["cpio_entries"]
    old_compressed = boot["section"](raw)
    ramdisk = gzip.decompress(old_compressed)
    members = list(parse_cpio(ramdisk))
    module, = (entry for entry in members if entry.name == MODULE_PATH)
    if ramdisk[module.start:module.start + 6] != b"070701":
        raise ValueError("Expected the non-CRC CPIO format for the module entry")
    old_module = ramdisk[module.contents:module.contents + module.length]
    new_module = voltage_module(old_module)
    revised_ramdisk = ramdisk[:module.contents] + new_module + ramdisk[module.contents + module.length:]
    if list(parse_cpio(revised_ramdisk)) != members:
        raise ValueError("The existing ramdisk inventory or metadata changed")
    if not any(entry.name == b"lib/modules/modules.load"
               and b"sec-battery.ko" in ramdisk[entry.contents:entry.contents + entry.length].splitlines()
               for entry in members):
        raise ValueError("The module must already be in the first-stage load list")

    page = struct.unpack_from("<I", raw, 12)[0]
    compressed = gzip.compress(revised_ramdisk, compresslevel=9, mtime=0)
    old_dtb = page + boot["aligned"](len(old_compressed), page)
    new_dtb = page + boot["aligned"](len(compressed), page)
    new_header = bytearray(raw[:page])
    struct.pack_into("<I", new_header, 24, len(compressed))
    revised = bytes(new_header) + compressed.ljust(new_dtb - page, b"\0") + raw[old_dtb:]
    if (len(revised) > footer.vbmeta_offset
            or gzip.decompress(boot["section"](revised)) != revised_ramdisk
            or revised[new_dtb:] != raw[old_dtb:]):
        raise ValueError("The corrected ramdisk or unchanged DTB failed readback")

    output.mkdir()
    (output / "vendor_boot.unsigned.img").write_bytes(revised)
    (output / "sec-battery.ko").write_bytes(new_module)
    report = {
        "model": "SM-G998B",
        "source_vendor_boot_sha256": VENDOR_BOOT_SHA,
        "source_vendor_boot_signature_verified": True,
        "unsigned_vendor_boot_sha256": digest(revised),
        "unsigned_vendor_boot_bytes": len(revised),
        "target_partition_bytes": VENDOR_BOOT_SIZE,
        "source_module_sha256": MODULE_SHA,
        "target_module_sha256": digest(new_module),
        "module_path": MODULE_PATH.decode(),
        "modified_getters": list(GETTERS),
        "source_multiplier": 100_000,
        "target_multiplier": 1_000,
        "module_size_unchanged": len(new_module) == len(old_module),
        "ramdisk_entries": len(members) - 1,
        "dtb_and_other_ramdisk_members_unchanged": True,
        "owner_signing_required": True,
        "handset_boot_verified": False,
    }
    (output / "battery-voltage-vendor-boot-receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    stage(**vars(parser.parse_args()))
