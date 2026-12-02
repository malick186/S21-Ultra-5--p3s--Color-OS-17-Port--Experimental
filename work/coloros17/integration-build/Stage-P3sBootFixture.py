#!/usr/bin/env python3
"""Repack the exact local p3s boot components for offline header and ramdisk checks."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import runpy
import struct
from zipfile import ZipFile


FSTABS = {"fstab.exynos2100", "first_stage_ramdisk/fstab.exynos2100"}
OLD_KERNEL_SHA256 = "fda0d228f943cb38aaba1c488338a8a82d21b60aea80232310663dd3a292f964"
OLD_FSTAB_SHA256 = "a62f8ee2d4690ea90da7e54a711145111111552545b024567a402b14b2f65932"


def digest(value):
    return hashlib.sha256(value).hexdigest()


def padded(value, block):
    return value + bytes(-len(value) % block)


def validate_dtb(value):
    if value.startswith(b"\xd0\x0d\xfe\xed"):
        return
    magic, total, header, entry, count, offset = struct.unpack_from(">6I", value)
    if (magic != 0xD7B7AB1E or total != len(value) or header != 32
            or entry != 32 or not count or offset < header or offset + count * entry > total):
        raise ValueError("Expected the Samsung Android device tree table")
    for index in range(count):
        data_size, data_offset = struct.unpack_from(">2I", value, offset + index * entry)
        if (data_offset < offset + count * entry or data_offset + data_size > total
                or value[data_offset:data_offset + 4] != b"\xd0\x0d\xfe\xed"):
            raise ValueError("Invalid device tree inside the Samsung table")


def replace_fstabs(archive, fstab):
    changed = set()
    rebuilt = bytearray()
    position = 0
    while position + 110 <= len(archive):
        header = archive[position:position + 110]
        if not header.startswith(b"070701"):
            raise ValueError("Expected unchecksummed Android newc CPIO entries")
        size = int(header[54:62], 16)
        size_name = int(header[94:102], 16)
        end_name = position + 110 + size_name
        name = archive[position + 110:end_name - 1].decode("utf-8")
        path = PurePosixPath(name).as_posix()
        data_start = (end_name + 3) & ~3
        next_record = (data_start + size + 3) & ~3
        value = archive[data_start:data_start + size]
        if next_record > len(archive):
            raise ValueError(f"Truncated ramdisk entry {path}")
        if path == "TRAILER!!!":
            if any(archive[next_record:]) or changed != FSTABS:
                raise ValueError("Unexpected ramdisk trailer or first-stage fstab set")
            rebuilt.extend(archive[position:next_record])
            return padded(bytes(rebuilt), 512)
        if path in FSTABS:
            if path in changed or digest(value) != OLD_FSTAB_SHA256:
                raise ValueError(f"Unexpected exact reference fstab {path}")
            header = header[:54] + f"{len(fstab):08x}".encode() + header[62:]
            rebuilt.extend(header)
            rebuilt.extend(archive[position + 110:data_start])
            rebuilt.extend(padded(fstab, 4))
            changed.add(path)
        else:
            rebuilt.extend(archive[position:next_record])
        position = next_record
    raise ValueError("Ramdisk trailer missing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("reference_zip", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--kernel", type=Path)
    args = parser.parse_args()
    project = args.project
    reference = runpy.run_path(project / "overlay-build/inspect-p3s-boot-reference.py")
    aligned, section, uncompressed, entries = (reference[name] for name in
                                               ("aligned", "section", "uncompressed", "entries"))
    kernel_path = args.kernel or project / "kernel-fix/artifacts/Image"
    kernel = kernel_path.read_bytes()
    fstab = (project / "overlay-build/p3s-mount-config/fstab.exynos2100").read_bytes()
    with ZipFile(args.reference_zip) as zip_file:
        boot, vendor = (zip_file.read(name) for name in ("boot.img", "vendor_boot.img"))
    for name, value in (("boot.img", boot), ("vendor_boot.img", vendor)):
        if digest(value) != reference["BOOT_DIGESTS"][name]:
            raise ValueError(f"Exact p3s boot input mismatch for {name}")

    old_kernel_bytes = struct.unpack_from("<I", boot, 8)[0]
    old_kernel = boot[4096:4096 + old_kernel_bytes]
    if len(kernel) != old_kernel_bytes or digest(old_kernel) != OLD_KERNEL_SHA256:
        raise ValueError("Kernel inputs differ from the exact p3s Android boot layout")
    if kernel[56:60] != b"ARM\x64":
        raise ValueError("Kernel Image does not have an arm64 header")
    original_boot_ramdisk = section(boot)
    boot_image = boot[:4096] + padded(kernel, 4096) + padded(original_boot_ramdisk, 4096)
    if section(boot_image) != original_boot_ramdisk:
        raise ValueError("Boot ramdisk readback differs from the reference")

    old_vendor_ramdisk = section(vendor)
    page_bytes = struct.unpack_from("<I", vendor, 12)[0]
    header_bytes, dtb_bytes = struct.unpack_from("<II", vendor, 2096)
    vendor_header_end = aligned(header_bytes, page_bytes)
    dtb_start = vendor_header_end + aligned(len(old_vendor_ramdisk), page_bytes)
    dtb = vendor[dtb_start:dtb_start + dtb_bytes]
    if len(dtb) != dtb_bytes:
        raise ValueError("Declared vendor DTB size differs from the image")
    validate_dtb(dtb)
    codec, original_cpio = uncompressed(old_vendor_ramdisk)
    if codec != "gzip":
        raise ValueError("Unexpected verified vendor ramdisk compression")
    new_cpio = replace_fstabs(original_cpio, fstab)
    new_vendor_ramdisk = gzip.compress(new_cpio, mtime=0)
    vendor_header = bytearray(vendor[:vendor_header_end])
    struct.pack_into("<I", vendor_header, 24, len(new_vendor_ramdisk))
    vendor_image = bytes(vendor_header) + padded(new_vendor_ramdisk, page_bytes) + padded(dtb, page_bytes)
    new_dtb_start = vendor_header_end + aligned(len(new_vendor_ramdisk), page_bytes)
    if vendor_image[new_dtb_start:new_dtb_start + dtb_bytes] != dtb:
        raise ValueError("Vendor DTB readback differs from the reference")
    _, checked_cpio = uncompressed(section(vendor_image))
    old_entries = list(entries(original_cpio))
    checked = list(entries(checked_cpio))
    expected = [(path, mode, fstab if path in FSTABS else data) for path, mode, data in old_entries]
    if checked != expected:
        raise ValueError("Vendor boot readback differs beyond the two fstab copies")

    result = {}
    for name, image in (("boot.host-fixture", boot_image), ("vendor_boot.host-fixture", vendor_image)):
        path = args.output / name
        with path.open("xb") as stream:
            stream.write(image)
        if path.read_bytes() != image:
            raise ValueError(f"Disk readback changed {name}")
        result[name] = {"bytes": len(image), "sha256": digest(image)}
    report = {
        "scope": "Offline boot header and ramdisk payload fixtures awaiting integrated AVB signing.",
        "verified": result,
        "kernel_sha256": digest(kernel),
        "vendor_dtb_sha256": digest(dtb),
        "unchanged_vendor_ramdisk_entries": len(old_entries) - len(FSTABS),
        "fstab_targets": sorted(FSTABS),
        "fstab_sha256": digest(fstab),
    }
    (args.output / "boot-fixture-readback.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Verified boot and vendor_boot readback with {len(old_entries)} vendor ramdisk entries.")


if __name__ == "__main__":
    main()
