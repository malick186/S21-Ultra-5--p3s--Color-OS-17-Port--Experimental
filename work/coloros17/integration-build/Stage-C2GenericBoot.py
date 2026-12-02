#!/usr/bin/env python3
"""Overlay ColorOS mounts in the normal boot ramdisk while reusing the p3s vendor boot."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import stat
import struct
from zipfile import ZipFile


GENERIC_NAMES = ("fstab.exynos2100", "first_stage_ramdisk/fstab.exynos2100")
LOGICAL_NAMES = {
    "system", "system_ext", "vendor", "product", "odm", "my_product", "my_engineering",
    "my_carrier", "my_region", "my_heytap", "my_stock", "my_bigball", "my_manifest",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pad(data, alignment):
    return data + bytes(-len(data) % alignment)


def split_newc(archive):
    """Return the untouched member bytes and the original trailer."""
    cursor = 0
    while cursor + 110 <= len(archive):
        header = archive[cursor:cursor + 110]
        if header[:6] != b"070701":
            raise ValueError("Expected a newc ramdisk with no per-file CRC")
        name_size = int(header[94:102], 16)
        data_size = int(header[54:62], 16)
        end_of_name = cursor + 110 + name_size
        start_of_data = (end_of_name + 3) & ~3
        end = (start_of_data + data_size + 3) & ~3
        if name_size < 2 or end > len(archive) or archive[end_of_name - 1] != 0:
            raise ValueError("Invalid newc ramdisk member")
        name = archive[cursor + 110:end_of_name - 1]
        if name == b"TRAILER!!!":
            if data_size or any(archive[end:]):
                raise ValueError("Unexpected data after the generic ramdisk trailer")
            return archive[:cursor], archive[cursor:end]
        cursor = end
    raise ValueError("The generic ramdisk has no newc trailer")


def newc_entry(name, mode, data, inode):
    name_data = name.encode() + b"\0"
    # ino, mode, uid, gid, nlink, mtime, filesize, devmajor/minor, rdevmajor/minor, namesize, check
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_data), 0)
    header = b"070701" + "".join(f"{value:08x}" for value in fields).encode()
    return pad(header + name_data, 4) + pad(data, 4)


def make_fstab(source, stock_fstab, direct_logical=False):
    lines = source.decode().splitlines(keepends=True)
    selected = set()
    for index, line in enumerate(lines):
        columns = line.split()
        if not columns or columns[0] not in LOGICAL_NAMES:
            continue
        name = columns[0]
        if (len(columns) != 5 or columns[1] != f"/{name}" or name in selected or
                {"avb=vbmeta_system", "logical", "first_stage_mount"} - set(columns[4].split(","))):
            raise ValueError(f"Invalid original first-stage specification for {name}")
        if direct_logical:
            lines[index] = line.replace("avb=vbmeta_system,", "", 1)
            if lines[index].split()[4].split(",") != ["wait", "logical", "first_stage_mount"]:
                raise ValueError(f"Unexpected direct first-stage flags for {name}")
        else:
            lines[index] = line.replace("avb=vbmeta_system", "avb=vbmeta")
        selected.add(name)
    if selected != LOGICAL_NAMES:
        raise ValueError("The compatibility fstab must mount exactly the 13 existing logical images")
    lines = [line for line in lines if not line.startswith("# All selected logical images")]
    def active_entries(rows, path):
        return [line.strip() for line in rows if not line.lstrip().startswith("#")
                and len(line.split()) >= 2 and line.split()[1] == path]

    stock_lines = stock_fstab.decode().splitlines()
    for path in ("/data", "/metadata", "/keyrefuge"):
        if active_entries(lines, path) != active_entries(stock_lines, path):
            raise ValueError(f"The compatibility fstab changed the p3s {path} configuration")
    description = (
        "# ColorOS direct first-stage logical mounts for the unlocked C2 boot layout.\n"
        if direct_logical else "# ColorOS first-stage mounts with the previously booted C2 VBMeta layout.\n"
    )
    return (description + "".join(lines)).encode()


def stage(project, reference_zip, kernel_path, output, direct_logical=False):
    reference = runpy.run_path(str(project / "overlay-build" / "inspect-p3s-boot-reference.py"))
    with ZipFile(reference_zip) as archive:
        prior = archive.read("boot.img")
        vendor = archive.read("vendor_boot.img")
    if any(digest(data) != reference["BOOT_DIGESTS"][name] for name, data in
           (("boot.img", prior), ("vendor_boot.img", vendor))):
        raise ValueError("The historical p3s boot or vendor_boot differs from the actual booted control")
    kernel = kernel_path.read_bytes()
    if kernel[56:60] != b"ARM\x64":
        raise ValueError("Expected a raw ARM64 kernel Image")
    old_generic = reference["section"](prior)
    codec, generic_cpio = reference["uncompressed"](old_generic)
    vendor_codec, vendor_cpio = reference["uncompressed"](reference["section"](vendor))
    if (codec, vendor_codec) != ("gzip", "gzip"):
        raise ValueError("The p3s vendor and generic ramdisk must both be gzip")
    generic_entries = list(reference["entries"](generic_cpio))
    vendor_entries = {path: (mode, data) for path, mode, data in reference["entries"](vendor_cpio)}
    expected_modes = dict(zip(GENERIC_NAMES, (stat.S_IFREG | 0o640, stat.S_IFREG | 0o644)))
    if any(path not in vendor_entries or vendor_entries[path][0] != mode
           for path, mode in expected_modes.items()):
        raise ValueError("Missing original p3s fstab paths or unexpected modes")
    if any(path in GENERIC_NAMES for path, _, _ in generic_entries):
        raise ValueError("The expected generic ramdisk must not already provide a p3s fstab")
    # The verified reference vendor ramdisk supplies both target parent directories.
    if not stat.S_ISDIR(vendor_entries["first_stage_ramdisk"][0]):
        raise ValueError("The verified vendor ramdisk does not supply first_stage_ramdisk")
    fstab = make_fstab(
        (project / "overlay-build/p3s-mount-config/fstab.exynos2100").read_bytes(),
        (project / "stock-build-reference/fstab.exynos2100").read_bytes(),
        direct_logical,
    )
    prefix, trailer = split_newc(generic_cpio)
    overlay = b"".join(newc_entry(name, mode, fstab, 0xC200 + index)
                       for index, (name, mode) in enumerate(expected_modes.items()))
    new_cpio = pad(prefix + overlay + trailer, 512)
    expected = generic_entries + [(name, mode, fstab) for name, mode in expected_modes.items()]
    if list(reference["entries"](new_cpio)) != expected:
        raise ValueError("Generic ramdisk files did not round-trip with their exact overlay")
    compressed = gzip.compress(new_cpio, compresslevel=9, mtime=0)
    header = bytearray(prior[:4096])
    struct.pack_into("<II", header, 8, len(kernel), len(compressed))
    image = bytes(header) + pad(kernel, 4096) + pad(compressed, 4096)
    if (reference["section"](image) != compressed
            or image[4096:4096 + len(kernel)] != kernel
            or gzip.decompress(compressed)[:len(prefix)] != prefix):
        raise ValueError("The boot header or preserved generic files changed during repack")
    output.mkdir()
    (output / "boot.raw.img").write_bytes(image)
    (output / "fstab.exynos2100").write_bytes(fstab)
    receipt = {
        "model": "SM-G998B",
        "bootloader": "G998BXXSJHZC2",
        "boot_header_version": 3,
        "reference_boot_sha256": digest(prior),
        "reference_vendor_boot_sha256": digest(vendor),
        "raw_boot_bytes": len(image),
        "raw_boot_sha256": digest(image),
        "kernel_sha256": digest(kernel),
        "generic_entries_preserved": len(generic_entries),
        "fstab_overrides": list(GENERIC_NAMES),
        "source_vendor_fstab_sha256": digest(vendor_entries["fstab.exynos2100"][1]),
        "new_fstab_sha256": digest(fstab),
        "logical_partitions": sorted(LOGICAL_NAMES),
        "plain_logical_first_stage": direct_logical,
        "scope": "Offline readback. The normal-boot overlay requires the recorded p3s vendor ramdisk.",
    }
    (output / "generic-boot-readback.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Verified startup overlay and {len(generic_entries)} preserved generic ramdisk entries.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("reference_zip", type=Path)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--direct-logical", action="store_true")
    args = parser.parse_args()
    stage(args.project, args.reference_zip, args.kernel, args.output, args.direct_logical)
