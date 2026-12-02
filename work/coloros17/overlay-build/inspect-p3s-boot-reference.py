#!/usr/bin/env python3
"""Read first-stage init features from the previously tested exact p3s boot members."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
from zipfile import ZipFile


BOOT_DIGESTS = {
    "boot.img": "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9",
    "vendor_boot.img": "556f453c44e8b9982a1765e22221efdcdb75af5a8a0725750d315d0e74a9ac37",
}
INIT_MARKERS = (
    "first_stage_mount", "fs_mgr_mount_overlayfs_fstab_entry", "overlayfs_remove_missing_lowerdir",
    "mount point is forbidden on user build", "lowerdir=", "override_creds",
    "avb_keys=", "avb=", "vbmeta_system", "/sys/module/overlay/parameters/override_creds",
    "Failed to load offline vbmeta", "first_stage_ramdisk", "Failed to read fstab for first stage",
)


def aligned(offset, page_size):
    return ((offset + page_size - 1) // page_size) * page_size


def section(image):
    if image[:8] == b"ANDROID!" and struct.unpack_from("<I", image, 40)[0] == 3:
        kernel_bytes, ramdisk_bytes = struct.unpack_from("<II", image, 8)
        start = 4096 + aligned(kernel_bytes, 4096)
    elif image[:8] == b"VNDRBOOT" and struct.unpack_from("<I", image, 8)[0] == 3:
        page_size, _, _, ramdisk_bytes = struct.unpack_from("<IIII", image, 12)
        header_bytes = struct.unpack_from("<I", image, 2096)[0]
        if page_size not in (2048, 4096, 8192, 16384) or header_bytes != 2112:
            raise ValueError("Unexpected Android vendor boot v3 geometry")
        start = aligned(header_bytes, page_size)
    else:
        raise ValueError("Unsupported Android boot header")
    if ramdisk_bytes == 0 or start + ramdisk_bytes > len(image):
        raise ValueError("Ramdisk section is missing or truncated")
    return image[start:start + ramdisk_bytes]


def uncompressed(ramdisk):
    if ramdisk.startswith(b"\x1f\x8b"):
        return "gzip", gzip.decompress(ramdisk)
    if ramdisk.startswith((b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18")):
        return "lz4", subprocess.run(["lz4", "-d", "-c"], input=ramdisk,
                                     capture_output=True, check=True).stdout
    if ramdisk.startswith(b"070701"):
        return "none", ramdisk
    raise ValueError("Unsupported ramdisk compression")


def entries(archive):
    cursor = 0
    while cursor + 110 <= len(archive):
        header = archive[cursor:cursor + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise ValueError("Ramdisk is not a newc CPIO archive")
        mode = int(header[14:22], 16)
        file_bytes = int(header[54:62], 16)
        name_bytes = int(header[94:102], 16)
        if name_bytes < 2:
            raise ValueError("Invalid CPIO path size")
        cursor += 110
        name = archive[cursor:cursor + name_bytes - 1].decode("utf-8").removeprefix("./")
        if name == "TRAILER!!!":
            return
        cursor = aligned(cursor + name_bytes, 4)
        payload = archive[cursor:cursor + file_bytes]
        if len(payload) != file_bytes:
            raise ValueError(f"Truncated CPIO member {name}")
        yield name, mode, payload
        cursor = aligned(cursor + file_bytes, 4)
    raise ValueError("Missing CPIO trailer")


def inspect(archive, output):
    result = {}
    with ZipFile(archive) as source:
        for image_name, expected in BOOT_DIGESTS.items():
            image = source.read(image_name)
            if hashlib.sha256(image).hexdigest() != expected:
                raise ValueError(f"The retained {image_name} differs from the prior image readback")
            codec, cpio = uncompressed(section(image))
            data = {"sha256": expected, "compression": codec, "ramdisk_files": {}}
            for path, mode, payload in entries(cpio):
                if path != "init" and not path.endswith("fstab.exynos2100"):
                    continue
                digest = hashlib.sha256(payload).hexdigest()
                receipt = {"bytes": len(payload), "sha256": digest, "mode": oct(mode)}
                if path.endswith("fstab.exynos2100"):
                    filename = f"{image_name.removesuffix('.img')}.{path.replace('/', '_')}"
                    (output / filename).write_bytes(payload)
                    receipt["saved_as"] = filename
                elif payload.startswith(b"\x7fELF"):
                    receipt["elf"] = True
                    receipt["feature_strings"] = {marker: marker.encode() in payload for marker in INIT_MARKERS}
                else:
                    receipt["elf"] = False
                    receipt["link_or_file"] = payload.decode("utf-8")
                data["ramdisk_files"][path] = receipt
            result[image_name] = data
    return result


def compare_samsung_stock_boot(path, prior):
    with tarfile.open(path, mode="r:") as stock:
        with stock.extractfile("boot.img.lz4") as member:
            image = subprocess.run(["lz4", "-d", "-c"], input=member.read(),
                                   capture_output=True, check=True).stdout
    codec, cpio = uncompressed(section(image))
    init, = (payload for filename, _, payload in entries(cpio) if filename == "init")
    digest = hashlib.sha256(init).hexdigest()
    return {"boot_sha256": hashlib.sha256(image).hexdigest(), "ramdisk_compression": codec,
            "stock_first_stage_init_sha256": digest,
            "matches_prior_exact_init": digest == prior["boot.img"]["ramdisk_files"]["init"]["sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior_recovery_archive", type=Path)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument("--samsung-stock-ap", type=Path)
    args = parser.parse_args()
    args.output_directory.mkdir(parents=True, exist_ok=True)
    result = inspect(args.prior_recovery_archive, args.output_directory)
    if args.samsung_stock_ap:
        result["samsung_c2_boot"] = compare_samsung_stock_boot(args.samsung_stock_ap, result)
    report = json.dumps(result, indent=2) + "\n"
    (args.output_directory / "boot-reference.json").write_text(report)
    print(report, end="")


if __name__ == "__main__":
    main()
