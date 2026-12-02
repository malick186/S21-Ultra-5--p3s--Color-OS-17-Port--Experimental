#!/usr/bin/env python3
"""Build a one-variable RC4 kernel probe for the previously booted One UI control."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PAGE = 4096
CAPACITY = 64 * 1024 * 1024
CONTROL_BOOT = "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9"
RC4_BOOT = "0830eba48438b88e7362129e2965f4f137b3aee0431cf3c7a67f06ba09b9573b"
RC4_KERNEL = "b51524d8b537f5e06caf5dd69620efd884b9a5dd0bdf2d7350347715a428a49a"
CONTROL_LEAF_KEY = "7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(size):
    return (size + PAGE - 1) // PAGE * PAGE


def unpack_v3(image):
    if image[:8] != b"ANDROID!" or struct.unpack_from("<I", image, 40)[0] != 3:
        raise ValueError("Expected an Android boot image with header version 3")
    kernel_size, ramdisk_size = struct.unpack_from("<II", image, 8)
    ramdisk_start = PAGE + align(kernel_size)
    kernel = image[PAGE:PAGE + kernel_size]
    ramdisk = image[ramdisk_start:ramdisk_start + ramdisk_size]
    if len(kernel) != kernel_size or len(ramdisk) != ramdisk_size or kernel[56:60] != b"ARM\x64":
        raise ValueError("Invalid ARM64 kernel or ramdisk extent")
    return kernel, ramdisk, ramdisk_start


def checked_footer(full, avb, read_footer, check_image):
    footer, header, public, descriptors = read_footer(full, avb)
    descriptor, = descriptors
    check_image(full, "boot", avb, header, public, descriptor)
    return footer, header, public, descriptor


def build(args):
    companions = runpy.run_path(str(HERE / "Stage-C2BootDelivery.py"))["CONTROL"]
    with ZipFile(args.baseline_zip) as archive:
        control = archive.read("boot.img")
        if any(sha(archive.read(f"{name}.img")) != expected
               for name, expected in companions.items() if name != "boot"):
            raise ValueError("The One UI archive does not contain the live-proven companion images")
    rc4 = args.rc4_boot.read_bytes()
    if len(control) != CAPACITY or sha(control) != CONTROL_BOOT or len(rc4) != CAPACITY or sha(rc4) != RC4_BOOT:
        raise ValueError("Expected both exact 64 MiB boot images from the handset readbacks")
    old_kernel, old_ramdisk, old_ramdisk_start = unpack_v3(control)
    new_kernel, rc4_ramdisk, _ = unpack_v3(rc4)
    kernel_report = json.loads((HERE.parent / "rc4-kernel/kernel-v4-compatibility.json").read_text())
    if (sha(new_kernel) != RC4_KERNEL or kernel_report["kernel_sha256"] != RC4_KERNEL
            or not kernel_report["kernel_forces_selinux_enforcing"]
            or not kernel_report["ksu_susfs_disabled"] or not kernel_report["p3s_early_module_crcs_verified"]):
        raise ValueError("Expected the audited enforcing RC4 kernel and matched early-module ABI")

    avb = runpy.run_path(str(args.avbtool))
    footers = runpy.run_path(str(HERE / "sign-owner-boot-footers.py"))
    recovery = runpy.run_path(str(HERE / "build-recovery-bootstrap.py"))
    old_footer, header, public, old_descriptor = checked_footer(
        control, avb, footers["read_footer"], footers["check_image"])
    checked_footer(rc4, avb, footers["read_footer"], footers["check_image"])
    if sha(public) != CONTROL_LEAF_KEY or avb["RSAPublicKey"](str(args.avb_key)).encode() != public:
        raise ValueError("The local AVB key must match the previously booted BOOT leaf")

    # Leave the v3 header, ramdisk position, signed extent and footer position unchanged.
    # The ARM64 Image reports its own in-memory extent, which already covers this zero padding.
    image_extent, = struct.unpack_from("<Q", new_kernel, 16)
    if not len(new_kernel) < len(old_kernel) <= image_extent:
        raise ValueError("The padded kernel does not fit the working BOOT layout and ARM64 Image extent")
    padded_kernel = new_kernel.ljust(len(old_kernel), b"\0")
    raw = control[:PAGE] + padded_kernel + control[PAGE + len(old_kernel):old_footer.original_image_size]
    padded_readback, ramdisk_readback, ramdisk_start = unpack_v3(raw)
    if (padded_readback != padded_kernel or ramdisk_readback != old_ramdisk
            or ramdisk_start != old_ramdisk_start or raw[:PAGE] != control[:PAGE]):
        raise ValueError("The test BOOT changed more than the stored kernel field")

    descriptor = avb["AvbHashDescriptor"](old_descriptor.encode())
    descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + raw).digest()
    metadata = recovery["sign_metadata"](avb["Avb"](), header, [descriptor], args.avb_key)
    full = recovery["put_footer"](avb, raw, metadata, CAPACITY)
    footer = footers["check_image"](full, "boot", avb, header, public, descriptor)
    if (footer.encode() != old_footer.encode() or full[-64:] != control[-64:]
            or len(full) != len(control)):
        raise ValueError("The test BOOT did not retain the working footer and partition geometry")

    args.output_dir.mkdir(parents=True)
    output = args.output_dir / "boot.img"
    output.write_bytes(full)
    result = subprocess.run([sys.executable, str(args.avbtool), "verify_image", "--image", str(output),
                             "--key", str(args.avb_key)], check=True, capture_output=True, text=True)
    if "Successfully verified sha256 hash" not in result.stdout:
        raise ValueError("AOSP avbtool did not verify the BOOT payload")
    (args.output_dir / "boot-control-verification.json").write_text(json.dumps({
        "model": "SM-G998B",
        "bootloader": "G998BXXSJHZC2",
        "control_boot_sha256": sha(control),
        "rc4_boot_sha256": sha(rc4),
        "candidate_boot_sha256": sha(full),
        "candidate_boot_bytes": len(full),
        "old_kernel_sha256": sha(old_kernel),
        "rc4_kernel_sha256": sha(new_kernel),
        "stored_kernel_sha256": sha(padded_kernel),
        "kernel_padding_bytes": len(padded_kernel) - len(new_kernel),
        "arm64_image_extent_bytes": image_extent,
        "header_page_sha256": sha(full[:PAGE]),
        "one_ui_ramdisk_sha256": sha(old_ramdisk),
        "rc4_ramdisk_sha256": sha(rc4_ramdisk),
        "ramdisk_offset": ramdisk_start,
        "signed_prefix_bytes": footer.original_image_size,
        "embedded_vbmeta_offset": footer.vbmeta_offset,
        "embedded_avb_public_key_sha256": sha(public),
        "avb_payload_verified": True,
        "hardware_boot_verified": False,
    }, indent=2) + "\n")
    print(f"Verified 64 MiB kernel-only BOOT: {sha(full)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("baseline-zip", "rc4-boot", "avbtool", "avb-key", "output-dir"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    build(parser.parse_args())
