#!/usr/bin/env python3
"""Build a BOOT-only candidate that routes fatal Android init reboots to recovery."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
OUTPUTS = PROJECT.parents[1] / "outputs"
SOURCE_BOOT_SHA = "f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354"
KERNEL_SHA = "72fa259ddd28fd765149030658fcf644b0bccf622a081c1204496945ae9d190b"
RAMDISK_SHA = "36fa7bb67c8ca5141537258bdeacaa3ad47f6ec0d78848f0009d0169a5a192d1"
KERNEL_CONFIG_SHA = "003e6c3e8cff215a6cfe751abb3af950b0da008ed9e774cf1f8253a3da785247"
LEAF_KEY_SHA = "7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6"
RECOVERY_SHA = "004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd"
BOOT_BYTES = 67_108_864
SIGNED_BYTES = 28_889_088
RAMDISK_OFFSET = 28_188_672
CMDLINE_OFFSET = 44
CMDLINE_BYTES = 1536
SOURCE_CMDLINE = b"panic=0 loglevel=7 printk.time=1"
RECOVERY_OPTION = b"androidboot.init_fatal_reboot_target=recovery"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_live_source(path):
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    physical = report["physical_partitions"]
    if (report["model"] != "SM-G998B" or report["scope"] != "owner-unlocked-legacy-c2-rc6"
            or report["installer_revision"] != 7 or report["vbmeta_flags"] != 2
            or report["ready_to_boot"] is not True or report["owner_signature_accepted"] is not True
            or physical["boot"]["actual"] != SOURCE_BOOT_SHA or physical["boot"]["match"] is not True
            or physical["recovery"]["actual"] != RECOVERY_SHA or physical["recovery"]["match"] is not True):
        raise ValueError("Expected the exact RC6 BOOT and owner recovery from the handset readback")


def change_only_cmdline(source):
    cmdline_end = CMDLINE_OFFSET + CMDLINE_BYTES
    if (struct.unpack_from("<I", source, 20)[0] != cmdline_end
            or source[CMDLINE_OFFSET:cmdline_end] != SOURCE_CMDLINE.ljust(CMDLINE_BYTES, b"\0")):
        raise ValueError("The hardware-tested BOOT command-line field differs")
    command_line = SOURCE_CMDLINE + b" " + RECOVERY_OPTION
    prefix = (source[:CMDLINE_OFFSET] + command_line.ljust(CMDLINE_BYTES, b"\0")
              + source[cmdline_end:SIGNED_BYTES])
    option_start = CMDLINE_OFFSET + len(SOURCE_CMDLINE)
    option_end = CMDLINE_OFFSET + len(command_line)
    if (prefix[:option_start] != source[:option_start]
            or prefix[option_start:option_end] != b" " + RECOVERY_OPTION
            or prefix[option_end:] != source[option_end:SIGNED_BYTES]):
        raise ValueError("The signed BOOT payload differs outside the one command-line option")
    return prefix, command_line, option_start, option_end


def build(args):
    check_live_source(args.flash_receipt)
    source = args.source_boot.read_bytes()
    if len(source) != BOOT_BYTES or sha256(source) != SOURCE_BOOT_SHA:
        raise ValueError("The source image differs from the exact RC6 BOOT")

    control = runpy.run_path(str(SIGNING / "build-rc4-boot-control.py"))
    footers = runpy.run_path(str(SIGNING / "sign-owner-boot-footers.py"))
    recovery = runpy.run_path(str(SIGNING / "build-recovery-bootstrap.py"))
    avb = runpy.run_path(str(args.avbtool))
    unpack = control["unpack_v3"]
    kernel, ramdisk, ramdisk_offset = unpack(source)
    start = kernel.index(b"IKCFG_ST") + 8
    config = gzip.decompress(kernel[start:kernel.index(b"IKCFG_ED", start)])
    if (sha256(kernel) != KERNEL_SHA or sha256(ramdisk) != RAMDISK_SHA or ramdisk_offset != RAMDISK_OFFSET
            or sha256(config) != KERNEL_CONFIG_SHA or b"CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y" not in config.splitlines()):
        raise ValueError("The source BOOT layout, enforcing kernel or ColorOS ramdisk differs")
    footer, header, public, descriptor = control["checked_footer"](
        source, avb, footers["read_footer"], footers["check_image"])
    if (footer.original_image_size != SIGNED_BYTES or footer.vbmeta_offset != SIGNED_BYTES
            or footer.vbmeta_size != 2_112 or sha256(public) != LEAF_KEY_SHA
            or avb["RSAPublicKey"](str(args.avb_key)).encode() != public):
        raise ValueError("The historical signed BOOT envelope or AVB leaf key differs")

    prefix, command_line, option_start, option_end = change_only_cmdline(source)
    descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + prefix).digest()
    metadata = recovery["sign_metadata"](avb["Avb"](), header, [descriptor], args.avb_key)
    candidate = recovery["put_footer"](avb, prefix, metadata, BOOT_BYTES)
    new_footer = footers["check_image"](candidate, "boot", avb, header, public, descriptor)
    signature_end = footer.vbmeta_offset + footer.vbmeta_size
    if (new_footer.encode() != footer.encode() or len(candidate) != BOOT_BYTES
            or unpack(candidate) != (kernel, ramdisk, ramdisk_offset)
            or candidate[signature_end:] != source[signature_end:]):
        raise ValueError("The candidate changed the kernel, ramdisk, BOOT layout or AVB footer")

    evidence = {
        "model": "SM-G998B",
        "bootloader": "G998BXXSJHZC2",
        "source_rc6_boot_sha256": SOURCE_BOOT_SHA,
        "candidate_boot_sha256": sha256(candidate),
        "candidate_boot_bytes": len(candidate),
        "source_rc6_cmdline": SOURCE_CMDLINE.decode(),
        "candidate_cmdline": command_line.decode(),
        "changed_payload_byte_range": {"start": option_start, "end_exclusive": option_end},
        "boot_header_version": 3,
        "stored_kernel_sha256": KERNEL_SHA,
        "ramdisk_sha256": RAMDISK_SHA,
        "ramdisk_offset": ramdisk_offset,
        "kernel_config_sha256": KERNEL_CONFIG_SHA,
        "kernel_forces_selinux_enforcing": True,
        "avb_signed_payload_bytes": footer.original_image_size,
        "embedded_vbmeta_offset": footer.vbmeta_offset,
        "embedded_vbmeta_bytes": footer.vbmeta_size,
        "embedded_avb_public_key_sha256": LEAF_KEY_SHA,
        "aosp_avb_signature_and_hash_verified": True,
        "intended_fatal_init_reboot_target": "recovery",
        "hardware_boot_verified": False,
    }
    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="verify-rc7-boot-", dir=args.output_dir.parent) as staging:
        image = Path(staging) / "boot.img"
        image.write_bytes(candidate)
        verified = subprocess.run([sys.executable, str(args.avbtool), "verify_image", "--image", str(image),
                                   "--key", str(args.avb_key)], check=True, capture_output=True, text=True)
        if "Successfully verified sha256 hash" not in verified.stdout:
            raise ValueError("Independent AOSP AVB verification did not measure the candidate BOOT")
        report = Path(staging) / "boot-verification.json"
        report.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        args.output_dir.mkdir(exist_ok=False)
        report.rename(args.output_dir / report.name)
        image.rename(args.output_dir / image.name)
    print(f"Verified diagnostic BOOT SHA-256 {evidence['candidate_boot_sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-boot", type=Path, default=SIGNING / "rc5-boot-delivery/boot.img")
    parser.add_argument("--flash-receipt", type=Path,
                        default=OUTPUTS / "SM-G998B-ColorOS-17-RC6-live-flash-verification.json")
    parser.add_argument("--avbtool", type=Path, default=PROJECT / "donor-research/aosp-avbtool-native.py")
    parser.add_argument("--avb-key", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    build(parser.parse_args())


if __name__ == "__main__":
    main()
