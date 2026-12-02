#!/usr/bin/env python3
"""Put the exact enforcing ColorOS ramdisk on the hardware-verified p3s BOOT layout."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
PAGE = 4096
CAPACITY = 64 * 1024 * 1024
DIAGNOSTIC_BOOT = "4b1864844bb2724280950dcc263c4133d70cf4ac16509f645c1094f20ac13159"
RC4_BOOT = "0830eba48438b88e7362129e2965f4f137b3aee0431cf3c7a67f06ba09b9573b"
RC4_KERNEL = "b51524d8b537f5e06caf5dd69620efd884b9a5dd0bdf2d7350347715a428a49a"
RC4_RAMDISK = "36fa7bb67c8ca5141537258bdeacaa3ad47f6ec0d78848f0009d0169a5a192d1"
RC4_CONFIG = "003e6c3e8cff215a6cfe751abb3af950b0da008ed9e774cf1f8253a3da785247"
STRICT_POLICY = "2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85"
RAMDISK_OFFSET = 28_188_672
SIGNED_EXTENT = 28_889_088


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_hardware_evidence(directory):
    measured = load(directory / "SM-G998B-RC4-BOOT-diagnostic-android.json")
    install = load(directory / "SM-G998B-RC4-BOOT-diagnostic-live-flash.json")
    if (not measured["diagnostic_hardware_boot_verified"] or not measured["observed_new_boot_after_diagnostic_flash"]
            or not measured["expected_one_ui_booted"] or not measured["selinux_enforcing"]
            or not measured["live_rc4_kernel_config_matched"] or measured["live_kernel_config_sha256"] != RC4_CONFIG
            or measured["expected_prereboot_boot_sha256"] != DIAGNOSTIC_BOOT or not install["installer_success_verified"]
            or not install["owner_signature_verified"] or install["persistent_write_partitions"] != ["boot"]
            or install["partitions"]["boot"] != DIAGNOSTIC_BOOT
            or install["previous_one_ui_boot_id"] == measured["android"]["boot_id"]
            or measured["android"]["ro.product.vendor.model"] != "SM-G998B"
            or measured["android"]["ro.bootloader"] != "G998BXXSJHZC2"
            or measured["android"]["sys.boot_completed"] != "1"
            or measured["android"]["selinux"] != "Enforcing"):
        raise ValueError("Missing the hardware-verified p3s BOOT diagnostic and enforcing kernel evidence")
    return measured, install


def build(args):
    hardware, installed = read_hardware_evidence(args.hardware_receipts)
    control = args.diagnostic_boot.read_bytes()
    rc4 = args.rc4_boot.read_bytes()
    if len(control) != CAPACITY or sha(control) != DIAGNOSTIC_BOOT or len(rc4) != CAPACITY or sha(rc4) != RC4_BOOT:
        raise ValueError("Unexpected full-size diagnostic or ColorOS RC4 BOOT bytes")

    helpers = runpy.run_path(str(HERE / "build-rc4-boot-control.py"))
    unpack = helpers["unpack_v3"]
    stored_kernel, control_ramdisk, start = unpack(control)
    original_kernel, coloros_ramdisk, original_start = unpack(rc4)
    if (sha(original_kernel) != RC4_KERNEL or sha(coloros_ramdisk) != RC4_RAMDISK or start != RAMDISK_OFFSET
            or stored_kernel[:len(original_kernel)] != original_kernel or len(stored_kernel) - len(original_kernel) != 198_656
            or any(stored_kernel[len(original_kernel):]) or len(control_ramdisk) != 698_313 or len(coloros_ramdisk) != 699_625):
        raise ValueError("The two images do not share the exact unpadded RC4 kernel and expected ramdisk layout")
    config = gzip.decompress(original_kernel[original_kernel.index(b"IKCFG_ST") + 8:original_kernel.index(b"IKCFG_ED")])
    policy = load(PROJECT / "rc4-kernel/kernel-v4-compatibility.json")
    if (sha(config) != RC4_CONFIG or b"\nCONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y\n" not in config
            or not policy["ksu_susfs_disabled"] or policy["strict_policy_sha256"] != STRICT_POLICY
            or policy["permissive_policy_domains"] != 0 or not policy["p3s_early_module_crcs_verified"]):
        raise ValueError("The exact RC4 enforcing kernel, strict policy and early modules are required")
    packed = runpy.run_path(str(HERE / "stage-rc3-release.py"))
    reference = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))
    fstab_sha = packed["plain_logical_fstab"](coloros_ramdisk, reference)

    module = runpy.run_path(str(args.avbtool))
    footers = runpy.run_path(str(HERE / "sign-owner-boot-footers.py"))
    recovery = runpy.run_path(str(HERE / "build-recovery-bootstrap.py"))
    old_footer, header, public, descriptor = helpers["checked_footer"](
        control, module, footers["read_footer"], footers["check_image"])
    original_footer, _, rc4_public, _ = helpers["checked_footer"](
        rc4, module, footers["read_footer"], footers["check_image"])
    if (old_footer.original_image_size != SIGNED_EXTENT or old_footer.vbmeta_offset != SIGNED_EXTENT
            or old_footer.vbmeta_size != 2_112 or descriptor.image_size != SIGNED_EXTENT
            or sha(public) != helpers["CONTROL_LEAF_KEY"] or public != rc4_public
            or module["RSAPublicKey"](str(args.avb_key)).encode() != public):
        raise ValueError("Expected the verified diagnostic layout and matching historical AVB leaf")

    ramdisk_end = start + len(coloros_ramdisk)
    if SIGNED_EXTENT - ramdisk_end != 791 or any(control[PAGE + len(stored_kernel):start]):
        raise ValueError("The new ramdisk does not fit the proven aligned slot")
    raw = bytearray(control[:SIGNED_EXTENT])
    struct.pack_into("<I", raw, 12, len(coloros_ramdisk))
    raw[start:ramdisk_end] = coloros_ramdisk
    raw[ramdisk_end:] = bytes(SIGNED_EXTENT - ramdisk_end)
    raw = bytes(raw)
    kernel, ramdisk, ramdisk_offset = unpack(raw)
    header_delta = [index for index in range(PAGE) if raw[index] != control[index]]
    if (kernel != stored_kernel or ramdisk != coloros_ramdisk or ramdisk_offset != start
            or header_delta != [12, 13] or raw[PAGE:start] != control[PAGE:start]):
        raise ValueError("The diagnostic header, kernel field or alignment changed outside the intended ramdisk size")

    descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + raw).digest()
    metadata = recovery["sign_metadata"](module["Avb"](), header, [descriptor], args.avb_key)
    candidate = recovery["put_footer"](module, raw, metadata, CAPACITY)
    footer = footers["check_image"](candidate, "boot", module, header, public, descriptor)
    if footer.encode() != old_footer.encode() or len(candidate) != CAPACITY:
        raise ValueError("The final AVB footer no longer exactly matches the working geometry")

    args.output_dir.mkdir(parents=True)
    image_path = args.output_dir / "boot.img"
    image_path.write_bytes(candidate)
    result = subprocess.run([sys.executable, str(args.avbtool), "verify_image", "--image", str(image_path),
                             "--key", str(args.avb_key)], check=True, capture_output=True, text=True)
    if "Successfully verified sha256 hash" not in result.stdout:
        raise ValueError("AOSP avbtool did not independently verify the candidate BOOT")

    evidence = {
        "model": "SM-G998B", "bootloader": "G998BXXSJHZC2", "header_version": 3,
        "candidate_boot_sha256": sha(candidate), "candidate_boot_bytes": len(candidate),
        "verified_hardware_diagnostic_boot_sha256": DIAGNOSTIC_BOOT, "previous_coloros_boot_sha256": RC4_BOOT,
        "hardware_diagnostic_verified": True, "candidate_coloros_hardware_boot_verified": False,
        "strict_enforcing_kernel": True, "embedded_kernel_config_sha256": sha(config),
        "strict_policy_sha256": STRICT_POLICY, "permissive_domains": 0,
        "unchanged_unpadded_rc4_kernel_sha256": sha(original_kernel), "padded_kernel_sha256": sha(kernel),
        "stored_kernel_bytes": len(kernel), "kernel_padding_bytes": len(kernel) - len(original_kernel),
        "coloros_rc4_ramdisk_sha256": sha(ramdisk), "coloros_ramdisk_bytes": len(ramdisk),
        "direct_first_stage_fstab_sha256": fstab_sha, "changed_diagnostic_header_offsets": header_delta,
        "rc4_ramdisk_offset": original_start, "ramdisk_offset": ramdisk_offset,
        "rc4_signed_prefix_bytes": original_footer.original_image_size, "signed_prefix_bytes": footer.original_image_size,
        "embedded_vbmeta_offset": footer.vbmeta_offset, "embedded_vbmeta_bytes": footer.vbmeta_size,
        "embedded_avb_public_key_sha256": sha(public), "avb_payload_verified": True,
        "hardware_diagnostic_confirmed_at_utc": hardware["utc"],
        "hardware_diagnostic_boot_area": installed["partitions"],
    }
    (args.output_dir / "boot-verification.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"Verified RC5 64 MiB BOOT: {sha(candidate)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hardware-receipts", "diagnostic-boot", "rc4-boot", "avbtool", "avb-key", "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(parser.parse_args())
