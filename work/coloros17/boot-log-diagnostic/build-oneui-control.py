#!/usr/bin/env python3
"""Build the optional, previously booted One UI control's BOOT marker and rollback."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
OUTPUTS = PROJECT.parents[1] / "outputs"
HISTORY = OUTPUTS / "SM-G998B-ColorOS-17-RC4-boot-first"
TEMPLATE = HISTORY / "SM-G998B-C2-BOOT-diagnostic-kernel-only-install-owner-signed.zip"
TEMPLATE_SHA = "8a9b9847fa7cc6ea14e1eaba1f22583d3cf1f0a754b23a7012c70081437e04e8"
SOURCE_SHA = "4b1864844bb2724280950dcc263c4133d70cf4ac16509f645c1094f20ac13159"
KERNEL_SHA = "72fa259ddd28fd765149030658fcf644b0bccf622a081c1204496945ae9d190b"
RAMDISK_SHA = "c63c8fbe02ed287089623f467a9629f008d4c9c92774a2494878a5a654d53b23"
CONFIG_SHA = "003e6c3e8cff215a6cfe751abb3af950b0da008ed9e774cf1f8253a3da785247"
LEAF_KEY_SHA = "7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6"
CONTROL_BUILD = "S942BXXU5CZJJ"
BOOT_BYTES = 67_108_864
SIGNED_BYTES = 28_889_088
RAMDISK_OFFSET = 28_188_672
CMDLINE_OFFSET = 44
CMDLINE_SIZE = 1536
OLD_CMDLINE = b"panic=0 loglevel=7 printk.time=1"
DEFAULT_TOKEN = "fef5bce3ab254c9c8d3109dcf199573b"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def check_control_evidence(control, recovery_sha):
    flash_path = HISTORY / "SM-G998B-RC4-BOOT-diagnostic-live-flash.json"
    android_path = HISTORY / "SM-G998B-RC4-BOOT-diagnostic-android.json"
    flash, boot = load(flash_path), load(android_path)
    expected = {**control, "boot": SOURCE_SHA, "recovery": recovery_sha}
    android = boot["android"]
    if (flash.get("phase") != "diagnostic_before_first_boot" or flash.get("model") != "SM-G998B"
            or flash.get("bootloader") != "G998BXXSJHZC2" or flash.get("partitions") != expected
            or flash.get("owner_signature_verified") is not True or flash.get("installer_success_verified") is not True
            or flash.get("persistent_write_partitions") != ["boot"]
            or boot.get("phase") != "BootDiagnostic" or boot.get("expected_prereboot_boot_sha256") != SOURCE_SHA
            or boot.get("diagnostic_hardware_boot_verified") is not True or boot.get("selinux_enforcing") is not True
            or boot.get("live_kernel_config_sha256") != CONFIG_SHA or boot.get("live_rc4_kernel_config_matched") is not True
            or boot.get("observed_new_boot_after_diagnostic_flash") is not True
            or android.get("ro.product.vendor.model") != "SM-G998B" or android.get("ro.product.vendor.device") != "p3s"
            or android.get("ro.bootloader") != "G998BXXSJHZC2" or android.get("ro.build.version.incremental") != CONTROL_BUILD
            or android.get("sys.boot_completed") != "1" or android.get("sys.user.0.ce_available") != "true"
            or android.get("selinux") != "Enforcing" or not android.get("boot_id")
            or android["boot_id"] == flash.get("previous_one_ui_boot_id")):
        raise ValueError("The prior handset proof does not identify the exact enforcing One UI control")
    return {path.name: file_sha(path) for path in (flash_path, android_path)}


def read_template(packager):
    if file_sha(TEMPLATE) != TEMPLATE_SHA:
        raise ValueError("The prior handset-tested installer differs from its pinned archive")
    with ZipFile(TEMPLATE) as archive:
        names = archive.namelist()
        if len(names) != 6 or len(names) != len(set(names)) or archive.testzip() is not None:
            raise ValueError("The control archive member or CRC readback failed")
        boot = archive.read("boot.img")
        updater = archive.read(packager["UPDATER"])
    if len(boot) != BOOT_BYTES or sha(boot) != SOURCE_SHA or sha(updater) != packager["UPDATER_SHA"]:
        raise ValueError("The measured BOOT or owner recovery updater differs")
    return boot, updater


def make_boot(boot, token, avb, avb_key):
    layout = runpy.run_path(str(SIGNING / "build-rc4-boot-control.py"))
    footers = runpy.run_path(str(SIGNING / "sign-owner-boot-footers.py"))
    recovery = runpy.run_path(str(SIGNING / "build-recovery-bootstrap.py"))
    unpack = layout["unpack_v3"]
    kernel, ramdisk, ramdisk_offset = unpack(boot)
    config_start = kernel.index(b"IKCFG_ST") + 8
    config = gzip.decompress(kernel[config_start:kernel.index(b"IKCFG_ED", config_start)])
    if (sha(kernel) != KERNEL_SHA or sha(ramdisk) != RAMDISK_SHA or ramdisk_offset != RAMDISK_OFFSET
            or sha(config) != CONFIG_SHA or b"CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y" not in config.splitlines()):
        raise ValueError("The exact enforcing kernel, One UI ramdisk or BOOT layout differs")
    footer, header, public, old_descriptor = layout["checked_footer"](
        boot, avb, footers["read_footer"], footers["check_image"])
    if (footer.original_image_size != SIGNED_BYTES or footer.vbmeta_offset != SIGNED_BYTES
            or footer.vbmeta_size != 2112 or sha(public) != LEAF_KEY_SHA
            or avb["RSAPublicKey"](str(avb_key)).encode() != public):
        raise ValueError("The verified BOOT envelope or preexisting compatibility leaf key differs")

    field_end = CMDLINE_OFFSET + CMDLINE_SIZE
    if (struct.unpack_from("<I", boot, 20)[0] != field_end
            or boot[CMDLINE_OFFSET:field_end] != OLD_CMDLINE.ljust(CMDLINE_SIZE, b"\0")):
        raise ValueError("The command-line bytes differ from the measured header")
    marker = f"p3s.bootprobe={token}"
    option = b" " + marker.encode("ascii")
    start = CMDLINE_OFFSET + len(OLD_CMDLINE)
    end = start + len(option)
    if end >= field_end or any(boot[start:end + 1]):
        raise ValueError("The marker cannot fit in previously zero command-line bytes")
    raw = boot[:start] + option + boot[end:SIGNED_BYTES]
    descriptor = avb["AvbHashDescriptor"](old_descriptor.encode())
    descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + raw).digest()
    metadata = recovery["sign_metadata"](avb["Avb"](), header, [descriptor], avb_key)
    candidate = recovery["put_footer"](avb, raw, metadata, BOOT_BYTES)
    new_footer = footers["check_image"](candidate, "boot", avb, header, public, descriptor)
    after_signature = footer.vbmeta_offset + footer.vbmeta_size
    if (len(candidate) != BOOT_BYTES or candidate[:start] != boot[:start]
            or candidate[start:end] != option or candidate[end:SIGNED_BYTES] != boot[end:SIGNED_BYTES]
            or candidate[after_signature:] != boot[after_signature:] or new_footer.encode() != footer.encode()
            or unpack(candidate) != (kernel, ramdisk, ramdisk_offset)):
        raise ValueError("Candidate bytes differ outside the one command-line token and AVB authentication")
    proof = {
        "marker": marker,
        "source_boot_sha256": SOURCE_SHA,
        "candidate_boot_sha256": sha(candidate),
        "boot_bytes": BOOT_BYTES,
        "source_cmdline": OLD_CMDLINE.decode("ascii"),
        "candidate_cmdline": (OLD_CMDLINE + option).decode("ascii"),
        "changed_boot_prefix_range": {"start": start, "end_exclusive": end},
        "kernel_sha256": KERNEL_SHA,
        "kernel_config_sha256": CONFIG_SHA,
        "kernel_forces_selinux_enforcing": True,
        "ramdisk_sha256": RAMDISK_SHA,
        "ramdisk_offset": RAMDISK_OFFSET,
        "avb_vbmeta_offset": footer.vbmeta_offset,
        "avb_vbmeta_bytes": footer.vbmeta_size,
        "avb_public_key_sha256": LEAF_KEY_SHA,
    }
    return candidate, proof


def build(args):
    if re.fullmatch(r"[0-9a-f]{32}", args.token) is None:
        raise ValueError("The marker token must contain exactly 32 lowercase hexadecimal digits")
    if args.output_dir.exists() or args.output_dir.is_symlink():
        raise ValueError("Specify an unused output directory")
    packager = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    control = packager["pinned_control"]()
    historical_evidence = check_control_evidence(control, packager["RECOVERY_SHA"])
    source, updater = read_template(packager)
    avb = runpy.run_path(str(args.avbtool))
    candidate, proof = make_boot(source, args.token, avb, args.avb_key)
    key = PROJECT / "owner-signing" / "package.pem"
    cert = PROJECT / "owner-signing" / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != packager["OWNER_CERT_SHA"]:
        raise ValueError("The ZIP signer differs from the owner key trusted by the measured recovery")

    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="verify-oneui-boot-marker-", dir=args.output_dir.parent) as temporary:
        scratch = Path(temporary)
        source_path = scratch / "source" / "boot.img"
        candidate_path = scratch / "candidate" / "boot.img"
        source_path.parent.mkdir()
        candidate_path.parent.mkdir()
        source_path.write_bytes(source)
        candidate_path.write_bytes(candidate)
        for path in (source_path, candidate_path):
            result = subprocess.run([sys.executable, str(args.avbtool), "verify_image", "--image", str(path),
                                     "--key", str(args.avb_key)], capture_output=True, text=True)
            if result.returncode or "Successfully verified sha256 hash" not in result.stdout:
                raise ValueError(f"Independent AOSP AVB verification failed for {path.parent.name} BOOT: "
                                 f"{result.stderr.strip() or result.stdout.strip()}")
        staging = scratch / "publish"
        staging.mkdir()
        archives = {}
        for action, payload, before in (("install", candidate, SOURCE_SHA), ("rollback", source, sha(candidate))):
            archive = staging / f"SM-G998B-OneUI-control-BOOT-marker-{action}-owner-signed.zip"
            receipt = packager["create_archive"](archive, action, "oneui-control-boot-marker", updater, payload,
                                               before, control, key, cert, signing, scratch)
            (staging / (archive.name + ".receipt.json")).write_text(
                json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
            archives[action] = {"archive": receipt["archive"], "sha256": receipt["archive_sha256"],
                                "bytes": receipt["archive_bytes"]}
        proof.update({
            "model": "SM-G998B", "device": "p3s", "bootloader": "G998BXXSJHZC2", "rollback_revision": 19,
            "required_booted_oneui_build": CONTROL_BUILD, "required_verified_boot_state": "orange",
            "required_existing_control_archive_sha256": TEMPLATE_SHA,
            "historical_handset_proof_file_sha256": historical_evidence,
            "expected_companion_sha256": {**{name: digest for name, digest in control.items() if name != "boot"},
                                          "recovery": packager["RECOVERY_SHA"]},
            "tested_on_stock_c2": False,
            "new_marker_boot_tested_on_handset": False,
            "independent_aosp_avb_verification_passed": True,
            "archives": archives,
        })
        (staging / "boot-marker-build-proof.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        staging.rename(args.output_dir)
    print(f"Verified {args.output_dir}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--avb-key", type=Path, required=True)
    parser.add_argument("--avbtool", type=Path, default=PROJECT / "donor-research/aosp-avbtool-native.py")
    parser.add_argument("--output-dir", type=Path, default=OUTPUTS / "SM-G998B-boot-log-diagnostic/oneui-control")
    parser.add_argument("--token", default=DEFAULT_TOKEN)
    try:
        build(parser.parse_args())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot build the One UI BOOT marker: {error}\n")


if __name__ == "__main__":
    main()
