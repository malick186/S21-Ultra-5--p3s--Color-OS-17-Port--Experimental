#!/usr/bin/env python3
"""Owner-sign the verified Samsung battery voltage reporting module update."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SOURCE_SHA = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
RAW_SHA = "adff37cf6a76fc7d7751e58c8840157126265d1f2e6b6929daf0126136dab17c"
MODULE_SHA = "99385d81e91860677d54684aab612bc004ea4b527446fd6e504371c9c7cf3f9e"
SIZE = 67_108_864
PHYSICAL = {
    "vbmeta": "f111567249c567e73230fedbfc768c3b8398568de9efbb027f72d39b98ac619e",
    "vbmeta_system": "5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f",
}
COMPANIONS = {
    "system": "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f",
    "system_ext": "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
    "product": "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f",
    "my_product": "c02fa167fb0d487130c1dab12b87d97c6ee9427bc27739d619e849c27c3f763e",
    "odm": "2b78b9a29f858bf54361b07a9c7e96d1e1fa6619b1091e826e72f7cbd82e3742",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(source, staged, updater, output, avb_key):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh signed delivery directory")
    report = json.loads((staged / "battery-voltage-vendor-boot-receipt.json").read_bytes())
    expected = {
        "model": "SM-G998B", "source_vendor_boot_sha256": SOURCE_SHA, "source_vendor_boot_signature_verified": True,
        "unsigned_vendor_boot_sha256": RAW_SHA, "unsigned_vendor_boot_bytes": 17_260_544,
        "target_partition_bytes": SIZE, "target_module_sha256": MODULE_SHA,
        "module_path": "lib/modules/sec-battery.ko", "source_multiplier": 100_000,
        "target_multiplier": 1_000, "module_size_unchanged": True,
        "dtb_and_other_ramdisk_members_unchanged": True,
    }
    if any(report.get(key) != value for key, value in expected.items()):
        raise ValueError("Expected the independently verified battery module stage receipt")
    before = source.read_bytes()
    raw = (staged / "vendor_boot.unsigned.img").read_bytes()
    if (len(before) != SIZE or digest(before) != SOURCE_SHA or digest(raw) != RAW_SHA
            or digest((staged / "sec-battery.ko").read_bytes()) != MODULE_SHA):
        raise ValueError("Vendor Boot or battery module hash differs from the verified stage")

    avb_path = PROJECT / "donor-research/aosp-avbtool-native.py"
    avb = runpy.run_path(str(avb_path))
    footer_tools = runpy.run_path(str(HERE / "sign-owner-boot-footers.py"))
    bootstrap = runpy.run_path(str(HERE / "build-recovery-bootstrap.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    common = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    footer, header, public, descriptors = footer_tools["read_footer"](before, avb)
    old_descriptor, = descriptors
    footer_tools["check_image"](before, "vendor_boot", avb, header, public, old_descriptor)
    if (len(raw) != footer.original_image_size or footer.vbmeta_offset != len(raw)
            or avb["RSAPublicKey"](str(avb_key)).encode() != public):
        raise ValueError("The exact Vendor Boot layout and existing signer must be preserved")
    descriptor = avb["AvbHashDescriptor"](old_descriptor.encode())
    descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + raw).digest()
    signed = bootstrap["sign_metadata"](avb["Avb"](), header, [descriptor], avb_key)
    image_bytes = bootstrap["put_footer"](avb, raw, signed, SIZE)
    footer_tools["check_image"](image_bytes, "vendor_boot", avb, header, public, descriptor)
    if len(signed) != footer.vbmeta_size or image_bytes[-64:] != before[-64:]:
        raise ValueError("The Vendor Boot footer layout would change")
    target_sha = digest(image_bytes)
    vbmeta_end = footer.vbmeta_offset + ((footer.vbmeta_size + 4095) // 4096) * 4096

    def validate_delta(ranges, _positions, block):
        if (block != 4096 or not any(start * block < footer.vbmeta_offset for start, _ in ranges)
                or any(end * block > vbmeta_end for _, end in ranges)):
            raise ValueError("Unexpected Vendor Boot transfer outside its payload and signature")

    with tempfile.TemporaryDirectory(prefix="rc9-battery-voltage-sign-", dir=output.parent) as folder:
        release = Path(folder) / "signed"
        release.mkdir()
        image = release / "vendor_boot.img"
        image.write_bytes(image_bytes)
        subprocess.run([sys.executable, avb_path, "verify_image", "--image", image, "--key", avb_key], check=True)
        common["build_pair"](
            updater, source, image, release, partition="vendor_boot", label="battery-voltage-reporting",
            mount_pattern="vendor_boot", expected_hashes=(SOURCE_SHA, target_sha), image_bytes=SIZE,
            validate_delta=validate_delta, companion_hashes=COMPANIONS,
            guard_factory=lambda before, after: profile["guard"](
                before, after, SIZE, COMPANIONS, partition="vendor_boot", mount_pattern="vendor_boot",
                description="RC9 battery voltage reporting", physical_companions=PHYSICAL,
            ),
            include_preflight=True, reproducible=True, physical_vendor_boot=True,
        )
        report.update(target_vendor_boot_sha256=target_sha, required_physical_sha256=PHYSICAL,
                      required_logical_sha256=COMPANIONS, owner_signing_required=False,
                      standalone_original_avb_signer_verified=True, writes_only_vendor_boot=True)
        (release / "battery-voltage-reporting-receipt.json").write_text(json.dumps(report, indent=2) + "\n")
        release.rename(output)
        print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "staged", "updater", "output", "avb-key"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    build(**vars(parser.parse_args()))
