#!/usr/bin/env python3
"""Owner-sign a My Product-only Camera preview-size update and exact rollback."""

import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile


HERE = Path(__file__).resolve().parent
PHOTO = runpy.run_path(str(HERE / "package-rc9-native-camera-photo.py"))
SDK = PHOTO["SDK"]
PROFILE = PHOTO["PROFILE"]
PREVIEW_MY_PRODUCT = "c02fa167fb0d487130c1dab12b87d97c6ee9427bc27739d619e849c27c3f763e"
API_SYSTEM_EXT = "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f"
VOLTAGE_VENDOR_BOOT = "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c"
PHOTO_CORE_BYTES = 2_864_775_168
PHOTO_VBMETA_OFFSET = 2_887_340_032
BATTERY_PRODUCT = "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f"
CORE_METADATA_BLOCKS = {0, 616983, 639987}
BLOCK = 4096


def geometry(image):
    if image.stat().st_size != SDK["IMAGE_BYTES"]:
        raise ValueError(f"Unexpected My Product partition size: {image}")
    with image.open("rb") as stream:
        stream.seek(-64, 2)
        magic, major, minor, core, vbmeta, vbmeta_size = struct.unpack(
            ">4sIIQQQ28x", stream.read(64)
        )
    if ((magic, major, minor, vbmeta_size) != (b"AVBf", 1, 0, 2304)
            or core % BLOCK or vbmeta % BLOCK or not (core < vbmeta)
            or vbmeta + vbmeta_size > SDK["IMAGE_BYTES"] - 64):
        raise ValueError(f"Unexpected My Product owner AVB footer: {image}")
    return core, vbmeta


def package(current_my_product, staged, updater, output, candidate_sha256, sdk_sha256, error_origin=False):
    if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in (candidate_sha256, sdk_sha256)):
        raise ValueError("Use lowercase SHA-256 digests for the verified image and SDK")
    current_hash = PREVIEW_MY_PRODUCT if error_origin else PHOTO["PHOTO_MY_PRODUCT"]
    current_sdk = SDK["PREVIEW_JAR"] if error_origin else SDK["TRIAL_JAR"]
    if candidate_sha256 == current_hash or sdk_sha256 == current_sdk:
        raise ValueError("The tested revision must differ from the installed Camera build")
    if error_origin and sdk_sha256 != SDK["ERROR_ORIGIN_JAR"]:
        raise ValueError("Expected the exact logging-only Camera diagnostic")
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")

    image = staged / "my_product.img"
    if geometry(current_my_product) != (PHOTO_CORE_BYTES, PHOTO_VBMETA_OFFSET):
        raise ValueError("Expected the installed photo-only My Product geometry")
    candidate_core, _ = geometry(image)
    if candidate_core <= SDK["CORE_BYTES"]:
        raise ValueError("The candidate SDK must use the single-append EROFS layout")
    revision = "error-origin" if error_origin else "preview-size"
    label = f"native-camera-{revision}"
    required_revision = {"based_on_preview_size_sdk": True} if error_origin else {}
    PHOTO["verified_receipt"](staged / f"native-camera-{revision}-my-product-receipt.json", {
        "model": "SM-G998B",
        "source_sha256": SDK["SOURCE_SHA"],
        "my_product_sha256": candidate_sha256,
        "image_bytes": SDK["IMAGE_BYTES"],
        "erofs_core_bytes": candidate_core,
        "paths_verified": 5897,
        "only_changed_file": "/my_product/" + str(SDK["TARGET"]),
        "sdk_sha256": sdk_sha256,
        "based_on_photo_only_sdk": True,
        "standalone_owner_avb_verified": True,
        "erofs_check_passed": True,
        "camera_permissions_changed": False,
        **required_revision,
    })

    old_base_block = SDK["CORE_BYTES"] // BLOCK
    payload_end = max(PHOTO_CORE_BYTES, candidate_core) // BLOCK

    def validate_delta(ranges, _positions, block):
        if block != BLOCK:
            raise ValueError("Unexpected My Product transfer block size")
        changed = {index for start, end in ranges for index in range(start, end)}
        original_core_changes = {index for index in changed if index < old_base_block}
        if original_core_changes - CORE_METADATA_BLOCKS:
            raise ValueError("My Product transfer touches unrelated original EROFS blocks")
        if not any(old_base_block <= index < payload_end for index in changed):
            raise ValueError("My Product transfer has no revised SDK extent")

    companions = {
        "system": PHOTO["SYSTEM"],
        **PROFILE["COMPANIONS"],
        "product": BATTERY_PRODUCT,
        "odm": PHOTO["PHOTO_ODM"],
    }
    vendor_boot = PHOTO["AUDIO"]["VENDOR_BOOT"]
    if error_origin:
        companions["system_ext"] = API_SYSTEM_EXT
        vendor_boot = VOLTAGE_VENDOR_BOOT
    mount_pattern = PHOTO["MY_PRODUCT_MOUNTS"]
    helper = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-camera-preview-size-sign-", dir=output.parent) as scratch:
        signed = Path(scratch) / "signed"
        signed.mkdir()
        helper["build_pair"](
            updater, current_my_product, image, signed,
            partition="my_product", label=label, mount_pattern=mount_pattern,
            expected_hashes=(current_hash, candidate_sha256),
            image_bytes=SDK["IMAGE_BYTES"], validate_delta=validate_delta,
            companion_hashes=companions,
            guard_factory=lambda before, after: PROFILE["guard"](
                before, after, SDK["IMAGE_BYTES"], companions,
                partition="my_product", mount_pattern=mount_pattern,
                physical_companions={"vendor_boot": vendor_boot},
            ),
            include_preflight=True, reproducible=True,
        )
        (signed / f"native-camera-{revision}-receipt.json").write_text(json.dumps({
            "model": "SM-G998B",
            "only_write": "my_product",
            "source_my_product_sha256": current_hash,
            "target_my_product_sha256": candidate_sha256,
            "sdk_sha256": sdk_sha256,
            "required_companion_sha256": {
                **companions,
                "boot": PROFILE["BOOT"],
                "recovery": PHOTO["AUDIO"]["RECOVERY"],
                "vendor_boot": vendor_boot,
            },
            "selinux_policy_changed": False,
            "camera_permissions_changed": False,
            "handset_execution_verified": False,
        }, indent=2) + "\n")
        signed.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("current-my-product", "staged", "updater", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--sdk-sha256", required=True)
    parser.add_argument("--error-origin", action="store_true")
    package(**vars(parser.parse_args()))
