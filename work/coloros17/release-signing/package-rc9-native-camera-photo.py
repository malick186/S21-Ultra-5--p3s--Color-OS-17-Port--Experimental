#!/usr/bin/env python3
"""Owner-sign the RC9 Photo-only Camera trial and both exact rollback images."""

import argparse
import json
from pathlib import Path
import re
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
PROFILE = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
SDK = runpy.run_path(str(HERE / "stage-rc9-camera-photo-my-product.py"))
AUDIO = PROFILE["AUDIO"]
SYSTEM = "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f"
PHOTO_MY_PRODUCT = "75db1df078d1911e3cfa33352f59ac37f13c77e5a30af1738fa9adf041a4cffd"
LIVE_ODM = "3169cd03013faf17ae29034c2da87e9de38b88c7f8b8fe9f6e0778cb0acc8844"
PHOTO_ODM = "2b78b9a29f858bf54361b07a9c7e96d1e1fa6619b1091e826e72f7cbd82e3742"
MY_PRODUCT_RANGES = [[0, 1], [616983, 616984], [639987, 639988], [698102, 704918], [705772, 705773]]
ODM_RANGES = [[0, 3], [18, 19], [35, 36], [573, 574], [575, 577], [1024, 1026], [1029, 1030], [1033, 1034]]
MY_PRODUCT_MOUNTS = "my_product|system/my_product|system_root/my_product|tmp/my_product|mnt/my_product"


def verified_receipt(path, expected):
    receipt = json.loads(path.read_bytes())
    if any(receipt.get(name) != value for name, value in expected.items()):
        raise ValueError(f"Unexpected audited staging receipt: {path}")


def package(artifacts, source_my_product, updater, output, system_sha256, product_sha256):
    if any(not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in (system_sha256, product_sha256)):
        raise ValueError("Use exact lowercase SHA-256 companions")
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")

    my_product = artifacts / "photo-only-my-product"
    verified_receipt(my_product / "native-camera-photo-my-product-receipt.json", {
        "model": "SM-G998B", "source_sha256": SDK["SOURCE_SHA"], "image_bytes": SDK["IMAGE_BYTES"],
        "my_product_sha256": PHOTO_MY_PRODUCT, "erofs_core_bytes": 2_864_775_168,
        "only_changed_file": "/my_product/" + str(SDK["TARGET"]), "sdk_sha256": SDK["TRIAL_JAR"],
        "standalone_owner_avb_verified": True, "erofs_check_passed": True, "camera_permissions_changed": False,
    })

    live_odm, photo_odm = (artifacts / name for name in ("odm-profile-trial", "photo-only-odm"))
    odm_core, odm_bytes, _ = PROFILE["EXT4"]["RC5"]["odm"]
    odm_expected = {
        "model": "SM-G998B", "source_odm_sha256": PROFILE["SOURCE_SHA"],
        "profile_sha256": PROFILE["PROFILE_SHA"], "profile_features_enabled": 0, "image_bytes": odm_bytes,
        "selinux_policy_changed": False, "active_camera_domain_read_allowed": True,
        "ext4_and_standalone_hashtree_verified": True,
    }
    verified_receipt(live_odm / "native-camera-config-receipt.json", {
        **odm_expected, "odm_sha256": LIVE_ODM,
    })
    verified_receipt(photo_odm / "native-camera-config-receipt.json", {
        **odm_expected, "odm_sha256": PHOTO_ODM, "photo_only_configs_sha256": PROFILE["PHOTO_CONFIGS"],
    })

    def check_my_product(ranges, _positions, block):
        if block != 4096 or ranges != MY_PRODUCT_RANGES:
            raise ValueError("Sparse My Product transfer differs from the audited incremental EROFS sectors")

    def check_odm(ranges, _positions, block):
        if block != 4096 or odm_core != 4_194_304 or ranges != ODM_RANGES:
            raise ValueError("Sparse ODM transfer differs from the audited Photo-only sectors")

    companions = {"system": system_sha256, **PROFILE["COMPANIONS"], "product": product_sha256}
    helper = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-native-camera-photo-sign-", dir=output.parent) as scratch:
        signed = Path(scratch) / "signed"
        signed.mkdir()
        for partition, source, image, hashes, size, check, mount_pattern, extra_companion in (
            ("my_product", source_my_product, my_product / "my_product.img", (SDK["SOURCE_SHA"], PHOTO_MY_PRODUCT),
             SDK["IMAGE_BYTES"], check_my_product, MY_PRODUCT_MOUNTS, {"odm": LIVE_ODM}),
            ("odm", live_odm / "odm.img", photo_odm / "odm.img", (LIVE_ODM, PHOTO_ODM),
             odm_bytes, check_odm, AUDIO["MOUNTS"], {"my_product": PHOTO_MY_PRODUCT}),
        ):
            required = {**companions, **extra_companion}
            helper["build_pair"](
                updater, source, image, signed, partition=partition,
                label=f"native-camera-photo-{partition.replace('_', '-')}", mount_pattern=mount_pattern,
                expected_hashes=hashes, image_bytes=size, validate_delta=check, companion_hashes=required,
                guard_factory=lambda before, after: PROFILE["guard"](
                    before, after, size, required, partition=partition, mount_pattern=mount_pattern,
                ),
                include_preflight=True, reproducible=True,
            )
        (signed / "native-camera-photo-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "install_order": ["my_product", "odm"], "rollback_order": ["odm", "my_product"],
            "required_companion_sha256": {**companions, "boot": PROFILE["BOOT"], "recovery": AUDIO["RECOVERY"],
                                          "vendor_boot": AUDIO["VENDOR_BOOT"]},
            "selinux_policy_changed": False, "camera_authentication_changed": False,
            "handset_execution_verified": False,
        }, indent=2) + "\n")
        signed.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("artifacts", "source-my-product", "updater", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--system-sha256", default=SYSTEM)
    parser.add_argument("--product-sha256", required=True)
    package(**vars(parser.parse_args()))
