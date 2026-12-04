#!/usr/bin/env python3
"""Owner-sign the RC9 standard initial-attach fallback and exact rollback."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SOURCE = "1cf545a5a54ee28f0fad29f9caa27eadf4951af89dbfc9f31ce6c7c1470b1256"
ORIGINAL_JAR = "997b7a2791e9f72b0fbd450927c2403f3e2424347f401131d0a29697a651525e"
TARGET_JAR = "d4f31f7bf59cf22915ee90c91caf74885cd0ea83f20ac37d4f08d2adb3316fa8"
TARGET_VERITY = "78b14d4931927b64f9f567f36727bfe4e03ac8438aca9ffe4ab3dd7c778c651d"
VENDOR_BOOT = "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c"
COMPANIONS = {
    "system_ext": "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
    "product": "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f",
    "odm": "6579959bfd26db6858998f47ec8bead31e14645999ed058933921d42ef3ba072",
    "my_product": "37005e123f71db4b11c623af46c013854b22a98b749e40719e5b85746ac0a07c",
}
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_receipt(path, expected):
    receipt = json.loads(path.read_bytes())
    if any(receipt.get(key) != value for key, value in expected.items()):
        raise ValueError(f"Unexpected audit receipt: {path.name}")
    return receipt


def package(source, staged, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh delivery directory")
    tools = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    common = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    image_bytes, core_bytes, jar, sidecar = (tools[name] for name in ("IMAGE_BYTES", "CORE_BYTES", "JAR", "VERITY"))
    verify_receipt(staged / "telephony-initial-attach-dex-receipt.json", {
        "model": "SM-G998B", "source_telephony_sha256": ORIGINAL_JAR, "patched_telephony_sha256": TARGET_JAR,
        "changed_class": "com/android/internal/telephony/data/DataProfileManager.smali",
        "changed_method": ".method protected blacklist updateInitialAttachDataProfileAtModem(Z)V",
        "previous_call_completion_preserved": True, "existing_oem_hook_preserved": True,
        "apn_profiles_or_carrier_config_changed": False, "dex_roundtrip_verified": True,
    })
    image_folder = staged / "system-after-h264"
    image = image_folder / "system.img"
    staged_receipt = verify_receipt(image_folder / "system-receipt.json", {
        "model": "SM-G998B", "source_sha256": SOURCE, "image_bytes": image_bytes,
        "paths_verified": 3438, "only_changed_files": [str(jar), str(sidecar)],
        "jar_sha256": TARGET_JAR, "jar_fsverity_metadata_sha256": TARGET_VERITY,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
    })
    target = staged_receipt["system_sha256"]
    dump = tools["TOOLS"] / "dump.erofs"
    for candidate, expected in ((source, ORIGINAL_JAR), (image, TARGET_JAR)):
        contents = subprocess.check_output([dump, "--cat", f"--path=/{jar}", candidate])
        metadata = subprocess.check_output([dump, "--cat", f"--path=/{sidecar}", candidate])
        if digest(contents) != expected or tools["verity_metadata"](contents) != metadata:
            raise ValueError("The telephony JAR or its verity metadata failed image readback")

    def validate_delta(ranges, _positions, block):
        if (block != 4096 or not any(start * block < core_bytes for start, _ in ranges)
                or not any(end * block > core_bytes for _, end in ranges)):
            raise ValueError("Expected filesystem and hashtree blocks in the System delta")

    with tempfile.TemporaryDirectory(prefix="rc9-apn-initial-attach-sign-", dir=output.parent) as folder:
        signed = Path(folder) / "signed"
        signed.mkdir()
        common["build_pair"](
            updater, source, image, signed, partition="system", label="default-initial-attach",
            mount_pattern=MOUNTS, expected_hashes=(SOURCE, target), image_bytes=image_bytes,
            validate_delta=validate_delta, companion_hashes=COMPANIONS,
            guard_factory=lambda before, after: profile["guard"](
                before, after, image_bytes, COMPANIONS, partition="system", mount_pattern=MOUNTS,
                description="RC9 standard initial attach", physical_companions={"vendor_boot": VENDOR_BOOT},
            ),
            include_preflight=True, reproducible=True,
        )
        receipt = {
            "model": "SM-G998B", "source_system_sha256": SOURCE, "target_system_sha256": target,
            "only_write": "system", "telephony_jar_sha256": TARGET_JAR,
            "required_companion_sha256": {**COMPANIONS, "vendor_boot": VENDOR_BOOT},
        }
        (signed / "default-initial-attach-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        signed.rename(output)
        print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "staged", "updater", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    package(**vars(parser.parse_args()))
