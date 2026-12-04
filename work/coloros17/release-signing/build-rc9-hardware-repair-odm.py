#!/usr/bin/env python3
"""Build a reproducible owner-signed RC9 audio, scaler, and camera ODM kit."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import tempfile


HERE = Path(__file__).resolve().parent
CAMERA = runpy.run_path(str(HERE / "build-rc9-camera-node-odm.py"))
AUDIO, SCALER, EXT4 = (CAMERA[name] for name in ("AUDIO", "SCALER", "EXT4"))
BASE_SHA = AUDIO["BASE_IMAGE_SHA"]
FINAL_SHA = "530c49c6bfb042bc60b86174279598831508206a1c3cd2fcf06694e2f5da5c51"
BOOT_SHA = "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9"
LABEL = "hardware-repair-odm"


def build(candidate, incremental_receipt, updater_archive, output, jpeg_receipt):
    CAMERA["require_new_output"](output)
    before = AUDIO["BASE_IMAGE"]
    AUDIO["check_digest"](before, BASE_SHA)
    incremental = json.loads(incremental_receipt.read_text())
    if (incremental.get("odm_sha256") != FINAL_SHA or incremental.get("required_boot_sha256") != BOOT_SHA
            or incremental.get("source_odm_sha256") != CAMERA["BASE_SHA"]
            or incremental.get("policy_unchanged") is not True):
        raise ValueError("Expected the verified incremental camera completion receipt")
    evidence = CAMERA["live_preview_receipt"](BOOT_SHA)
    if incremental.get("live_permissions_trial") != evidence:
        raise ValueError("The incremental image does not carry the pinned front and rear preview evidence")
    hardware = AUDIO["LIVE"] / "hardware-audit"
    twrp_readback = hardware / "camera-complete-odm-odm-readback.txt"
    twrp_log = hardware / "camera-complete-odm-twrp-install.log"
    if (twrp_readback.read_text().split() != [FINAL_SHA, "/dev/block/mapper/odm"]
            or "P3S_RC9_CAMERA_COMPLETE_ODM_INSTALL_VERIFIED" not in twrp_log.read_text(errors="replace")):
        raise ValueError("Missing exact handset readback for the incrementally installed equivalent")

    devices, camera_rules = CAMERA["camera_rules"](True)
    if incremental.get("added_nodes") != [list(device) for device in devices]:
        raise ValueError("Expected the 77 measured camera preview nodes in the installed baseline")
    target_sha = FINAL_SHA
    label = LABEL
    jpeg_trial = None
    if jpeg_receipt:
        jpeg = json.loads(jpeg_receipt.read_text())
        jpeg_devices, jpeg_rules = CAMERA["jpeg_rules"]()
        jpeg_trial = CAMERA["jpeg_shot_receipt"]()
        if (jpeg.get("source_odm_sha256") != FINAL_SHA or jpeg.get("required_boot_sha256") != BOOT_SHA
                or jpeg.get("policy_unchanged") is not True or jpeg.get("live_jpeg_capture_trial") != jpeg_trial
                or jpeg.get("added_nodes") != [list(device) for device in jpeg_devices]):
            raise ValueError("Expected the verified two-node incremental JPEG receipt and live capture proof")
        devices += jpeg_devices
        camera_rules += jpeg_rules
        target_sha = jpeg["odm_sha256"]
        label = LABEL + "-r2"
    AUDIO["check_digest"](candidate, target_sha)
    config = SCALER["RULE"] + camera_rules
    original, final = (SCALER["inventory"](path) for path in (before, candidate))
    policy_paths = {f"/etc/selinux/{path}" for path in AUDIO["POLICY_FILES"]}
    config_path = SCALER["DESTINATION"]
    if (set(final) != set(original) | {config_path}
            or {path for path, entry in original.items() if final[path] != entry} != policy_paths
            or SCALER["debugfs"](candidate, f"cat {config_path}") != config):
        raise ValueError("The original-to-final ODM change differs from the approved policy and ueventd scope")
    project = AUDIO["PROJECT"]
    avbtool = project / "donor-research/aosp-avbtool-native.py"
    core_bytes, image_bytes, _ = EXT4["RC5"]["odm"]
    if EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](candidate):
        raise ValueError("The final ODM filesystem geometry differs from the baseline")
    for image in (before, candidate):
        EXT4["run"]("e2fsck", "-fn", image)
        EXT4["run"](sys.executable, avbtool, "verify_image", "--image", image)

    def verify_delta(ranges, _positions, block):
        if (block != EXT4["BLOCK"] or not any(low * block < core_bytes for low, _ in ranges)
                or not any(high * block > core_bytes for _, high in ranges)
                or any(high * block > image_bytes for _, high in ranges)):
            raise ValueError("Unexpected ODM filesystem and hashtree transfer footprint")

    verified_zip = runpy.run_path(str(project / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-hardware-repair-sign-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged, repeated = scratch / "verified", scratch / "repeated"
        for destination in (staged, repeated):
            destination.mkdir()
            verified_zip["build_pair"](
                updater_archive, before, candidate, destination, partition="odm", label=label,
                mount_pattern=AUDIO["MOUNTS"], expected_hashes=(BASE_SHA, target_sha), image_bytes=image_bytes,
                validate_delta=verify_delta,
                guard_factory=lambda old, new: CAMERA["camera_recovery_guard"](old, new, image_bytes, BOOT_SHA),
                companion_hashes=AUDIO["COMPANIONS"], include_preflight=True, reproducible=True)
        filenames = sorted(path.name for path in staged.iterdir())
        if filenames != sorted(path.name for path in repeated.iterdir()) or any(
                (staged / name).read_bytes() != (repeated / name).read_bytes() for name in filenames):
            raise ValueError("The second independent build did not reproduce all owner-signed ZIPs and receipts")

        receipt = {
            "model": "SM-G998B", "partition": "odm", "partition_bytes": image_bytes,
            "source_odm_sha256": BASE_SHA, "target_odm_sha256": target_sha,
            "required_sha256": {**AUDIO["COMPANIONS"], "boot": BOOT_SHA,
                                "recovery": AUDIO["RECOVERY"], "vendor_boot": AUDIO["VENDOR_BOOT"]},
            "changed_files": sorted(policy_paths), "added_file": config_path,
            "persisted_camera_node_count": len(devices), "ueventd_file_sha256": sha256(config).hexdigest(),
            "consolidated_kit_handset_execution_verified": False,
            "incremental_handset_readback": {"odm_readback_sha256": FINAL_SHA,
                                            "matches_consolidated_target": target_sha == FINAL_SHA,
                                            "twrp_readback_log_sha256": AUDIO["digest"](twrp_readback),
                                            "twrp_install_log_sha256": AUDIO["digest"](twrp_log),
                                            "owner_install_receipt_sha256": AUDIO["digest"](incremental_receipt)},
            "jpeg_incremental_receipt_sha256": AUDIO["digest"](jpeg_receipt) if jpeg_receipt else None,
            "live_jpeg_capture_trial": jpeg_trial,
            "live_permissions_trial": evidence, "exact_forward_and_reverse_sparse_apply_verified": True,
            "two_builds_byte_identical": True,
        }
        (staged / "hardware-repair-odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(f"Published the reproducible owner-signed ODM kit at {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("candidate", "incremental-receipt", "updater-archive", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--jpeg-receipt", type=Path)
    build(**vars(parser.parse_args()))
