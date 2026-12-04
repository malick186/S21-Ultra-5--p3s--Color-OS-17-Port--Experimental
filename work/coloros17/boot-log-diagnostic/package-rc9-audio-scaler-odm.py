#!/usr/bin/env python3
"""Owner-sign the verified RC9 audio and scaler ODM update and rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
SCALER = runpy.run_path(str(SIGNING / "stage-rc9-graphics-ueventd-odm.py"))
AUDIO = SCALER["AUDIO"]


def package(audio_stage, scaler_stage, updater_archive, output):
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise ValueError("Choose an unused signing output directory with an existing parent")
    audio = json.loads((audio_stage / "odm-receipt.json").read_text())
    scaler = json.loads((scaler_stage / "odm-receipt.json").read_text())
    expected_audio = {
        "source_odm_sha256": AUDIO["BASE_IMAGE_SHA"], "odm_sha256": SCALER["AUDIO_IMAGE_SHA"],
        "enforcing_gate_passed": True, "ext4_and_standalone_hashtree_verified": True,
        "policy_additions_cil": ["(allow mediaserver audioserver_tmpfs (file (read write getattr map)))"],
    }
    expected_scaler = {
        "source_odm_sha256": SCALER["AUDIO_IMAGE_SHA"], "only_added_path": SCALER["ANDROID_PATH"],
        "rule": SCALER["RULE"].decode().strip(), "file_sha256": sha256(SCALER["RULE"]).hexdigest(),
        "file_uid": 0, "file_gid": 0, "file_mode": "0644",
        "file_label": SCALER["LABEL"].rstrip(b"\0").decode(),
        "audio_policy_preserved_sha256": audio["verified_candidate_sha256"]["precompiled_sepolicy"],
        "ext4_and_standalone_hashtree_verified": True, "ueventd_policy_read_allowed": True,
    }
    if (any(audio.get(field) != value for field, value in expected_audio.items())
            or any(scaler.get(field) != value for field, value in expected_scaler.items())):
        raise ValueError("Receipts do not describe the verified audio and one-file scaler changes")
    original = AUDIO["BASE_IMAGE"]
    audio_image = audio_stage / "odm.img"
    candidate = scaler_stage / "odm.img"
    for image, digest in ((original, AUDIO["BASE_IMAGE_SHA"]), (audio_image, SCALER["AUDIO_IMAGE_SHA"]),
                          (candidate, scaler["odm_sha256"])):
        AUDIO["check_digest"](image, digest)
    base, intermediate, final = map(SCALER["inventory"], (original, audio_image, candidate))
    policy_paths = {f"/etc/selinux/{filename}" for filename in AUDIO["POLICY_FILES"]}
    expected_new_path = SCALER["DESTINATION"]
    if (set(base) != set(intermediate) or set(final) != set(intermediate) | {expected_new_path}
            or {name for name in intermediate if base[name] != intermediate[name]} != policy_paths
            or any(final[name] != item for name, item in intermediate.items())
            or SCALER["debugfs"](candidate, f"cat {expected_new_path}") != SCALER["RULE"]):
        raise ValueError("Final ODM path inventory differs from the two audited policy files and new scaler config")

    ext4 = SCALER["EXT4"]
    core_bytes, image_bytes, _ = ext4["RC5"]["odm"]
    if audio["image_bytes"] != image_bytes or scaler["image_bytes"] != image_bytes:
        raise ValueError("Unexpected ODM transfer geometry")

    def validate_delta(ranges, _positions, block):
        if (block != ext4["BLOCK"] or not any(low * block < core_bytes for low, _ in ranges)
                or not any(high * block > core_bytes for _, high in ranges)
                or any(high * block > image_bytes for _, high in ranges)):
            raise ValueError("Unexpected combined ODM sparse ranges")

    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-audio-scaler-sign-", dir=output.parent) as folder:
        staged = Path(folder) / "verified"
        staged.mkdir()
        common["build_pair"](
            updater_archive, original, candidate, staged, partition="odm", label="audio-scaler-odm",
            mount_pattern=AUDIO["MOUNTS"], expected_hashes=(AUDIO["BASE_IMAGE_SHA"], scaler["odm_sha256"]),
            image_bytes=image_bytes, validate_delta=validate_delta,
            guard_factory=lambda before, after: AUDIO["recovery_guard"](before, after, image_bytes),
            companion_hashes=AUDIO["COMPANIONS"], include_preflight=True)
        (staged / "combined-odm-receipt.json").write_text(json.dumps({
            "source_odm_sha256": AUDIO["BASE_IMAGE_SHA"], "target_odm_sha256": scaler["odm_sha256"],
            "changed_paths": sorted(policy_paths | {expected_new_path}),
            "audio_stage_receipt_sha256": AUDIO["digest"](audio_stage / "odm-receipt.json"),
            "scaler_stage_receipt_sha256": AUDIO["digest"](scaler_stage / "odm-receipt.json"),
            "required_recovery_sha256": AUDIO["RECOVERY"], "required_vendor_boot_sha256": AUDIO["VENDOR_BOOT"],
            "enforcing_policy_verified": True, "only_write": "odm", "handset_install_verified": False,
        }, indent=2) + "\n")
        staged.rename(output)
        print(f"Published signed audio and scaler packages at {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("audio-stage", "scaler-stage", "updater-archive", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    package(**vars(parser.parse_args()))
