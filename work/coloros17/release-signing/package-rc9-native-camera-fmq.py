#!/usr/bin/env python3
"""Owner-sign the exact RC9 native Camera metadata queue update and rollback."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
STAGE = runpy.run_path(str(HERE / "stage-rc9-native-camera-fmq-odm.py"))
H264 = runpy.run_path(str(HERE / "package-rc9-exynos-h264-fallback.py"))
COMPANIONS = {
    "system": "3403c20071123a8540ebe2be06247d263f1c71984fc8542e1115cf198230f29d",
    "system_ext": H264["SYSTEM_EXT"],
    "vendor": H264["STAGE"]["ACTIVE_VENDOR"],
    "product": H264["PRODUCT"],
    "my_product": "37005e123f71db4b11c623af46c013854b22a98b749e40719e5b85746ac0a07c",
}
PHYSICAL_COMPANIONS = {
    "vendor_boot": H264["VENDOR_BOOT"],
    "vbmeta": "f111567249c567e73230fedbfc768c3b8398568de9efbb027f72d39b98ac619e",
    "vbmeta_system": "5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f",
}


def package(original, staged, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    ext4 = STAGE["EXT4"]
    core, size, _ = ext4["RC5"]["odm"]
    receipt = H264["checked_receipt"](staged / "odm-receipt.json", {
        "model": "SM-G998B", "source_odm_sha256": STAGE["SOURCE_SHA"], "image_bytes": size,
        "source_cil_sha256": STAGE["CIL_SHA"], "source_precompiled_policy_sha256": STAGE["POLICY_SHA"],
        "new_rule_cil": STAGE["RULE"], "ext4_changed_free_blocks": [],
        "enforcing_gate_passed": True, "ext4_and_standalone_hashtree_verified": True,
    })
    candidate = staged / "odm.img"
    policy_files = [f"/etc/selinux/{name}" for name in STAGE["AUDIO"]["POLICY_FILES"]]
    source_cil, source_policy = [STAGE["cat"](original, path) for path in policy_files]
    new_cil, new_policy = [STAGE["cat"](candidate, path) for path in policy_files]
    expected_cil = source_cil + (b"" if source_cil.endswith(b"\n") else b"\n") + STAGE["RULE"].encode() + b"\n"
    if new_cil != expected_cil or {
        Path(path).name: sha256(data).hexdigest() for path, data in zip(policy_files, (new_cil, new_policy), strict=True)
    } != receipt["candidate_policy_file_sha256"]:
        raise ValueError("The candidate does not contain the audited policy files")
    H264["check_footers"](original, candidate, "odm", core)
    permitted = set()
    for image in (original, candidate):
        permitted |= ext4["metadata_blocks"](image) | ext4["inode_blocks"](image, ["/etc/selinux", *policy_files])

    profile = STAGE["PROFILES"]
    mounts = profile["AUDIO"]["MOUNTS"]
    common = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))

    def guard(before, after):
        return profile["guard"](before, after, size, COMPANIONS, mount_pattern=mounts,
                                description="RC9 native Camera metadata queue",
                                physical_companions=PHYSICAL_COMPANIONS)

    with tempfile.TemporaryDirectory(prefix="rc9-native-camera-fmq-sign-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        before, after = (scratch / name for name in ("before.policy", "after.policy"))
        before.write_bytes(source_policy)
        after.write_bytes(new_policy)
        delta, decisions, query_count = STAGE["audit_policy"](before, after)
        if (delta, decisions, query_count) != (
                receipt["compiled_delta"], receipt["changed_permission_decisions"], receipt["effective_queries"]):
            raise ValueError("The compiled access decisions differ from those recorded during staging")
        signed = scratch / "signed"
        signed.mkdir()
        common["build_pair"](
            updater, original, candidate, signed, partition="odm", label="native-camera-fmq", mount_pattern=mounts,
            expected_hashes=(STAGE["SOURCE_SHA"], receipt["odm_sha256"]), image_bytes=size,
            validate_delta=lambda ranges, _, block: H264["verify_ranges"](
                ranges, block, core, size, (receipt["ext4_changed_blocks"], permitted)),
            guard_factory=guard, companion_hashes=COMPANIONS, include_preflight=True, reproducible=True,
        )
        signed.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("original", "staged", "updater", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    package(**vars(parser.parse_args()))
