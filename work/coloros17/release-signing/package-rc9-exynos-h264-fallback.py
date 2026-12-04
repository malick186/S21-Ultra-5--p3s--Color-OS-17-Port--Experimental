#!/usr/bin/env python3
"""Package the scoped Exynos H.264 System and ODM updates for RC9."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
DIAGNOSTICS = HERE.parent / "boot-log-diagnostic"
STAGE = runpy.run_path(str(HERE / "stage-rc9-exynos-h264-images.py"))
SYSTEM_EXT = "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f"
PRODUCT = "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f"
VENDOR_BOOT = "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c"
BLOCK = 4096


def checked_receipt(path, expected):
    receipt = json.loads(path.read_bytes())
    mismatches = sorted(name for name, value in expected.items() if receipt.get(name) != value)
    if mismatches:
        raise ValueError(f"{path.name} differs from the audited candidate on {', '.join(mismatches)}")
    return receipt


def check_system(original, candidate, receipt):
    stage = STAGE["SYSTEM_TOOLS"]
    dump = stage["TOOLS"] / "dump.erofs"
    plugin, jar, sidecar = STAGE["PLUGIN"], stage["JAR"], stage["VERITY"]
    for image, plugin_sha in ((original, STAGE["ORIGINAL_PLUGIN"]), (candidate, STAGE["SCOPED_PLUGIN"])):
        files = {path: subprocess.check_output([dump, "--cat", f"--path=/{path}", image])
                 for path in (plugin, jar, sidecar)}
        if (sha256(files[plugin]).hexdigest() != plugin_sha
                or sha256(files[jar]).hexdigest() != STAGE["TELEPHONY_JAR"]
                or sha256(files[sidecar]).hexdigest() != receipt["jar_fsverity_metadata_sha256"]
                or files[sidecar] != stage["verity_metadata"](files[jar])):
            raise ValueError(f"Unexpected Codec2 or telephony payload in {image}")


def check_odm(original, candidate, receipt):
    config = STAGE["CONFIG"]
    read = STAGE["DEBUGFS"]
    old = read(original, f"cat {config}")
    new = read(candidate, f"cat {config}")
    rule = (" ".join(STAGE["RULE"]) + "\n").encode()
    if (not old.endswith(b"\n") or new != old + rule
            or sha256(old).hexdigest() != receipt["previous_ueventd_sha256"]
            or sha256(new).hexdigest() != receipt["ueventd_sha256"]):
        raise ValueError("ODM must append exactly the tested Exynos decoder-node rule")


def check_footers(original, candidate, partition, core):
    avb = runpy.run_path(str(STAGE["SYSTEM_TOOLS"]["AVB"]))
    descriptors = []
    geometry = []
    for image in (original, candidate):
        with image.open("rb") as stream:
            stream.seek(-64, 2)
            footer = avb["AvbFooter"](stream.read(64))
            if not (core <= footer.vbmeta_offset and 256 <= footer.vbmeta_size <= 65536
                    and footer.vbmeta_offset + footer.vbmeta_size <= image.stat().st_size - 64):
                raise ValueError(f"The {partition} AVB metadata exceeds the expected footer area")
            stream.seek(footer.vbmeta_offset)
            blob = stream.read(footer.vbmeta_size)
        header = avb["AvbVBMetaHeader"](blob[:256])
        if header.flags or not avb["verify_vbmeta_signature"](header, blob):
            raise ValueError(f"The {partition} AVB metadata is invalid")
        auxiliary = header.SIZE + header.authentication_data_block_size
        key_offset = auxiliary + header.public_key_offset
        key = blob[key_offset:key_offset + header.public_key_size]
        start = auxiliary + header.descriptors_offset
        descriptor, = avb["parse_descriptors"](blob[start:start + header.descriptors_size])
        if (not isinstance(descriptor, avb["AvbHashtreeDescriptor"])
                or descriptor.partition_name != partition
                or descriptor.image_size != core or footer.original_image_size != core
                or descriptor.hash_algorithm != "sha256"):
            raise ValueError(f"The {partition} AVB footer differs from the audited layout")
        geometry.append((footer.vbmeta_offset, footer.vbmeta_size, header.algorithm_type, key))
        descriptors.append(descriptor)
    baseline, updated = descriptors
    if geometry[0] != geometry[1] or baseline.root_digest == updated.root_digest:
        raise ValueError(f"The {partition} integrity tree or its layout does not match the intended update")
    updated.root_digest = baseline.root_digest
    if updated.encode() != baseline.encode():
        raise ValueError(f"The {partition} hashtree descriptor changed outside its root digest")


def verify_ranges(ranges, block, core, image_bytes, ext4_audit=None):
    if block != BLOCK or core % block or image_bytes % block:
        raise ValueError("Unexpected recovery block geometry")
    if any(not 0 <= start < end <= image_bytes // block for start, end in ranges):
        raise ValueError("The transfer contains an out-of-bounds partition range")
    boundary = core // block
    if not any(start < boundary for start, _ in ranges) or not any(end > boundary for _, end in ranges):
        raise ValueError("The transfer must include both filesystem and integrity changes")
    if ext4_audit is not None:
        count, permitted = ext4_audit
        observed = {index for start, end in ranges for index in range(start, min(end, boundary))}
        if len(observed) != count or observed - permitted:
            raise ValueError("ODM transfer differs from the audited ext4 data and metadata blocks")


def package(current_system, current_odm, staged, updater, output, my_product_sha256):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    if not re.fullmatch(r"[a-f0-9]{64}", my_product_sha256):
        raise ValueError("Pin the exact installed My Product SHA-256")
    system_tools = STAGE["SYSTEM_TOOLS"]
    system_size, system_core = system_tools["IMAGE_BYTES"], system_tools["CORE_BYTES"]
    odm_core, odm_size, _ = STAGE["EXT4"]["RC5"]["odm"]
    system = checked_receipt(staged / "system-receipt.json", {
        "model": "SM-G998B", "source_sha256": STAGE["SYSTEM"], "image_bytes": system_size,
        "paths_verified": 3438, "only_changed_files": [str(STAGE["PLUGIN"])],
        "jar_sha256": STAGE["TELEPHONY_JAR"], "telephony_files_preserved": True,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "partition_footer_verified": True, "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
        "source_plugin_sha256": STAGE["ORIGINAL_PLUGIN"], "plugin_sha256": STAGE["SCOPED_PLUGIN"],
        "component": "c2.exynos.h264.decoder", "allocator_trigger": 19, "component_rank": 4294967295,
        "software_default_retained": True, "output_pool_unchanged": True,
        "plugin_fsverity_sidecar_present": False, "ordinary_app_decode_verified": False,
    })
    if system.get("added_filesystem_paths"):
        raise ValueError("The System update must only replace the audited media plugin")
    odm = checked_receipt(staged / "odm-receipt.json", {
        "model": "SM-G998B", "source_odm_sha256": STAGE["ODM"], "image_bytes": odm_size,
        "active_vendor_sha256": STAGE["ACTIVE_VENDOR"], "stock_vendor_sha256": STAGE["STOCK_VENDOR"],
        "only_changed_path": STAGE["SCALER"]["ANDROID_PATH"], "rule_added": " ".join(STAGE["RULE"]),
        "paths_verified": 21, "existing_camera_configs_preserved": True, "selinux_policy_changed": False,
        "ext4_and_standalone_hashtree_verified": True,
    })
    system_hash, odm_hash = system["system_sha256"], odm["odm_sha256"]
    offline = checked_receipt(staged / "rc9-h264-offline-receipt.json", {
        "model": "SM-G998B", "unsigned": True, "system_sha256": system_hash, "odm_sha256": odm_hash,
        "live_private_ab_sha256": STAGE["AB_CAPTURE"], "software_default_retained": True,
        "ordinary_app_decode_verified": False, "requires_live_test_of_scoped_hardware_decoder": True,
    })
    machine_check = offline["scoped_plugin_machine_check"]
    if (machine_check.get("plugin_sha256") != STAGE["SCOPED_PLUGIN"]
            or machine_check.get("machine_code_vectors_passed") != 25):
        raise ValueError("Expected all 25 AArch64 test vectors for the exact media plugin")
    if (any(not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in (system_hash, odm_hash))
            or system_hash == STAGE["SYSTEM"] or odm_hash == STAGE["ODM"]):
        raise ValueError("The release must supply exact revised System and ODM hashes")
    block_count = odm["ext4_changed_blocks"]
    if type(block_count) is not int or not 0 < block_count < odm_core // BLOCK:
        raise ValueError("Unexpected ext4 block audit for the ODM rule")
    candidate_system, candidate_odm = (staged / name for name in ("system.img", "odm.img"))
    check_system(current_system, candidate_system, system)
    check_odm(current_odm, candidate_odm, odm)
    check_footers(current_system, candidate_system, "system", system_core)
    check_footers(current_odm, candidate_odm, "odm", odm_core)
    ext4 = STAGE["EXT4"]
    permitted_odm_blocks = set()
    for image in (current_odm, candidate_odm):
        permitted_odm_blocks |= ext4["metadata_blocks"](image) | ext4["inode_blocks"](image, ["/etc", STAGE["CONFIG"]])

    common = runpy.run_path(str(DIAGNOSTICS / "package-rc9-launcher-unirender.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    system_mounts = runpy.run_path(str(DIAGNOSTICS / "package-rc9-default-call-completion.py"))["MOUNTS"]
    shared = {"system_ext": SYSTEM_EXT, "vendor": STAGE["ACTIVE_VENDOR"],
              "product": PRODUCT, "my_product": my_product_sha256}
    system_companions = {**shared, "odm": STAGE["ODM"]}
    odm_companions = {**shared, "system": system_hash}

    with tempfile.TemporaryDirectory(prefix="rc9-h264-sign-", dir=output.parent) as temporary:
        signed = Path(temporary) / "signed"
        signed.mkdir()

        def build(partition, original, candidate, source_sha, target_sha, size, core, mounts, companions,
                  ext4_audit=None):
            def guard(before, after):
                return profile["guard"](before, after, size, companions, partition=partition, mount_pattern=mounts,
                                        description="RC9 Exynos H.264 repair",
                                        physical_companions={"vendor_boot": VENDOR_BOOT})

            common["build_pair"](
                updater, original, candidate, signed, partition=partition, label=f"exynos-h264-{partition}",
                mount_pattern=mounts, expected_hashes=(source_sha, target_sha), image_bytes=size,
                validate_delta=lambda ranges, _, block: verify_ranges(ranges, block, core, size, ext4_audit),
                guard_factory=guard, companion_hashes=companions, include_preflight=True, reproducible=True,
            )

        build("system", current_system, candidate_system, STAGE["SYSTEM"], system_hash,
              system_size, system_core, system_mounts, system_companions)
        build("odm", current_odm, candidate_odm, STAGE["ODM"], odm_hash,
              odm_size, odm_core, profile["AUDIO"]["MOUNTS"], odm_companions, (block_count, permitted_odm_blocks))
        (signed / "exynos-h264-owner-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "install_order": ["system", "odm"], "rollback_order": ["odm", "system"],
            "reboot_between_partitions": False,
            "source_sha256": {"system": STAGE["SYSTEM"], "odm": STAGE["ODM"]},
            "target_sha256": {"system": system_hash, "odm": odm_hash},
            "required_shared_companion_sha256": {**shared, "vendor_boot": VENDOR_BOOT, "boot": profile["BOOT"],
                                                "recovery": profile["AUDIO"]["RECOVERY"]},
            "required_stage_companion_sha256": {"system": {"odm": STAGE["ODM"]}, "odm": {"system": system_hash}},
            "live_private_ab_sha256": STAGE["AB_CAPTURE"], "software_default_retained": True,
            "scoped_plugin_machine_vectors_passed": 25,
            "selinux_policy_changed": False, "handset_execution_verified": False,
            "ordinary_app_decode_verified": False,
        }, indent=2) + "\n")
        signed.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("current-system", "current-odm", "staged", "updater", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--my-product-sha256", required=True)
    package(**vars(parser.parse_args()))
