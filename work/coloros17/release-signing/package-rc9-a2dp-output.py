#!/usr/bin/env python3
"""Build the exact RC9 Vendor A2DP output policy, installer, and rollback."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
POLICY = runpy.run_path(str(HERE / "rc9-a2dp-policy.py"))
INODE_BLOCK = 49
POLICY_BLOCKS = {42563, 42564, 42565}
BLOCK = 4096


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def stage(source, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    vendor = runpy.run_path(str(HERE / "build-rc9-cold-dsds-vendor.py"))
    audited = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    profile = audited["STAGE"]["PROFILES"]
    companion_hashes = {name: value for name, value in audited["COMPANIONS"].items()
                        if name not in ("vendor", "my_product")}
    companion_hashes.update({
        "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
        "odm": "196b12b383e4e1c53cb73f807b039e70a3a63248cb00c26fd7f2f9902ee62f5b",
    })
    source_sha = vendor["SOURCE"]
    core, size = vendor["CORE_BYTES"], vendor["IMAGE_BYTES"]
    read, debugfs, run = vendor["read_ext4"], vendor["DEBUGFS"], vendor["RUN"]
    ext4 = vendor["TOOLS"]
    policy, fragment = (POLICY[name] for name in ("PRIMARY", "FRAGMENT"))
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    package = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))

    with tempfile.TemporaryDirectory(prefix="rc9-a2dp-route-") as temporary:
        scratch = Path(temporary)
        original = scratch / "current-vendor.img"
        print("Copying the pinned Vendor baseline for local filesystem verification", flush=True)
        shutil.copyfile(source, original)
        if original.stat().st_size != size or digest(original) != source_sha:
            raise ValueError("The input Vendor image differs from the phone's exact baseline")
        baseline = read(original, policy)
        stock_fragment = read(original, fragment)
        corrected = POLICY["restore_output"](baseline, stock_fragment)
        if (ext4["inode_blocks"](original, [policy]) != POLICY_BLOCKS or
                INODE_BLOCK not in ext4["metadata_blocks"](original) or
                not 2 * BLOCK < len(baseline) < len(corrected) <= 3 * BLOCK):
            raise ValueError("The pinned audio XML allocation changed")
        original_stat = debugfs(original, f"stat {policy}")
        expected_stat, matched = re.subn(rf"(\bSize:\s*){len(baseline)}\b",
                                         lambda match: f"{match[1]}{len(corrected)}", original_stat)
        if (matched != 1 or 'security.selinux (34) = "u:object_r:vendor_configs_file:s0\\000"' not in original_stat
                or "Inode: 344 " not in original_stat):
            raise ValueError("The audio XML inode, size or label changed")
        signed = scratch / "signed"
        signed.mkdir()
        image = signed / "vendor.img"
        shutil.copyfile(original, image)
        with image.open("r+b") as stream:
            stream.seek(core)
            original_tail = stream.read()
            stream.truncate(core)
            stream.seek(min(POLICY_BLOCKS) * BLOCK)
            if stream.read(len(baseline)) != baseline:
                raise ValueError("Raw audio XML differs from the ext4 readback")
            stream.seek(min(POLICY_BLOCKS) * BLOCK)
            stream.write(corrected)
        avb, builder, salt = ext4["tail_descriptor"](avbtool, original, original_tail, "vendor")
        subprocess.run(["debugfs", "-w", "-R", f"set_inode_field {policy} size {len(corrected)}", image],
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"),
                       capture_output=True, check=True)
        if (read(image, policy) != corrected or read(image, fragment) != stock_fragment
                or debugfs(image, f"stat {policy}") != expected_stat
                or ext4["inode_blocks"](image, [policy]) != POLICY_BLOCKS
                or ext4["filesystem_geometry"](image) != ext4["filesystem_geometry"](original)):
            raise ValueError("The Vendor XML failed readback or filesystem metadata changed")
        allowed = POLICY_BLOCKS | {INODE_BLOCK}
        changed, free = ext4["change_block_audit"](original, image, allowed, core)
        if not 2 <= changed <= len(allowed) or free:
            raise ValueError("The Vendor filesystem change touches blocks outside the A2DP policy")
        with original.open("rb") as left, image.open("rb") as right:
            for stream in (left, right):
                stream.seek(INODE_BLOCK * BLOCK)
            before, after = left.read(BLOCK), right.read(BLOCK)
        if before[:0x700] != after[:0x700] or before[0x800:] != after[0x800:]:
            raise ValueError("An ext4 inode next to the audio policy changed")
        run("e2fsck", "-fn", image)
        print("Rebuilding and verifying the Vendor hashtree", flush=True)
        _, measured, tail = ext4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "vendor", salt)
        if measured != core or len(tail) != len(original_tail) or tail[-64:] != original_tail[-64:]:
            raise ValueError("The Vendor AVB geometry changed")
        with image.open("ab") as stream:
            stream.write(tail)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        target = digest(image)

        def verify_ranges(ranges, _positions, block):
            core_blocks = {i for start, end in ranges for i in range(start, min(end, core // BLOCK))}
            if (block != BLOCK or len(core_blocks) != changed or not core_blocks <= allowed
                    or INODE_BLOCK not in core_blocks or not any(end * BLOCK > core for _, end in ranges)):
                raise ValueError("The signed transfer differs from the audited XML and integrity blocks")

        package["build_pair"](
            updater, original, image, signed, partition="vendor", label="a2dp-output", mount_pattern=vendor["MOUNTS"],
            expected_hashes=(source_sha, target), image_bytes=size, validate_delta=verify_ranges,
            guard_factory=lambda before, after: profile["guard"](
                before, after, size, companion_hashes, partition="vendor", mount_pattern=vendor["MOUNTS"],
                description="RC9 A2DP output policy", physical_companions=audited["PHYSICAL_COMPANIONS"]),
            companion_hashes=companion_hashes, include_preflight=True, reproducible=True,
        )
        (signed / "vendor-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "only_write": "vendor", "source_vendor_sha256": source_sha,
            "vendor_sha256": target, "updated_file": "/vendor" + policy, "policy_sha256": sha256(corrected).hexdigest(),
            "a2dp_outputs": POLICY["A2DP_PORTS"], "filesystem_blocks_changed": changed,
            "compiled_selinux_policy_changed": False, "standalone_hashtree_verified": True,
            "bluetooth_audio_provider_changed": False,
        }, indent=2) + "\n")
        with tempfile.TemporaryDirectory(prefix="rc9-a2dp-release-", dir=output.parent) as publish:
            published = Path(publish) / "verified"
            shutil.copytree(signed, published)
            published.rename(output)
        print(f"Published Vendor SHA-256 {target}", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "updater", "output"):
        cli.add_argument(f"--{name}", required=True, type=Path)
    stage(**vars(cli.parse_args()))
