#!/usr/bin/env python3
"""Verify one scaler ueventd rule on a private copy of the audio ODM image."""

import argparse
from fnmatch import fnmatchcase
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
AUDIO = runpy.run_path(str(HERE / "build-rc9-audio-odm.py"))
EXT4 = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
AUDIO_IMAGE_SHA = "dca4cdb90101d76734e8e02f266aec243524b7a8fa1f4f44ee6d56dcafc09149"
DESTINATION = "/etc/ueventd.rc"
ANDROID_PATH = "/odm" + DESTINATION
NODE = "/dev/video50"
RULE = b"/dev/video50 0660 root graphics\n"
LABEL = b"u:object_r:vendor_configs_file:s0\0"
FIRST_API_LEVEL = 36
LEGACY_VENDOR_RULE = (NODE, "0660", "mediacodec", "drmrpc")
IMPORTS = ("/vendor/etc/ueventd.rc", ANDROID_PATH, "/odm/etc/ueventd.reserve.rc",
           "/odm/etc/ueventd.wifi.rc", "/odm/etc/ueventd.audio.rc")


def debugfs(image, operation):
    return EXT4["run"]("debugfs", "-R", operation, image).stdout


def inventory(image, directory="/"):
    """Read the complete small ODM tree, including existing inode metadata and file hashes."""
    entries = {directory: (debugfs(image, f"stat {directory}"), None)}
    for line in debugfs(image, f"ls -p {directory}").decode().splitlines():
        if not line.startswith("/"):
            continue
        _, _, mode, _, _, name, length, _ = line.split("/")
        if name in (".", "..", ""):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_+.-]+", name):
            raise ValueError(f"Unexpected name in the pinned ODM tree: {name}")
        path = f"{directory.rstrip('/')}/{name}"
        if mode.startswith("04"):
            entries.update(inventory(image, path))
        elif mode.startswith("100"):
            content = debugfs(image, f"cat {path}")
            if len(content) != int(length):
                raise ValueError(f"Incomplete ext4 read for {path}")
            entries[path] = (debugfs(image, f"stat {path}"), sha256(content).hexdigest())
        else:
            raise ValueError(f"Unexpected inode type in the pinned ODM tree: {path}")
    return entries


def audit_boot_config(system, vendor, odm):
    for path, partition in ((system, "system"), (vendor, "vendor")):
        AUDIO["check_digest"](path, AUDIO["COMPANIONS"][partition])
    erofs = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    main = erofs["read"](erofs["EROFS"] / "dump.erofs", "--cat", "--path=/system/etc/ueventd.rc", system)
    imports = tuple(re.findall(rb"(?m)^import\s+(\S+)$", main))
    if imports != tuple(path.encode() for path in IMPORTS):
        raise ValueError("Current System ueventd imports differ from the audited order")
    configs = {"/system/etc/ueventd.rc": main,
               "/vendor/etc/ueventd.rc": debugfs(vendor, "cat /etc/ueventd.rc"),
               "/vendor/ueventd.rc": debugfs(vendor, "cat /ueventd.rc")}
    for path in IMPORTS[1:] + ("/odm/ueventd.rc",):
        if debugfs(odm, f"stat {path.removeprefix('/odm')}"):
            raise ValueError(f"Expected absent ODM ueventd config on the verified base: {path}")
    for path, data in configs.items():
        if not data:
            raise ValueError(f"Missing existing ueventd config: {path}")
        for row in data.decode().splitlines():
            rule = row.partition("#")[0].split()
            if rule and rule[0].startswith("/dev/") and fnmatchcase(NODE, rule[0]):
                # The running ColorOS product declares first API 36. Legacy root paths are skipped
                # from API 33 onward, despite the older vendor API and the recovery's separate properties.
                if path != "/vendor/ueventd.rc" or tuple(rule) != LEGACY_VENDOR_RULE:
                    raise ValueError(f"Existing ueventd match for {NODE} in {path}: {row}")
            if rule and rule[0] == "import" and path != "/system/etc/ueventd.rc":
                raise ValueError(f"Unexpected nested ueventd import in {path}: {row}")
    return {name: sha256(data).hexdigest() for name, data in configs.items()}


def stage(audio_stage, system, vendor, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh private output directory with an existing parent")
    base = audio_stage / "odm.img"
    audio_receipt = json.loads((audio_stage / "odm-receipt.json").read_text())
    if (audio_receipt.get("odm_sha256") != AUDIO_IMAGE_SHA
            or audio_receipt.get("policy_additions_cil") != [
                "(allow mediaserver audioserver_tmpfs (file (read write getattr map)))"]
            or audio_receipt.get("enforcing_gate_passed") is not True):
        raise ValueError("Expected the verified, enforcing audio-only ODM receipt")
    AUDIO["check_digest"](base, AUDIO_IMAGE_SHA)
    config_hashes = audit_boot_config(system, vendor, base)
    original = base.read_bytes()
    core_bytes, image_bytes, _ = EXT4["RC5"]["odm"]
    if len(original) != image_bytes:
        raise ValueError("Unexpected ODM image size")
    run = EXT4["run"]
    attrs = EXT4["EXT4"]
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"

    with tempfile.TemporaryDirectory(prefix="rc9-video50-offline-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged = scratch / "verified"
        staged.mkdir()
        before = scratch / "base.ext4"
        image = staged / "odm.img"
        before.write_bytes(original[:core_bytes])
        image.write_bytes(original[:core_bytes])
        run("e2fsck", "-fn", before)
        tail = original[core_bytes:]
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, before, tail, "odm")
        baseline = inventory(before)
        config_ref = attrs["stat_metadata"](before, "/etc/NOTICE.xml.gz")
        label_ref = scratch / "vendor_configs_file.xattr"
        attrs["read_xattr"](before, "/etc", "security.selinux", label_ref, len(LABEL))
        if label_ref.read_bytes() != LABEL or DESTINATION in baseline:
            raise ValueError("The desired config inode or its expected parent label changed")
        config = scratch / "ueventd.rc"
        config.write_bytes(RULE)
        expected = dict(config_ref, mode="0644", uid="0", gid="0", project="0",
                        xattr_sizes={"security.selinux": str(len(LABEL))})
        commands = attrs["edit_commands"](DESTINATION, config, expected, {"security.selinux": label_ref}, False)
        parent_times = re.findall(rb"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", baseline["/etc"][0])
        if len(parent_times) != 4:
            raise ValueError("Cannot preserve the ODM directory timestamps")
        commands += [f"set_inode_field /etc {field.decode()} {value.decode()}" for field, value in parent_times]
        edits = scratch / "debugfs.edits"
        edits.write_text("\n".join(commands) + "\n")
        result = subprocess.run(["debugfs", "-w", "-f", edits, image], capture_output=True, check=True,
                                env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
        modified = inventory(image)
        if set(modified) != set(baseline) | {DESTINATION} or any(modified[path] != item for path, item in baseline.items()):
            raise ValueError(f"An existing ODM path changed during insertion: {result.stderr!r}")
        added_label = scratch / "ueventd.selinux"
        attrs["read_xattr"](image, DESTINATION, "security.selinux", added_label, len(LABEL))
        if (attrs["stat_metadata"](image, DESTINATION) != expected or added_label.read_bytes() != LABEL
                or debugfs(image, f"cat {DESTINATION}") != RULE):
            raise ValueError("Staged ODM config readback differs from the exact permissions, label, or bytes")
        paths = ["/etc", DESTINATION]
        allowed = EXT4["metadata_blocks"](image) | EXT4["inode_blocks"](image, paths)
        blocks, free_blocks = EXT4["change_block_audit"](before, image, allowed, core_bytes)
        if not blocks or free_blocks or EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](image):
            raise ValueError("Unexpected sector changes or filesystem geometry change")

        policy = scratch / "preserved.policy"
        policy.write_bytes(debugfs(image, "cat /etc/selinux/precompiled_sepolicy"))
        AUDIO["check_digest"](policy, audio_receipt["verified_candidate_sha256"]["precompiled_sepolicy"])
        probe = runpy.run_path(str(AUDIO["BASE"] / "stage-app-return.py"))["probe"]
        checks = [("u:r:ueventd:s0", "u:object_r:vendor_configs_file:s0", "file", permission)
                  for permission in ("open", "read", "getattr")]
        if probe(policy, checks) != ["allowed"] * len(checks):
            raise ValueError("Enforcing ueventd cannot read the exact ODM configuration label")
        run("e2fsck", "-fn", image)
        _, size, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_bytes or len(integrity) != len(tail):
            raise ValueError("Candidate changed ODM standalone hashtree geometry")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        if image.stat().st_size != image_bytes:
            raise ValueError("Unexpected ODM image size after hashtree append")
        receipt = {
            "model": "SM-G998B", "source_odm_sha256": AUDIO_IMAGE_SHA, "odm_sha256": AUDIO["digest"](image),
            "image_bytes": image_bytes, "only_added_path": ANDROID_PATH, "existing_paths_verified": len(baseline),
            "rule": RULE.decode().strip(), "file_mode": "0644", "file_uid": 0, "file_gid": 0,
            "file_label": LABEL.rstrip(b"\0").decode(), "file_sha256": sha256(RULE).hexdigest(),
            "required_system_sha256": AUDIO["COMPANIONS"]["system"],
            "required_vendor_sha256": AUDIO["COMPANIONS"]["vendor"], "ueventd_config_sha256": config_hashes,
            "running_product_first_api_level": FIRST_API_LEVEL, "running_vendor_api_level": 30,
            "ignored_legacy_vendor_rule": " ".join(LEGACY_VENDOR_RULE),
            "audio_policy_preserved_sha256": AUDIO["digest"](policy), "ueventd_policy_read_allowed": True,
            "ext4_changed_blocks": blocks, "ext4_and_standalone_hashtree_verified": True,
            "private_unsigned_trial": True, "handset_install_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(f"Staged private ODM image {receipt['odm_sha256']} at {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("audio-stage", "system", "vendor", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    stage(**vars(parser.parse_args()))
