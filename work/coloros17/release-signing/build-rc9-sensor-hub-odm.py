#!/usr/bin/env python3
"""Build the verified RC9 sensor hub ODM update, preflight, and rollback."""

import argparse
from fnmatch import fnmatchcase
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
A2DP = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
EXT4, STAGE, PROFILE = (A2DP[name] for name in ("EXT4", "STAGE", "PROFILE"))
AUDIO = A2DP["AUDIO"]
H264 = A2DP["CAMERA"]["H264"]
PHYSICAL = A2DP["CAMERA"]["PHYSICAL_COMPANIONS"]
PACKAGE = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))

SOURCE_SHA = "cb667ef5df5e468ee45e710362e974d170635b5c9f7c9dc9215353f8643a2727"
MONSTER_VENDOR_SHA = "8f47ed72049897f0b881909d5a26514b3be8b42a79b9311533ce25bedda21b8b"
COMPANIONS = {**A2DP["COMPANIONS"], "system": "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1"}
CONFIG = "/etc/ueventd.rc"
CONFIG_SHA = "8f14ac0328cc518649b9cd21562dbf65300038c24040313c33eb123887a3a039"
POLICY_FILES = {
    "/etc/selinux/odm_sepolicy.cil": "5bfd1dd8060f153549d156bb7d7f47efa233b6b6d908b0d9b69781e6a84c04d3",
    "/etc/selinux/precompiled_sepolicy": "a15d424cb6f900614cf1ed89529707596a0761628e77b8954984d0a0486ceeb2",
}
NODES = ("/dev/ssp_sensorhub", "/dev/bbd_sensor", "/dev/bbd_control",
         "/dev/bbd_patch", "/dev/bbd_urgent_patch", "/dev/ttyBCM*")
BLOCK = 4096
CONFIG_BLOCK = 571
INODE_BLOCK = 35
INODE_START = 0x800
INODE_SIZE = 256
LABEL = "sensor-hub-odm"


def matching_rules(config):
    targets = (*NODES[:-1], "/dev/ttyBCM", "/dev/ttyBCM0", "/dev/ttyBCM99")
    rules = (line.partition(b"#")[0].split() for line in config.splitlines())
    return [tuple(field.decode() for field in fields) for fields in rules
            if fields and fields[0].startswith(b"/dev/")
            and any(fnmatchcase(target, fields[0].decode()) for target in targets)]


def check_rule_sources(system, vendor, monster_vendor):
    for image, expected in ((system, COMPANIONS["system"]), (vendor, COMPANIONS["vendor"]),
                            (monster_vendor, MONSTER_VENDOR_SHA)):
        AUDIO["check_digest"](image, expected)
    dump = H264["STAGE"]["SYSTEM_TOOLS"]["TOOLS"] / "dump.erofs"
    system_config = EXT4["run"](dump, "--cat", f"--path=/system{CONFIG}", system).stdout
    imports = re.findall(rb"(?m)^import\s+(\S+)$", system_config)
    allowed_imports = (b"/vendor/etc/ueventd.rc", b"/odm/etc/ueventd.rc", b"/odm/etc/ueventd.reserve.rc",
                       b"/odm/etc/ueventd.wifi.rc", b"/odm/etc/ueventd.audio.rc")
    if tuple(imports) != allowed_imports or matching_rules(system_config):
        raise ValueError("The audited boot-time ueventd imports changed")
    active_vendor = STAGE["cat"](vendor, CONFIG)
    if matching_rules(active_vendor) or re.search(rb"(?m)^\s*import\s", active_vendor):
        raise ValueError("The active Vendor already handles a sensor hub node or imports another rule file")
    stock_config = EXT4["run"](dump, "--cat", f"--path={CONFIG}", monster_vendor).stdout
    rules = [(name, "0660", "system", "system") for name in NODES]
    for config in (stock_config, STAGE["cat"](vendor, "/ueventd.rc")):
        present = [rule for rule in matching_rules(config) if rule[0] in NODES]
        if present != rules:
            raise ValueError("The six proven sensor bridge permissions differ from stock")
    return rules


def build(source, system, vendor, monster_vendor, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    AUDIO["check_digest"](source, SOURCE_SHA)
    rules = check_rule_sources(system, vendor, monster_vendor)
    core, total, _ = EXT4["RC5"]["odm"]
    if source.stat().st_size != total:
        raise ValueError("Unexpected ODM partition geometry")
    source_data = source.read_bytes()
    tail = source_data[core:]
    run, cat, attrs = EXT4["run"], STAGE["cat"], EXT4["EXT4"]
    avbtool = STAGE["AVBTOOL"]
    mounts = AUDIO["MOUNTS"]

    with tempfile.TemporaryDirectory(prefix="rc9-sensor-hub-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        staged = scratch / "verified"
        staged.mkdir()
        baseline, candidate = scratch / "source.ext4", staged / "odm.img"
        baseline.write_bytes(source_data[:core])
        run("e2fsck", "-fn", baseline)
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, baseline, tail, "odm")

        config = cat(baseline, CONFIG)
        if (sha256(config).hexdigest() != CONFIG_SHA or not config.endswith(b"\n")
                or re.search(rb"(?m)^\s*import\s", config) or matching_rules(config)):
            raise ValueError("ODM ueventd differs from the verified Camera and H.264 baseline")
        for extra in ("reserve", "wifi", "audio"):
            inspection = run("debugfs", "-R", f"stat /etc/ueventd.{extra}.rc", baseline)
            if b"Inode:" in inspection.stdout:
                raise ValueError("Audit the newly present ODM ueventd import before building")
        additions = "".join(" ".join(rule) + "\n" for rule in rules).encode()
        updated = config + additions
        data_offset = CONFIG_BLOCK * BLOCK
        existing_block = source_data[data_offset:data_offset + BLOCK]
        if (len(updated) > BLOCK or existing_block != config.ljust(BLOCK, b"\0")
                or EXT4["inode_blocks"](baseline, [CONFIG]) != {CONFIG_BLOCK}
                or b"located at block 35, offset 0x0800" not in
                    run("debugfs", "-R", f"imap {CONFIG}", baseline).stdout):
            raise ValueError("The ODM permissions no longer fit in their original audited data block and inode")

        candidate.write_bytes(source_data[:core])
        run("debugfs", "-w", "-R", f"set_inode_field {CONFIG} size {len(updated)}", candidate)
        with candidate.open("r+b") as stream:
            stream.seek(data_offset)
            stream.write(updated.ljust(BLOCK, b"\0"))
        inode_start = INODE_BLOCK * BLOCK + INODE_START
        new_core = candidate.read_bytes()
        regions = ((0, inode_start), (inode_start + INODE_SIZE, data_offset),
                   (data_offset + BLOCK, core))
        if any(source_data[start:end] != new_core[start:end] for start, end in regions):
            raise ValueError("Bytes outside the audited ueventd inode and data block changed")
        if (EXT4["filesystem_geometry"](baseline) != EXT4["filesystem_geometry"](candidate)
                or cat(candidate, CONFIG) != updated or matching_rules(updated) != rules
                or attrs["stat_metadata"](baseline, CONFIG) != attrs["stat_metadata"](candidate, CONFIG)):
            raise ValueError("The complete sensor node configuration or ext4 metadata did not verify")
        tree = STAGE["audit_tree"](baseline, candidate, [CONFIG], scratch)
        for path, expected in POLICY_FILES.items():
            original_policy = cat(baseline, path)
            if sha256(original_policy).hexdigest() != expected or cat(candidate, path) != original_policy:
                raise ValueError("An exact active SELinux policy file did not survive")
        policy = scratch / "enforcing.policy"
        policy.write_bytes(cat(candidate, "/etc/selinux/precompiled_sepolicy"))
        run(PROJECT / "policy-release/check-release-policy", policy, "--require-enforcing")
        run("e2fsck", "-fn", candidate)
        _, observed_core, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, candidate, "odm", salt)
        if observed_core != core or len(integrity) != len(tail):
            raise ValueError("ODM integrity geometry changed")
        with candidate.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", candidate)
        H264["check_footers"](source, candidate, "odm", core)
        target = AUDIO["digest"](candidate)

        def guard(before, after):
            return PROFILE["guard"](before, after, total, COMPANIONS, mount_pattern=mounts,
                                    description="RC9 sensor hub", physical_companions=PHYSICAL)

        PACKAGE["build_pair"](
            updater, source, candidate, staged, partition="odm", label=LABEL, mount_pattern=mounts,
            expected_hashes=(SOURCE_SHA, target), image_bytes=total, include_preflight=True, reproducible=True,
            validate_delta=lambda ranges, _, block: H264["verify_ranges"](
                ranges, block, core, total, (2, {INODE_BLOCK, CONFIG_BLOCK})),
            guard_factory=guard, companion_hashes=COMPANIONS,
        )
        receipt = {
            "model": "SM-G998B", "source_odm_sha256": SOURCE_SHA, "odm_sha256": target,
            "only_changed_path": "/odm" + CONFIG, "stock_reference_vendor_sha256": MONSTER_VENDOR_SHA,
            "old_ueventd_sha256": CONFIG_SHA, "new_ueventd_sha256": sha256(updated).hexdigest(),
            "sensor_device_rules": [" ".join(rule) for rule in rules],
            "ext4_changed_blocks": [INODE_BLOCK, CONFIG_BLOCK], "preserved_tree": tree,
            "selinux_policy_file_sha256": POLICY_FILES, "selinux_policy_changed": False,
            "enforcing_gate_passed": True, "ext4_and_standalone_hashtree_verified": True,
            "required_logical_companions": COMPANIONS, "required_physical_companions": PHYSICAL,
            "handset_execution_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
    print(f"Verified RC9 sensor hub ODM {target}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "system", "vendor", "monster-vendor", "updater", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
