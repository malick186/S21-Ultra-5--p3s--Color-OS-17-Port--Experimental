#!/usr/bin/env python3
"""Stage unsigned RC9 System and ODM images for the scoped Exynos H.264 repair."""

import argparse
from concurrent.futures import ThreadPoolExecutor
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
SCALER = runpy.run_path(str(HERE / "stage-rc9-graphics-ueventd-odm.py"))
CAMERA_NODES = runpy.run_path(str(HERE / "build-rc9-camera-node-odm.py"))
SYSTEM_TOOLS = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
SCOPED_PATCH = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/stage-rc9-exynos-h264-input-fallback.py"))
MACHINE_CHECK = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/check-rc9-exynos-h264-input-fallback.py"))
EXT4 = SCALER["EXT4"]
DIGEST = SYSTEM_TOOLS["digest"]
DEBUGFS = SCALER["debugfs"]
CONFIG = SCALER["DESTINATION"]
PLUGIN = Path("system/lib64/libsfplugin_ccodec.so")
ORIGINAL_PLUGIN = "9989b905576e5c627d2e6d4c1cbf179f6e5fe380562e6d7e2108f7ea772932c6"
SCOPED_PLUGIN = "6f0697d58ed0b172f3854fdc3a187a7f02de23795d2616477aa8bc6be1ac8ec0"
SYSTEM = SCOPED_PATCH["SYSTEM_SHA256"]
TELEPHONY_JAR = "997b7a2791e9f72b0fbd450927c2403f3e2424347f401131d0a29697a651525e"
ODM = "2b78b9a29f858bf54361b07a9c7e96d1e1fa6619b1091e826e72f7cbd82e3742"
STOCK_VENDOR = "2003e33009bb9932960cdfe7ba17e673fcde7d48c9f54643c434da317a8d2465"
ACTIVE_VENDOR = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"
NODE = "/dev/video6"
RULE = (NODE, "0660", "mediacodec", "mediadrm")
AB_CAPTURE = "f92fb03bfbc74f858319f5da7bc3be4d55f517c1adea04036a5f8f0d09656eed"


def rules_matching(config):
    return [fields for line in config.decode("utf-8").splitlines()
            if (fields := tuple(line.partition("#")[0].split()))
            and fields[0].startswith("/dev/") and fnmatchcase(NODE, fields[0])]


def verify_vendor_rules(stock_vendor, active_vendor):
    digests = {}
    for name, image, expected in (("stock", stock_vendor, STOCK_VENDOR), ("active", active_vendor, ACTIVE_VENDOR)):
        if DIGEST(image) != expected:
            raise ValueError(f"{name} Vendor image differs from the audited source")
        legacy = DEBUGFS(image, "cat /ueventd.rc")
        modern = DEBUGFS(image, "cat /etc/ueventd.rc")
        if rules_matching(legacy) != [RULE] or rules_matching(modern):
            raise ValueError(f"{name} Vendor does not have the exact legacy-only Samsung rule")
        if name == "stock" and (modern or DEBUGFS(image, "stat /etc/ueventd.rc")):
            raise ValueError("Stock C2 has an unexpected modern ueventd config")
        if name == "active" and not modern:
            raise ValueError("The active RC9 Vendor ueventd config is missing")
        if re.search(rb"(?m)^\s*import\s", modern):
            raise ValueError(f"Audit the additional imports in {name} Vendor before staging")
        digests[f"{name}_vendor_sha256"] = expected
        digests[f"{name}_legacy_ueventd_sha256"] = sha256(legacy).hexdigest()
        digests[f"{name}_modern_ueventd_sha256"] = sha256(modern).hexdigest() if modern else None
    return digests


def stage_system(source, plugin, output):
    if DIGEST(plugin) != SCOPED_PLUGIN:
        raise ValueError("The component-specific candidate library differs from the tested ARM64 bytes")
    patched = plugin.read_bytes()

    def replacements(before):
        original = before / PLUGIN
        relative_sidecar = PLUGIN.with_suffix(".so.fsv_meta")
        if DIGEST(original) != ORIGINAL_PLUGIN or original.stat().st_size != len(patched):
            raise ValueError("The installed Codec2 plugin differs from the verified library")
        if (before / relative_sidecar).exists() or (before / relative_sidecar).is_symlink():
            raise ValueError("Audit the library's fs-verity metadata before replacing it")
        return {PLUGIN: patched}

    SYSTEM_TOOLS["stage"](source, None, output / "system.img", prepare_replacements=replacements,
                         source_sha256=SYSTEM, source_telephony_sha256=TELEPHONY_JAR)
    receipt_path = output / "system-receipt.json"
    receipt = json.loads(receipt_path.read_text())
    if receipt["paths_verified"] != 3438 or receipt["only_changed_files"] != [str(PLUGIN)]:
        raise ValueError("System inventory differs from the pinned release")
    receipt.update({"source_plugin_sha256": ORIGINAL_PLUGIN, "plugin_sha256": SCOPED_PLUGIN,
                    "component": "c2.exynos.h264.decoder", "allocator_trigger": 19, "component_rank": 4294967295,
                    "software_default_retained": True, "output_pool_unchanged": True,
                    "plugin_fsverity_sidecar_present": False, "handset_install_verified": False,
                    "ordinary_app_decode_verified": False})
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def stage_odm(source, system, stock_vendor, active_vendor, output):
    if DIGEST(source) != ODM:
        raise ValueError("ODM differs from the Camera photo-only baseline")
    vendors = verify_vendor_rules(stock_vendor, active_vendor)
    dump = SYSTEM_TOOLS["TOOLS"] / "dump.erofs"
    system_config = subprocess.check_output([dump, "--cat", "--path=/system/etc/ueventd.rc", system])
    imports = tuple(re.findall(rb"(?m)^import\s+(\S+)$", system_config))
    if imports != tuple(path.encode() for path in SCALER["IMPORTS"]) or rules_matching(system_config):
        raise ValueError("Effective System ueventd imports or node matching differ from the audit")
    for path in SCALER["IMPORTS"][2:]:
        if DEBUGFS(source, f"stat {path.removeprefix('/odm')}"):
            raise ValueError(f"Audit the newly imported ODM config {path}")
    original_config = DEBUGFS(source, f"cat {CONFIG}")
    if (not original_config.endswith(b"\n") or rules_matching(original_config)
            or re.search(rb"(?m)^\s*import\s", original_config)):
        raise ValueError("Unexpected node match or import in the Camera ODM baseline")
    updated = original_config + (" ".join(RULE) + "\n").encode()
    data = source.read_bytes()
    core_size, image_size, _ = EXT4["RC5"]["odm"]
    if len(data) != image_size:
        raise ValueError("ODM geometry changed")
    attrs, run = EXT4["EXT4"], EXT4["run"]
    avbtool = SYSTEM_TOOLS["AVB"]
    with tempfile.TemporaryDirectory(prefix="odm-edit-", dir=output) as temporary:
        scratch = Path(temporary)
        before, image = scratch / "original.ext4", output / "odm.img"
        before.write_bytes(data[:core_size])
        image.write_bytes(data[:core_size])
        run("e2fsck", "-fn", before)
        tail = data[core_size:]
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, before, tail, "odm")
        metadata = attrs["stat_metadata"](before, CONFIG)
        label = scratch / "ueventd.label"
        label_size = len(SCALER["LABEL"])
        attrs["read_xattr"](before, CONFIG, "security.selinux", label, label_size)
        if label.read_bytes() != SCALER["LABEL"] or metadata["xattr_sizes"] != {"security.selinux": str(label_size)}:
            raise ValueError("Existing ODM ueventd file labels differ from the audit")
        config_file = scratch / "ueventd.rc"
        config_file.write_bytes(updated)
        edits = attrs["edit_commands"](CONFIG, config_file, metadata, {"security.selinux": label}, True)
        times = re.findall(rb"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", DEBUGFS(before, "stat /etc"))
        if len(times) != 4:
            raise ValueError("Cannot preserve timestamps of the ODM /etc directory")
        edits.extend(f"set_inode_field /etc {name.decode()} {value.decode()}" for name, value in times)
        commands = scratch / "debugfs.edits"
        commands.write_text("\n".join(edits) + "\n")
        subprocess.run(["debugfs", "-w", "-f", commands, image], check=True, capture_output=True,
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
        count, _ = CAMERA_NODES["verify_inventory"](before, image, updated, previous_config=original_config)
        readback_label = scratch / "readback.label"
        attrs["read_xattr"](image, CONFIG, "security.selinux", readback_label, label_size)
        if readback_label.read_bytes() != SCALER["LABEL"] or rules_matching(DEBUGFS(image, f"cat {CONFIG}")) != [RULE]:
            raise ValueError("ODM ueventd node rule or SELinux label failed verification")
        allowed = set()
        for filesystem in (before, image):
            allowed |= EXT4["metadata_blocks"](filesystem) | EXT4["inode_blocks"](filesystem, ["/etc", CONFIG])
        modified_blocks, free = EXT4["change_block_audit"](before, image, allowed, core_size)
        if not modified_blocks or free or EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](image):
            raise ValueError("ODM changes extend beyond the configuration and its metadata")
        run("e2fsck", "-fn", image)
        _, size, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_size or len(integrity) != len(tail):
            raise ValueError("ODM hashtree geometry changed")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        if image.stat().st_size != image_size:
            raise ValueError("The verified ODM partition size changed")

    receipt = {"model": "SM-G998B", "source_odm_sha256": ODM, "odm_sha256": DIGEST(image),
               "image_bytes": image_size, "only_changed_path": SCALER["ANDROID_PATH"], "rule_added": " ".join(RULE),
               "previous_ueventd_sha256": sha256(original_config).hexdigest(), "ueventd_sha256": sha256(updated).hexdigest(),
               "system_ueventd_sha256": sha256(system_config).hexdigest(), "paths_verified": count,
               "existing_camera_configs_preserved": True, "selinux_policy_changed": False,
               "ext4_changed_blocks": modified_blocks, "ext4_and_standalone_hashtree_verified": True,
               "handset_install_verified": False, **vendors}
    (output / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Verified the ODM video6 rule and preserved Camera files: {receipt['odm_sha256']}", flush=True)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("system", "odm", "stock-vendor", "active-vendor", "plugin", "live-ab", "qemu", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args()
    if (not args.output.parent.is_dir() or args.output.exists() or args.output.is_symlink()):
        raise ValueError("Choose a fresh output directory with an existing parent")
    if DIGEST(args.live_ab) != AB_CAPTURE:
        raise ValueError("The live diagnostic control and candidate capture differs")
    machine_check = MACHINE_CHECK["check"](args.plugin, args.qemu)
    with tempfile.TemporaryDirectory(prefix="rc9-h264-images-", dir=args.output.parent) as temporary:
        stage = Path(temporary) / "verified"
        stage.mkdir()
        with ThreadPoolExecutor(max_workers=2) as workers:
            system = workers.submit(stage_system, args.system, args.plugin, stage)
            odm = workers.submit(stage_odm, args.odm, args.system, args.stock_vendor, args.active_vendor, stage)
            system, odm = system.result(), odm.result()
        receipt = {"model": "SM-G998B", "unsigned": True, "system_sha256": system["system_sha256"],
                   "odm_sha256": odm["odm_sha256"], "live_private_ab_sha256": AB_CAPTURE,
                   "live_private_ab_result": "Control BufferPool error 4. Basic input candidate decoded 360/360 frames and EOS under Enforcing.",
                   "scoped_plugin_machine_check": machine_check,
                   "handset_install_verified": False, "ordinary_app_decode_verified": False,
                   "requires_live_test_of_scoped_hardware_decoder": True, "software_default_retained": True}
        (stage / "rc9-h264-offline-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        stage.rename(args.output)
        print(f"Staged offline System and ODM at {args.output}", flush=True)


if __name__ == "__main__":
    main()
