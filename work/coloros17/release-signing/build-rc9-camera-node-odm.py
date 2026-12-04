#!/usr/bin/env python3
"""Stage and owner-sign RC9's measured Exynos camera node permissions."""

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
SCALER = runpy.run_path(str(HERE / "stage-rc9-graphics-ueventd-odm.py"))
AUDIO, EXT4 = (SCALER[name] for name in ("AUDIO", "EXT4"))
CAMERA = AUDIO["LIVE"] / "hardware-audit/camera"
BASE = CAMERA / "experimental-camera-client-odm/odm.img"
BASE_SHA = "0c85c8b847d6ca575d27defff31579f0661893712fff924511b69d7928996ff5"
JPEG_BASE_SHA = "530c49c6bfb042bc60b86174279598831508206a1c3cd2fcf06694e2f5da5c51"
JPEG_DAC_SHA = "3032f34286dc0c1131cbb2dd89a878d03e83023c39776b97835ff4cdd2adeb8a"
JPEG_SHOT_SHA = "d14a1a945702bab1e07d42cdeca72328165479120f96379885ac1edb181a7238"
LIVE_RECEIPT = CAMERA / "camera-legacy-node-permissions-live.txt"
LIVE_RECEIPT_SHA = "5c1921121e0cf00c534082c8ff759688fbac6898e280b94ceaec3c33a87c3a7a"
ADDITIONAL_RECEIPT = CAMERA / "camera-legacy-all-identified-nodes-live.txt"
ADDITIONAL_RECEIPT_SHA = "ff00b1eab292ef0a88a38b1f9592b339aa7d3f06fca5475e83589eb1f9fca4e6"
JSQZ_RECEIPT = CAMERA / "camera-jsqz-original-mode-live.txt"
JSQZ_RECEIPT_SHA = "875d10652794d4234d1c0b87bfa4d8842dcdaa5a3b38cb0cbf005c73f9893308"
BOOT_RECEIPT_SHA = "d2ed823e7fddb6265bb6cac8199bfd9c392d6ae2edf91d9e608bfa479e7dbb31"
PREVIEWS = {
    "rear": ("rear-client-fmq-all-camera-node-dac-stack.logcat",
             "d38f31755b60e22d8eaf3c8470414b58a14b98740fd20a2cc195c8bfbeef545a", "0"),
    "front": ("front-client-fmq-all-camera-node-dac-isolated-stack.logcat",
              "e35c8b0b0c9b6ea143f13860144790fd21179fab6516d09c200ed99a373fd614", "1"),
}
VENDOR = Path("/mnt/d/Codex-ROM/p3s/monster-coloros-boot-candidate/rc9-gui-repair/radio-vendor/vendor.img")
NODE_PATTERN = re.compile(r"RESTORED (/dev/video[0-9]+) 0660 cameraserver camera (exynos-is-[a-z0-9_]+|camerapp-gdc:m2m)")
JSQZ_PATTERN = re.compile(r"crw-rw---- 1 mediacodec camera u:object_r:jsqz_device:s0\s+10,\s+76 .+ /dev/jsqz")
DESTINATION = SCALER["DESTINATION"]
SCALER_RULE = SCALER["RULE"]


def read_video_receipt(path, digest, count):
    AUDIO["check_digest"](path, digest)
    lines = path.read_text().splitlines()
    if len(lines) != count + 1 or lines[-1] != "Enforcing":
        raise ValueError(f"Expected exactly {count} measured node permissions under Enforcing")
    matches = [NODE_PATTERN.fullmatch(line) for line in lines[:-1]]
    if not all(matches):
        raise ValueError("A measured device is not an exact Exynos camera node")
    return [(match[1], "0660", "cameraserver", "camera", match[2]) for match in matches]


def camera_rules(complete):
    devices = read_video_receipt(LIVE_RECEIPT, LIVE_RECEIPT_SHA, 41)
    if complete:
        devices.extend(read_video_receipt(ADDITIONAL_RECEIPT, ADDITIONAL_RECEIPT_SHA, 35))
        AUDIO["check_digest"](JSQZ_RECEIPT, JSQZ_RECEIPT_SHA)
        lines = JSQZ_RECEIPT.read_text().splitlines()
        if len(lines) != 2 or lines[1] != "Enforcing" or not JSQZ_PATTERN.fullmatch(lines[0]):
            raise ValueError("Expected the measured jsqz device and exact mode under Enforcing")
        devices.append(("/dev/jsqz", "0660", "mediacodec", "camera", "jsqz_device"))
    if len({device[0] for device in devices}) != len(devices):
        raise ValueError("Repeated node in the captured device map")
    return devices, "".join(" ".join(device[:4]) + "\n" for device in devices).encode()


def jpeg_rules():
    devices = [(f"/dev/video{number}", "0660", "cameraserver", "media", f"exynos-jpeg.{index}")
               for index, number in enumerate((12, 13))]
    return devices, "".join(" ".join(device[:4]) + "\n" for device in devices).encode()


def jpeg_shot_receipt():
    dac = CAMERA / "rc9-jpeg-stock-dac-live.txt"
    shot = CAMERA / "rc9-camera-jpeg-dac-shot.logcat"
    AUDIO["check_digest"](dac, JPEG_DAC_SHA)
    AUDIO["check_digest"](shot, JPEG_SHOT_SHA)
    if dac.read_text().splitlines() != ["600:root:root:/dev/video12", "600:root:root:/dev/video13",
                                       "660:cameraserver:media:/dev/video12", "660:cameraserver:media:/dev/video13",
                                       "Enforcing"]:
        raise ValueError("Measured JPEG node permission transition changed")
    log = shot.read_text()
    events = ["Taking photo…", "Saving photo…", "Saved to DCIM/RC9 Camera"]
    offsets = [log.find(event) for event in events]
    if min(offsets) < 0 or sorted(offsets) != offsets:
        raise ValueError("Missing the measured shutter-to-saved JPEG proof")
    return {"enforcing": True, "dac_log_sha256": JPEG_DAC_SHA, "capture_log_sha256": JPEG_SHOT_SHA,
            "application_events": events}


def profile(complete, jpeg_base):
    if jpeg_base:
        if not complete:
            raise ValueError("The JPEG patch requires the complete verified 77-node camera baseline")
        devices, rules = jpeg_rules()
        return jpeg_base, JPEG_BASE_SHA, SCALER_RULE + camera_rules(True)[1], devices, rules
    devices, rules = camera_rules(complete)
    return BASE, BASE_SHA, SCALER_RULE, devices, rules


def audit_vendor(devices):
    AUDIO["check_digest"](VENDOR, AUDIO["COMPANIONS"]["vendor"])
    debugfs = SCALER["debugfs"]
    legacy = debugfs(VENDOR, "cat /ueventd.rc")
    modern = debugfs(VENDOR, "cat /etc/ueventd.rc")
    rules = [[line.partition("#")[0].split() for line in data.decode().splitlines()] for data in (legacy, modern)]
    for path, mode, user, group, _ in devices:
        old = [rule for rule in rules[0] if rule and rule[0] == path]
        if old != [[path, mode, user, group]]:
            raise ValueError(f"Measured permissions do not match the exact Samsung legacy rule for {path}")
        if any(rule and rule[0].startswith("/dev/") and fnmatchcase(path, rule[0]) for rule in rules[1]):
            raise ValueError(f"An imported modern Vendor ueventd rule already matches {path}")
    return sha256(legacy).hexdigest(), sha256(modern).hexdigest()


def verify_inventory(before, after, expected_config, *, previous_config=SCALER_RULE):
    base, candidate = (SCALER["inventory"](image) for image in (before, after))
    if set(base) != set(candidate) or {name for name in base if base[name] != candidate[name]} != {DESTINATION}:
        raise ValueError("The update changes an ODM path apart from its existing ueventd config")
    debugfs = SCALER["debugfs"]
    stat_metadata = EXT4["EXT4"]["stat_metadata"]
    if (debugfs(before, f"cat {DESTINATION}") != previous_config
            or debugfs(after, f"cat {DESTINATION}") != expected_config
            or stat_metadata(before, DESTINATION) != stat_metadata(after, DESTINATION)):
        raise ValueError("The exact scaler rule, camera additions, or ueventd file metadata did not survive")
    return len(base), stat_metadata(after, DESTINATION)


def require_new_output(output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")


def live_preview_receipt(boot_sha256):
    result = {}
    boot = CAMERA / "camera-complete-boot-kernel-readback.txt"
    AUDIO["check_digest"](boot, BOOT_RECEIPT_SHA)
    lines = boot.read_text().splitlines()
    if len(lines) != 3 or lines[1] != "Enforcing" or lines[2] != f"{boot_sha256}  /dev/block/by-name/boot":
        raise ValueError("The complete test must pin BOOT read from the enforcing working preview baseline")
    for lens, (name, digest, camera_id) in PREVIEWS.items():
        path = CAMERA / name
        AUDIO["check_digest"](path, digest)
        frames = re.findall(rf"FIRST_PREVIEW_FRAME elapsed_ms=(\d+) lens={lens} id={camera_id}$",
                            path.read_text(), re.MULTILINE)
        if len(frames) != 1:
            raise ValueError(f"Missing unique first-frame proof for the {lens} camera")
        result[lens] = {"first_preview_frame_ms": int(frames[0]), "log_sha256": digest}
    return {"kernel": lines[0], "selinux": lines[1], "boot_readback_sha256": BOOT_RECEIPT_SHA, "preview": result}


def camera_recovery_guard(before, after, image_bytes, boot_sha256):
    script = AUDIO["recovery_guard"](before, after, image_bytes)
    if not boot_sha256:
        return script
    anchor = b"\ncheck)\n"
    if script.count(anchor) != 1:
        raise ValueError("Cannot insert the exact BOOT guard")
    return script.replace(anchor, anchor + f"    check_hash /dev/block/by-name/boot {boot_sha256} boot\n".encode())


def stage(output, complete, jpeg_base):
    require_new_output(output)
    base, base_sha, previous_config, devices, rules = profile(complete, jpeg_base)
    AUDIO["check_digest"](base, base_sha)
    legacy, modern = audit_vendor(devices)
    expected_config = previous_config + rules
    original = base.read_bytes()
    core_bytes, image_bytes, _ = EXT4["RC5"]["odm"]
    if len(original) != image_bytes:
        raise ValueError("Unexpected ODM size")
    attrs, run = (EXT4[name] for name in ("EXT4", "run"))
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"

    with tempfile.TemporaryDirectory(prefix="rc9-camera-nodes-stage-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        staged = scratch / "verified"
        staged.mkdir()
        before, image = scratch / "base.ext4", staged / "odm.img"
        before.write_bytes(original[:core_bytes])
        image.write_bytes(original[:core_bytes])
        tail = original[core_bytes:]
        run("e2fsck", "-fn", before)
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, before, tail, "odm")
        original_config = attrs["stat_metadata"](before, DESTINATION)
        label = scratch / "ueventd.label"
        attrs["read_xattr"](before, DESTINATION, "security.selinux", label, len(SCALER["LABEL"]))
        if label.read_bytes() != SCALER["LABEL"] or original_config["xattr_sizes"] != {
                "security.selinux": str(len(SCALER["LABEL"]))}:
            raise ValueError("Unexpected ext4 config xattr on the verified source")
        config = scratch / "ueventd.rc"
        config.write_bytes(expected_config)
        edits = attrs["edit_commands"](DESTINATION, config, original_config, {"security.selinux": label}, True)
        parent = SCALER["debugfs"](before, "stat /etc")
        times = re.findall(rb"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", parent)
        if len(times) != 4:
            raise ValueError("Cannot preserve the ODM directory timestamps")
        edits += [f"set_inode_field /etc {name.decode()} {value.decode()}" for name, value in times]
        commands = scratch / "debugfs.edits"
        commands.write_text("\n".join(edits) + "\n")
        subprocess.run(["debugfs", "-w", "-f", commands, image], capture_output=True, check=True,
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
        inventory_count, metadata = verify_inventory(before, image, expected_config, previous_config=previous_config)
        readback_label = scratch / "new.label"
        attrs["read_xattr"](image, DESTINATION, "security.selinux", readback_label, len(SCALER["LABEL"]))
        if readback_label.read_bytes() != label.read_bytes():
            raise ValueError("SELinux file label changed")
        permitted = set()
        for filesystem in (before, image):
            permitted |= EXT4["metadata_blocks"](filesystem) | EXT4["inode_blocks"](filesystem, ["/etc", DESTINATION])
        blocks, free = EXT4["change_block_audit"](before, image, permitted, core_bytes)
        if not blocks or free or EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](image):
            raise ValueError("Unexpected ODM filesystem footprint")
        run("e2fsck", "-fn", image)
        _, size, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_bytes or len(integrity) != len(tail):
            raise ValueError("Candidate changed ODM integrity geometry")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        if image.stat().st_size != image_bytes:
            raise ValueError("Final ODM is not the expected size")
        receipt = {
            "model": "SM-G998B", "source_odm_sha256": base_sha, "odm_sha256": AUDIO["digest"](image),
            "image_bytes": image_bytes, "only_changed_path": SCALER["ANDROID_PATH"],
            "existing_paths_verified": inventory_count, "unchanged_metadata": metadata,
            "retained_scaler_rule": SCALER_RULE.decode().strip(), "added_nodes": devices,
            "vendor_sha256": AUDIO["COMPANIONS"]["vendor"], "original_vendor_rules_sha256": legacy,
            "modern_vendor_rules_sha256": modern, "measured_node_receipt_sha256": LIVE_RECEIPT_SHA,
            "additional_node_receipt_sha256": ADDITIONAL_RECEIPT_SHA if complete else None,
            "jsqz_receipt_sha256": JSQZ_RECEIPT_SHA if complete else None,
            "jpeg_dac_receipt_sha256": JPEG_DAC_SHA if jpeg_base else None,
            "previous_ueventd_file_sha256": sha256(previous_config).hexdigest(),
            "ueventd_file_sha256": sha256(expected_config).hexdigest(), "ext4_changed_blocks": blocks,
            "policy_unchanged": True, "ext4_and_standalone_hashtree_verified": True,
            "handset_install_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(f"Verified camera node ODM {receipt['odm_sha256']} at {output}", flush=True)


def package(staged_image, updater_archive, output, boot_sha256, complete, jpeg_base):
    require_new_output(output)
    base, base_sha, previous_config, devices, rules = profile(complete, jpeg_base)
    AUDIO["check_digest"](base, base_sha)
    if boot_sha256 and not re.fullmatch(r"[0-9a-f]{64}", boot_sha256):
        raise ValueError("Expected the exact live BOOT SHA-256")
    measured = live_preview_receipt(boot_sha256) if complete else None
    jpeg_trial = jpeg_shot_receipt() if jpeg_base else None
    candidate = staged_image / "odm.img"
    receipt = json.loads((staged_image / "odm-receipt.json").read_text())
    AUDIO["check_digest"](candidate, receipt["odm_sha256"])
    core_bytes, image_bytes, _ = EXT4["RC5"]["odm"]
    if (receipt["source_odm_sha256"] != base_sha or receipt["image_bytes"] != image_bytes
            or receipt["added_nodes"] != [list(device) for device in devices]
            or receipt["ext4_and_standalone_hashtree_verified"] is not True
            or receipt["policy_unchanged"] is not True):
        raise ValueError("Expected the verified fixed-scope camera nodes receipt")
    verify_inventory(base, candidate, previous_config + rules, previous_config=previous_config)

    def validate_delta(ranges, _positions, block):
        core_blocks = sum(max(0, min(high, core_bytes // block) - low) for low, high in ranges)
        if (block != EXT4["BLOCK"] or core_blocks != receipt["ext4_changed_blocks"]
                or not any(high * block > core_bytes for _, high in ranges)
                or any(high * block > image_bytes for _, high in ranges)):
            raise ValueError("Sparse transfer differs from the proven camera-node ext4 and hashtree changes")

    common = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    label = "camera-complete-odm" if complete else "camera-nodes-odm"
    if jpeg_base:
        label = "camera-jpeg-odm"
    with tempfile.TemporaryDirectory(prefix="rc9-camera-nodes-sign-", dir=output.parent) as temporary:
        signed = Path(temporary) / "verified"
        signed.mkdir()
        common["build_pair"](
            updater_archive, base, candidate, signed, partition="odm", label=label,
            mount_pattern=AUDIO["MOUNTS"], expected_hashes=(base_sha, receipt["odm_sha256"]),
            image_bytes=image_bytes, validate_delta=validate_delta,
            guard_factory=lambda old, new: camera_recovery_guard(old, new, image_bytes, boot_sha256),
            companion_hashes=AUDIO["COMPANIONS"], include_preflight=True)
        (signed / "camera-nodes-receipt.json").write_text(json.dumps({
            **receipt, "required_boot_sha256": boot_sha256,
            "required_recovery_sha256": AUDIO["RECOVERY"], "required_vendor_boot_sha256": AUDIO["VENDOR_BOOT"],
            "live_permissions_trial": measured,
            "live_jpeg_capture_trial": jpeg_trial,
        }, indent=2) + "\n")
        signed.rename(output)
        print(f"Published owner-signed camera node packages at {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    staging = actions.add_parser("stage")
    staging.add_argument("--output", required=True, type=Path)
    staging.add_argument("--complete", action="store_true")
    staging.add_argument("--jpeg-base", type=Path)
    packaging = actions.add_parser("package")
    for name in ("staged-image", "updater-archive", "output"):
        packaging.add_argument(f"--{name}", required=True, type=Path)
    packaging.add_argument("--boot-sha256")
    packaging.add_argument("--complete", action="store_true")
    packaging.add_argument("--jpeg-base", type=Path)
    arguments = vars(parser.parse_args())
    action = arguments.pop("action")
    (stage if action == "stage" else package)(**arguments)
