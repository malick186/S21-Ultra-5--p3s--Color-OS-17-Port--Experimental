#!/usr/bin/env python3
"""Stage and owner-sign the no-feature ColorOS Camera startup trial."""

import argparse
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
SOURCE_SHA = "82b688549eb8f6bec8cdf0df8dfa0df45334e7b18966e1c2a0c8d2d091e9cbe4"
PROFILE_SHA = "74ce3e2edb015b525a5d66c54b1053699fc3e30e3b7b850eec87a9e63ab955c4"
BOOT = "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9"
COMPANIONS = {
    **{name: value for name, value in AUDIO["COMPANIONS"].items() if name != "system"},
    "product": "9fcc0a1c4e231ee881d8a89e49b32f376e899e4158a4e6cc6757e30f6cee9e35",
}
DIRECTORIES = ("/etc/camera", "/etc/camera/config")
PROFILE = DIRECTORIES[-1] + "/camera_unit_feature_config.protobuf"
PHOTO_CONFIGS = {
    "camera_unit_config": "d3d01775229d75babf862b34e0f9c7a025b07d34fbee486c9efdf9bd4e705bd8",
    "oplus_camera_algo_switch_config": "c812db8cf9e50d5b64d86401ce00c62767a400704d8c71cf1951624c9837de5d",
}
CONTEXT = b"u:object_r:vendor_configs_file:s0\0"
NAME = "native-camera-config-odm"


def guard(before, after, image_bytes, companions, *, partition="odm", mount_pattern=AUDIO["MOUNTS"],
          description="RC9 native Camera config", physical_companions=None):
    checks = "\n".join(f'    check_hash "${index}" {digest} {name}'
                       for index, (name, digest) in enumerate(companions.items(), 3))
    physical = {"boot": BOOT, "recovery": AUDIO["RECOVERY"]}
    if partition != "vendor_boot":
        physical["vendor_boot"] = AUDIO["VENDOR_BOOT"]
    physical.update(physical_companions or {})
    physical_checks = "\n".join(f"    check_hash /dev/block/by-name/{name} {digest} {name}"
                                for name, digest in physical.items())
    return f'''#!/sbin/sh
set -eu
fail() {{ printf '{description}: %s\\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "invalid block device $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch"
}}
case "$1" in
check)
{physical_checks}
    test -b "$2" || fail "invalid {partition} mapper"
    target=$(readlink -f "$2") || fail "cannot resolve {partition} mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify {partition} mapper"
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid {partition} identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({mount_pattern})(/| )"; then
        fail "{partition} is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes} || fail "unexpected {partition} size"
{checks}
    check_hash "$2" {before} {partition}
    ;;
verify)
    sync || fail "{partition} sync failed"
    check_hash "$2" {after} {partition}
    ;;
*) exit 1 ;;
esac
'''.encode()


def stage(source, profile, output, photo_only=None):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    AUDIO["check_digest"](source, SOURCE_SHA)
    AUDIO["check_digest"](profile, PROFILE_SHA)
    configs = {PROFILE: profile}
    if photo_only is not None:
        for name, expected_hash in PHOTO_CONFIGS.items():
            content = photo_only / name
            AUDIO["check_digest"](content, expected_hash)
            configs[f"{DIRECTORIES[-1]}/{name}"] = content
    added_paths = (*DIRECTORIES, *configs)
    core_size, image_size, _ = EXT4["RC5"]["odm"]
    original = source.read_bytes()
    if len(original) != image_size:
        raise ValueError("Unexpected ODM size")

    run, attrs = EXT4["run"], EXT4["EXT4"]
    debugfs, inventory = SCALER["debugfs"], SCALER["inventory"]
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    with tempfile.TemporaryDirectory(prefix="rc9-native-camera-config-", dir=output.parent) as work:
        work = Path(work)
        packaged = work / "output"
        packaged.mkdir()
        before, image = work / "source.ext4", packaged / "odm.img"
        before.write_bytes(original[:core_size])
        image.write_bytes(original[:core_size])
        run("e2fsck", "-fn", before)
        tail = original[core_size:]
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, before, tail, "odm")
        old = inventory(before)
        if any(new_path in old for new_path in added_paths):
            raise ValueError("A Camera config path already exists on the baseline")

        label = work / "vendor_configs_file.xattr"
        attrs["read_xattr"](before, "/etc", "security.selinux", label, len(CONTEXT))
        if label.read_bytes() != CONTEXT:
            raise ValueError("The existing ODM config context differs")
        commands = []
        for directory in DIRECTORIES:
            commands += [f"mkdir {directory}", f"ea_set -f {label} {directory} security.selinux"]
        expected = dict(attrs["stat_metadata"](before, "/etc/NOTICE.xml.gz"), mode="0644",
                        uid="0", gid="0", project="0", xattr_sizes={"security.selinux": str(len(CONTEXT))})
        for path, content in configs.items():
            commands += attrs["edit_commands"](path, content, expected, {"security.selinux": label}, False)
        parent_stat = old["/etc"][0]
        times = re.findall(rb"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", parent_stat)
        if len(times) != 4:
            raise ValueError("Cannot preserve the existing ODM parent timestamps")
        commands += [f"set_inode_field /etc {field.decode()} {value.decode()}" for field, value in times]
        edit_file = work / "edits"
        edit_file.write_text("\n".join(commands) + "\n")
        subprocess.run(["debugfs", "-w", "-f", edit_file, image], capture_output=True, check=True,
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))

        new = inventory(image)
        if set(new) != set(old) | set(added_paths):
            raise ValueError("The trial alters unexpected ODM paths")
        expected_parent, count = re.subn(rb"(?m)^(Links: )([0-9]+)",
                                         lambda match: match[1] + str(int(match[2]) + 1).encode(), parent_stat)
        if count != 1 or new["/etc"] != (expected_parent, None):
            raise ValueError("The ODM parent changed outside the added directory link")
        if any(new[path] != item for path, item in old.items() if path != "/etc"):
            raise ValueError("An existing ODM path changed")
        for path in added_paths:
            stored_label = work / "readback-label"
            attrs["read_xattr"](image, path, "security.selinux", stored_label, len(CONTEXT))
            if stored_label.read_bytes() != CONTEXT:
                raise ValueError(f"Unexpected SELinux label on {path}")
            if path in configs:
                if attrs["stat_metadata"](image, path) != expected or debugfs(image, f"cat {path}") != configs[path].read_bytes():
                    raise ValueError(f"Unexpected file metadata or content on {path}")
                continue
            metadata = new[path][0]
            if (not re.search(rb"Type: directory\s+Mode:\s+0755\b", metadata)
                    or not re.search(rb"User:\s+0\s+Group:\s+0\s+Project:\s+0\b", metadata)):
                raise ValueError(f"Unexpected permissions on {path}")
        policy = work / "preserved.policy"
        policy.write_bytes(debugfs(image, "cat /etc/selinux/precompiled_sepolicy"))
        probe = runpy.run_path(str(AUDIO["BASE"] / "stage-app-return.py"))["probe"]
        access = (("dir", "search"), ("file", "getattr"), ("file", "open"), ("file", "read"))
        requests = [("u:r:opluscamera_app:s0", CONTEXT.rstrip(b"\0").decode(), kind, permission)
                    for kind, permission in access]
        if probe(policy, requests) != ["allowed"] * len(requests):
            raise ValueError("The observed ColorOS Camera domain cannot read the existing config label")

        blocks = EXT4["metadata_blocks"](image) | EXT4["inode_blocks"](image, ["/etc", *added_paths])
        core_blocks, free = EXT4["change_block_audit"](before, image, blocks, core_size)
        if not core_blocks or free or EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](image):
            raise ValueError("Unexpected ODM block changes or filesystem geometry change")
        run("e2fsck", "-fn", image)
        _, size, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_size or len(integrity) != len(tail):
            raise ValueError("ODM hashtree geometry changed")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        target_sha = AUDIO["digest"](image)

        (packaged / "native-camera-config-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "source_odm_sha256": SOURCE_SHA, "odm_sha256": target_sha,
            "added_paths": ["/odm" + path for path in added_paths],
            "existing_paths_verified": len(old), "profile_sha256": PROFILE_SHA,
            "profile_features_enabled": 0,
            "profile_kind": "CameraUnit Photo-only trial with NoneApsImpl" if photo_only else "version-only FeatureTable SDK startup trial",
            "photo_only_configs_sha256": PHOTO_CONFIGS if photo_only else {},
            "ext4_changed_blocks": core_blocks, "image_bytes": image_size,
            "selinux_policy_changed": False, "active_camera_domain_read_allowed": True,
            "ext4_and_standalone_hashtree_verified": True,
            "handset_execution_verified": False,
        }, indent=2) + "\n")
        packaged.rename(output)
        print(f"Verified native Camera startup trial ODM {target_sha} in {output}", flush=True)


def package(source, staged, updater, output, system_sha256):
    if not re.fullmatch(r"[0-9a-f]{64}", system_sha256):
        raise ValueError("Use the exact lowercase SHA-256 of the System companion")
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    AUDIO["check_digest"](source, SOURCE_SHA)
    receipt = json.loads((staged / "native-camera-config-receipt.json").read_bytes())
    image = staged / "odm.img"
    core_size, image_size, _ = EXT4["RC5"]["odm"]
    required = {
        "source_odm_sha256": SOURCE_SHA, "profile_sha256": PROFILE_SHA, "image_bytes": image_size,
        "added_paths": ["/odm" + path for path in (*DIRECTORIES, PROFILE)],
        "profile_features_enabled": 0, "active_camera_domain_read_allowed": True,
        "selinux_policy_changed": False, "ext4_and_standalone_hashtree_verified": True,
    }
    if any(receipt.get(field) != value for field, value in required.items()):
        raise ValueError("The ODM receipt does not match the audited Camera profile trial")
    target_sha = receipt["odm_sha256"]
    AUDIO["check_digest"](image, target_sha)
    companions = {"system": system_sha256, **COMPANIONS}

    def validate_delta(ranges, _positions, block):
        touched_core = sum(max(0, min(high, core_size // block) - low) for low, high in ranges)
        if (block != EXT4["BLOCK"] or touched_core != receipt["ext4_changed_blocks"]
                or not any(high * block > core_size for _, high in ranges)
                or any(high * block > image_size for _, high in ranges)):
            raise ValueError("Sparse transfer exceeds the verified ODM changes")

    common = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-native-camera-config-sign-", dir=output.parent) as scratch:
        signed = Path(scratch) / "signed"
        signed.mkdir()
        common["build_pair"](
            updater, source, image, signed, partition="odm", label=NAME, mount_pattern=AUDIO["MOUNTS"],
            expected_hashes=(SOURCE_SHA, target_sha), image_bytes=image_size, validate_delta=validate_delta,
            guard_factory=lambda a, b: guard(a, b, image_size, companions), companion_hashes=companions,
            include_preflight=True, reproducible=True,
        )
        (signed / "native-camera-config-receipt.json").write_text(json.dumps({
            **receipt, "required_companion_sha256": {**companions, "boot": BOOT, "recovery": AUDIO["RECOVERY"],
                                                      "vendor_boot": AUDIO["VENDOR_BOOT"]},
        }, indent=2) + "\n")
        signed.rename(output)
        print(f"Published owner-signed native Camera startup trial at {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage_args = commands.add_parser("stage")
    package_args = commands.add_parser("package")
    for name in ("source", "profile", "output"):
        stage_args.add_argument(f"--{name}", type=Path, required=True)
    stage_args.add_argument("--photo-only", type=Path, help="stage the additional audited Photo-only configs without packaging")
    for name in ("source", "staged", "updater", "output"):
        package_args.add_argument(f"--{name}", type=Path, required=True)
    package_args.add_argument("--system-sha256", required=True)
    options = vars(parser.parse_args())
    command = options.pop("command")
    (stage if command == "stage" else package)(**options)
