#!/usr/bin/env python3
"""Restore the exact MonsterROM SIM-mode init rules in a guarded RC9 Vendor trial."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import runpy
from shutil import copyfile
import subprocess
import sys
import tempfile


PROJECT = Path(__file__).resolve().parent.parent
TOOLS = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
DEBUGFS = TOOLS["EXT4"]["debugfs"]
RUN = TOOLS["run"]
MAIN = "/etc/init/init.baseband.rc"
COMMON = "/etc/init/init.vendor.rilcommon.rc"
PERSISTENT_READY = (b"\n\non property:ro.persistent_properties.ready=true && "
                    b"property:ro.vendor.multisim.simslotcount=2\n    setprop persist.radio.multisim.config ss\n")
INIT_FIXES = {
    MAIN: ("6823b8c3546da28a2e0eb2430acb477bbdc718f32c5ae72eff467cd74bcce6ca",
           "9c5691f5a8c889b1db9e535cd56dc05f6f38e37e6805877c1257a0721ed5ba8f"),
    COMMON: ("b8f9ee492ac9e02cdfd23a44dbb8890b19b194a5d3fa7a07380eb2249a1a3e11",
             "43c614b37526e95b69e1a584c6aabb526aa123151cdd3edadda4196fd0eab1f2"),
}
UNCHANGED = {
    "/etc/init/vendor.samsung.rild.rc": "42fde1a2fd0654034eb749a2f909d7fbafc6b819133da7feb96e8692665a59fb",
    "/etc/vintf/manifest/vendor.samsung.hardware.radio_manifest_2_30.xml":
        "b96bf803aca47e00b59de05321f71e94fda576738285c32e0d6744f8c93d9525",
    "/etc/vintf/manifest/vendor.samsung.hardware.sehradio_manifest_2_30.xml":
        "ad87982c72367cea3f368a023db52ef9a0b7da512d2b9689db8e3ccd89987afe",
    "/etc/vintf/manifest/vendor.samsung.hardware.radio.exclude.slsi.xml":
        "9170f74f18a2f2fba6718711c521718681cfaf826c6b3d4fcb7b46c008f02731",
}
SOURCE = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"
COMPANIONS = {
    "system": "af53962e976a5059a75768cf40008021c8a3775fac1baa0c1f8355194fb16cb3",
    "system_ext": "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837",
    "odm": "82b688549eb8f6bec8cdf0df8dfa0df45334e7b18966e1c2a0c8d2d091e9cbe4",
}
PHYSICAL = {
    "boot": "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9",
    "vendor_boot": "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c",
    "recovery": "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01",
}
MOUNTS = "vendor|system/vendor|system_root/vendor|tmp/vendor|mnt/vendor"
BLOCK = TOOLS["BLOCK"]
CORE_BYTES, IMAGE_BYTES, _ = TOOLS["RC5"]["vendor"]


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read_ext4(image, path):
    return RUN("debugfs", "-R", f"cat {path}", image).stdout


def read_monster(image, dump_erofs, path):
    return RUN(dump_erofs, "--cat", f"--path={path}", image).stdout


def verify_stock_match(original, candidate, path):
    if path == MAIN:
        dual = b"on property:ro.vendor.multisim.simslotcount=2\n    setprop persist.radio.multisim.config dsds"
        expected = candidate.replace(dual, dual.removesuffix(b"dsds") + b"ss", 1)
        expected += PERSISTENT_READY
    else:
        command = b"    exec_start network_config\n"
        expected = candidate.replace(command, command + b"    setprop persist.radio.multisim.config ss\n", 1)
    if expected != original:
        raise ValueError(f"Unexpected change beyond the verified RC9 SIM-mode edits in {path}")


def recovery_guard(before, after):
    physical = "\n".join(f"    check_hash /dev/block/by-name/{name} {value} {name}"
                         for name, value in PHYSICAL.items())
    logical = "\n".join(f'    check_hash "${index}" {value} {name}'
                        for index, (name, value) in enumerate(COMPANIONS.items(), 3))
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 cold DSDS: %s\\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "invalid block device $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch (${{measured%% *}})"
}}
case "$1" in
check)
{physical}
    test -b "$2" || fail "invalid Vendor mapper"
    target=$(readlink -f "$2") || fail "cannot resolve Vendor mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify Vendor mapper"
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid Vendor identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({MOUNTS})(/| )"; then
        fail "Vendor is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {IMAGE_BYTES} || fail "unexpected Vendor size"
{logical}
    check_hash "$2" {before} vendor
    ;;
verify)
    sync || fail "Vendor sync failed"
    check_hash "$2" {after} vendor
    ;;
*) exit 1 ;;
esac
'''.encode()


def stage(source, monster, dump_erofs, updater_archive, output, persistent_ready_dsds, consolidated_r4=False):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    if source.stat().st_size != IMAGE_BYTES or digest(source) != SOURCE:
        raise ValueError("Unexpected live RC9 Vendor baseline")
    for path, checksum in UNCHANGED.items():
        if sha256(read_ext4(source, path)).hexdigest() != checksum or sha256(
                read_monster(monster, dump_erofs, path)).hexdigest() != checksum:
            raise ValueError(f"RC9 and MonsterROM must match at {path}")
    if b"@1.5::IRadio/slot2" not in read_ext4(source, next(path for path in UNCHANGED if "radio_manifest_2_30" in path)):
        raise ValueError("The verified radio VINTF does not declare slot 2")

    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    pack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-cold-dsds-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged = scratch / "verified"
        staged.mkdir()
        image = staged / "vendor.img"
        copyfile(source, image)
        with image.open("r+b") as stream:
            stream.seek(CORE_BYTES)
            tail = stream.read()
            stream.truncate(CORE_BYTES)
        RUN("e2fsck", "-fn", image)
        avb, builder, salt = TOOLS["tail_descriptor"](avbtool, image, tail, "vendor")
        geometry = TOOLS["filesystem_geometry"](source)
        fixes, target_blocks, commands = {}, set(), []
        for path, (old_hash, stock_hash) in INIT_FIXES.items():
            original = read_ext4(source, path)
            candidate = read_monster(monster, dump_erofs, path)
            if (sha256(original).hexdigest(), sha256(candidate).hexdigest()) != (old_hash, stock_hash):
                raise ValueError(f"Unexpected RC9 or MonsterROM init bytes at {path}")
            verify_stock_match(original, candidate, path)
            if persistent_ready_dsds and path == MAIN:
                candidate += PERSISTENT_READY.removesuffix(b"ss\n") + b"dsds\n"
            new_hash = sha256(candidate).hexdigest()
            block, = TOOLS["inode_blocks"](source, [path])
            if not (0 < len(candidate) < BLOCK and 0 < len(original) < BLOCK) or block in target_blocks:
                raise ValueError(f"Unexpected single-block ext4 file at {path}")
            prior = DEBUGFS(source, f"stat {path}")
            expected_stat, count = re.subn(rf"(\bSize:\s*){len(original)}\b",
                                           lambda match: f"{match[1]}{len(candidate)}", prior)
            if count != 1 or 'security.selinux (34) = "u:object_r:vendor_configs_file:s0\\000"' not in prior:
                raise ValueError(f"Unexpected ext4 metadata at {path}")
            with image.open("r+b") as stream:
                stream.seek(block * BLOCK)
                if stream.read(len(original)) != original:
                    raise ValueError(f"Unexpected physical data at {path}")
                stream.seek(block * BLOCK)
                stream.write(candidate.ljust(len(original), b"\0"))
            fixes[path] = {"before_sha256": old_hash, "monster_sha256": stock_hash, "after_sha256": new_hash,
                           "data_block": block, "old_bytes": len(original), "new_bytes": len(candidate),
                           "exact_stat": expected_stat}
            target_blocks.add(block)
            commands.append(f"set_inode_field {path} size {len(candidate)}")

        edits = scratch / "debugfs.edits"
        edits.write_text("\n".join(commands) + "\n")
        subprocess.run(["debugfs", "-w", "-f", edits, image], capture_output=True, check=True,
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
        for path, info in fixes.items():
            if (sha256(read_ext4(image, path)).hexdigest() != info["after_sha256"]
                    or DEBUGFS(image, f"stat {path}") != info["exact_stat"]
                    or TOOLS["inode_blocks"](image, [path]) != {info["data_block"]}):
                raise ValueError(f"Verified content, inode metadata, or block changed unexpectedly for {path}")
        for path, checksum in UNCHANGED.items():
            if sha256(read_ext4(image, path)).hexdigest() != checksum:
                raise ValueError(f"Unrelated Samsung radio file changed at {path}")
        listing = DEBUGFS(source, "ls -p /etc/init")
        for path, info in fixes.items():
            old_entry = f"/{Path(path).name}/{info['old_bytes']}/"
            new_entry = f"/{Path(path).name}/{info['new_bytes']}/"
            if listing.count(old_entry) != 1:
                raise ValueError(f"Unexpected directory entry at {path}")
            listing = listing.replace(old_entry, new_entry, 1)
        if (TOOLS["filesystem_geometry"](image) != geometry
                or DEBUGFS(image, "stat /etc/init") != DEBUGFS(source, "stat /etc/init")
                or DEBUGFS(image, "ls -p /etc/init") != listing):
            raise ValueError("Vendor geometry or init directory changed unexpectedly")
        allowed = target_blocks | TOOLS["metadata_blocks"](image)
        changed, free = TOOLS["change_block_audit"](source, image, allowed, CORE_BYTES)
        if changed < len(target_blocks) or free:
            raise ValueError("The Vendor ext4 transfer has an unexpected footprint")
        RUN("e2fsck", "-fn", image)
        _, measured, new_tail = TOOLS["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "vendor", salt)
        if measured != CORE_BYTES or len(new_tail) != len(tail):
            raise ValueError("Unexpected Vendor integrity geometry")
        with image.open("ab") as stream:
            stream.write(new_tail)
        RUN(sys.executable, avbtool, "verify_image", "--image", image)
        target = digest(image)

        def validate_delta(ranges, _positions, block):
            core = {index for low, high in ranges for index in range(low, min(high, CORE_BYTES // block))}
            if (block != BLOCK or len(core) != changed or not target_blocks <= core or not core <= allowed
                    or not any(high * block > CORE_BYTES for _, high in ranges)
                    or any(high * block > IMAGE_BYTES for _, high in ranges)):
                raise ValueError("Unsigned transfer differs from verified Vendor ext4 and integrity changes")

        label = "cold-dsds-vendor-r2" if persistent_ready_dsds else "cold-dsds-vendor"
        if consolidated_r4:
            label = "r4-dual-sim-vendor"
        pack["build_pair"](
            updater_archive, source, image, staged, partition="vendor", label=label,
            mount_pattern=MOUNTS, expected_hashes=(SOURCE, target), image_bytes=IMAGE_BYTES,
            validate_delta=validate_delta, guard_factory=recovery_guard, companion_hashes=COMPANIONS,
            include_preflight=True, reproducible=True)
        (staged / "vendor-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "image_bytes": IMAGE_BYTES, "source_vendor_sha256": SOURCE,
            "vendor_sha256": target, "init_files": fixes, "required_companion_sha256": COMPANIONS,
            "persistent_ready_dsds": persistent_ready_dsds,
            "intentional_difference_from_monster": (
                "Existing RC9 persistent-properties-ready action selects dsds after stored ss can reload."
                if persistent_ready_dsds else None),
            "required_physical_sha256": PHYSICAL, "identical_radio_interfaces_and_service": UNCHANGED,
            "ext4_changed_blocks": changed, "standalone_avb_verified": True,
            "selinux_policy_changed": False, "handset_execution_verified": False,
        }, indent=2) + "\n")
        staged.rename(output)
        print(f"Published {output}, Vendor SHA-256 {target}", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "monster", "dump-erofs", "updater-archive", "output"):
        cli.add_argument(f"--{arg}", required=True, type=Path)
    cli.add_argument("--persistent-ready-dsds", action="store_true")
    cli.add_argument("--consolidated-r4", action="store_true")
    args = cli.parse_args()
    if args.consolidated_r4:
        SOURCE = "17f87867e6106f43493901d502d86567587513027e1127e33acbb98a86f61255"
        COMPANIONS = {
            "system": "9ad89e1d849936f051e8348d711b6d719e29789cf647611572437f62e448c1f4",
            "system_ext": "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
            "odm": "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f",
        }
        PHYSICAL["vendor_boot"] = "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c"
        args.persistent_ready_dsds = True
    stage(**vars(args))
