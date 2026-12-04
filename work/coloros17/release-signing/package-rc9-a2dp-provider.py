#!/usr/bin/env python3
"""Package standard Classic Bluetooth audio in the existing Samsung audio service."""

import argparse
from hashlib import sha256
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
SOURCE_SHA = "0396f8a5d794764df314d222372323be8db22e9f0605bcce32c3d2fa4010a9d9"
OUTPUT_HAL = "/lib/hw/audio.bluetooth.default.so"
PROVIDER_HAL = "/lib/hw/android.hardware.bluetooth.audio@2.1-impl.so"
ROUTE_PATH = "/etc/audio_policy_configuration.xml"
ROUTE_SHA = "78dfe4d92fc1f5b5cfd1181fa21848bbd259f58548c226b27a15dcc6189ce4ac"
VINTF_PATH = "/etc/vintf/manifest/rc9-bluetooth-audio.xml"
VINTF = b'''<manifest version="1.0" type="device">
    <hal format="hidl">
        <name>android.hardware.bluetooth.audio</name>
        <transport>hwbinder</transport>
        <version>2.1</version>
        <interface>
            <name>IBluetoothAudioProvidersFactory</name>
            <instance>default</instance>
        </interface>
    </hal>
</manifest>
'''


def read_needed(binary):
    raw = subprocess.check_output(["readelf", "-d", binary], text=True)
    return re.findall(r"\(NEEDED\)\s+Shared library: \[([^]]+)\]", raw)


def source_inputs(reference, inputs, scratch, build):
    if not {OUTPUT_HAL, PROVIDER_HAL, "/lib/libbluetooth_audio_session.so"} <= inputs.keys():
        raise ValueError("The Bluetooth module, provider and shared session must be supplied together")
    result = {}
    for destination, digest in sorted(inputs.items()):
        if not re.fullmatch(r"/lib/(hw/)?[A-Za-z0-9_.@+-]+\.so", destination):
            raise ValueError(f"Unexpected reference library path {destination}")
        if Path(destination).name == build["HELPER"]:
            raise ValueError("The stock-service helper is built locally")
        path = reference / destination.lstrip("/")
        content = path.read_bytes()
        if (sha256(content).hexdigest() != digest or content[:7] != b"\x7fELF\x01\x01\x01"
                or content[18:20] != b"\x28\x00"):
            raise ValueError(f"The verified ARM32 binary differs at {destination}")
        local = scratch / f"reference-{len(result)}.so"
        local.write_bytes(content)
        result[destination] = local

    helper = scratch / build["HELPER"]
    runtime_libs = PROJECT / "runtime-fix/inputs/vndk/lib"
    if not (runtime_libs / "libcutils.so").is_file():
        raise ValueError("Missing the retained stock dependency for the module registration helper")
    uses_aidl = "/lib/libbluetooth_audio_session_aidl.so" in inputs
    extra_compiler_flags = ["-DRC9_AIDL_COMPATIBILITY"] if uses_aidl else []
    required = ["libcutils.so", "libbase.so"] if uses_aidl else ["libcutils.so"]
    subprocess.run([
        "clang", "--target=armv7a-linux-androideabi30", "-mthumb", "-fPIC", "-shared", "-nostdlib",
        "-fvisibility=hidden", "-O2", "-Wall", "-Wextra", "-Werror", "-fuse-ld=lld",
        *extra_compiler_flags, f"-Wl,-soname,{build['HELPER']}", "-Wl,-z,global", "-Wl,--no-as-needed", "-L", runtime_libs,
        *(f"-l:{name}" for name in required),
        "-o", helper, HERE / "a2dp-hidl-registration.c",
    ], check=True)
    helper_dynamic = subprocess.check_output(["readelf", "-d", helper], text=True)
    if read_needed(helper) != required or not re.search(r"\(FLAGS_1\).*GLOBAL", helper_dynamic):
        raise ValueError("The registration helper must retain the original first dependency")
    result["/lib/" + build["HELPER"]] = helper
    return result


def stage(source, reference, pinned, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    swap = runpy.run_path(str(HERE / "rc9-a2dp-audio-service.py"))
    vendor = runpy.run_path(str(HERE / "build-rc9-cold-dsds-vendor.py"))
    guard = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    profile = guard["STAGE"]["PROFILES"]
    partition = vendor["TOOLS"]
    helpers = partition["EXT4"]
    core, size = vendor["CORE_BYTES"], vendor["IMAGE_BYTES"]
    debugfs, read, run, digest = (vendor[name] for name in ("DEBUGFS", "read_ext4", "RUN", "digest"))
    companions = {name: value for name, value in guard["COMPANIONS"].items()
                  if name not in ("vendor", "my_product")}
    companions.update({
        "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
        "odm": "196b12b383e4e1c53cb73f807b039e70a3a63248cb00c26fd7f2f9902ee62f5b",
    })
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    pack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    pins = json.loads(pinned.read_text())
    with tempfile.TemporaryDirectory(prefix="rc9-a2dp-provider-") as folder:
        scratch = Path(folder)
        baseline = scratch / "source-vendor.img"
        print("Preparing the exact routed Vendor and audited ARM32 audio libraries", flush=True)
        shutil.copyfile(source, baseline)
        if (baseline.stat().st_size != size or digest(baseline) != SOURCE_SHA
                or sha256(read(baseline, ROUTE_PATH)).hexdigest() != ROUTE_SHA):
            raise ValueError("The installed output-route baseline differs")
        updates = source_inputs(reference, pins, scratch, swap)
        service = scratch / "audio-service"
        service.write_bytes(swap["replace_first_dependency"](read(baseline, swap["SERVICE"])))
        dependencies = read_needed(service)
        if dependencies[0] != swap["HELPER"] or "libcutils.so" in dependencies:
            raise ValueError("The registration helper is not the first dependency")
        manifest = scratch / "provider.xml"
        manifest.write_bytes(VINTF)
        updates.update({swap["SERVICE"]: service, VINTF_PATH: manifest})
        replacements = {swap["SERVICE"], OUTPUT_HAL}
        parents = {str(Path(path).parent) for path in updates}
        permissions, xattrs, commands = {}, {}, []
        for index, (path, data) in enumerate(updates.items()):
            exists = bool(debugfs(baseline, f"stat {path}"))
            if exists != (path in replacements):
                raise ValueError(f"Would replace an unrelated file or add its duplicate at {path}")
            reference_path = (path if exists else "/etc/vintf/manifest.xml" if path == VINTF_PATH else OUTPUT_HAL)
            metadata = helpers["stat_metadata"](baseline, reference_path)
            permissions[path] = metadata
            saved = {}
            for attr, length in metadata["xattr_sizes"].items():
                file = scratch / f"xattr-{index}-{attr}"
                helpers["read_xattr"](baseline, reference_path, attr, file, length)
                saved[attr] = file
            xattrs[path] = saved
            commands.extend(helpers["edit_commands"](path, data, metadata, saved, exists))
        parent_stats = {path: debugfs(baseline, f"stat {path}") for path in parents}
        for path, record in sorted(parent_stats.items()):
            timestamps = re.findall(r"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", record)
            if len(timestamps) != 4:
                raise ValueError(f"Cannot retain timestamps for {path}")
            commands.extend(f"set_inode_field {path} {field} {time}" for field, time in timestamps)

        signed = scratch / "verified"
        signed.mkdir()
        candidate = signed / "vendor.img"
        shutil.copyfile(baseline, candidate)
        with candidate.open("r+b") as stream:
            stream.seek(core)
            old_tail = stream.read()
            stream.truncate(core)
        edits = scratch / "edit.debugfs"
        edits.write_text("\n".join(commands) + "\n")
        subprocess.run(["debugfs", "-w", "-f", edits, candidate], capture_output=True, check=True,
                       env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
        for index, (path, source_file) in enumerate(updates.items()):
            if read(candidate, path) != source_file.read_bytes() or helpers["stat_metadata"](candidate, path) != permissions[path]:
                raise ValueError(f"Unexpected file bytes or metadata at {path}")
            for attr, expected in xattrs[path].items():
                verified = scratch / f"verified-xattr-{index}-{attr}"
                helpers["read_xattr"](candidate, path, attr, verified, expected.stat().st_size)
                if verified.read_bytes() != expected.read_bytes():
                    raise ValueError(f"Changed {attr} value at {path}")
        target_blocks = set()
        for image, paths in ((baseline, parents | replacements), (candidate, parents | set(updates))):
            target_blocks |= partition["metadata_blocks"](image) | partition["inode_blocks"](image, sorted(paths))
        count, free = partition["change_block_audit"](baseline, candidate, target_blocks, core)
        if (not count or free or partition["filesystem_geometry"](baseline) != partition["filesystem_geometry"](candidate)
                or sha256(read(candidate, ROUTE_PATH)).hexdigest() != ROUTE_SHA):
            raise ValueError("Unrelated Vendor filesystem data or retained policy changed")
        run("e2fsck", "-fn", candidate)
        avb, builder, salt = partition["tail_descriptor"](avbtool, baseline, old_tail, "vendor")
        _, measured, tail = partition["AVB_BUILD"]["make_hashtree_tail"](avb, builder, candidate, "vendor", salt)
        if measured != core or len(tail) != len(old_tail) or tail[-64:] != old_tail[-64:]:
            raise ValueError("Vendor AVB layout changed")
        with candidate.open("ab") as stream:
            stream.write(tail)
        run(sys.executable, avbtool, "verify_image", "--image", candidate)
        target = digest(candidate)
        print(f"Verified Vendor filesystem and AVB {target}", flush=True)

        def verify_ranges(ranges, _positions, block):
            changed = {i for start, end in ranges for i in range(start, min(end, core // vendor["BLOCK"]))}
            if block != vendor["BLOCK"] or len(changed) != count or not changed <= target_blocks:
                raise ValueError("Recovery would write outside the verified Vendor footprint")

        pack["build_pair"](
            updater, baseline, candidate, signed, partition="vendor", label="a2dp-provider",
            mount_pattern=vendor["MOUNTS"], expected_hashes=(SOURCE_SHA, target), image_bytes=size,
            validate_delta=verify_ranges, companion_hashes=companions, include_preflight=True, reproducible=True,
            guard_factory=lambda before, after: profile["guard"](
                before, after, size, companions, partition="vendor", mount_pattern=vendor["MOUNTS"],
                description="RC9 Bluetooth audio provider", physical_companions=guard["PHYSICAL_COMPANIONS"]),
        )
        (signed / "vendor-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "source_vendor_sha256": SOURCE_SHA, "vendor_sha256": target,
            "files": {path: digest(data) for path, data in updates.items()},
            "filesystem_blocks_changed": count, "compiled_selinux_policy_changed": False,
            "audio_policy_sha256": ROUTE_SHA, "original_primary_audio_driver_retained": True,
        }, indent=2) + "\n")
        with tempfile.TemporaryDirectory(prefix="rc9-a2dp-provider-release-", dir=output.parent) as publish:
            published = Path(publish) / "verified"
            shutil.copytree(signed, published)
            published.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "reference", "pinned", "updater", "output"):
        cli.add_argument(f"--{name}", required=True, type=Path)
    stage(**vars(cli.parse_args()))
