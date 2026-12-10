#!/usr/bin/env python3
"""Restore timed-output mode only for the stock Samsung AIDL on() call."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
from shutil import copyfile
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SOURCE_SHA = "e6da79d9235e2417fc78a09f398d4e177e2ed76eb60d436a4c16d98d1a9887ad"
SERVICE = "/bin/hw/vendor.samsung.hardware.vibrator-service"
SERVICE_SHA = "ab48aab0f718e7dd52fe1a96f2389bbcd3b0d9bc8da08301ad0ee89db7d1eb62"
PATCH_ADDRESS = 0xE8D4
TRAMPOLINE = 0x23310
PLT_AND_DATA = {
    "uses_led_nodes": 0x266A0,
    "stock_open": 0x22F00,
    "stock_write": 0x22F10,
    "stock_close": 0x22F20,
}


def build_trampoline(scratch):
    obj, binary = scratch / "vibrator.o", scratch / "vibrator.elf"
    flat = scratch / "vibrator.bin"
    subprocess.run(["aarch64-linux-gnu-as", "-o", obj, HERE / "rc9-vibrator-on.S"], check=True)
    subprocess.run([
        "aarch64-linux-gnu-ld", "-Ttext", hex(TRAMPOLINE), "-e", "rc9_vibrator_on",
        *(f"--defsym={name}={value:#x}" for name, value in PLT_AND_DATA.items()),
        "-o", binary, obj,
    ], check=True)
    listing = subprocess.check_output(["aarch64-linux-gnu-objdump", "-d", binary], text=True)
    calls = re.findall(r"\bbl\s+([a-f0-9]+)\s", listing)
    if [int(call, 16) for call in calls] != list(PLT_AND_DATA.values())[1:]:
        raise ValueError("The trampoline must call only the three verified stock libc entries")
    relocations = subprocess.check_output(["aarch64-linux-gnu-readelf", "-r", binary], text=True)
    if "There are no relocations" not in relocations:
        raise ValueError("The trampoline must require no new loader relocations")
    subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", binary, flat], check=True)
    return flat.read_bytes(), listing


def patch_service(original, trampoline):
    if sha256(original).hexdigest() != SERVICE_SHA:
        raise ValueError("The installed Samsung vibrator service differs from the audited binary")
    if (original[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<H", original, 18) != (183,)
            or original[PATCH_ADDRESS:PATCH_ADDRESS + 4] != bytes.fromhex("00 01 3f d6")):
        raise ValueError("Unexpected AArch64 ELF or on() callsite")
    program_offset, = struct.unpack_from("<Q", original, 32)
    program_size, program_count = struct.unpack_from("<HH", original, 54)
    programs = [
        (offset, struct.unpack_from("<IIQQQQQQ", original, offset))
        for offset in range(program_offset, program_offset + program_size * program_count, program_size)
    ]
    position, segment = next((offset, fields) for offset, fields in programs if fields[:2] == (1, 5))
    start, virtual, _, length, memory, alignment = segment[2:]
    if not (start == virtual == 0xA000 and length == memory == 0x19310 and alignment == 4096):
        raise ValueError("Unexpected executable segment layout")
    tail = TRAMPOLINE + len(trampoline)
    if (not trampoline or start + length != TRAMPOLINE or tail > 0x24000
            or any(original[TRAMPOLINE:tail])):
        raise ValueError("The veneer would overwrite another mapped region")
    distance = TRAMPOLINE - PATCH_ADDRESS
    if distance % 4 or not 0 < distance < 0x8000000:
        raise ValueError("The on() call cannot reach the trampoline directly")
    patched = bytearray(original)
    struct.pack_into("<QQ", patched, position + 32, tail - start, tail - start)
    struct.pack_into("<I", patched, PATCH_ADDRESS, 0x94000000 | (distance // 4))
    patched[TRAMPOLINE:tail] = trampoline
    return bytes(patched)


def patch_file_blocks(source, candidate, old, new, block_size, core_size):
    if len(new) != len(old):
        raise ValueError("A file-data-only write requires the existing file length")
    changed_blocks = set()
    with candidate.open("r+b") as image:
        for file_offset in range(0, len(old), block_size):
            old_slice = old[file_offset:file_offset + block_size]
            new_slice = new[file_offset:file_offset + block_size]
            if old_slice == new_slice:
                continue
            logical = file_offset // block_size
            physical = subprocess.check_output(
                ["debugfs", "-R", f"bmap {SERVICE} {logical}", source],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            if not physical.isdigit():
                raise ValueError(f"Unexpected extent for vibrator file block {logical}")
            physical = int(physical)
            if not 0 < physical * block_size < core_size or physical in changed_blocks:
                raise ValueError(f"Unsafe vibrator file block mapping {physical}")
            image.seek(physical * block_size)
            if image.read(len(old_slice)) != old_slice:
                raise ValueError(f"Source bytes disagree at ext4 block {physical}")
            image.seek(physical * block_size)
            image.write(new_slice)
            changed_blocks.add(physical)
    if len(changed_blocks) != 3:
        raise ValueError("Only the header, on() call and final executable page may change")
    return changed_blocks


def package(source, candidate, updater, output, target, footprint, vendor, odm_sha):
    camera = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    current = runpy.run_path(str(HERE / "build-rc9-consolidated-a2dp.py"))["IMAGES"]
    pack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    core, image_size, block = (vendor[name] for name in ("CORE_BYTES", "IMAGE_BYTES", "BLOCK"))
    logical = ("system", "system_ext", "product", "my_product", "odm")
    companions = {name: current[name][1] for name in logical}
    companions["odm"] = odm_sha
    physical = dict(camera["PHYSICAL_COMPANIONS"], vendor_boot=current["vendor_boot"][1])

    def validate_ranges(ranges, _positions, block_size):
        changed = {i for start, end in ranges for i in range(start, min(end, core // block))}
        if block_size != block or changed != footprint:
            raise ValueError("Recovery would change unrelated Vendor filesystem blocks")

    pack["build_pair"](
        updater, source, candidate, output, partition="vendor", label="vibrator-duration",
        mount_pattern=vendor["MOUNTS"], expected_hashes=(SOURCE_SHA, target), image_bytes=image_size,
        validate_delta=validate_ranges, companion_hashes=companions, include_preflight=True,
        reproducible=True, guard_factory=lambda before, after: camera["STAGE"]["PROFILES"]["guard"](
            before, after, image_size, companions, partition="vendor", mount_pattern=vendor["MOUNTS"],
            description="RC9 standard timed vibration", physical_companions=physical),
    )


def build(source, updater, output, odm_sha, only_image=False, package_image=None):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Use a new release folder")
    if not re.fullmatch(r"[0-9a-f]{64}", odm_sha):
        raise ValueError("Expected an exact verified ODM image hash")
    if only_image and package_image:
        raise ValueError("Choose image-only or package an existing image")
    vendor = runpy.run_path(str(HERE / "build-rc9-cold-dsds-vendor.py"))
    if package_image:
        receipt = json.loads((package_image.parent / "vendor-receipt.json").read_text())
        if (receipt["source_vendor_sha256"] != SOURCE_SHA or receipt["source_service_sha256"] != SERVICE_SHA
                or len(set(receipt["file_data_blocks"])) != 3 or not receipt["standalone_hashtree_verified"]):
            raise ValueError("Unexpected staged vibrator Vendor receipt")
        with tempfile.TemporaryDirectory(prefix="rc9-vibrator-sign-", dir=output.parent) as directory:
            release = Path(directory) / "verified"
            release.mkdir()
            package(source, package_image, updater, release, receipt["vendor_sha256"],
                    set(receipt["file_data_blocks"]), vendor, odm_sha)
            release.rename(output)
        return
    tools = vendor["TOOLS"]
    digest, run, read, debugfs = (vendor[name] for name in ("digest", "RUN", "read_ext4", "DEBUGFS"))
    core, image_size, block = (vendor[name] for name in ("CORE_BYTES", "IMAGE_BYTES", "BLOCK"))
    if source.stat().st_size != image_size or digest(source) != SOURCE_SHA:
        raise ValueError("Unexpected installed Vendor image")
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"

    with tempfile.TemporaryDirectory(prefix="rc9-vibrator-duration-", dir=output.parent) as directory:
        scratch = Path(directory)
        release = scratch / "verified"
        release.mkdir()
        original = read(source, SERVICE)
        trampoline, listing = build_trampoline(scratch)
        patched = patch_service(original, trampoline)
        candidate = release / "vendor.img"
        copyfile(source, candidate)
        with candidate.open("r+b") as stream:
            stream.seek(core)
            original_tail = stream.read()
            stream.truncate(core)
        footprint = patch_file_blocks(source, candidate, original, patched, block, core)
        if read(candidate, SERVICE) != patched or debugfs(source, f"stat {SERVICE}") != debugfs(candidate, f"stat {SERVICE}"):
            raise ValueError("Vibrator executable readback or inode metadata did not match")
        if tools["filesystem_geometry"](candidate) != tools["filesystem_geometry"](source):
            raise ValueError("Vendor filesystem geometry changed")
        count, free = tools["change_block_audit"](source, candidate, footprint, core)
        if count != len(footprint) or free:
            raise ValueError("Vendor changes escaped the audited vibrator file-data blocks")
        run("e2fsck", "-fn", candidate)
        avb, builder, salt = tools["tail_descriptor"](avbtool, source, original_tail, "vendor")
        _, measured, tail = tools["AVB_BUILD"]["make_hashtree_tail"](avb, builder, candidate, "vendor", salt)
        if measured != core or len(tail) != len(original_tail) or tail[-64:] != original_tail[-64:]:
            raise ValueError("Vendor AVB layout changed")
        with candidate.open("ab") as stream:
            stream.write(tail)
        run(sys.executable, avbtool, "verify_image", "--image", candidate)
        target = digest(candidate)
        (release / "vibrator-on-trampoline.txt").write_text(listing)

        if not only_image:
            package(source, candidate, updater, release, target, footprint, vendor, odm_sha)
        receipt = {
            "model": "SM-G998B", "source_vendor_sha256": SOURCE_SHA, "vendor_sha256": target,
            "service_path": SERVICE, "source_service_sha256": SERVICE_SHA,
            "candidate_service_sha256": sha256(patched).hexdigest(),
            "file_data_blocks": sorted(footprint),
            "inode_metadata_preserved": True, "compiled_selinux_policy_changed": False,
            "stock_aidl_on_callsite": f"{PATCH_ADDRESS:#x}", "standalone_hashtree_verified": True,
            "handset_execution_verified": False,
        }
        if not only_image:
            receipt["required_odm_sha256"] = odm_sha
        (release / "vendor-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        release.rename(output)
    print(f"Verified RC9 vibrator Vendor {target}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "updater", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--odm-sha", required=True)
    parser.add_argument("--only-image", action="store_true")
    parser.add_argument("--package-image", type=Path)
    build(**vars(parser.parse_args()))
