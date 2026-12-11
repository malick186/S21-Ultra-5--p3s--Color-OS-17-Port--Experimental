#!/usr/bin/env python3
"""Repair the verified recursive Mali external-buffer import on the RC10 Vendor image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from shutil import copyfile
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE_SHA = "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134"
DRIVER_SHA = "d81c3b6843d03a9babbf6f73f05b96d0f9f2481eb4ccf9239d965504d05fe408"
DRIVER = "/lib64/egl/libGLES_mali.so"
EXEC_START = 0x756000
CAVE = 0x25BBE30
NEXT_SEGMENT = 0x25BC000
CALL = 0x828600
RETURN = 0x828604
CHILD = 0x827788
UNLOCK = 0x25BA1B0
PARENT_EPILOGUE = 0x828598
COMPANIONS = {
    "system": "b7948e0e34ab8b6ad1ebadce12f3c5b21f8c9cb0c02bfa8c15dde5178dbb20ad",
    "odm": "dca6f5ccc80d413cabf327ecc1c7286b4a989a52b72714058cf0ed958036ea40",
    "product": "dcce39ef2d97cd8755de075bb634d6a6876d61791033f6f8261286e42e1fabb0",
    "system_ext": "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}


def branch(origin, target, *, link=False):
    offset = target - origin
    if offset % 4 or not -(1 << 27) <= offset < 1 << 27:
        raise ValueError("AArch64 branch out of range")
    return (0x94000000 if link else 0x14000000) | ((offset // 4) & 0x03ffffff)


def patch_driver(blob):
    if sha256(blob).hexdigest() != DRIVER_SHA or blob[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("Expected the exact audited Mali ELF")
    expected = {
        0x8278C0: 0x9100A300, 0x8278C8: 0x94764A36,
        0x828414: 0x913D62B5, 0x828418: 0xAA1503E0, 0x82841C: 0x94764761,
        CALL: branch(CALL, CHILD, link=True), RETURN: branch(RETURN, 0x82858C),
    }
    if any(struct.unpack_from("<I", blob, at)[0] != word for at, word in expected.items()):
        raise ValueError("Unexpected parent or child mutex sequence")
    offset, = struct.unpack_from("<Q", blob, 32)
    size, count = struct.unpack_from("<HH", blob, 54)
    loads = [(at, struct.unpack_from("<IIQQQQQQ", blob, at))
             for at in range(offset, offset + size * count, size)]
    (header, segment), = [(at, row) for at, row in loads if row[:2] == (1, 5)]
    if segment != (1, 5, EXEC_START, EXEC_START, EXEC_START, CAVE - EXEC_START,
                   CAVE - EXEC_START, 4096):
        raise ValueError("Unexpected executable segment")
    if not any(row[0] == 1 and row[2] == NEXT_SEGMENT for _, row in loads):
        raise ValueError("Unexpected following LOAD")
    # The caller has finished publishing its map entry. Release its lock before
    # tail-calling the original helper, which acquires the lock on its own.
    veneer = (
        0xF81F0FFE,  # str x30, [sp, #-16]!
        0xAA1503E0,  # mov x0, x21 (the mutex held by the caller)
        branch(CAVE + 8, UNLOCK, link=True),
        0xAA1303E0,  # mov x0, x19 (the retained native-buffer argument)
        0xF84107FE,  # ldr x30, [sp], #16
        branch(CAVE + 20, CHILD),
    )
    tail = CAVE + 4 * len(veneer)
    if tail > NEXT_SEGMENT or any(blob[CAVE:tail]):
        raise ValueError("No verified zero padding for the veneer")
    out = bytearray(blob)
    struct.pack_into("<QQ", out, header + 32, tail - EXEC_START, tail - EXEC_START)
    struct.pack_into("<I", out, CALL, branch(CALL, CAVE, link=True))
    struct.pack_into("<I", out, RETURN, branch(RETURN, PARENT_EPILOGUE))
    struct.pack_into("<6I", out, CAVE, *veneer)
    return bytes(out)


def build(source, updater, output):
    vendor = runpy.run_path(str(HERE / "build-rc9-cold-dsds-vendor.py"))
    tools = vendor["TOOLS"]
    run, read, debugfs, digest = (vendor[k] for k in ("RUN", "read_ext4", "DEBUGFS", "digest"))
    core, image_bytes, block = (vendor[k] for k in ("CORE_BYTES", "IMAGE_BYTES", "BLOCK"))
    if source.stat().st_size != image_bytes or digest(source) != SOURCE_SHA:
        raise ValueError("Unexpected live Vendor baseline")
    output.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="rc10-mali-") as scratch:
        old = read(source, DRIVER)
        new = patch_driver(old)
        candidate = output / "vendor.img"
        copyfile(source, candidate)
        with candidate.open("r+b") as image:
            image.seek(core)
            original_tail = image.read()
            image.truncate(core)
            footprint = set()
            for at in range(0, len(old), block):
                before, after = old[at:at+block], new[at:at+block]
                if before == after:
                    continue
                physical = int(debugfs(source, f"bmap {DRIVER} {at // block}").strip())
                if not 0 < physical * block < core or physical in footprint:
                    raise ValueError("Unsafe file extent")
                image.seek(physical * block)
                if image.read(len(before)) != before:
                    raise ValueError("Unexpected file data")
                image.seek(physical * block)
                image.write(after)
                footprint.add(physical)
        if len(footprint) != 3 or read(candidate, DRIVER) != new:
            raise ValueError("Expected only the ELF header, callsite, and veneer blocks")
        if debugfs(source, f"stat {DRIVER}") != debugfs(candidate, f"stat {DRIVER}"):
            raise ValueError("Driver inode metadata changed")
        changed, scratch_blocks = tools["change_block_audit"](source, candidate, footprint, core)
        if changed != len(footprint) or scratch_blocks:
            raise ValueError("Unrelated ext4 blocks changed")
        run("e2fsck", "-fn", candidate)
        avbtool = HERE.parent / "donor-research/aosp-avbtool-native.py"
        avb, builder, salt = tools["tail_descriptor"](avbtool, source, original_tail, "vendor")
        _, size, tail = tools["AVB_BUILD"]["make_hashtree_tail"](avb, builder, candidate, "vendor", salt)
        if size != core or len(tail) != len(original_tail) or tail[-64:] != original_tail[-64:]:
            raise ValueError("Unexpected Vendor AVB geometry")
        with candidate.open("ab") as image:
            image.write(tail)
        run(sys.executable, avbtool, "verify_image", "--image", candidate)
        delivery = runpy.run_path(str(HERE / "rc9-native-hardware/package.py"))
        delivery["package"](output, output / "twrp", sources={"vendor": source},
                            baseline={"vendor": SOURCE_SHA}, companions=COMPANIONS,
                            updater_archive=updater, label="mali-import-lock", preflight=True)
        (output / "vendor-receipt.json").write_text(json.dumps({
            "vendor_sha256": digest(candidate), "driver_sha256": sha256(new).hexdigest(),
            "driver_file_blocks": sorted(footprint), "device_tested": False,
        }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "updater", "output"):
        parser.add_argument(arg, type=Path)
    build(**vars(parser.parse_args()))
