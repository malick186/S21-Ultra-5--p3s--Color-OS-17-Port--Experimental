#!/usr/bin/env python3
"""Stage the nonblocking Side-button service lookup on the verified RC9 System Ext."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE_SHA = "51bf3c3b7699f3161e89effe437415242cd64f69843134cf0b775d1b81141b6e"
SOURCE_LIB_SHA = "838b218d834cdd4052f6a72a04013d6250a006b73fc4fd6b42fe88dd205cb5b6"
TARGET_LIB_SHA = "b7edfb8e3c23a61148ae2638f15d4b28ed89834d93b2c2088c6d0c6d79af3c42"
LIBRARY = "/lib64/lib_inputflingerEx.so"
INSTANCE = "vendor.oplus.hardware.stability.oplus_project.IOplusProject/default"
EXTENT = (0, 0, 52120, 52120, 413827072, 413839360, 12288)
CALL_OFFSET = 0x4B24
GET_SERVICE = 0x5920
CHECK_SERVICE = 0x58D8
GET_THUNK = bytes.fromhex("100000f011f641f910a20f9120021fd6")
CHECK_THUNK = bytes.fromhex("100000f011ea41f910420f9120021fd6")


def branch_link(target):
    displacement = (target - CALL_OFFSET) // 4
    return (0x94000000 | displacement).to_bytes(4, "little")


def verify_and_read_tail(source, candidate, core_bytes):
    start, end = EXTENT[4:6]
    with source.open("rb") as original, candidate.open("rb") as changed:
        for low, high in ((0, start), (end, core_bytes)):
            original.seek(low)
            changed.seek(low)
            for offset in range(low, high, 4 << 20):
                size = min(4 << 20, high - offset)
                old = original.read(size)
                if len(old) != size or changed.read(size) != old:
                    raise ValueError("System Ext core bytes outside the approved EROFS extent differ")
        return original.read()


def stage(source, output):
    tools = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    codec = runpy.run_path(str(HERE / "stage-rc9-codec-boost.py"))
    read, hash_file, erofs, avb = (tools[key] for key in ("read", "hash_file", "EROFS", "AVB"))
    image_bytes, core_bytes = (codec[key] for key in ("IMAGE_BYTES", "CORE_BYTES"))
    if source.stat().st_size != image_bytes or hash_file(source) != SOURCE_SHA:
        raise ValueError("Expected the exact verified RC9 System Ext with the codec repair")
    names = ("system_ext.img", "system_ext-receipt.json")
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in names):
        raise ValueError("Use an existing output directory with unused System Ext paths")

    dump = erofs / "dump.erofs"
    path = f"--path={LIBRARY}"
    geometry = read(dump, "-e", path, source)
    extents = [tuple(map(int, row)) for row in tools["EXTENTS"].findall(geometry)]
    original = read(dump, "--cat", path, source)
    old_opcode, new_opcode = branch_link(GET_SERVICE), branch_link(CHECK_SERVICE)
    if (extents != [EXTENT] or sha256(original).hexdigest() != SOURCE_LIB_SHA
            or original[CALL_OFFSET:CALL_OFFSET + 4] != old_opcode
            or original[GET_SERVICE:GET_SERVICE + 16] != GET_THUNK
            or original[CHECK_SERVICE:CHECK_SERVICE + 16] != CHECK_THUNK):
        raise ValueError("The measured input library, Binder thunks, or EROFS extent differs")
    changed = original[:CALL_OFFSET] + new_opcode + original[CALL_OFFSET + 4:]
    if sha256(changed).hexdigest() != TARGET_LIB_SHA:
        raise ValueError("The adjusted Binder call produced unexpected library bytes")

    replace = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))["replace_cluster"]
    hashtree = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    module = runpy.run_path(str(avb))
    with tempfile.TemporaryDirectory(prefix="rc9-side-key-", dir=output) as directory:
        scratch = Path(directory)
        image, receipt = (scratch / name for name in names)
        shutil.copyfile(source, image)
        replace(source, image, original, changed, EXTENT)
        if read(dump, "-e", path, image) != geometry or read(dump, "--cat", path, image) != changed:
            raise ValueError("The patched library or its EROFS geometry failed readback")
        original_tail = verify_and_read_tail(source, image, core_bytes)
        tail = codec["integrity_tail"](module, hashtree, image, original_tail)
        with image.open("r+b") as result:
            result.seek(core_bytes)
            result.write(tail)
        if image.stat().st_size != image_bytes:
            raise ValueError("The patched System Ext size changed")
        read(sys.executable, avb, "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        record = {
            "model": "SM-G998B", "image_bytes": image_bytes, "source_sha256": SOURCE_SHA,
            "system_ext_sha256": hash_file(image), "changed_library": LIBRARY,
            "source_library_sha256": SOURCE_LIB_SHA, "library_sha256": TARGET_LIB_SHA,
            "library_file_byte_offset": CALL_OFFSET, "old_opcode": old_opcode.hex(),
            "new_opcode": new_opcode.hex(), "library_bytes_changed": 1,
            "binder_instance": INSTANCE, "old_lookup": "AServiceManager_getService",
            "new_lookup": "AServiceManager_checkService", "changed_filesystem_byte_range": EXTENT[4:6],
            "erofs_metadata_identical": True, "erofs_check_passed": True,
            "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
            "handset_execution_verified": False,
        }
        receipt.write_text(json.dumps(record, indent=2) + "\n")
        for name in names:
            (scratch / name).rename(output / name)
        print(json.dumps(record, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.source, args.output)
