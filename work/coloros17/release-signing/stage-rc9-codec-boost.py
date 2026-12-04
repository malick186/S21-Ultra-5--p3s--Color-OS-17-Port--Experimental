#!/usr/bin/env python3
"""Default the shipped CCodec allocation boost off on the exact Exynos RC9 System Ext."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PARTITION = "system_ext"
SOURCE_SHA = "ee709c897df02c3756d6aeff2193be4bfb0b3c0cbc1dc04475da15457f650076"
IMAGE_BYTES = 966_709_248
CORE_BYTES = 959_139_840
PATH = "/lib64/liboplussfplugin_ccodec.so"
SOURCE_LIB_SHA = "aa82e392bb46aab039112257c4aa81f6ac1540c1cf4fafdf889bdc3cdf8479ec"
TARGET_LIB_SHA = "e616f7175962bf1f7b79c0662a5f7b0182af3b797ee971d552da3105616446bd"
EXTENT = (5, 164915, 189628, 24713, 443813888, 443830272, 16384)
OFFSET = 0x2B610
ORIGINAL_INSTRUCTION = bytes.fromhex("21008052")  # mov w1, #1
DEFAULT_OFF = bytes.fromhex("01008052")           # mov w1, #0
CONTEXT = bytes.fromhex("00ffffd000d80e9121008052053a00941f1c007280090054")


def integrity_tail(module, hashtree, image, original):
    footer = module["AvbFooter"](original[-64:])
    if footer.original_image_size != CORE_BYTES or footer.vbmeta_size != 512:
        raise ValueError("Unexpected System Ext AVB footer or partition geometry")
    offset = footer.vbmeta_offset - CORE_BYTES
    blob = original[offset:offset + footer.vbmeta_size]
    header = module["AvbVBMetaHeader"](blob[:256])
    if header.algorithm_type or header.flags or header.rollback_index or header.rollback_index_location:
        raise ValueError("Expected the exact standalone RC9 System Ext AVB configuration")
    first = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
    tree, = module["parse_descriptors"](blob[first:first + header.descriptors_size])
    if not isinstance(tree, module["AvbHashtreeDescriptor"]) or tree.partition_name != PARTITION:
        raise ValueError("Expected the original standalone System Ext hashtree")
    changed, size, tail = hashtree(module, module["Avb"](), image, PARTITION, tree.salt)
    if size != CORE_BYTES or len(tail) != len(original) or changed.root_digest == tree.root_digest:
        raise ValueError("The staged System Ext hashtree changed geometry or retained the old digest")
    tree.root_digest = changed.root_digest
    if tree.encode() != changed.encode() or tail[-64:] != original[-64:]:
        raise ValueError("The staged System Ext integrity metadata changed more than the generated digest")
    new_blob = tail[offset:offset + footer.vbmeta_size]
    if blob[:first] != new_blob[:first] or blob[first + header.descriptors_size:] != new_blob[first + header.descriptors_size:]:
        raise ValueError("The original System Ext AVB header or descriptor padding changed")
    return tail


def stage(source, output):
    tools = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    read, hash_file, erofs, avb = (tools[key] for key in ("read", "hash_file", "EROFS", "AVB"))
    if source.stat().st_size != IMAGE_BYTES or hash_file(source) != SOURCE_SHA:
        raise ValueError("Expected the exact handset System Ext baseline")
    names = ("system_ext.img", "system_ext-receipt.json")
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in names):
        raise ValueError("Use an existing output directory with unused System Ext paths")
    dump = erofs / "dump.erofs"
    path = f"--path={PATH}"
    geometry = read(dump, "-e", path, source)
    extents = [tuple(map(int, row)) for row in tools["EXTENTS"].findall(geometry)]
    extent, = [row for row in extents if row[1] <= OFFSET and OFFSET + 4 <= row[2]]
    original = read(dump, "--cat", path, source)
    if (extent != EXTENT or sha256(original).hexdigest() != SOURCE_LIB_SHA
            or original[OFFSET:OFFSET + 4] != ORIGINAL_INSTRUCTION
            or original[OFFSET - 8:OFFSET + 16] != CONTEXT):
        raise ValueError("Expected the exact shipped property gate and original EROFS extent")
    changed = original[:OFFSET] + DEFAULT_OFF + original[OFFSET + 4:]
    if sha256(changed).hexdigest() != TARGET_LIB_SHA:
        raise ValueError("Unexpected byte change in the allocation boost default")
    replace = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))["replace_cluster"]
    hashtree = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    module = runpy.run_path(str(avb))

    with tempfile.TemporaryDirectory(prefix="rc9-codec-boost-", dir=output) as directory:
        scratch = Path(directory)
        image, receipt_path = (scratch / name for name in names)
        shutil.copyfile(source, image)
        replace(source, image, original, changed, extent)
        if read(dump, "-e", path, image) != geometry or read(dump, "--cat", path, image) != changed:
            raise ValueError("The patched library or its EROFS geometry failed readback")
        with source.open("rb") as before, image.open("rb") as after:
            start, end = extent[4:6]
            for offset in range(0, CORE_BYTES, 4 << 20):
                size = min(4 << 20, CORE_BYTES - offset)
                old, new = before.read(size), after.read(size)
                low, high = max(0, start - offset), min(size, end - offset)
                if old != new and (low >= high or old[:low] != new[:low] or old[high:] != new[high:]):
                    raise ValueError("System Ext bytes outside the exact EROFS extent changed")
            tail = integrity_tail(module, hashtree, image, before.read())
        with image.open("r+b") as result:
            result.seek(CORE_BYTES)
            result.write(tail)
        read(sys.executable, avb, "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        record = {"model": "SM-G998B", "image_bytes": IMAGE_BYTES, "source_sha256": SOURCE_SHA,
                  "system_ext_sha256": hash_file(image), "changed_library": PATH, "library_sha256": TARGET_LIB_SHA,
                  "source_library_sha256": SOURCE_LIB_SHA, "library_file_byte_offset": OFFSET,
                  "old_opcode": ORIGINAL_INSTRUCTION.hex(), "new_opcode": DEFAULT_OFF.hex(),
                  "property": "ro.boostcodecallocate.enable", "property_default": False,
                  "changed_filesystem_byte_range": extent[4:6], "erofs_metadata_identical": True,
                  "erofs_check_passed": True, "standalone_hashtree_verified": True,
                  "enforcing_policy_changed": False, "handset_execution_verified": False}
        receipt_path.write_text(json.dumps(record, indent=2) + "\n")
        for name in names:
            (scratch / name).rename(output / name)
        print(json.dumps(record, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.source, args.output)
