#!/usr/bin/env python3
"""Stage the measured SDK-full property fix inside the exact RC7 EROFS image."""

import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
PATH = "/system/etc/selinux/plat_property_contexts"
SOURCE_HASH = "dc3bc31dc7fae1e2d8de900bc15179c5742005bb9f8bb03daf2c6a554bac8940"
CORE_BYTES = 801_275_904
IMAGE_BYTES = 807_600_128
CLUSTER = (0, 0, 70209, 70209, 283156480, 283172864, 16384)


def active_lines(data):
    return sorted(line.split() for line in data.splitlines() if line.strip() and not line.lstrip().startswith(b"#"))


def encode_contexts(source, label):
    canonical = label(source)
    addition, = set(map(tuple, active_lines(canonical))) - set(map(tuple, active_lines(source)))
    comment, = [line for line in source[:CLUSTER[2]].splitlines()
                if line.startswith(b'#line 1 "out/soong/.intermediates/system/sepolicy/contexts/plat_property')]
    entry = b" ".join(addition)
    if len(entry) > len(comment):
        raise ValueError("The generated source marker cannot hold the measured property rule")
    corrected = source.replace(comment, entry.ljust(len(comment)), 1)
    if len(corrected) != len(source) or active_lines(corrected) != active_lines(canonical):
        raise ValueError("The candidate does not preserve all existing active property labels")
    return corrected


def replace_cluster(source, candidate, before, after):
    _, low, high, length, start, end, capacity = CLUSTER
    lz4 = ctypes.CDLL("liblz4.so.1")
    decode = lz4.LZ4_decompress_safe_partial
    encode = lz4.LZ4_compress_HC
    for operation in (encode, decode):
        operation.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        operation.restype = ctypes.c_int

    with source.open("rb") as original, candidate.open("r+b") as output:
        original.seek(start)
        payload = original.read(capacity).lstrip(b"\0")
        raw = ctypes.create_string_buffer(length)
        if decode(payload, raw, len(payload), length, length) != length or raw.raw != before[low:high]:
            raise ValueError("The source extent does not decode to the measured property contexts")
        packed = ctypes.create_string_buffer(capacity)
        size = encode(after[low:high], packed, length, capacity, 12)
        if not 0 < size <= capacity:
            raise ValueError("The changed property contexts exceed the original LZ4 extent")
        output.seek(start)
        output.write(packed.raw[:size].rjust(end - start, b"\0"))


def stage(source, output):
    previous = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    read, hash_file, erofs, avb_path = (previous[key] for key in ("read", "hash_file", "EROFS", "AVB"))
    if source.stat().st_size != IMAGE_BYTES or hash_file(source) != SOURCE_HASH:
        raise ValueError("Expected the exact RC7 System image")
    if not output.is_dir() or any((output / name).exists() for name in ("system.img", "system-receipt.json")):
        raise ValueError("Use an existing directory with unused System output paths")
    dump = erofs / "dump.erofs"
    original = read(dump, "--cat", f"--path={PATH}", source)
    extents = [tuple(map(int, row)) for row in previous["EXTENTS"].findall(read(dump, "-e", f"--path={PATH}", source))]
    if len(extents) != 2 or extents[0] != CLUSTER:
        raise ValueError("Unexpected property-context EROFS geometry")
    label = runpy.run_path(str(PROJECT / "rc7-qemu/label-sdk-full.py"))["label"]
    context = encode_contexts(original, label)
    avb = runpy.run_path(str(avb_path))
    hashtree = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]

    with tempfile.TemporaryDirectory(prefix="sdk-full-", dir=output) as directory:
        scratch = Path(directory)
        image = scratch / "system.img"
        with source.open("rb") as inp, image.open("xb") as out:
            for offset in range(0, CORE_BYTES, 4 << 20):
                out.write(inp.read(min(4 << 20, CORE_BYTES - offset)))
            original_tail = inp.read()
        replace_cluster(source, image, original, context)
        if read(dump, "--cat", f"--path={PATH}", image) != context:
            raise ValueError("The staged property rule failed EROFS readback")
        _, _, _, _, start, end, _ = CLUSTER
        with source.open("rb") as old, image.open("rb") as new:
            for offset in range(0, CORE_BYTES, 4 << 20):
                size = min(4 << 20, CORE_BYTES - offset)
                before, after = old.read(size), new.read(size)
                first, last = max(0, start - offset), min(size, end - offset)
                if before != after and (first >= last or before[:first] != after[:first] or before[last:] != after[last:]):
                    raise ValueError("Bytes changed outside the approved property extent")

        footer = avb["AvbFooter"](original_tail[-64:])
        offset = footer.vbmeta_offset - CORE_BYTES
        blob = original_tail[offset:offset + footer.vbmeta_size]
        header = avb["AvbVBMetaHeader"](blob[:256])
        offset = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
        descriptor, = avb["parse_descriptors"](blob[offset:offset + header.descriptors_size])
        _, _, expected_tail = hashtree(avb, avb["Avb"](), source, "system", descriptor.salt)
        updated, size, tail = hashtree(avb, avb["Avb"](), image, "system", descriptor.salt)
        if expected_tail != original_tail or len(tail) != len(original_tail) or size != CORE_BYTES or updated.root_digest == descriptor.root_digest:
            raise ValueError("The regenerated System hashtree does not preserve exact partition geometry")
        with image.open("ab") as out:
            out.write(tail)
        read(sys.executable, avb_path, "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        receipt = {"model": "SM-G998B", "source_sha256": SOURCE_HASH, "system_sha256": hash_file(image),
                   "image_bytes": image.stat().st_size, "property_contexts_sha256": sha256(context).hexdigest(),
                   "changed_context": PATH, "changed_filesystem_byte_range": [start, end],
                   "erofs_check_passed": True, "standalone_hashtree_verified": True,
                   "signed_recovery_installer": False, "handset_boot_verified": False}
        (scratch / "system-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        for name in ("system-receipt.json", "system.img"):
            (scratch / name).rename(output / name)
        print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.source, args.output)
